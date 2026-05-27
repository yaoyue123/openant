import type { ObserverReport } from "../types/index.ts";
import type { AgentMessage } from "@earendil-works/pi-agent-core";
import type {
	ToolResultMessage,
	ToolCall,
	TextContent,
} from "@earendil-works/pi-ai";

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/** Options for tuning Observer sensitivity. */
export interface ObserverOptions {
	loopHistorySize?: number;
	loopSimilarityThreshold?: number;
	maxStepsWithoutProgress?: number;
	knownToolNames?: string[];
	flagPatterns?: RegExp[];
}

/** Control surface returned by {@link createObserver}. */
export interface ObserverControl {
	onTurnEnd(
		message: AgentMessage,
		toolResults: ToolResultMessage[],
	): ObserverReport | null;
	onToolExecution(
		toolName: string,
		args: unknown,
		result: unknown,
	): ObserverReport | null;
	getSteeringMessage(): string | null;
	reset(): void;
}

// ---------------------------------------------------------------------------
// Defaults
// ---------------------------------------------------------------------------

const DEFAULT_LOOP_HISTORY_SIZE = 10;
const DEFAULT_LOOP_SIMILARITY_THRESHOLD = 0.7;
const DEFAULT_MAX_STEPS_WITHOUT_PROGRESS = 15;

const DEFAULT_KNOWN_TOOL_NAMES: string[] = [
	"shell",
	"note",
	"bash",
	"read",
	"write",
	"edit",
	"grep",
	"find",
	"ls",
	"webfetch",
	"websearch",
	"spawn_agent",
	"question",
	"todowrite",
];

const DEFAULT_FLAG_PATTERNS: RegExp[] = [
	/flag\{[^}]+\}/i,
	/CTF\{[^}]+\}/i,
	/picoCTF\{[^}]+\}/i,
	/HTB\{[^}]+\}/i,
];

/** Regex for detecting information-gain signals in tool output. */
const INFO_GAIN_PATTERN =
	/\b(open\s+port|found|200\s+OK|discovered|identified|detected|new\s+(path|route|service|vulnerability))\b/i;

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/**
 * A single turn's tool call fingerprint — ordered list of tool names plus
 * a short summary of the first argument for each call.
 */
interface ToolSequence {
	toolNames: string[];
	argSummaries: string[];
}

/**
 * Extract a tool call sequence from an AgentMessage + its ToolResultMessages.
 *
 * The message is expected to have role "assistant" with toolCall content blocks.
 * Tool names come from the assistant message; we pair them with the first arg
 * string (if any) for similarity comparison.
 */
function extractToolSequence(
	message: AgentMessage,
	toolResults: ToolResultMessage[],
): ToolSequence {
	const toolNames: string[] = [];
	const argSummaries: string[] = [];

	if (message.role !== "assistant") {
		return { toolNames, argSummaries };
	}

	const content = (message as { content: (TextContent | ToolCall)[] }).content;
	for (const block of content) {
		if (block.type === "toolCall") {
			const tc = block as ToolCall;
			toolNames.push(tc.name);

			// Best-effort first-arg summary: take the first string value from arguments.
			const args = tc.arguments as Record<string, unknown>;
			let summary = "";
			for (const value of Object.values(args)) {
				if (typeof value === "string") {
					summary = value.slice(0, 120);
					break;
				}
			}
			argSummaries.push(summary);
		}
	}

	// If the assistant message had no toolCall blocks but we have tool results,
	// fall back to extracting names from the results themselves.
	if (toolNames.length === 0 && toolResults.length > 0) {
		for (const tr of toolResults) {
			toolNames.push(tr.toolName);
			argSummaries.push("");
		}
	}

	return { toolNames, argSummaries };
}

/** Jaccard similarity between two sets represented as arrays. */
function jaccardSimilarity(a: string[], b: string[]): number {
	if (a.length === 0 && b.length === 0) return 1;
	const setA = new Set(a);
	const setB = new Set(b);
	let intersection = 0;
	for (const item of setA) {
		if (setB.has(item)) intersection++;
	}
	const union = setA.size + setB.size - intersection;
	return union === 0 ? 1 : intersection / union;
}

/**
 * Simplified Levenshtein-like similarity between two strings.
 * We use a length-normalized edit distance approximation that is O(n) instead
 * of the full O(n*m) dynamic-programming version, good enough for short arg
 * summaries.
 */
function stringSimilarity(a: string, b: string): number {
	if (a === b) return 1;
	if (a.length === 0 || b.length === 0) return 0;

	// Use a simple bigram similarity as a fast approximation.
	const bigramsA = new Set<string>();
	const bigramsB = new Set<string>();
	for (let i = 0; i < a.length - 1; i++) bigramsA.add(a.slice(i, i + 2));
	for (let i = 0; i < b.length - 1; i++) bigramsB.add(b.slice(i, i + 2));

	let overlap = 0;
	for (const bg of bigramsA) {
		if (bigramsB.has(bg)) overlap++;
	}
	const total = bigramsA.size + bigramsB.size - overlap;
	return total === 0 ? 1 : overlap / total;
}

/**
 * Weighted similarity between two ToolSequences.
 * 60% tool-name overlap (Jaccard), 40% argument similarity (average bigram sim).
 */
function sequenceSimilarity(a: ToolSequence, b: ToolSequence): number {
	if (a.toolNames.length === 0 && b.toolNames.length === 0) return 1;

	const nameSim = jaccardSimilarity(a.toolNames, b.toolNames);

	// Align by index up to the shorter length, then average.
	const minLen = Math.min(a.argSummaries.length, b.argSummaries.length);
	if (minLen === 0) return nameSim * 0.6;

	let argSimSum = 0;
	for (let i = 0; i < minLen; i++) {
		argSimSum += stringSimilarity(a.argSummaries[i], b.argSummaries[i]);
	}
	const argSim = argSimSum / minLen;

	return nameSim * 0.6 + argSim * 0.4;
}

/** Check whether a tool result string contains information-gain signals. */
function hasInformationGain(toolResults: ToolResultMessage[]): boolean {
	for (const tr of toolResults) {
		for (const block of tr.content) {
			if (block.type === "text") {
				if (INFO_GAIN_PATTERN.test(block.text)) {
					return true;
				}
			}
		}
	}
	return false;
}

/** Extract all text from tool results for flag scanning. */
function resultText(toolResults: ToolResultMessage[]): string {
	const parts: string[] = [];
	for (const tr of toolResults) {
		for (const block of tr.content) {
			if (block.type === "text") {
				parts.push(block.text);
			}
		}
	}
	return parts.join("\n");
}

// ---------------------------------------------------------------------------
// Validation helpers (hallucination detection)
// ---------------------------------------------------------------------------

const IPV4_RE = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/;

/** Attempt to validate common parameter formats. Returns violation description or null. */
function validateParameterFormats(
	toolName: string,
	args: unknown,
): string | null {
	if (args === null || args === undefined || typeof args !== "object") {
		return null;
	}
	const record = args as Record<string, unknown>;

	for (const [key, value] of Object.entries(record)) {
		if (typeof value !== "string") continue;
		const v = value as string;

		// URL validation
		if (
			/url/i.test(key) ||
			v.startsWith("http://") ||
			v.startsWith("https://")
		) {
			if (!/^https?:\/\//.test(v)) {
				return `Parameter "${key}" looks like a URL but does not start with http:// or https://`;
			}
		}

		// IP address validation
		if (/ip|host/i.test(key) && IPV4_RE.test(v)) {
			const octets = v.split(".").map(Number);
			if (octets.some((o) => o < 0 || o > 255)) {
				return `Parameter "${key}" is not a valid IPv4 address`;
			}
		}

		// File path: no null bytes or obvious injection
		if (/path|file|dir/i.test(key)) {
			if (v.includes("\0")) {
				return `Parameter "${key}" contains null bytes`;
			}
			if (/;\s*(rm|del|format|shutdown)/i.test(v)) {
				return `Parameter "${key}" contains suspicious command injection`;
			}
		}
	}
	return null;
}

/**
 * Check whether a result string contains something that looks like a flag
 * but doesn't match any of the expected patterns.
 */
function validateFlagFormats(
	resultText_: string,
	flagPatterns: RegExp[],
): string | null {
	// Heuristic: look for common "flag-like" structures — curly braces after
	// common prefixes — that don't match the expected patterns.
	const flagLike = /\b\w+\{[^}]{1,256}\}/g;
	let match: RegExpExecArray | null;
	while ((match = flagLike.exec(resultText_)) !== null) {
		const candidate = match[0];
		// Check if any pattern matches
		const matched = flagPatterns.some((p) => p.test(candidate));
		if (!matched) {
			// Only flag as potential hallucination if the candidate looks CTF-ish
			// (contains common flag keywords in the prefix).
			const prefix = candidate.slice(0, candidate.indexOf("{"));
			if (/flag|ctf|htb|pico/i.test(prefix)) {
				return `Potential hallucinated flag: "${candidate}" does not match expected flag patterns`;
			}
		}
	}
	return null;
}

// ---------------------------------------------------------------------------
// Factory
// ---------------------------------------------------------------------------

/**
 * Create a new Observer harness.
 *
 * The Observer monitors agent behaviour via turn-end and tool-execution
 * callbacks, detecting loops, goal drift, and hallucinated tool results.
 * It is a pure library function — no pi imports are needed. The extension
 * wrapper should call the returned methods from pi event handlers.
 */
export function createObserver(
	options?: ObserverOptions,
): ObserverControl {
	const loopHistorySize =
		options?.loopHistorySize ?? DEFAULT_LOOP_HISTORY_SIZE;
	const loopSimilarityThreshold =
		options?.loopSimilarityThreshold ?? DEFAULT_LOOP_SIMILARITY_THRESHOLD;
	const maxStepsWithoutProgress =
		options?.maxStepsWithoutProgress ?? DEFAULT_MAX_STEPS_WITHOUT_PROGRESS;
	const knownToolNames =
		options?.knownToolNames ?? DEFAULT_KNOWN_TOOL_NAMES;
	const flagPatterns =
		options?.flagPatterns ?? DEFAULT_FLAG_PATTERNS;

	// -- Mutable state (closure) --

	/** Ring buffer of recent tool call sequences. */
	const sequenceHistory: ToolSequence[] = [];

	/** Consecutive turns without information gain. */
	let stepsWithoutProgress = 0;

	/** The most recent steering message to inject, cleared after reading. */
	let pendingSteeringMessage: string | null = null;

	/** Set of information-gain keywords seen so far (for novelty detection). */
	const seenInfoTokens = new Set<string>();

	// -- Methods --

	function onTurnEnd(
		message: AgentMessage,
		toolResults: ToolResultMessage[],
	): ObserverReport | null {
		let loopDetected = false;
		let goalDrift = false;
		let maxSimilarity = 0;
		const details: string[] = [];

		// --- Loop detection ---
		const currentSeq = extractToolSequence(message, toolResults);

		if (currentSeq.toolNames.length > 0) {
			let similarCount = 0;
			for (const prev of sequenceHistory) {
				const sim = sequenceSimilarity(currentSeq, prev);
				if (sim > maxSimilarity) maxSimilarity = sim;
				if (sim >= loopSimilarityThreshold) similarCount++;
			}

			if (similarCount >= 2) {
				loopDetected = true;
				details.push(
					`Loop detected: the last ${similarCount + 1} turns show similar tool usage patterns (max similarity ${maxSimilarity.toFixed(2)}).`,
				);
				pendingSteeringMessage =
					`Loop detected: the last ${similarCount + 1} turns show similar tool usage patterns. Consider: trying a different approach, using different tools, or reassessing the target.`;
			}

			// Push into ring buffer
			sequenceHistory.push(currentSeq);
			if (sequenceHistory.length > loopHistorySize) {
				sequenceHistory.shift();
			}
		}

		// --- Goal drift detection ---
		const gainedInfo = hasInformationGain(toolResults);

		if (gainedInfo) {
			// Record specific tokens to track novelty.
			for (const tr of toolResults) {
				for (const block of tr.content) {
					if (block.type === "text") {
						const tokens = block.text.match(/\b[\w-]{4,}\b/g);
						if (tokens) {
							for (const t of tokens) {
								seenInfoTokens.add(t.toLowerCase());
							}
						}
					}
				}
			}
			stepsWithoutProgress = 0;
		} else {
			stepsWithoutProgress++;
		}

		if (stepsWithoutProgress >= maxStepsWithoutProgress) {
			goalDrift = true;
			details.push(
				`No progress detected in the last ${stepsWithoutProgress} turns.`,
			);
			pendingSteeringMessage =
				`No progress detected in the last ${stepsWithoutProgress} turns. Consider: pivoting to a different attack vector, trying different credentials, or reviewing earlier findings.`;
		}

		// Build report
		if (loopDetected || goalDrift) {
			return {
				loopDetected,
				similarity: maxSimilarity,
				goalDrift,
				hallucination: false,
				details: details.join(" "),
			};
		}

		return null;
	}

	function onToolExecution(
		toolName: string,
		args: unknown,
		result: unknown,
	): ObserverReport | null {
		const details: string[] = [];

		// 1. Known tool name check
		if (
			knownToolNames.length > 0 &&
			!knownToolNames.includes(toolName)
		) {
			details.push(
				`Unknown tool "${toolName}" — not in known tool names list. This may be a hallucinated tool call.`,
			);
		}

		// 2. Parameter format validation
		const paramIssue = validateParameterFormats(toolName, args);
		if (paramIssue) {
			details.push(paramIssue);
		}

		// 3. Flag format validation (on result)
		if (typeof result === "string") {
			const flagIssue = validateFlagFormats(result, flagPatterns);
			if (flagIssue) {
				details.push(flagIssue);
			}
		} else if (
			result !== null &&
			typeof result === "object" &&
			Array.isArray(
				(result as { content?: unknown[] }).content,
			)
		) {
			const contentArr = (result as { content: unknown[] }).content;
			for (const block of contentArr) {
				if (
					block !== null &&
					typeof block === "object" &&
					(block as { type?: string }).type === "text" &&
					typeof (block as { text?: unknown }).text === "string"
				) {
					const flagIssue = validateFlagFormats(
						(block as { text: string }).text,
						flagPatterns,
					);
					if (flagIssue) details.push(flagIssue);
				}
			}
		}

		if (details.length > 0) {
			return {
				loopDetected: false,
				similarity: 0,
				goalDrift: false,
				hallucination: true,
				details: details.join(" "),
			};
		}

		return null;
	}

	function getSteeringMessage(): string | null {
		const msg = pendingSteeringMessage;
		pendingSteeringMessage = null;
		return msg;
	}

	function reset(): void {
		sequenceHistory.length = 0;
		stepsWithoutProgress = 0;
		pendingSteeringMessage = null;
		seenInfoTokens.clear();
	}

	return {
		onTurnEnd,
		onToolExecution,
		getSteeringMessage,
		reset,
	};
}
