/**
 * RTK Rewrite harness — compresses verbose tool output to maintain
 * context quality over long cybersecurity agent sessions.
 *
 * Pure TypeScript, no external dependencies, no async operations.
 */

import { summarizeOutput } from "./output-summarizer.ts";

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/** A discrete finding produced by a tool during the engagement. */
export interface Finding {
	/** Category: "port", "vuln", "credential", "path", "flag" */
	type: string;
	/** Name of the tool that produced this finding. */
	source: string;
	/** The finding payload. */
	data: string;
	/** Unix epoch milliseconds. */
	timestamp: number;
}

/** Context-pressure estimation result. */
export interface ContextPressure {
	estimatedTokens: number;
	maxTokens: number;
	pressure: "low" | "medium" | "high" | "critical";
	shouldCompact: boolean;
}

/** The public API surface returned by `createRtkRewrite`. */
export interface RtkRewriteControl {
	/** Rewrite a tool result's output based on tool name and args. */
	rewriteToolOutput(
		toolName: string,
		args: Record<string, unknown>,
		output: string,
	): string;

	/** Create a compact summary of all findings for context injection. */
	createSolverContext(findings: Finding[]): string;

	/** Estimate if context is getting too large. */
	estimateContextPressure(messages: unknown[]): ContextPressure;
}

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/** Default context window size (tokens). */
const DEFAULT_MAX_TOKENS = 128_000;

/** Characters per token (rough English estimate). */
const CHARS_PER_TOKEN = 4;

/** Pressure thresholds as fractions of maxTokens. */
const LOW_THRESHOLD = 0.3;
const MEDIUM_THRESHOLD = 0.6;
const HIGH_THRESHOLD = 0.8;

/** Generic truncation threshold for unknown tool output. */
const GENERIC_TRUNCATION_THRESHOLD = 3000;

// ---------------------------------------------------------------------------
// Implementation
// ---------------------------------------------------------------------------

/**
 * Create a new RTK Rewrite control instance.
 *
 * @param options.maxTokens - Override the assumed context window size.
 */
export function createRtkRewrite(
	options?: { maxTokens?: number },
): RtkRewriteControl {
	const maxTokens = options?.maxTokens ?? DEFAULT_MAX_TOKENS;

	return {
		rewriteToolOutput(
			toolName: string,
			args: Record<string, unknown>,
			output: string,
		): string {
			// "note" tool output is already concise — pass through
			if (toolName === "note") {
				return output;
			}

			// Shell/bash tools get the full summarizer treatment
			if (toolName === "shell" || toolName === "bash") {
				const command = typeof args.command === "string"
					? args.command
					: typeof args.cmd === "string"
						? args.cmd
						: "";
				return summarizeOutput(command, output);
			}

			// Other tools: apply generic truncation if output is long
			if (output.length > GENERIC_TRUNCATION_THRESHOLD) {
				return truncateGeneric(output);
			}

			return output;
		},

		createSolverContext(findings: Finding[]): string {
			if (findings.length === 0) {
				return "## Current Findings Summary\nNo findings yet.";
			}

			// Bucket findings by type
			const ports: Finding[] = [];
			const vulns: Finding[] = [];
			const credentials: Finding[] = [];
			const paths: Finding[] = [];
			const flags: Finding[] = [];
			const deadEnds: Finding[] = [];

			for (const f of findings) {
				switch (f.type) {
					case "port":
						ports.push(f);
						break;
					case "vuln":
						vulns.push(f);
						break;
					case "credential":
						credentials.push(f);
						break;
					case "path":
						paths.push(f);
						break;
					case "flag":
						flags.push(f);
						break;
					case "deadEnd":
						deadEnds.push(f);
						break;
				}
			}

			// Derive unique hosts from port findings
			const hosts = new Set<string>();
			for (const p of ports) {
				const hostMatch = p.data.match(/(\d+\.\d+\.\d+\.\d+|[a-zA-Z0-9.-]+\.[a-z]{2,})/);
				if (hostMatch) {
					hosts.add(hostMatch[1]);
				}
			}
			// Also check vulns/paths for hosts
			for (const v of vulns) {
				const hostMatch = v.data.match(/(\d+\.\d+\.\d+\.\d+|[a-zA-Z0-9.-]+\.[a-z]{2,})/);
				if (hostMatch) {
					hosts.add(hostMatch[1]);
				}
			}

			const portList = ports.map((p) => p.data).join(", ");
			const vulnList = vulns.map((v) => v.data).join("; ");
			const flagList = flags.map((f) => f.data).join(", ");

			// Derive state from most recent finding
			const lastFinding = findings[findings.length - 1];
			const currentState = inferState(lastFinding);

			const lastTimestamp = new Date(lastFinding.timestamp).toISOString();

			const lines: string[] = [
				"## Current Findings Summary",
				`- Targets: ${hosts.size} hosts discovered`,
				`- Open Ports: ${portList || "none"}`,
				`- Vulnerabilities: ${vulnList || "none"}`,
				`- Credentials: ${credentials.length}`,
				`- Flags: ${flagList || "none"}`,
				`- Dead Ends: ${deadEnds.length} approaches tried and failed`,
				"",
				`Last activity: ${lastTimestamp}`,
				`Current state: ${currentState}`,
			];

			return lines.join("\n");
		},

		estimateContextPressure(messages: unknown[]): ContextPressure {
			let totalChars = 0;

			for (const msg of messages) {
				totalChars += estimateMessageChars(msg);
			}

			const estimatedTokens = Math.ceil(totalChars / CHARS_PER_TOKEN);
			const ratio = estimatedTokens / maxTokens;

			let pressure: ContextPressure["pressure"];
			let shouldCompact: boolean;

			if (ratio < LOW_THRESHOLD) {
				pressure = "low";
				shouldCompact = false;
			} else if (ratio < MEDIUM_THRESHOLD) {
				pressure = "medium";
				shouldCompact = false;
			} else if (ratio < HIGH_THRESHOLD) {
				pressure = "high";
				shouldCompact = true;
			} else {
				pressure = "critical";
				shouldCompact = true;
			}

			return { estimatedTokens, maxTokens, pressure, shouldCompact };
		},
	};
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/**
 * Roughly estimate the character count of a message object.
 * Walks string-valued properties recursively.
 */
function estimateMessageChars(msg: unknown): number {
	if (typeof msg === "string") {
		return msg.length;
	}
	if (typeof msg === "number" || typeof msg === "boolean") {
		return 8; // conservative
	}
	if (msg === null || msg === undefined) {
		return 0;
	}

	if (Array.isArray(msg)) {
		let total = 0;
		for (const item of msg) {
			total += estimateMessageChars(item);
		}
		return total;
	}

	if (typeof msg === "object") {
		let total = 0;
		const obj = msg as Record<string, unknown>;
		for (const key of Object.keys(obj)) {
			total += key.length + 1; // key + separator
			total += estimateMessageChars(obj[key]);
		}
		return total;
	}

	return 0;
}

/**
 * Infer a high-level state string from the most recent finding.
 */
function inferState(finding: Finding): string {
	switch (finding.type) {
		case "port":
			return "Reconnaissance — mapping services";
		case "vuln":
			return "Vulnerability identified — preparing exploitation";
		case "credential":
			return "Credentials obtained — attempting access";
		case "path":
			return "Path discovery — enumerating targets";
		case "flag":
			return "Flag captured — objective complete";
		case "deadEnd":
			return "Dead end reached — replanning approach";
		default:
			return "Active — gathering information";
	}
}

/**
 * Generic head/tail truncation for long output from unrecognized tools.
 * Preserves the first and last 500 characters, replacing the middle with
 * a line-count indicator.
 */
function truncateGeneric(output: string): string {
	const HEAD_TAIL_CHARS = 500;
	const totalLines = output.split("\n").length;
	const head = output.slice(0, HEAD_TAIL_CHARS);
	const tail = output.slice(-HEAD_TAIL_CHARS);
	const headLineCount = head.split("\n").length;
	const tailLineCount = tail.split("\n").length;
	const truncatedLines = Math.max(0, totalLines - headLineCount - tailLineCount);

	return `${head}...\n[...${truncatedLines} lines truncated...]\n${tail}`;
}
