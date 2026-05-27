import type { GateResult } from "@openant/core";

/**
 * L3 gate: detect command loops by measuring token-set similarity
 * against recent history using Jaccard distance.
 */
export class LoopDetector {
	private readonly maxHistory: number;
	private readonly similarityThreshold: number;
	private history: string[] = [];

	constructor(maxHistory: number = 10, similarityThreshold: number = 0.8) {
		this.maxHistory = maxHistory;
		this.similarityThreshold = similarityThreshold;
	}

	check(command: string): GateResult {
		const tokens = tokenize(command);

		if (tokens.size === 0) {
			return { passed: true, gate: "L3" };
		}

		let maxSimilarity = 0;

		for (const historical of this.history) {
			const histTokens = tokenize(historical);
			const similarity = jaccardSimilarity(tokens, histTokens);
			if (similarity > maxSimilarity) {
				maxSimilarity = similarity;
			}
		}

		this.pushHistory(command);

		if (maxSimilarity > this.similarityThreshold) {
			return {
				passed: false,
				gate: "L3",
				reason: `Loop detected: command similar to previous (similarity: ${maxSimilarity.toFixed(2)})`,
			};
		}

		return { passed: true, gate: "L3" };
	}

	getHistory(): string[] {
		return [...this.history];
	}

	reset(): void {
		this.history = [];
	}

	private pushHistory(command: string): void {
		this.history.push(command);
		if (this.history.length > this.maxHistory) {
			this.history.shift();
		}
	}
}

function tokenize(command: string): Set<string> {
	const normalized = command.toLowerCase().trim();
	if (normalized.length === 0) return new Set();
	return new Set(normalized.split(/\s+/));
}

function jaccardSimilarity(a: ReadonlySet<string>, b: ReadonlySet<string>): number {
	if (a.size === 0 && b.size === 0) return 1;

	let intersectionSize = 0;
	for (const token of a) {
		if (b.has(token)) {
			intersectionSize++;
		}
	}

	const unionSize = a.size + b.size - intersectionSize;
	if (unionSize === 0) return 1;

	return intersectionSize / unionSize;
}
