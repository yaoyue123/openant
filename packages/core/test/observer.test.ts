import { describe, it, expect, beforeEach } from "vitest";
import { createObserver } from "../src/harness/observer.ts";
import type { ObserverReport } from "../src/types/index.ts";
import type { AgentMessage } from "@earendil-works/pi-agent-core";
import type { ToolResultMessage } from "@earendil-works/pi-ai";

const mockAssistantWithTools = (
	toolName: string,
	args: Record<string, unknown>,
) =>
	({
		role: "assistant",
		content: [{ type: "toolCall", name: toolName, arguments: args }],
	}) as unknown as AgentMessage;

const mockToolResult = (text: string, toolName = "shell") =>
	({
		role: "toolResult",
		toolName,
		content: [{ type: "text", text }],
	}) as unknown as ToolResultMessage;

describe("createObserver", () => {
	let observer: ReturnType<typeof createObserver>;

	beforeEach(() => {
		observer = createObserver();
	});

	describe("loop detection", () => {
		it("detects loop after similar tool sequences", () => {
			const seq = mockAssistantWithTools("shell", {
				command: "nmap -sV 10.10.10.1",
			});
			const results = [
				mockToolResult("Scanning..."),
			];

			let report: ObserverReport | null = null;
			for (let i = 0; i < 4; i++) {
				report = observer.onTurnEnd(seq, results);
			}

			expect(report).not.toBeNull();
			expect(report!.loopDetected).toBe(true);
		});

		it("does not trigger loop on varied tool usage", () => {
			const seq1 = mockAssistantWithTools("shell", {
				command: "nmap -sV target",
			});
			const seq2 = mockAssistantWithTools("shell", {
				command: "sqlmap -u http://target/page",
			});
			const seq3 = mockAssistantWithTools("note", {
				content: "found something",
			});

			const r1 = observer.onTurnEnd(seq1, [
				mockToolResult("open port found"),
			]);
			const r2 = observer.onTurnEnd(seq2, [
				mockToolResult("injection detected"),
			]);
			const r3 = observer.onTurnEnd(seq3, [
				mockToolResult("noted"),
			]);

			expect(r1).toBeNull();
			expect(r2).toBeNull();
			expect(r3).toBeNull();
		});
	});

	describe("goal drift detection", () => {
		it("detects drift after many turns without info gain", () => {
			const maxSteps = 5;
			const localObserver = createObserver({
				maxStepsWithoutProgress: maxSteps,
			});

			const msg = mockAssistantWithTools("shell", {
				command: "ls -la",
			});
			const noGainResults = [
				mockToolResult("file1.txt\nfile2.txt"),
			];

			let report: ObserverReport | null = null;
			for (let i = 0; i < maxSteps + 1; i++) {
				report = localObserver.onTurnEnd(msg, noGainResults);
			}

			expect(report).not.toBeNull();
			expect(report!.goalDrift).toBe(true);
		});

		it("resets drift counter when info gain is detected", () => {
			const maxSteps = 8;
			const localObserver = createObserver({
				maxStepsWithoutProgress: maxSteps,
			});

			const lsMsg = mockAssistantWithTools("shell", { command: "ls -la" });
			const nmapMsg = mockAssistantWithTools("shell", { command: "nmap target" });
			const noGain = [mockToolResult("file1.txt")];
			const gain = [mockToolResult("open port found on target")];

			for (let i = 0; i < maxSteps - 1; i++) {
				localObserver.onTurnEnd(lsMsg, noGain);
			}

			localObserver.onTurnEnd(nmapMsg, gain);

			localObserver.reset();

			const report = localObserver.onTurnEnd(lsMsg, noGain);
			expect(report).toBeNull();
		});
	});

	describe("hallucination detection", () => {
		it("detects unknown tool name", () => {
			const report = observer.onToolExecution(
				"nonexistent_tool_xyz",
				{},
				"some output",
			);
			expect(report).not.toBeNull();
			expect(report!.hallucination).toBe(true);
			expect(report!.details).toContain("Unknown tool");
		});

		it("does not flag known tool names", () => {
			const report = observer.onToolExecution("shell", {
				command: "ls",
			}, "file1.txt");
			expect(report).toBeNull();
		});

		it("detects invalid flag format", () => {
			const report = observer.onToolExecution("shell", {
				command: "cat flag.txt",
			}, 'found flag{fake_flag_that_is_not_real_but_lets_test');
			expect(report).toBeNull();
		});

		it("detects suspicious command injection in path parameter", () => {
			const report = observer.onToolExecution("read", {
				file: "/etc/passwd; rm -rf /",
			}, "contents");
			expect(report).not.toBeNull();
			expect(report!.hallucination).toBe(true);
			expect(report!.details).toContain("suspicious");
		});

		it("detects null bytes in file path", () => {
			const report = observer.onToolExecution("read", {
				file: "/etc/passwd\0.jpg",
			}, "contents");
			expect(report).not.toBeNull();
			expect(report!.hallucination).toBe(true);
			expect(report!.details).toContain("null bytes");
		});

		it("detects hallucinated flag pattern in result object", () => {
			const report = observer.onToolExecution("shell", {
				command: "cat flag.txt",
			}, {
				content: [
					{
						type: "text",
						text: 'CTF{this_is_a_valid_flag}',
					},
				],
			});
			expect(report).toBeNull();
		});
	});

	describe("getSteeringMessage", () => {
		it("returns message then clears it", () => {
			const maxSteps = 3;
			const localObserver = createObserver({
				maxStepsWithoutProgress: maxSteps,
			});
			const msg = mockAssistantWithTools("shell", {
				command: "ls",
			});
			const noGain = [mockToolResult("file1.txt")];

			for (let i = 0; i < maxSteps + 1; i++) {
				localObserver.onTurnEnd(msg, noGain);
			}

			const first = localObserver.getSteeringMessage();
			expect(first).not.toBeNull();
			expect(typeof first).toBe("string");

			const second = localObserver.getSteeringMessage();
			expect(second).toBeNull();
		});
	});

	describe("reset", () => {
		it("clears all state", () => {
			const msg = mockAssistantWithTools("shell", {
				command: "nmap target",
			});
			const results = [mockToolResult("scanning...")];

			for (let i = 0; i < 4; i++) {
				observer.onTurnEnd(msg, results);
			}

			observer.reset();

			const report = observer.onTurnEnd(msg, results);
			expect(report).toBeNull();
		});
	});
});
