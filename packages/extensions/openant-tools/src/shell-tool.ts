import { exec } from "node:child_process";
import { promisify } from "node:util";
import { Type } from "@earendil-works/pi-ai";
import { defineTool } from "@earendil-works/pi-coding-agent";
import type { AgentToolResult, ExtensionContext } from "@earendil-works/pi-coding-agent";
import { checkWhitelist } from "./gates/whitelist.ts";
import { checkDangerous } from "./gates/dangerous.ts";
import { LoopDetector } from "./gates/loop-detection.ts";

const execAsync = promisify(exec);

interface ShellDetails {
	exitCode: number;
	stdout: string;
	stderr: string;
	durationMs: number;
	gates: {
		l1: { passed: boolean; isKnownTool: boolean };
		l2: { passed: boolean; reason?: string };
		l3: { passed: boolean; reason?: string };
	};
}

const loopDetector = new LoopDetector();

function formatOutput(stdout: string, stderr: string, exitCode: number): string {
	const parts: string[] = [];
	if (stdout.trim()) {
		parts.push(stdout.trim());
	}
	if (stderr.trim()) {
		parts.push(`[stderr] ${stderr.trim()}`);
	}
	if (exitCode !== 0) {
		parts.push(`[exit code: ${exitCode}]`);
	}
	return parts.length > 0 ? parts.join("\n") : "(no output)";
}

function makeResult(text: string, details: ShellDetails): AgentToolResult<ShellDetails> {
	return {
		content: [{ type: "text", text }],
		details,
	};
}

export const shellTool = defineTool({
	name: "shell",
	label: "Shell",
	description: "Execute a shell command with security gates",
	parameters: Type.Object({
		command: Type.String({ description: "The shell command to execute" }),
		timeout: Type.Optional(Type.Number({ description: "Timeout in milliseconds, default 30000" })),
	}),

	async execute(
		_toolCallId: string,
		params: { command: string; timeout?: number },
		_signal: AbortSignal | undefined,
		_onUpdate: unknown,
		_ctx: ExtensionContext,
	): Promise<AgentToolResult<ShellDetails>> {
		const { command, timeout = 30000 } = params;
		const start = Date.now();

		// L1: whitelist check (never blocks, notes known tools)
		const l1 = checkWhitelist(command);

		// L2: dangerous command check (blocks on match)
		const l2 = checkDangerous(command);
		if (!l2.passed) {
			return makeResult(
				`Blocked by L2 gate: ${l2.reason}`,
				{
					exitCode: 1,
					stdout: "",
					stderr: l2.reason ?? "Blocked",
					durationMs: Date.now() - start,
					gates: {
						l1: { passed: l1.result.passed, isKnownTool: l1.isKnownTool },
						l2: { passed: false, reason: l2.reason },
						l3: { passed: true },
					},
				},
			);
		}

		// L3: loop detection (blocks on similarity threshold)
		const l3 = loopDetector.check(command);
		if (!l3.passed) {
			return makeResult(
				`Blocked by L3 gate: ${l3.reason}`,
				{
					exitCode: 1,
					stdout: "",
					stderr: l3.reason ?? "Loop detected",
					durationMs: Date.now() - start,
					gates: {
						l1: { passed: l1.result.passed, isKnownTool: l1.isKnownTool },
						l2: { passed: true },
						l3: { passed: false, reason: l3.reason },
					},
				},
			);
		}

		// Execute command
		let exitCode = 0;
		let stdout = "";
		let stderr = "";

		try {
			const result = await execAsync(command, { timeout });
			stdout = result.stdout;
			stderr = result.stderr;
		} catch (err: unknown) {
			const execErr = err as { stdout?: string; stderr?: string; code?: number; killed?: boolean };
			stdout = execErr.stdout ?? "";
			stderr = execErr.stderr ?? "";
			exitCode = execErr.killed ? 124 : (execErr.code ?? 1);
		}

		const durationMs = Date.now() - start;

		return makeResult(
			formatOutput(stdout, stderr, exitCode),
			{
				exitCode,
				stdout,
				stderr,
				durationMs,
				gates: {
					l1: { passed: true, isKnownTool: l1.isKnownTool },
					l2: { passed: true },
					l3: { passed: true },
				},
			},
		);
	},
});
