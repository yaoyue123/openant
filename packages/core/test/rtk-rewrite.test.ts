import { describe, it, expect } from "vitest";
import {
	createRtkRewrite,
	type Finding,
} from "../src/harness/rtk-rewrite.ts";

describe("createRtkRewrite", () => {
	const rtk = createRtkRewrite();

	describe("rewriteToolOutput", () => {
		it("note tool output passes through unchanged", () => {
			const output = "Important finding: SSH key found in /home/user/.ssh";
			const result = rtk.rewriteToolOutput("note", {}, output);
			expect(result).toBe(output);
		});

		it("shell tool with long nmap output gets summarized", () => {
			const lines: string[] = [
				"Starting Nmap 7.94 ( https://nmap.org )",
				"Nmap scan report for 10.10.10.1",
				"Host is up (0.0010s latency).",
				"22/tcp  open  ssh",
				"80/tcp  open  http",
				"443/tcp open  https",
				"3306/tcp open  mysql",
			];
			while (lines.length < 200) {
				lines.push(`Extra line ${lines.length} padding`);
			}
			const output = lines.join("\n");
			const result = rtk.rewriteToolOutput(
				"shell",
				{ command: "nmap -sV 10.10.10.1" },
				output,
			);
			expect(result).toContain("Open ports:");
			expect(result.length).toBeLessThan(output.length);
		});

		it("shell tool with short output passes through unchanged", () => {
			const output = "SSH-2.0-OpenSSH_8.9";
			const result = rtk.rewriteToolOutput(
				"shell",
				{ command: "nc -v target 22" },
				output,
			);
			expect(result).toBe(output);
		});

		it("unknown tool with long output gets truncated", () => {
			const lines: string[] = [];
			for (let i = 0; i < 500; i++) {
				lines.push(`Line ${i}: some data that makes output very long`);
			}
			const output = lines.join("\n");
			const result = rtk.rewriteToolOutput("custom_tool", {}, output);
			expect(result).toContain("lines truncated");
			expect(result.length).toBeLessThan(output.length);
		});

		it("unknown tool with short output passes through unchanged", () => {
			const output = "short result";
			const result = rtk.rewriteToolOutput("custom_tool", {}, output);
			expect(result).toBe(output);
		});

		it("bash tool uses cmd argument", () => {
			const output = "total 8\ndrwxr-xr-x 2 root root 4096 Jan 1 00:00 .";
			const result = rtk.rewriteToolOutput(
				"bash",
				{ cmd: "ls -la" },
				output,
			);
			expect(result).toBe(output);
		});
	});

	describe("createSolverContext", () => {
		it("returns no-findings message with empty array", () => {
			const context = rtk.createSolverContext([]);
			expect(context).toContain("No findings yet");
		});

		it("produces summary with mixed findings", () => {
			const now = Date.now();
			const findings: Finding[] = [
				{
					type: "port",
					source: "nmap",
					data: "10.10.10.1:22/tcp open ssh",
					timestamp: now - 5000,
				},
				{
					type: "port",
					source: "nmap",
					data: "10.10.10.1:80/tcp open http",
					timestamp: now - 4000,
				},
				{
					type: "vuln",
					source: "nikto",
					data: "SQL injection on 10.10.10.1 at /login",
					timestamp: now - 3000,
				},
				{
					type: "credential",
					source: "hydra",
					data: "admin:password123",
					timestamp: now - 2000,
				},
				{
					type: "flag",
					source: "shell",
					data: "flag{test_flag_123}",
					timestamp: now,
				},
			];

			const context = rtk.createSolverContext(findings);
			expect(context).toContain("1 hosts discovered");
			expect(context).toContain("22/tcp open ssh");
			expect(context).toContain("SQL injection");
			expect(context).toContain("Credentials: 1");
			expect(context).toContain("flag{test_flag_123}");
			expect(context).toContain("Flag captured");
		});
	});

	describe("estimateContextPressure", () => {
		it("returns low for small message list", () => {
			const messages = [{ role: "user", content: "hello" }];
			const pressure = rtk.estimateContextPressure(messages);
			expect(pressure.pressure).toBe("low");
			expect(pressure.shouldCompact).toBe(false);
		});

		it("returns critical for very large message list", () => {
			const messages: { role: string; content: string }[] = [];
			for (let i = 0; i < 5000; i++) {
				messages.push({
					role: "assistant",
					content: "a".repeat(200),
				});
			}
			const pressure = rtk.estimateContextPressure(messages);
			expect(pressure.pressure).toBe("critical");
			expect(pressure.shouldCompact).toBe(true);
		});

		it("returns medium for moderate message list", () => {
			const messages: { role: string; content: string }[] = [];
			for (let i = 0; i < 700; i++) {
				messages.push({
					role: "assistant",
					content: "a".repeat(200),
				});
			}
			const pressure = rtk.estimateContextPressure(messages);
			expect(pressure.pressure).toBe("medium");
			expect(pressure.shouldCompact).toBe(false);
		});

		it("returns high when approaching limit", () => {
			const messages: { role: string; content: string }[] = [];
			for (let i = 0; i < 1400; i++) {
				messages.push({
					role: "assistant",
					content: "a".repeat(200),
				});
			}
			const pressure = rtk.estimateContextPressure(messages);
			expect(pressure.pressure).toBe("high");
			expect(pressure.shouldCompact).toBe(true);
		});

		it("respects custom maxTokens", () => {
			const smallRtk = createRtkRewrite({ maxTokens: 100 });
			const messages = [{ role: "user", content: "a".repeat(50) }];
			const pressure = smallRtk.estimateContextPressure(messages);
			expect(pressure.pressure).toBe("low");
			expect(pressure.maxTokens).toBe(100);
		});
	});
});
