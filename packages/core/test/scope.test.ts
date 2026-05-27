import { describe, it, expect } from "vitest";
import {
	extractTargets,
	isInScope,
	validateScope,
} from "../../extensions/openant-gateway/src/scope.ts";
import type { TargetScope } from "@openant/core";

const testScope: TargetScope = {
	allowedHosts: ["target.local"],
	allowedIPs: ["10.10.10.1"],
	allowedCIDRs: ["192.168.1.0/24"],
	allowedDomains: ["*.example.com"],
};

describe("Scope Validation", () => {
	describe("extractTargets", () => {
		it("extracts IP addresses from command", () => {
			const targets = extractTargets("nmap -sV 10.10.10.1");
			expect(targets).toContain("10.10.10.1");
		});

		it("extracts hostnames from URLs", () => {
			const targets = extractTargets("curl http://target.local/page");
			expect(targets).toContain("target.local");
		});

		it("extracts targets from --target flags", () => {
			const targets = extractTargets("nmap --target 10.10.10.5");
			expect(targets).toContain("10.10.10.5");
		});

		it("extracts targets from -t flags", () => {
			const targets = extractTargets("tool -t 10.10.10.1");
			expect(targets).toContain("10.10.10.1");
		});

		it("extracts targets from -host flags", () => {
			const targets = extractTargets("tool -host target.local");
			expect(targets).toContain("target.local");
		});

		it("extracts multiple targets from a single command", () => {
			const targets = extractTargets(
				"nmap -sV 10.10.10.1 10.10.10.2",
			);
			expect(targets).toContain("10.10.10.1");
			expect(targets).toContain("10.10.10.2");
			expect(targets).toHaveLength(2);
		});

		it("returns empty array for command with no targets", () => {
			const targets = extractTargets("ls -la");
			expect(targets).toEqual([]);
		});
	});

	describe("isInScope", () => {
		it("matches exact IP", () => {
			expect(isInScope("10.10.10.1", testScope)).toBe(true);
		});

		it("rejects unknown IP", () => {
			expect(isInScope("10.10.10.99", testScope)).toBe(false);
		});

		it("matches exact host", () => {
			expect(isInScope("target.local", testScope)).toBe(true);
		});

		it("matches CIDR range", () => {
			expect(isInScope("192.168.1.5", testScope)).toBe(true);
		});

		it("rejects IP outside CIDR range", () => {
			expect(isInScope("192.168.2.5", testScope)).toBe(false);
		});

		it("matches domain wildcard for subdomain", () => {
			expect(isInScope("sub.example.com", testScope)).toBe(true);
		});

		it("matches domain wildcard for exact domain", () => {
			expect(isInScope("example.com", testScope)).toBe(true);
		});

		it("rejects unrelated domain", () => {
			expect(isInScope("evil.com", testScope)).toBe(false);
		});

		it("rejects domain that merely contains the pattern", () => {
			expect(isInScope("notexample.com", testScope)).toBe(false);
		});
	});

	describe("validateScope", () => {
		it("allows in-scope targets", () => {
			const result = validateScope("nmap -sV 10.10.10.1", testScope);
			expect(result.inScope).toBe(true);
			expect(result.violations).toEqual([]);
		});

		it("blocks out-of-scope targets", () => {
			const result = validateScope(
				"nmap -sV 10.10.10.99",
				testScope,
			);
			expect(result.inScope).toBe(false);
			expect(result.violations).toContain("10.10.10.99");
		});

		it("reports all out-of-scope targets as violations", () => {
			const result = validateScope(
				"nmap 10.10.10.50 10.10.10.99",
				testScope,
			);
			expect(result.inScope).toBe(false);
			expect(result.violations).toHaveLength(2);
		});

		it("allows commands with no targets", () => {
			const result = validateScope("ls -la", testScope);
			expect(result.inScope).toBe(true);
			expect(result.violations).toEqual([]);
		});

		it("allows mixed in-scope and out-of-scope with violations", () => {
			const result = validateScope(
				"nmap 10.10.10.1 10.10.10.99",
				testScope,
			);
			expect(result.inScope).toBe(false);
			expect(result.violations).toContain("10.10.10.99");
			expect(result.violations).not.toContain("10.10.10.1");
		});
	});
});
