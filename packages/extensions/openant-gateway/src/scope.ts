import type { TargetScope } from "@openant/core";

const IP_PATTERN = /\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b/g;
const URL_PATTERN = /https?:\/\/([^\s/:]+)/g;
const HOST_FLAG_PATTERN = /(?:--target|-t|-host)\s+([^\s]+)/g;

/** Extract hostnames and IPs from a command string. */
export function extractTargets(command: string): string[] {
	const targets = new Set<string>();

	for (const match of command.matchAll(URL_PATTERN)) {
		targets.add(match[1]);
	}
	for (const match of command.matchAll(IP_PATTERN)) {
		targets.add(match[1]);
	}
	for (const match of command.matchAll(HOST_FLAG_PATTERN)) {
		targets.add(match[1]);
	}

	return [...targets];
}

/** Convert an IPv4 address string to a 32-bit integer. */
function ipToInt(ip: string): number {
	const parts = ip.split(".");
	return ((+parts[0] << 24) | (+parts[1] << 16) | (+parts[2] << 8) | +parts[3]) >>> 0;
}

/** Check if an IP address falls within a CIDR range. */
function isInCIDR(ip: string, cidr: string): boolean {
	const [network, prefixStr] = cidr.split("/");
	const prefix = Number(prefixStr);
	if (Number.isNaN(prefix) || prefix < 0 || prefix > 32) return false;
	const mask = ~((1 << (32 - prefix)) - 1) >>> 0;
	return (ipToInt(ip) & mask) === (ipToInt(network) & mask);
}

/** Check if a hostname matches a domain pattern (supports *.example.com wildcards). */
function matchesDomain(hostname: string, pattern: string): boolean {
	if (pattern.startsWith("*.")) {
		const suffix = pattern.slice(1); // ".example.com"
		return hostname.endsWith(suffix) || hostname === pattern.slice(2);
	}
	return hostname === pattern;
}

/** Check whether a single target is within the defined scope. */
export function isInScope(target: string, scope: TargetScope): boolean {
	if (scope.allowedHosts.includes(target)) return true;
	if (scope.allowedIPs.includes(target)) return true;
	if (scope.allowedCIDRs.some((cidr) => isInCIDR(target, cidr))) return true;
	if (scope.allowedDomains.some((d) => matchesDomain(target, d))) return true;
	return false;
}

/** Validate all targets extracted from a command against the scope. */
export function validateScope(
	command: string,
	scope: TargetScope,
): { inScope: boolean; violations: string[] } {
	const targets = extractTargets(command);
	const violations: string[] = [];
	for (const target of targets) {
		if (!isInScope(target, scope)) violations.push(target);
	}
	return { inScope: violations.length === 0, violations };
}
