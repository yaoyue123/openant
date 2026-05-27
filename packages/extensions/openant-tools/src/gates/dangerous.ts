import type { GateResult } from "@openant/core";

interface DangerousPattern {
	regex: RegExp;
	description: string;
}

const DANGEROUS_PATTERNS: readonly DangerousPattern[] = [
	{ regex: /\brm\s+-rf\s+[/~]/, description: "Recursive delete of root or home directory" },
	{ regex: /\bdd\s+if=/, description: "Raw disk copy operation" },
	{ regex: /\bmkfs\b/, description: "Filesystem format operation" },
	{ regex: /\bformat\b/, description: "Disk format operation" },
	{ regex: />\s*\/dev\/sd/, description: "Write to disk device" },
	{ regex: />\s*\/dev\/hd/, description: "Write to disk device" },
	{ regex: /\bshutdown\b/, description: "System shutdown" },
	{ regex: /\breboot\b/, description: "System reboot" },
	{ regex: /\bhalt\b/, description: "System halt" },
	{ regex: /\bpoweroff\b/, description: "System power off" },
	{ regex: /\bchmod\s+777\s+\//, description: "Setting world-writable permissions on root path" },
	{ regex: /\bchown\s+.*\s+\//, description: "Changing ownership of root path" },
	{ regex: /\biptables\s+-F/, description: "Flushing all firewall rules" },
	{ regex: /\biptables\s+-X/, description: "Deleting all firewall chains" },
	{ regex: /\bcrontab\s+-r/, description: "Removing crontab" },
	{ regex: /\b:\(\)\s*\{\s*:\|:&\s*\}/, description: "Fork bomb" },
	{ regex: /\bwget\s+.*\|\s*sh/, description: "Piping wget download to shell" },
	{ regex: /\bcurl\s+.*\|\s*sh/, description: "Piping curl download to shell" },
	{ regex: /\bmv\s+.*\/dev\/null/, description: "Moving file to /dev/null" },
] as const;

/**
 * L2 gate: check for destructive command patterns.
 * Blocks execution if a dangerous pattern is matched.
 */
export function checkDangerous(command: string): GateResult {
	for (const pattern of DANGEROUS_PATTERNS) {
		if (pattern.regex.test(command)) {
			return {
				passed: false,
				gate: "L2",
				reason: `Dangerous command: ${pattern.description}`,
			};
		}
	}

	return { passed: true, gate: "L2" };
}
