import type { RalphLoopFSM } from "../state/state-machine.ts";
import type { RalphLoopState, StateTransition } from "../types/index.ts";

/** Result of a state transition triggered by evidence evaluation. */
export interface StateTransitionResult {
	from: RalphLoopState;
	to: RalphLoopState;
	evidence: string;
	timestamp: number;
}

/** Control interface for the Ralph-Loop harness. */
export interface RalphLoopControl {
	fsm: RalphLoopFSM;
	getState(): RalphLoopState;
	getStepCount(): number;
	evaluateEvidence(
		toolName: string,
		args: Record<string, unknown>,
		output: string,
	): StateTransitionResult | null;
	forceTransition(to: RalphLoopState, reason: string): void;
	getStateSummary(): string;
	reset(): void;
}

// ---------------------------------------------------------------------------
// Evidence pattern matchers
// ---------------------------------------------------------------------------

const RECON_TO_VULN_FOUND_OUTPUT = /(?:open\s+ports?\b|vulnerable\b|CVE-\d{4}-\d+|found\b.*(?:XSS|SQL|injection)|\bXSS\b|\bSQL\b.*injection|\binjection\b)/i;

const RECON_TO_VULN_FOUND_COMMAND =
	/\b(?:nmap|nikto|nuclei|gobuster|dirb|ffuf)\b/i;

const PATH_FOUND_PATTERN =
	/(?:Status:\s*(?:200|301|403)|\b(?:200|301|403)\s+\d+\s+\S+)/i;

const EXPLOIT_COMMAND_PATTERN =
	/\b(?:sqlmap|exploit|hydra|metasploit|msfconsole)\b/i;

const EXPLOIT_TRIGGER_OUTPUT =
	/(?:injection\s+point|backdoor\b|shell\b.*obtained|access\s+granted|logged\s+in|database\b.*access)/i;

const EXPLOITED_INDICATORS =
	/(?:[$#]\s*$|root@|www-data@|uid=\d+|gid=\d+|\/etc\/(?:passwd|shadow))/m;

const FLAG_PATTERN =
	/(?:flag\{[^}]+\}|CTF\{[^}]+\}|picoCTF\{[^}]+\}|HTB\{[^}]+\})/i;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function extractCommand(args: Record<string, unknown>): string {
	if (typeof args.command === "string") return args.command;
	if (typeof args.cmd === "string") return args.cmd;
	if (typeof args.script === "string") return args.script;
	return "";
}

/** Pattern-match tool output and determine the appropriate transition. */
function matchEvidenceForState(
	state: RalphLoopState,
	toolName: string,
	command: string,
	output: string,
): { to: RalphLoopState; evidence: string } | null {
	switch (state) {
		case "RECON": {
			// RECON → VULN_FOUND
			const isReconTool =
				RECON_TO_VULN_FOUND_COMMAND.test(command) ||
				RECON_TO_VULN_FOUND_COMMAND.test(toolName);
			if (
				isReconTool &&
				(RECON_TO_VULN_FOUND_OUTPUT.test(output) ||
					PATH_FOUND_PATTERN.test(output))
			) {
				return {
					to: "VULN_FOUND",
					evidence: `Recon tool (${toolName}) found actionable results`,
				};
			}
			break;
		}

		case "VULN_FOUND": {
			// VULN_FOUND → EXPLOITING
			const isExploitTool =
				EXPLOIT_COMMAND_PATTERN.test(command) ||
				EXPLOIT_COMMAND_PATTERN.test(toolName);
			if (
				isExploitTool ||
				EXPLOIT_TRIGGER_OUTPUT.test(output)
			) {
				return {
					to: "EXPLOITING",
					evidence: `Exploitation tool/command initiated: ${toolName}`,
				};
			}
			break;
		}

		case "EXPLOITING": {
			// EXPLOITING → EXPLOITED
			if (EXPLOITED_INDICATORS.test(output)) {
				return {
					to: "EXPLOITED",
					evidence: "Shell or privileged access indicators detected",
				};
			}
			break;
		}

		case "EXPLOITED": {
			// EXPLOITED → DONE
			const flagMatch = FLAG_PATTERN.exec(output);
			if (flagMatch) {
				return {
					to: "DONE",
					evidence: `Flag found: ${flagMatch[0]}`,
				};
			}
			break;
		}

		default:
			break;
	}

	return null;
}

// ---------------------------------------------------------------------------
// Factory
// ---------------------------------------------------------------------------

/**
 * Create a RalphLoopControl that wraps an FSM and wires tool output evaluation
 * to state transitions.
 */
export function createRalphLoop(fsm: RalphLoopFSM): RalphLoopControl {
	return {
		fsm,

		getState(): RalphLoopState {
			return fsm.getCurrentState();
		},

		getStepCount(): number {
			return fsm.getStepCount();
		},

		evaluateEvidence(
			toolName: string,
			args: Record<string, unknown>,
			output: string,
		): StateTransitionResult | null {
			const from = fsm.getCurrentState();

			// Always increment step counter first
			const { limitReached } = fsm.incrementStep();

			// Step limit reached → force FAILED
			if (limitReached) {
				fsm.forceTransition("FAILED", `Step limit reached in state ${from}`);
				return {
					from,
					to: "FAILED",
					evidence: `Step limit exceeded in ${from}`,
					timestamp: Date.now(),
				};
			}

			// Try to match evidence for automatic transition
			const command = extractCommand(args);
			const match = matchEvidenceForState(from, toolName, command, output);

			if (match) {
				const result = fsm.transition(match.to, [match.evidence]);
				if (result.success) {
					return {
						from,
						to: match.to,
						evidence: match.evidence,
						timestamp: Date.now(),
					};
				}
			}

			return null;
		},

		forceTransition(to: RalphLoopState, reason: string): void {
			fsm.forceTransition(to, reason);
		},

		getStateSummary(): string {
			const state = fsm.getCurrentState();
			const stepCount = fsm.getStepCount();
			const validTransitions: StateTransition[] = fsm.getValidTransitions();
			const entry = fsm.toStateEntry();

			const transitionList = validTransitions
				.map((t) => `${t.to} (${t.evidenceType})`)
				.join(", ");

			const evidenceList =
				entry.evidence.length > 0
					? entry.evidence.join("; ")
					: "None yet";

			return [
				`Current State: ${state} (Step ${stepCount})`,
				`Valid Transitions: ${transitionList || "None (terminal)"}`,
				`Evidence Collected: ${evidenceList}`,
			].join("\n");
		},

		reset(): void {
			fsm.reset();
		},
	};
}
