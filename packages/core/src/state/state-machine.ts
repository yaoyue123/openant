import type {
	RalphLoopState,
	StateEntry,
	StateTransition,
	TargetInfo,
} from "../types/index.ts";

/** Valid state transitions for the Ralph-Loop FSM. */
export const TRANSITIONS: StateTransition[] = [
	{
		from: "INIT",
		to: "RECON",
		evidenceType: "user_provided_target",
		description: "User provided target, begin reconnaissance",
	},
	{
		from: "RECON",
		to: "VULN_FOUND",
		evidenceType: "recon_results",
		evidencePattern:
			/(port\s+scan\s+found\s+services|dir\s+enum\s+found\s+paths|open\s+ports?\s+found|services?\s+detected)/i,
		description: "Reconnaissance found services or paths indicating vulnerabilities",
	},
	{
		from: "RECON",
		to: "FAILED",
		evidenceType: "recon_exhausted",
		evidencePattern: /no\s+open\s+ports?\s+found/i,
		description: "No open ports found after max steps",
	},
	{
		from: "VULN_FOUND",
		to: "EXPLOITING",
		evidenceType: "vulnerability_identified",
		evidencePattern:
			/(vulnerability\s+identified|proof\s+of\s+concept|vuln\s+confirmed)/i,
		description: "Vulnerability identified with proof",
	},
	{
		from: "VULN_FOUND",
		to: "RECON",
		evidenceType: "false_positive",
		evidencePattern:
			/(false\s+positive|need\s+more\s+recon|re-check|verify\s+again)/i,
		description: "False positive detected, need more reconnaissance",
	},
	{
		from: "EXPLOITING",
		to: "EXPLOITED",
		evidenceType: "exploit_success",
		evidencePattern: /(shell\s+obtained|data\s+accessed|session\s+opened|access\s+granted)/i,
		description: "Shell obtained or data accessed",
	},
	{
		from: "EXPLOITING",
		to: "FAILED",
		evidenceType: "exploit_failed",
		evidencePattern: /(exploit\s+failed|exploitation\s+unsuccessful|could\s+not\s+exploit)/i,
		description: "Exploit failed",
	},
	{
		from: "EXPLOITED",
		to: "POST_EXPLOIT",
		evidenceType: "post_exploit_needed",
		description: "Post-exploitation actions needed",
	},
	{
		from: "EXPLOITED",
		to: "DONE",
		evidenceType: "flag_found",
		description: "Flag found, objective complete",
	},
	{
		from: "POST_EXPLOIT",
		to: "DONE",
		evidenceType: "objectives_met",
		description: "All objectives met",
	},
	{
		from: "POST_EXPLOIT",
		to: "FAILED",
		evidenceType: "escalation_failed",
		description: "Escalation or post-exploitation failed",
	},
	{
		from: "FAILED",
		to: "REPLAN",
		evidenceType: "replan_triggered",
		description: "Replan triggered from failure",
	},
	{
		from: "REPLAN",
		to: "RECON",
		evidenceType: "new_plan_ready",
		description: "New plan ready, resume reconnaissance",
	},
];

/** Default step limits per state. */
export const DEFAULT_MAX_STEPS: Record<RalphLoopState, number> = {
	INIT: 5,
	RECON: 30,
	VULN_FOUND: 15,
	EXPLOITING: 20,
	EXPLOITED: 10,
	POST_EXPLOIT: 15,
	DONE: 0,
	FAILED: 5,
	REPLAN: 5,
};

/**
 * Finite State Machine for the Ralph-Loop penetration testing workflow.
 *
 * Validates transitions against the TRANSITIONS table and enforces per-state
 * step limits. State can be serialized/deserialized for persistence.
 */
export class RalphLoopFSM {
	private state: RalphLoopState;
	private stepCount: number;
	private readonly maxStepsPerState: Record<RalphLoopState, number>;
	private evidence: string[];
	private targets: TargetInfo[];
	private lastTransitionAt: number;
	private timestamp: number;

	constructor(
		initialState: RalphLoopState,
		maxStepsPerState: Record<RalphLoopState, number>,
	) {
		this.state = initialState;
		this.maxStepsPerState = maxStepsPerState;
		this.stepCount = 0;
		this.evidence = [];
		this.targets = [];
		this.lastTransitionAt = Date.now();
		this.timestamp = Date.now();
	}

	/** Return the current FSM state. */
	getCurrentState(): RalphLoopState {
		return this.state;
	}

	/** Return the current step count within the current state. */
	getStepCount(): number {
		return this.stepCount;
	}

	/**
	 * Increment the step counter for the current state.
	 * Returns whether the step was recorded and whether the limit was reached.
	 */
	incrementStep(): { stepped: boolean; limitReached: boolean } {
		const limit = this.maxStepsPerState[this.state];
		// DONE has limit 0 — no steps allowed
		if (limit === 0 && this.stepCount >= 0) {
			return { stepped: false, limitReached: true };
		}
		this.stepCount += 1;
		const limitReached = this.stepCount >= limit;
		return { stepped: true, limitReached };
	}

	/**
	 * Check whether a transition to the target state is allowed given the evidence.
	 */
	canTransition(
		to: RalphLoopState,
		evidence: string[],
	): { allowed: boolean; reason: string } {
		const matching = TRANSITIONS.find(
			(t) => t.from === this.state && t.to === to,
		);

		if (!matching) {
			const validTargets = TRANSITIONS.filter(
				(t) => t.from === this.state,
			).map((t) => t.to);
			return {
				allowed: false,
				reason: `No transition from ${this.state} to ${to}. Valid targets: ${validTargets.join(", ")}`,
			};
		}

		// Validate evidence pattern if one is defined
		if (matching.evidencePattern) {
			const hasMatch = evidence.some((e) =>
				matching.evidencePattern!.test(e),
			);
			if (!hasMatch && evidence.length > 0) {
				return {
					allowed: false,
					reason: `Evidence does not match required pattern for ${matching.from}->${matching.to}: "${matching.evidencePattern.source}". Evidence provided: ${evidence.join("; ")}`,
				};
			}
			// If no evidence provided and pattern is required, reject
			if (evidence.length === 0) {
				return {
					allowed: false,
					reason: `Evidence required for transition ${matching.from}->${matching.to} (type: ${matching.evidenceType})`,
				};
			}
		}

		return { allowed: true, reason: matching.description };
	}

	/**
	 * Validate and execute a state transition.
	 * On success, resets the step counter and updates metadata.
	 */
	transition(
		to: RalphLoopState,
		evidence: string[],
	): { success: boolean; reason: string } {
		const check = this.canTransition(to, evidence);
		if (!check.allowed) {
			return { success: false, reason: check.reason };
		}

		this.evidence = [...evidence];
		this.state = to;
		this.stepCount = 0;
		this.lastTransitionAt = Date.now();
		this.timestamp = Date.now();

		return { success: true, reason: check.reason };
	}

	/**
	 * Force a transition without validation.
	 * Intended for REPLAN or FAILED forced transitions.
	 */
	forceTransition(to: RalphLoopState, reason: string): void {
		this.state = to;
		this.stepCount = 0;
		this.evidence = [reason];
		this.lastTransitionAt = Date.now();
		this.timestamp = Date.now();
	}

	/** Return all valid transitions from the current state. */
	getValidTransitions(): StateTransition[] {
		return TRANSITIONS.filter((t) => t.from === this.state);
	}

	/** Reset the FSM to the INIT state. */
	reset(): void {
		this.state = "INIT";
		this.stepCount = 0;
		this.evidence = [];
		this.targets = [];
		this.lastTransitionAt = Date.now();
		this.timestamp = Date.now();
	}

	/** Serialize current FSM state to a StateEntry. */
	toStateEntry(): StateEntry {
		return {
			state: this.state,
			evidence: [...this.evidence],
			timestamp: this.timestamp,
			targets: [...this.targets],
			stepCount: this.stepCount,
			lastTransitionAt: this.lastTransitionAt,
		};
	}

	/** Restore FSM state from a StateEntry. */
	fromStateEntry(entry: StateEntry): void {
		this.state = entry.state;
		this.evidence = [...entry.evidence];
		this.timestamp = entry.timestamp;
		this.targets = [...entry.targets];
		this.stepCount = entry.stepCount;
		this.lastTransitionAt = entry.lastTransitionAt;
	}

	/** Set targets on the FSM. */
	setTargets(targets: TargetInfo[]): void {
		this.targets = [...targets];
	}

	/** Get current targets. */
	getTargets(): TargetInfo[] {
		return [...this.targets];
	}
}
