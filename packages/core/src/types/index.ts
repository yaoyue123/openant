// @openant/core - Type definitions
// Ralph-Loop states
export type RalphLoopState =
	| "INIT"
	| "RECON"
	| "VULN_FOUND"
	| "EXPLOITING"
	| "EXPLOITED"
	| "POST_EXPLOIT"
	| "DONE"
	| "FAILED"
	| "REPLAN";

// State entry in state.json
export interface StateEntry {
	state: RalphLoopState;
	evidence: string[];
	timestamp: number;
	targets: TargetInfo[];
	stepCount: number;
	lastTransitionAt: number;
}

// Target information
export interface TargetInfo {
	host: string;
	ports?: PortInfo[];
	services?: ServiceInfo[];
	vulnerabilities?: VulnerabilityInfo[];
}

export interface PortInfo {
	port: number;
	protocol: string;
	state: string;
	service?: string;
}

export interface ServiceInfo {
	name: string;
	version?: string;
}

export interface VulnerabilityInfo {
	type: string;
	location: string;
	severity: string;
	verified: boolean;
}

// Attack notes for memory system
export interface AttackNote {
	timestamp: number;
	category: "deadEnd" | "workingPayload" | "targetFingerprint" | "observation";
	content: string;
	tags: string[];
	context?: string;
}

export interface AttackNotes {
	deadEnds: AttackNote[];
	workingPayloads: AttackNote[];
	targetFingerprints: AttackNote[];
	observations: AttackNote[];
}

// Target scope for gateway
export interface TargetScope {
	allowedHosts: string[];
	allowedIPs: string[];
	allowedCIDRs: string[];
	allowedDomains: string[];
}

// Shell command classification
export interface ShellCommand {
	raw: string;
	baseCommand: string;
	args: string[];
	classification: "safe" | "dangerous" | "unknown";
	reason?: string;
}

// Observer report
export interface ObserverReport {
	loopDetected: boolean;
	similarity: number;
	goalDrift: boolean;
	hallucination: boolean;
	details: string;
}

// RTK Rewrite rule
export interface RewriteRule {
	pattern: RegExp;
	summarizer: (output: string) => string;
	description: string;
}

// Agent configuration
export interface AgentConfig {
	name: string;
	systemPrompt: string;
	allowedTools: string[];
	model?: string;
	thinkingLevel?: string;
}

// Tool configuration from tools.yaml
export interface ToolConfig {
	whitelist: string[];
	customPaths: Record<string, string>;
	scope: TargetScope;
	maxStepsPerState: Record<RalphLoopState, number>;
}

// State transition
export interface StateTransition {
	from: RalphLoopState;
	to: RalphLoopState;
	evidenceType: string;
	evidencePattern?: RegExp;
	description: string;
}

// Gate check result
export interface GateResult {
	passed: boolean;
	gate: "L1" | "L2" | "L3" | "L4";
	reason?: string;
}
