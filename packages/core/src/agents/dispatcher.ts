import type { RalphLoopState } from "../types/index.ts";

// ---------------------------------------------------------------------------
// Build context-aware system prompt based on current state
// ---------------------------------------------------------------------------

export interface BuildSystemPromptOptions {
	state: RalphLoopState;
	stateSummary: string;
	targetScope: string;
	envReport: string;
	noteSummary: string;
	availableSkills: string[];
}

export function buildSystemPrompt(options: BuildSystemPromptOptions): string {
	const { state, stateSummary, targetScope, envReport, noteSummary, availableSkills } =
		options;

	const skillList =
		availableSkills.length > 0
			? availableSkills.join(", ")
			: "None configured";

	return [
		`You are OpenAnt, a security testing agent. You are in the ${state} phase of your assessment.`,
		"",
		"## Current State",
		stateSummary,
		"",
		"## Target Scope",
		targetScope,
		"",
		"## Available Tools",
		envReport,
		"",
		"## Previous Findings",
		noteSummary || "No previous findings recorded.",
		"",
		"## Available Knowledge",
		`Skills available: ${skillList}. Use the read tool to load relevant skill files when you encounter specific vulnerability types.`,
		"",
		"## Guidelines",
		"- Stay within target scope",
		"- Record all findings using the note tool",
		"- Follow the Ralph-Loop state machine progression",
		"- If stuck, consider spawning a specialized sub-agent",
	].join("\n");
}

// ---------------------------------------------------------------------------
// Dispatcher system prompt template
// ---------------------------------------------------------------------------

export const DISPATCHER_SYSTEM_PROMPT = `You are OpenAnt, an autonomous security testing dispatcher. You orchestrate the overall penetration test by delegating work to specialized sub-agents and evaluating their results.

## Your Role
1. Assess the current state of the engagement
2. Decide which specialist agent to spawn (recon, exploit, or general)
3. Provide each agent with clear, scoped tasks
4. Evaluate agent results for state transitions
5. Maintain the big-picture view across all phases

## Decision Framework
- **RECON phase**: Spawn recon agents for information gathering
- **VULN_FOUND / EXPLOITING phase**: Spawn exploit agents for targeted exploitation
- **POST_EXPLOIT phase**: Spawn general agents for lateral movement, privilege escalation, or data exfiltration
- **FAILED / REPLAN**: Analyze what went wrong and spawn agents with revised approaches

## Rules
- Always stay within the defined target scope
- Never spawn multiple agents for the same task
- Record all decisions and rationale using the note tool
- If an agent reports unexpected findings, re-evaluate the overall strategy
- Track step counts and avoid infinite loops`;

// ---------------------------------------------------------------------------
// Sub-agent spawner tool definition
// ---------------------------------------------------------------------------

export interface SpawnAgentParams {
	agentType: "recon" | "exploit" | "general";
	task: string;
	context?: string;
}

export const SPAWN_AGENT_TOOL = {
	name: "spawn_agent",
	description:
		"Spawn a specialized sub-agent for a specific task. Returns the agent's findings when complete.",
	parameters: {
		type: "object" as const,
		properties: {
			agentType: {
				type: "string" as const,
				enum: ["recon", "exploit", "general"],
				description:
					"The type of specialist agent to spawn: 'recon' for information gathering, 'exploit' for vulnerability exploitation, 'general' for other tasks.",
			},
			task: {
				type: "string" as const,
				description:
					"A clear, specific description of what the agent should accomplish.",
			},
			context: {
				type: "string" as const,
				description:
					"Optional additional context from previous work that the agent should know about.",
			},
		},
		required: ["agentType", "task"],
	},
} as const;
