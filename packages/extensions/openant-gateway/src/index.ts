import type { ExtensionAPI, ToolCallEvent, ToolCallEventResult } from "@earendil-works/pi-coding-agent";
import type { TargetScope } from "@openant/core";
import { AuditLogger } from "./audit.ts";
import { validateScope } from "./scope.ts";

export default function openantGateway(pi: ExtensionAPI): void {
	const audit = new AuditLogger("audit.log");
	let scope: TargetScope | null = null;

	pi.on("session_start", async () => {
		// Empty scope means all allowed until configured
		scope = { allowedHosts: [], allowedIPs: [], allowedCIDRs: [], allowedDomains: [] };
	});

	pi.on("tool_call", async (event: ToolCallEvent): Promise<ToolCallEventResult | void> => {
		if (event.toolName !== "bash" || !scope) return;

		const command = (event.input as { command: string }).command;
		const hasScopeRestrictions =
			scope.allowedHosts.length > 0 ||
			scope.allowedIPs.length > 0 ||
			scope.allowedDomains.length > 0;

		if (hasScopeRestrictions) {
			const result = validateScope(command, scope);
			if (!result.inScope) {
				await audit.log({
					timestamp: Date.now(),
					command,
					agent: "gateway",
					state: "active",
					result: "blocked",
					reason: `Out of scope: ${result.violations.join(", ")}`,
				});
				return { block: true, reason: `Target out of scope: ${result.violations.join(", ")}` };
			}
		}

		await audit.log({
			timestamp: Date.now(),
			command,
			agent: "gateway",
			state: "active",
			result: "allowed",
		});
	});
}
