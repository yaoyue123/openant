import type { ExtensionAPI, ToolExecutionEndEvent, ToolExecutionStartEvent, TurnEndEvent } from "@earendil-works/pi-coding-agent";
import type { ToolResultMessage } from "@earendil-works/pi-ai";
import {
	RalphLoopFSM,
	DEFAULT_MAX_STEPS,
	StateManager,
	createObserver,
	createRtkRewrite,
	createRalphLoop,
} from "@openant/core";
import openantTools from "@openant/tools";
import openantMemory from "@openant/memory";
import openantGateway from "@openant/gateway";
import openantProvider from "@openant/provider";

interface SessionState {
	fsm: RalphLoopFSM | null;
	stateManager: StateManager;
	observer: ReturnType<typeof createObserver>;
	rtkRewrite: ReturnType<typeof createRtkRewrite>;
	ralphLoop: ReturnType<typeof createRalphLoop> | null;
	pendingArgs: Map<string, unknown>;
}

function makeSessionState(): SessionState {
	return {
		fsm: null,
		stateManager: new StateManager("state.json"),
		observer: createObserver(),
		rtkRewrite: createRtkRewrite(),
		ralphLoop: null,
		pendingArgs: new Map(),
	};
}

let session: SessionState = makeSessionState();

export default function openant(pi: ExtensionAPI): void {
	openantTools(pi);
	openantMemory(pi);
	openantGateway(pi);
	openantProvider(pi);

	pi.on("session_start", async () => {
		session = makeSessionState();

		const fsm = new RalphLoopFSM("INIT", DEFAULT_MAX_STEPS);
		session.fsm = fsm;

		const stateManager = session.stateManager;
		const existing = await stateManager.load();
		if (existing) {
			fsm.fromStateEntry(existing);
		}

		session.ralphLoop = createRalphLoop(fsm);

		pi.appendEntry("openant:fsm", {
			state: fsm.getCurrentState(),
			stepCount: fsm.getStepCount(),
		});
	});

	pi.on("tool_execution_start", async (event: ToolExecutionStartEvent) => {
		session.pendingArgs.set(event.toolCallId, event.args);
	});

	pi.on("turn_end", async (event: TurnEndEvent) => {
		const { observer, ralphLoop, stateManager, fsm } = session;
		if (!ralphLoop || !fsm) return;

		const report = observer.onTurnEnd(event.message, event.toolResults);

		if (report) {
			const steering = observer.getSteeringMessage();
			if (steering) {
				pi.sendUserMessage(steering, { deliverAs: "steer" });
			}
		}

		for (const tr of event.toolResults) {
			const args = session.pendingArgs.get(tr.toolCallId);
			const outputText = extractToolOutputText(tr);
			session.pendingArgs.delete(tr.toolCallId);

			ralphLoop.evaluateEvidence(
				tr.toolName,
				args as Record<string, unknown> ?? {},
				outputText,
			);
		}

		await stateManager.save(fsm.toStateEntry());
	});

	pi.on("tool_execution_end", async (event: ToolExecutionEndEvent) => {
		const { observer } = session;

		const args = session.pendingArgs.get(event.toolCallId);
		const outputText =
			typeof event.result === "string"
				? event.result
				: JSON.stringify(event.result);

		const report = observer.onToolExecution(event.toolName, args, event.result);
		if (report) {
			const steering = observer.getSteeringMessage();
			if (steering) {
				pi.sendUserMessage(steering, { deliverAs: "steer" });
			}
		}

		session.pendingArgs.delete(event.toolCallId);
	});

	pi.on("session_shutdown", async () => {
		const { stateManager, fsm } = session;
		if (fsm) {
			await stateManager.save(fsm.toStateEntry());
		}
	});
}

function extractToolOutputText(tr: ToolResultMessage): string {
	const parts: string[] = [];
	for (const block of tr.content) {
		if (block.type === "text") {
			parts.push(block.text);
		}
	}
	return parts.join("\n");
}
