import { Type } from "@earendil-works/pi-ai";
import { defineTool, type ExtensionAPI } from "@earendil-works/pi-coding-agent";
import type { AttackNote, AttackNotes } from "@openant/core";
import { NotesManager } from "./notes.ts";

function categoryKey(category: AttackNote["category"]): keyof AttackNotes {
	switch (category) {
		case "deadEnd":
			return "deadEnds";
		case "workingPayload":
			return "workingPayloads";
		case "targetFingerprint":
			return "targetFingerprints";
		case "observation":
			return "observations";
	}
}

export default function openantMemory(pi: ExtensionAPI): void {
	const notes = new NotesManager("attack_notes.json");

	pi.registerTool(
		defineTool({
			name: "note",
			label: "Note",
			description:
				"Record attack findings, dead ends, working payloads, or target fingerprints for later use",
			parameters: Type.Object({
				category: Type.Union([
					Type.Literal("deadEnd"),
					Type.Literal("workingPayload"),
					Type.Literal("targetFingerprint"),
					Type.Literal("observation"),
				]),
				content: Type.String({ description: "The note content" }),
				tags: Type.Optional(Type.Array(Type.String())),
			}),
			async execute(_id, params, _signal, _onUpdate, _ctx) {
				const note: AttackNote = {
					timestamp: Date.now(),
					category: params.category,
					content: params.content,
					tags: params.tags ?? [],
				};
				const updated = await notes.addNote(note);
				const key = categoryKey(params.category);
				const count = updated[key].length;
				return {
					content: [
						{
							type: "text",
							text: `Note saved: [${params.category}] ${params.content.slice(0, 100)}... (${count} total in category)`,
						},
					],
					details: { category: params.category, count },
				};
			},
		}),
	);

	pi.registerCommand("notes", {
		description: "Search and display attack notes",
		async handler(args, ctx) {
			const allNotes = await notes.load();
			const query = args.trim();
			if (query) {
				const results = await notes.search(query);
				ctx.ui.notify(`Found ${results.length} notes matching "${query}"`, "info");
			} else {
				const total =
					allNotes.deadEnds.length +
					allNotes.workingPayloads.length +
					allNotes.targetFingerprints.length +
					allNotes.observations.length;
				ctx.ui.notify(
					`Attack notes: ${total} total (${allNotes.deadEnds.length} dead ends, ${allNotes.workingPayloads.length} payloads, ${allNotes.targetFingerprints.length} fingerprints, ${allNotes.observations.length} observations)`,
					"info",
				);
			}
		},
	});

	pi.on("session_start", async () => {
		const allNotes = await notes.load();
		const total =
			allNotes.deadEnds.length +
			allNotes.workingPayloads.length +
			allNotes.targetFingerprints.length +
			allNotes.observations.length;
		if (total > 0) {
			pi.appendEntry("openant:memory_summary", {
				totalNotes: total,
				deadEnds: allNotes.deadEnds.length,
				payloads: allNotes.workingPayloads.length,
				fingerprints: allNotes.targetFingerprints.length,
				observations: allNotes.observations.length,
			});
		}
	});
}
