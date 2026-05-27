import { readFile, writeFile, mkdir } from "node:fs/promises";
import { dirname } from "node:path";
import type { AttackNote, AttackNotes } from "@openant/core";

const DEFAULT_NOTES: AttackNotes = {
	deadEnds: [],
	workingPayloads: [],
	targetFingerprints: [],
	observations: [],
};

function getCategoryKey(category: AttackNote["category"]): keyof AttackNotes {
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

export class NotesManager {
	private filePath: string;
	constructor(filePath: string) {
		this.filePath = filePath;
	}

	async load(): Promise<AttackNotes> {
		try {
			const raw = await readFile(this.filePath, "utf-8");
			return JSON.parse(raw) as AttackNotes;
		} catch {
			return { ...DEFAULT_NOTES, deadEnds: [], workingPayloads: [], targetFingerprints: [], observations: [] };
		}
	}

	async save(notes: AttackNotes): Promise<void> {
		await mkdir(dirname(this.filePath), { recursive: true });
		const tmp = this.filePath + ".tmp";
		await writeFile(tmp, JSON.stringify(notes, null, 2), "utf-8");
		await writeFile(this.filePath, await readFile(tmp, "utf-8"), "utf-8");
	}

	async addNote(note: AttackNote): Promise<AttackNotes> {
		const notes = await this.load();
		const key = getCategoryKey(note.category);
		notes[key].push(note);
		await this.save(notes);
		return notes;
	}

	async search(query: string, tags?: string[]): Promise<AttackNote[]> {
		const notes = await this.load();
		const all = [...notes.deadEnds, ...notes.workingPayloads, ...notes.targetFingerprints, ...notes.observations];
		const lower = query.toLowerCase();
		return all.filter((n) => {
			const contentMatch = n.content.toLowerCase().includes(lower);
			const tagMatch = tags ? tags.some((t) => n.tags.includes(t)) : true;
			return contentMatch && tagMatch;
		});
	}

	async getByCategory(category: AttackNote["category"]): Promise<AttackNote[]> {
		const notes = await this.load();
		return [...notes[getCategoryKey(category)]];
	}
}
