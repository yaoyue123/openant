import { readFile, writeFile, rename } from "node:fs/promises";
import { dirname, basename } from "node:path";
import { mkdir } from "node:fs/promises";
import type { StateEntry, TargetInfo } from "../types/index.ts";
import {
	RalphLoopFSM,
	DEFAULT_MAX_STEPS,
} from "./state-machine.ts";

/**
 * Manages persistence of Ralph-Loop FSM state via a JSON file.
 *
 * All writes are atomic (write to `.tmp` then rename) to avoid corruption
 * if the process is interrupted mid-write.
 */
export class StateManager {
	private readonly filePath: string;
	private readonly tmpPath: string;
	private fsm: RalphLoopFSM;

	constructor(filePath: string) {
		this.filePath = filePath;
		this.tmpPath = `${filePath}.tmp`;
		this.fsm = new RalphLoopFSM("INIT", DEFAULT_MAX_STEPS);
	}

	/**
	 * Load state from the JSON file.
	 * Returns null if the file does not exist or cannot be parsed.
	 */
	async load(): Promise<StateEntry | null> {
		try {
			const raw = await readFile(this.filePath, "utf-8");
			const entry: StateEntry = JSON.parse(raw) as StateEntry;
			return entry;
		} catch (error: unknown) {
			if (
				error instanceof Error &&
				"code" in error &&
				(error as NodeJS.ErrnoException).code === "ENOENT"
			) {
				return null;
			}
			return null;
		}
	}

	/**
	 * Write state to the JSON file atomically.
	 * Writes to a `.tmp` file first, then renames.
	 */
	async save(entry: StateEntry): Promise<void> {
		const json = JSON.stringify(entry, null, "\t") + "\n";
		// Ensure parent directory exists
		await mkdir(dirname(this.filePath), { recursive: true });
		await writeFile(this.tmpPath, json, "utf-8");
		await rename(this.tmpPath, this.filePath);
	}

	/**
	 * Create a default StateEntry in the INIT state.
	 */
	createDefault(targets: TargetInfo[] = []): StateEntry {
		const now = Date.now();
		return {
			state: "INIT",
			evidence: [],
			timestamp: now,
			targets,
			stepCount: 0,
			lastTransitionAt: now,
		};
	}

	/** Return the current FSM instance. */
	getFSM(): RalphLoopFSM {
		return this.fsm;
	}

	/**
	 * Load state.json and update the FSM to match.
	 * If no state file exists, resets the FSM to INIT.
	 */
	async syncToFSM(): Promise<void> {
		const entry = await this.load();
		if (entry) {
			this.fsm.fromStateEntry(entry);
		} else {
			this.fsm.reset();
		}
	}

	/**
	 * Serialize the current FSM state and write to state.json.
	 */
	async syncFromFSM(): Promise<void> {
		const entry = this.fsm.toStateEntry();
		await this.save(entry);
	}

	/**
	 * Helper: sync load from disk, apply the updater function, then sync save.
	 * Returns the final StateEntry after the updater has been applied.
	 */
	async updateState(
		updater: (fsm: RalphLoopFSM) => void,
	): Promise<StateEntry> {
		await this.syncToFSM();
		updater(this.fsm);
		await this.syncFromFSM();
		return this.fsm.toStateEntry();
	}
}
