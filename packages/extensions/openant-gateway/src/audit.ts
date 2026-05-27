import { appendFile, mkdir } from "node:fs/promises";
import { dirname } from "node:path";

export interface AuditEntry {
	timestamp: number;
	command: string;
	agent: string;
	state: string;
	result: "allowed" | "blocked" | "confirmed";
	reason?: string;
	exitCode?: number;
}

export class AuditLogger {
	private filePath: string;
	constructor(filePath: string) {
		this.filePath = filePath;
	}

	async log(entry: AuditEntry): Promise<void> {
		await mkdir(dirname(this.filePath), { recursive: true });
		const line = JSON.stringify(entry) + "\n";
		await appendFile(this.filePath, line, "utf-8");
	}
}
