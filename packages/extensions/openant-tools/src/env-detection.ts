import { execFile } from "node:child_process";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

export interface EnvReport {
	availableTools: string[];
	missingTools: string[];
	os: string;
	shell: string;
}

const SECURITY_TOOLS: readonly string[] = [
	"nmap", "sqlmap", "nikto", "gobuster", "ffuf", "nuclei", "hydra",
	"john", "hashcat", "dirb", "wfuzz", "subfinder", "httpx", "masscan",
	"rustscan", "amass", "theHarvester", "sublist3r", "dnsrecon",
	"enum4linux", "smbclient", "crackmapexec", "responder", "bloodhound",
	"ldapsearch", "openssl", "binwalk", "volatility", "exiftool",
	"steghide", "whatweb", "wpscan", "droopescan",
] as const;

async function probeTool(name: string): Promise<boolean> {
	try {
		await execFileAsync("which", [name], { timeout: 3000 });
		return true;
	} catch {
		return false;
	}
}

async function detectOS(): Promise<string> {
	try {
		const { stdout } = await execFileAsync("uname", ["-s"], { timeout: 3000 });
		return stdout.trim();
	} catch {
		return "unknown";
	}
}

async function detectShell(): Promise<string> {
	try {
		const { stdout } = await execFileAsync("sh", ["-c", "echo $SHELL"], { timeout: 3000 });
		return stdout.trim() || "unknown";
	} catch {
		return "unknown";
	}
}

export async function detectEnvironment(): Promise<EnvReport> {
	const [results, os, shell] = await Promise.all([
		Promise.all(SECURITY_TOOLS.map(async (tool) => probeTool(tool))),
		detectOS(),
		detectShell(),
	]);

	const availableTools: string[] = [];
	const missingTools: string[] = [];

	for (let i = 0; i < SECURITY_TOOLS.length; i++) {
		const tool = SECURITY_TOOLS[i];
		if (results[i]) {
			availableTools.push(tool);
		} else {
			missingTools.push(tool);
		}
	}

	return { availableTools, missingTools, os, shell };
}
