import type { GateResult } from "@openant/core";

const WHITELIST: ReadonlySet<string> = new Set([
	// Network reconnaissance
	"nmap", "masscan", "rustscan", "ping", "traceroute", "dig", "nslookup",
	"host", "whois", "arp", "ifconfig", "ip", "route", "ss", "netstat",
	// Web security tools
	"nikto", "sqlmap", "gobuster", "dirb", "dirbuster", "ffuf", "wfuzz",
	"whatweb", "wpscan", "joomscan", "droopescan", "burpsuite", "zap",
	"nuclei", "httpx",
	// DNS / subdomain
	"theHarvester", "sublist3r", "amass", "subfinder", "dnsrecon",
	// Password / hash
	"hydra", "medusa", "john", "hashcat", "hashid", "hash-identifier",
	// SMB / LDAP / AD
	"enum4linux", "rpcclient", "smbclient", "crackmapexec", "impacket",
	"responder", "bloodhound", "ldapsearch", "kerberos", "klist", "certutil",
	// Crypto / certs
	"openssl", "x509",
	// Forensics / stego
	"binwalk", "foremost", "volatility", "exiftool", "steghide", "zsteg",
	"pkcrack",
	// Download / browse
	"curl", "wget", "lynx", "links", "telnet", "nc", "netcat", "ssh", "scp",
	// Languages / runtimes
	"python3", "python", "perl", "ruby", "php", "node", "java", "gcc",
	// Unix utilities
	"cat", "head", "tail", "grep", "sed", "awk", "find", "ls", "file",
	"strings", "base64", "xxd", "md5sum", "sha256sum", "jq", "tee", "wc",
	"sort", "uniq", "tr", "cut", "expr", "echo", "printf", "date", "uname",
	"id", "whoami", "hostname", "pwd", "env", "printenv", "which", "type",
]);

export interface WhitelistResult {
	result: GateResult;
	isKnownTool: boolean;
}

/**
 * L1 gate: check if the base command is in the known-safe security tool whitelist.
 * This gate always passes (never blocks) but signals whether the tool is known.
 */
export function checkWhitelist(command: string): WhitelistResult {
	const baseCommand = parseBaseCommand(command);
	const isKnownTool = WHITELIST.has(baseCommand);

	return {
		result: { passed: true, gate: "L1" },
		isKnownTool,
	};
}

function parseBaseCommand(command: string): string {
	const trimmed = command.trim();
	if (trimmed.length === 0) return "";

	// Handle leading path components — extract the final segment
	const firstToken = trimmed.split(/\s+/)[0] ?? "";
	const lastSlash = firstToken.lastIndexOf("/");
	const base = lastSlash >= 0 ? firstToken.slice(lastSlash + 1) : firstToken;

	return base;
}
