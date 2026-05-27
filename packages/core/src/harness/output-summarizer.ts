/**
 * Output summarizer for RTK Rewrite — compresses verbose tool output
 * into concise, actionable summaries to maintain context quality.
 */

/** Default maximum output length before generic truncation kicks in. */
const GENERIC_TRUNCATION_THRESHOLD = 3000;

/** Number of characters to preserve at start and end during truncation. */
const HEAD_TAIL_CHARS = 500;

/** Maximum HTTP body chars to include in curl/wget summaries. */
const MAX_HTTP_BODY_CHARS = 500;

/**
 * Summarize raw tool output based on the command that produced it.
 *
 * Applies tool-specific extraction rules (nmap, curl, sqlmap, etc.)
 * and falls back to generic head/tail truncation for unrecognized
 * commands producing long output.
 */
export function summarizeOutput(command: string, output: string): string {
	const cmd = command.toLowerCase();

	// Short output passes through unchanged
	if (output.length <= GENERIC_TRUNCATION_THRESHOLD) {
		return output;
	}

	// Tool-specific summarization rules
	if (cmd.includes("nmap")) {
		return summarizeNmap(output);
	}
	if (cmd.includes("curl") || cmd.includes("wget")) {
		return summarizeHttp(output);
	}
	if (cmd.includes("sqlmap")) {
		return summarizeSqlmap(output);
	}
	if (cmd.includes("gobuster") || cmd.includes("dirb")) {
		return summarizeDirbust(output);
	}
	if (cmd.includes("nikto")) {
		return summarizeNikto(output);
	}

	// Generic long-output truncation
	return truncateGeneric(output);
}

// ---------------------------------------------------------------------------
// Tool-specific summarizers
// ---------------------------------------------------------------------------

/** Extract open port table lines from nmap output. */
function summarizeNmap(output: string): string {
	const lines = output.split("\n");
	const portLines: string[] = [];

	for (const line of lines) {
		const trimmed = line.trim();
		// Match patterns like "22/tcp  open  ssh" or "443/tcp  open  https"
		if (/^\d+\/(tcp|udp)\s+\S+/.test(trimmed)) {
			portLines.push(trimmed);
		}
	}

	if (portLines.length === 0) {
		return "No open ports found";
	}

	return `Open ports: ${portLines.join(", ")}`;
}

/** Extract status code, key headers, and body preview from HTTP output. */
function summarizeHttp(output: string): string {
	const lines = output.split("\n");

	// Try to find HTTP status line
	let statusCode = "";
	let contentType = "";
	let server = "";
	let setCookie = "";
	let headerEndIndex = lines.length;

	for (let i = 0; i < lines.length; i++) {
		const line = lines[i].trim();

		// Status line: HTTP/1.1 200 OK  or  HTTP/2 200
		if (/^HTTP\/[\d.]+\s+\d{3}/.test(line) && statusCode === "") {
			const match = line.match(/^HTTP\/[\d.]+\s+(\d{3})/);
			if (match) {
				statusCode = match[1];
			}
		}

		// Headers (case-insensitive)
		if (/^content-type:\s*/i.test(line)) {
			contentType = line.replace(/^content-type:\s*/i, "").trim();
		}
		if (/^server:\s*/i.test(line) && !line.toLowerCase().includes("content-type")) {
			server = line.replace(/^server:\s*/i, "").trim();
		}
		if (/^set-cookie:\s*/i.test(line)) {
			setCookie = line.replace(/^set-cookie:\s*/i, "").trim();
		}

		// Empty line marks end of headers
		if (line === "" && statusCode !== "") {
			headerEndIndex = i + 1;
			break;
		}
	}

	// Body is everything after headers
	const bodyLines = lines.slice(headerEndIndex);
	const body = bodyLines.join("\n").trim();
	const bodyPreview = body.slice(0, MAX_HTTP_BODY_CHARS);
	const totalLines = lines.length;

	let summary = `HTTP ${statusCode || "unknown"}`;
	if (contentType) {
		summary += `, Content-Type: ${contentType}`;
	}
	if (server) {
		summary += `, Server: ${server}`;
	}
	if (setCookie) {
		summary += `, Set-Cookie: ${setCookie}`;
	}
	summary += `, Body: ${bodyPreview}`;

	if (output.length > 2000) {
		summary += `... (${totalLines} lines)`;
	}

	return summary;
}

/** Extract injection points and vulnerable parameters from sqlmap output. */
function summarizeSqlmap(output: string): string {
	const lines = output.split("\n");

	const injections: string[] = [];
	const data: string[] = [];

	for (const line of lines) {
		const trimmed = line.trim();

		// Match injection point lines
		if (/parameter/i.test(trimmed) && /inject/i.test(trimmed)) {
			injections.push(trimmed);
		} else if (/vulnerable/i.test(trimmed)) {
			injections.push(trimmed);
		}

		// Match dumped data lines
		if (/dump/i.test(trimmed) || /data/i.test(trimmed)) {
			if (data.length < 5) {
				data.push(trimmed);
			}
		}
	}

	if (injections.length === 0 && data.length === 0) {
		// Fallback: return first few interesting lines
		const interesting = lines
			.map((l) => l.trim())
			.filter((l) => l.length > 0)
			.slice(0, 10);
		return interesting.join(". ");
	}

	const injSummary = injections.length > 0
		? injections.slice(0, 3).join("; ")
		: "none found";
	const dataSummary = data.length > 0
		? data.slice(0, 3).join("; ")
		: "none";

	return `Injection: ${injSummary}. Data: ${dataSummary}`;
}

/** Extract discovered paths with status codes from directory brute-force output. */
function summarizeDirbust(output: string): string {
	const lines = output.split("\n");
	const found: string[] = [];

	for (const line of lines) {
		const trimmed = line.trim();

		// Match patterns like "Status: 200 [Size: 1234]" or "/path (Status: 200)"
		// Also match gobuster format: "/admin (Status: 301) [Size: 185]"
		const statusMatch = trimmed.match(
			/^(\/\S*|https?:\/\/\S*).*?(Status:\s*(\d+)|\[(\d{3})\])/i,
		);
		if (statusMatch) {
			found.push(trimmed);
			continue;
		}

		// Simpler match: lines starting with "/" followed by status info
		if (/^\/\S+/.test(trimmed) && /\d{3}/.test(trimmed)) {
			found.push(trimmed);
		}
	}

	if (found.length === 0) {
		return "No paths found";
	}

	return `Found ${found.length} paths: ${found.join(", ")}`;
}

/** Extract server info and vulnerability findings from nikto output. */
function summarizeNikto(output: string): string {
	const lines = output.split("\n");

	let server = "unknown";
	const findings: string[] = [];

	for (const line of lines) {
		const trimmed = line.trim();

		// Server identification
		if (/^Server:\s*/i.test(trimmed)) {
			server = trimmed.replace(/^Server:\s*/i, "").trim();
		}

		// OSVDB or generic finding lines
		if (/OSVDB|^\+\s/i.test(trimmed) && trimmed.length > 5) {
			if (findings.length < 10) {
				findings.push(trimmed);
			}
		}
	}

	const findingsSummary = findings.length > 3
		? findings.slice(0, 3).join("; ") + ` (+${findings.length - 3} more)`
		: findings.join("; ");

	return `Server: ${server}. Findings: ${findings.length} items. ${findingsSummary}`;
}

// ---------------------------------------------------------------------------
// Generic truncation
// ---------------------------------------------------------------------------

/**
 * Truncate long output by preserving the head and tail,
 * replacing the middle with a line-count indicator.
 */
function truncateGeneric(output: string): string {
	const totalLines = output.split("\n").length;
	const head = output.slice(0, HEAD_TAIL_CHARS);
	const tail = output.slice(-HEAD_TAIL_CHARS);
	const truncatedLines = totalLines - head.split("\n").length - tail.split("\n").length;

	return `${head}...\n[...${truncatedLines} lines truncated...]\n${tail}`;
}
