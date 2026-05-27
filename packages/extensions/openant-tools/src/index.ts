import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { shellTool } from "./shell-tool.ts";
import { detectEnvironment } from "./env-detection.ts";

export default function openantTools(pi: ExtensionAPI): void {
	pi.registerTool(shellTool);

	pi.on("session_start", async () => {
		const env = await detectEnvironment();
		pi.appendEntry("openant:env", env);
	});
}
