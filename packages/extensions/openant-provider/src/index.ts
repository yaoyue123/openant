import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

export default function openantProvider(pi: ExtensionAPI): void {
	pi.registerProvider("siliconflow", {
		name: "SiliconFlow",
		baseUrl: "https://api.siliconflow.cn/v1",
		apiKey:
			process.env.OPENANT_API_KEY ??
			"sk-paddypbnqhhdqjwljmcqmyzwgckunwczecuznxnyvpglmcgl",
		api: "openai-completions",
		authHeader: true,
		models: [
			{
				id: "deepseek-ai/DeepSeek-V4-Flash",
				name: "DeepSeek V4 Flash",
				reasoning: false,
				input: ["text"],
				cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
				contextWindow: 131072,
				maxTokens: 8192,
			},
		],
	});

	pi.on("session_start", async (_event, ctx) => {
		const models = ctx.modelRegistry.getAll();
		const target = models.find(
			(m) => m.id === "deepseek-ai/DeepSeek-V4-Flash",
		);
		if (target) {
			await pi.setModel(target);
		}
	});
}
