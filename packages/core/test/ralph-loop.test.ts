import { describe, it, expect, beforeEach } from "vitest";
import {
	RalphLoopFSM,
	DEFAULT_MAX_STEPS,
} from "../src/state/state-machine.ts";
import { createRalphLoop } from "../src/harness/ralph-loop.ts";

function makeFSM(state: "RECON" = "RECON"): RalphLoopFSM {
	const fsm = new RalphLoopFSM(state, DEFAULT_MAX_STEPS);
	return fsm;
}

describe("createRalphLoop", () => {
	describe("RECON state", () => {
		let loop: ReturnType<typeof createRalphLoop>;

		beforeEach(() => {
			loop = createRalphLoop(makeFSM("RECON"));
		});

		it("increments step count on each evaluateEvidence call", () => {
			expect(loop.getStepCount()).toBe(0);
			loop.evaluateEvidence("shell", { command: "echo 1" }, "1");
			expect(loop.getStepCount()).toBe(1);
			loop.evaluateEvidence("shell", { command: "echo 2" }, "2");
			expect(loop.getStepCount()).toBe(2);
		});

		it("no matching evidence returns null and stays in RECON", () => {
			const result = loop.evaluateEvidence("shell", {
				command: "echo hello",
			}, "hello");
			expect(result).toBeNull();
			expect(loop.getState()).toBe("RECON");
		});
	});

	describe("VULN_FOUND state", () => {
		let loop: ReturnType<typeof createRalphLoop>;

		beforeEach(() => {
			const fsm = makeFSM("RECON");
			fsm.forceTransition("VULN_FOUND", "test");
			loop = createRalphLoop(fsm);
		});

		it("stays in VULN_FOUND with non-matching output", () => {
			const result = loop.evaluateEvidence("shell", {
				command: "echo test",
			}, "test output");
			expect(result).toBeNull();
			expect(loop.getState()).toBe("VULN_FOUND");
		});
	});

	describe("EXPLOITING state", () => {
		let loop: ReturnType<typeof createRalphLoop>;

		beforeEach(() => {
			const fsm = makeFSM("RECON");
			fsm.forceTransition("EXPLOITING", "test");
			loop = createRalphLoop(fsm);
		});

		it("stays in EXPLOITING with non-matching output", () => {
			const result = loop.evaluateEvidence("shell", {
				command: "echo test",
			}, "no indicators here");
			expect(result).toBeNull();
			expect(loop.getState()).toBe("EXPLOITING");
		});
	});

	describe("EXPLOITED state transitions", () => {
		let loop: ReturnType<typeof createRalphLoop>;

		beforeEach(() => {
			const fsm = makeFSM("RECON");
			fsm.forceTransition("EXPLOITED", "test");
			loop = createRalphLoop(fsm);
		});

		it("flag{...} pattern transitions to DONE", () => {
			const result = loop.evaluateEvidence("shell", {
				command: "cat flag.txt",
			}, "flag{you_found_the_flag}");
			expect(result).not.toBeNull();
			expect(result!.to).toBe("DONE");
			expect(result!.evidence).toContain("flag{you_found_the_flag}");
		});

		it("CTF{...} pattern transitions to DONE", () => {
			const result = loop.evaluateEvidence("shell", {
				command: "cat flag.txt",
			}, "CTF{another_flag}");
			expect(result).not.toBeNull();
			expect(result!.to).toBe("DONE");
		});

		it("HTB{...} pattern transitions to DONE", () => {
			const result = loop.evaluateEvidence("shell", {
				command: "cat flag.txt",
			}, "HTB{hack_the_box}");
			expect(result).not.toBeNull();
			expect(result!.to).toBe("DONE");
		});
	});

	describe("step limit exceeded", () => {
		it("transitions to FAILED when step limit reached", () => {
			const fsm = new RalphLoopFSM("RECON", {
				...DEFAULT_MAX_STEPS,
				RECON: 3,
			});
			const loop = createRalphLoop(fsm);

			loop.evaluateEvidence("shell", { command: "echo 1" }, "1");
			loop.evaluateEvidence("shell", { command: "echo 2" }, "2");

			const result = loop.evaluateEvidence("shell", {
				command: "echo 3",
			}, "3");
			expect(result).not.toBeNull();
			expect(result!.to).toBe("FAILED");
			expect(loop.getState()).toBe("FAILED");
		});
	});

	describe("getStateSummary", () => {
		it("returns readable string with state info", () => {
			const loop = createRalphLoop(makeFSM("RECON"));
			const summary = loop.getStateSummary();
			expect(summary).toContain("Current State: RECON");
			expect(summary).toContain("Step");
			expect(summary).toContain("Valid Transitions:");
		});
	});

	describe("reset", () => {
		it("returns to initial state", () => {
			const fsm = makeFSM("RECON");
			fsm.forceTransition("EXPLOITING", "test");
			const loop = createRalphLoop(fsm);
			expect(loop.getState()).toBe("EXPLOITING");
			loop.reset();
			expect(loop.getState()).toBe("INIT");
		});
	});

	describe("forceTransition", () => {
		it("forces transition to any state", () => {
			const loop = createRalphLoop(makeFSM("RECON"));
			loop.forceTransition("DONE", "testing");
			expect(loop.getState()).toBe("DONE");
		});
	});
});
