import { describe, it, expect, beforeEach } from "vitest";
import {
	RalphLoopFSM,
	DEFAULT_MAX_STEPS,
	TRANSITIONS,
} from "../src/state/state-machine.ts";

describe("RalphLoopFSM", () => {
	let fsm: RalphLoopFSM;

	beforeEach(() => {
		fsm = new RalphLoopFSM("RECON", DEFAULT_MAX_STEPS);
	});

	it("starts in the given initial state", () => {
		const fresh = new RalphLoopFSM("INIT", DEFAULT_MAX_STEPS);
		expect(fresh.getCurrentState()).toBe("INIT");
	});

	describe("valid transitions", () => {
		it("RECON -> VULN_FOUND with matching evidence", () => {
			const result = fsm.transition("VULN_FOUND", [
				"port scan found services on target",
			]);
			expect(result.success).toBe(true);
			expect(fsm.getCurrentState()).toBe("VULN_FOUND");
		});

		it("VULN_FOUND -> EXPLOITING with matching evidence", () => {
			fsm.forceTransition("VULN_FOUND", "test");
			const result = fsm.transition("EXPLOITING", [
				"vulnerability identified in target",
			]);
			expect(result.success).toBe(true);
			expect(fsm.getCurrentState()).toBe("EXPLOITING");
		});

		it("EXPLOITING -> EXPLOITED with matching evidence", () => {
			fsm.forceTransition("EXPLOITING", "test");
			const result = fsm.transition("EXPLOITED", [
				"shell obtained on target",
			]);
			expect(result.success).toBe(true);
			expect(fsm.getCurrentState()).toBe("EXPLOITED");
		});

		it("EXPLOITED -> DONE with matching evidence", () => {
			fsm.forceTransition("EXPLOITED", "test");
			const result = fsm.transition("DONE", ["flag_found"]);
			expect(result.success).toBe(true);
			expect(fsm.getCurrentState()).toBe("DONE");
		});

		it("EXPLOITED -> POST_EXPLOIT", () => {
			fsm.forceTransition("EXPLOITED", "test");
			const result = fsm.transition("POST_EXPLOIT", [
				"post_exploit_needed",
			]);
			expect(result.success).toBe(true);
			expect(fsm.getCurrentState()).toBe("POST_EXPLOIT");
		});

		it("POST_EXPLOIT -> DONE", () => {
			fsm.forceTransition("POST_EXPLOIT", "test");
			const result = fsm.transition("DONE", ["objectives_met"]);
			expect(result.success).toBe(true);
			expect(fsm.getCurrentState()).toBe("DONE");
		});

		it("RECON -> FAILED when no open ports found", () => {
			const result = fsm.transition("FAILED", ["no open ports found"]);
			expect(result.success).toBe(true);
			expect(fsm.getCurrentState()).toBe("FAILED");
		});

		it("FAILED -> REPLAN", () => {
			fsm.forceTransition("FAILED", "test");
			const result = fsm.transition("REPLAN", ["replan_triggered"]);
			expect(result.success).toBe(true);
			expect(fsm.getCurrentState()).toBe("REPLAN");
		});

		it("REPLAN -> RECON", () => {
			fsm.forceTransition("REPLAN", "test");
			const result = fsm.transition("RECON", ["new_plan_ready"]);
			expect(result.success).toBe(true);
			expect(fsm.getCurrentState()).toBe("RECON");
		});

		it("VULN_FOUND -> RECON on false positive", () => {
			fsm.forceTransition("VULN_FOUND", "test");
			const result = fsm.transition("RECON", ["false positive detected"]);
			expect(result.success).toBe(true);
			expect(fsm.getCurrentState()).toBe("RECON");
		});
	});

	describe("invalid transitions", () => {
		it("RECON -> DONE is rejected", () => {
			const result = fsm.transition("DONE", ["some evidence"]);
			expect(result.success).toBe(false);
			expect(result.reason).toContain("No transition");
		});

		it("RECON -> EXPLOITING is rejected", () => {
			const result = fsm.transition("EXPLOITING", ["some evidence"]);
			expect(result.success).toBe(false);
		});

		it("INIT -> DONE is rejected", () => {
			const initFsm = new RalphLoopFSM("INIT", DEFAULT_MAX_STEPS);
			const result = initFsm.transition("DONE", ["evidence"]);
			expect(result.success).toBe(false);
		});

		it("transition with wrong evidence pattern is rejected", () => {
			const result = fsm.transition("VULN_FOUND", [
				"completely unrelated evidence text",
			]);
			expect(result.success).toBe(false);
			expect(result.reason).toContain("does not match");
		});

		it("transition with empty evidence when pattern required is rejected", () => {
			const result = fsm.transition("VULN_FOUND", []);
			expect(result.success).toBe(false);
			expect(result.reason).toContain("Evidence required");
		});
	});

	describe("incrementStep", () => {
		it("increments step count and returns limitReached false before limit", () => {
			const result = fsm.incrementStep();
			expect(result.stepped).toBe(true);
			expect(result.limitReached).toBe(false);
			expect(fsm.getStepCount()).toBe(1);
		});

		it("returns limitReached true after DEFAULT_MAX_STEPS", () => {
			const limit = DEFAULT_MAX_STEPS["RECON"];
			for (let i = 0; i < limit; i++) {
				fsm.incrementStep();
			}
			const result = fsm.incrementStep();
			expect(result.limitReached).toBe(true);
		});

		it("DONE state returns limitReached immediately", () => {
			fsm.forceTransition("DONE", "test");
			const result = fsm.incrementStep();
			expect(result.stepped).toBe(false);
			expect(result.limitReached).toBe(true);
		});
	});

	describe("forceTransition", () => {
		it("transitions to any state without validation", () => {
			fsm.forceTransition("DONE", "forced for testing");
			expect(fsm.getCurrentState()).toBe("DONE");
		});

		it("resets step count", () => {
			fsm.incrementStep();
			fsm.incrementStep();
			expect(fsm.getStepCount()).toBe(2);
			fsm.forceTransition("EXPLOITING", "forced");
			expect(fsm.getStepCount()).toBe(0);
		});
	});

	describe("reset", () => {
		it("returns to INIT with step count 0", () => {
			fsm.forceTransition("EXPLOITING", "test");
			fsm.incrementStep();
			fsm.incrementStep();
			fsm.reset();
			expect(fsm.getCurrentState()).toBe("INIT");
			expect(fsm.getStepCount()).toBe(0);
		});
	});

	describe("toStateEntry", () => {
		it("produces correct snapshot", () => {
			fsm.transition("VULN_FOUND", [
				"port scan found services",
			]);
			const entry = fsm.toStateEntry();
			expect(entry.state).toBe("VULN_FOUND");
			expect(entry.evidence).toEqual(["port scan found services"]);
			expect(entry.stepCount).toBe(0);
			expect(entry.targets).toEqual([]);
			expect(typeof entry.timestamp).toBe("number");
			expect(typeof entry.lastTransitionAt).toBe("number");
		});
	});

	describe("getValidTransitions", () => {
		it("returns correct transitions for RECON", () => {
			const transitions = fsm.getValidTransitions();
			const targets = transitions.map((t) => t.to);
			expect(targets).toContain("VULN_FOUND");
			expect(targets).toContain("FAILED");
			expect(targets).toHaveLength(2);
		});

		it("returns correct transitions for VULN_FOUND", () => {
			fsm.forceTransition("VULN_FOUND", "test");
			const transitions = fsm.getValidTransitions();
			const targets = transitions.map((t) => t.to);
			expect(targets).toContain("EXPLOITING");
			expect(targets).toContain("RECON");
			expect(targets).toHaveLength(2);
		});

		it("returns empty for DONE (terminal state)", () => {
			fsm.forceTransition("DONE", "test");
			const transitions = fsm.getValidTransitions();
			const matching = TRANSITIONS.filter((t) => t.from === "DONE");
			expect(transitions).toHaveLength(matching.length);
		});
	});

	describe("setTargets / getTargets", () => {
		it("stores and returns targets", () => {
			const targets = [{ host: "10.10.10.1" }];
			fsm.setTargets(targets);
			expect(fsm.getTargets()).toEqual(targets);
		});

		it("returns a copy (not the internal array)", () => {
			fsm.setTargets([{ host: "10.10.10.1" }]);
			const retrieved = fsm.getTargets();
			retrieved.push({ host: "10.10.10.2" });
			expect(fsm.getTargets()).toHaveLength(1);
		});
	});
});
