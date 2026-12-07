import { describe, it, expect } from "vitest";
import { AnomalyScorer } from "../scorer.js";
import { quantile, rateAbove } from "../metrics.js";
import { makeUsers, generateBaseline, generateAttack, type AttackKind } from "../synthetic.js";

const END = new Date("2026-03-22T00:00:00.000Z");
const DAY = 86_400_000;
const users = makeUsers(40, 2024);
const train = generateBaseline(users, { days: 21, endTime: END, seed: 5 });

function probe(kind: AttackKind, hourOffset: (u: (typeof users)[number]) => number) {
  const scorer = new AnomalyScorer({ seed: 1 }); // fresh, so probes don't contaminate each other
  const summary = scorer.train(train);
  const threshold = quantile(summary.trainingScores, 0.99);
  const guarded: number[] = [];
  const pure: number[] = [];
  users.slice(0, 20).forEach((u, i) => {
    const at = new Date(END.getTime() + 2 * DAY + ((u.workCenterHourUtc + hourOffset(u)) % 24) * 3_600_000 + i * 60_000);
    for (const e of generateAttack(kind, u, at, 500 + i)) {
      const r = scorer.observe(e);
      guarded.push(r.score);
      pure.push(r.forestScore);
    }
  });
  return { guarded: rateAbove(guarded, threshold), pure: rateAbove(pure, threshold) };
}

describe("ablation: does the extrapolation guard earn its place?", () => {
  it("YES for volume attacks: the plain forest misses data exfiltration entirely at the same threshold", () => {
    const r = probe("data_exfiltration", () => 0);
    expect(r.guarded).toBeGreaterThanOrEqual(0.9);
    expect(r.pure).toBeLessThan(0.5);
  });

  it("YES for account takeover: the guard is what makes new-country/new-IP/new-resource visible", () => {
    const r = probe("account_takeover", () => 0);
    expect(r.guarded).toBeGreaterThanOrEqual(0.9);
    // How much the plain forest catches here depends on the time of day the
    // attack happens (the hour feature helps it), so assert the guard's
    // MARGIN rather than an absolute level for the plain forest.
    expect(r.guarded - r.pure).toBeGreaterThanOrEqual(0.3);
  });

  it("not needed for bursts: the forest alone already catches credential stuffing", () => {
    expect(probe("credential_stuffing", () => 0).pure).toBeGreaterThanOrEqual(0.9);
  });
});

describe("KNOWN LIMITATION: a mildly odd time of day, on its own, is not detected by the ML layer", () => {
  it("an event 12h from the user's usual hour (the extreme) IS detected", () => {
    expect(probe("off_hours_only", () => 12).guarded).toBeGreaterThanOrEqual(0.9);
  });

  it("an event 3h from the usual hour is NOT (the rule-based token-anomaly detector covers this case)", () => {
    expect(probe("off_hours_only", () => 3).guarded).toBeLessThan(0.5);
  });
});
