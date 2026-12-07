import { describe, it, expect } from "vitest";
import type { SecurityEvent } from "@distrisec/shared";
import { AnomalyScorer } from "../scorer.js";
import { auc, quantile, rateAbove } from "../metrics.js";
import { makeUsers, generateBaseline, generateAttack, offHoursFor, type AttackKind } from "../synthetic.js";

const END = new Date("2026-03-22T00:00:00.000Z"); // training ends here
const KINDS: AttackKind[] = ["account_takeover", "data_exfiltration", "credential_stuffing", "off_hours_only"];

function runEvaluation() {
  const users = makeUsers(40, 2024);
  const all = generateBaseline(users, { days: 21, endTime: new Date(END.getTime() + 7 * 86_400_000), seed: 5 });
  const train = all.filter((e) => Date.parse(e.timestamp) < END.getTime());
  const heldOutNormal = all.filter((e) => Date.parse(e.timestamp) >= END.getTime());

  const scorer = new AnomalyScorer({ seed: 1 });
  const summary = scorer.train(train);

  // Inject each attack kind against several different users, during the held-out week.
  const labelled = new Map<string, AttackKind>();
  const attackEvents: SecurityEvent[] = [];
  let seed = 100;
  for (const kind of KINDS) {
    for (let i = 0; i < 8; i++) {
      const u = users[i * 4 + KINDS.indexOf(kind)]!;
      const day = new Date(END.getTime() + (1 + (i % 6)) * 86_400_000);
      const at = kind === "data_exfiltration" ? new Date(day.getTime() + u.workCenterHourUtc * 3_600_000) : offHoursFor(u, day);
      for (const e of generateAttack(kind, u, at, seed++)) {
        labelled.set(e.id, kind);
        attackEvents.push(e);
      }
    }
  }

  // One chronological stream, scored exactly as production would see it.
  const stream = [...heldOutNormal, ...attackEvents].sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp));
  const normalScores: number[] = [];
  const byKind = new Map<AttackKind, number[]>(KINDS.map((k) => [k, []]));
  for (const e of stream) {
    const { score } = scorer.observe(e);
    const kind = labelled.get(e.id);
    if (kind) byKind.get(kind)!.push(score);
    else normalScores.push(score);
  }
  const threshold = quantile(summary.trainingScores, 0.99);
  return { summary, normalScores, byKind, threshold, scorer };
}

describe("model quality on synthetic traffic (our own data: proves the pipeline, not real-world accuracy)", () => {
  const r = runEvaluation();
  const allAttackScores = [...r.byKind.values()].flat();
  const fpr = rateAbove(r.normalScores, r.threshold);

  it("trains on a realistic volume of events", () => {
    expect(r.summary.rows).toBeGreaterThan(4000);
    expect(r.summary.principals).toBe(40);
  });

  it("separates attacks from normal events overall (AUC)", () => {
    expect(auc(allAttackScores, r.normalScores)).toBeGreaterThan(0.95);
  });

  it("keeps false positives low at the 99th-percentile training threshold", () => {
    expect(fpr).toBeLessThan(0.05);
  });

  for (const kind of ["account_takeover", "data_exfiltration", "credential_stuffing"] as AttackKind[]) {
    it(`detects ${kind} events at that same threshold`, () => {
      expect(rateAbove(r.byKind.get(kind)!, r.threshold)).toBeGreaterThanOrEqual(0.9);
    });
  }

  it("prints the numbers so they can be inspected", () => {
    const lines = [`threshold=${r.threshold.toFixed(3)} falsePositiveRate=${(fpr * 100).toFixed(2)}% normal(n=${r.normalScores.length}) p50=${quantile(r.normalScores, 0.5).toFixed(3)} p95=${quantile(r.normalScores, 0.95).toFixed(3)} p99=${quantile(r.normalScores, 0.99).toFixed(3)}`];
    for (const [k, s] of r.byKind) lines.push(`${k.padEnd(20)} n=${String(s.length).padEnd(3)} detected=${(rateAbove(s, r.threshold) * 100).toFixed(0)}%  AUC=${auc(s, r.normalScores).toFixed(3)}  median=${quantile(s, 0.5).toFixed(3)}`);
    console.log("\n" + lines.join("\n"));
  });
});
