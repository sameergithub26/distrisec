import { describe, it, expect } from "vitest";
import { EventBus } from "@distrisec/event-pipeline";
import { RiskEngine } from "@distrisec/risk-engine";
import { AnomalyScorer } from "../scorer.js";
import { AnomalyService } from "../service.js";
import { makeUsers, generateBaseline, generateAttack } from "../synthetic.js";

const END = new Date("2026-03-22T00:00:00.000Z");
const DAY = 86_400_000;
const users = makeUsers(30, 77);
const baseline = generateBaseline(users, { days: 21, endTime: END, seed: 3 });
const victim = users[0]!;

/** Trained scorer + bus + risk engine, wired the way the gateway pipeline will be. */
function build() {
  const scorer = new AnomalyScorer({ seed: 1 });
  scorer.train(baseline);
  const risk = new RiskEngine();
  const bus = new EventBus();
  new AnomalyService({
    scorer,
    onScore: (r) => risk.recordAnomalyScore(r.event.principalId, r.score, new Date(r.event.timestamp)),
  }).attach(bus);
  return { scorer, risk, bus };
}

const attackTime = new Date(END.getTime() + DAY + victim.workCenterHourUtc * 3_600_000);
const assessAt = (risk: RiskEngine, deviceTrustLevel: "trusted" | "unknown" = "trusted") =>
  risk.assess(victim.principalId, { deviceTrustLevel, now: new Date(attackTime.getTime() + 10 * 60_000) });

describe("bus -> anomaly model -> risk engine (Phase 6 end to end)", () => {
  it("ordinary activity from a known user stays in the low band, far below any enforcement threshold", async () => {
    const { risk, bus } = build();
    const normalDay = generateBaseline([victim], { days: 1, endTime: new Date(END.getTime() + 2 * DAY), seed: 9 });
    for (const e of normalDay) await bus.publish(e);
    // Not exactly zero by design: about 1% of normal events score above the
    // 0.6 floor (the false-positive rate measured in evaluation.test.ts), so
    // a normal day can leave a small residue. What matters is that it stays
    // tiny and nowhere near a step-up (40) or deny (75) threshold.
    const r = assessAt(risk);
    expect(r.band).toBe("low");
    expect(r.score).toBeLessThan(15);
  });

  it("an account takeover (foreign IP/country, new resource, lots of data) raises an explained ml_anomaly component", async () => {
    const { risk, bus } = build();
    for (const e of generateAttack("account_takeover", victim, attackTime, 1)) await bus.publish(e);
    const r = assessAt(risk);
    expect(r.components.map((c) => c.name)).toContain("ml_anomaly");
    expect(r.score).toBeGreaterThanOrEqual(40);
  });

  it("data exfiltration (normal everything except 1M+ records) is caught, at the ML cap", async () => {
    const { risk, bus } = build();
    for (const e of generateAttack("data_exfiltration", victim, attackTime, 2)) await bus.publish(e);
    expect(assessAt(risk).score).toBe(60);
  });

  it("ML alone never produces a critical risk, even for the most blatant attack", async () => {
    const { risk, bus } = build();
    for (const e of generateAttack("credential_stuffing", victim, attackTime, 3)) await bus.publish(e);
    const r = assessAt(risk);
    expect(r.score).toBeGreaterThan(0);
    expect(r.band).not.toBe("critical");
  });

  it("ML plus a corroborating weak signal (unknown device) can reach the deny zone", async () => {
    const { risk, bus } = build();
    for (const e of generateAttack("data_exfiltration", victim, attackTime, 2)) await bus.publish(e);
    expect(assessAt(risk, "unknown").score).toBeGreaterThanOrEqual(70);
  });

  it("an attack on one user does not raise another user's risk", async () => {
    const { risk, bus } = build();
    for (const e of generateAttack("data_exfiltration", victim, attackTime, 2)) await bus.publish(e);
    expect(risk.assess(users[1]!.principalId, { deviceTrustLevel: "trusted", now: attackTime }).score).toBe(0);
  });
});

describe("AnomalyService behaviour", () => {
  it("declines to score (returns null) before a model exists", async () => {
    const scored: unknown[] = [];
    const service = new AnomalyService({ scorer: new AnomalyScorer(), onScore: (r) => { scored.push(r); } });
    expect(await service.handleEvent(baseline[0]!)).toBeNull();
    expect(scored).toEqual([]);
  });

  it("ignores configured principals entirely", async () => {
    const scorer = new AnomalyScorer({ seed: 1 });
    scorer.train(baseline);
    const service = new AnomalyService({ scorer, onScore: () => {}, ignoredPrincipalIds: [victim.principalId] });
    expect(await service.handleEvent(generateAttack("off_hours_only", victim, attackTime, 4)[0]!)).toBeNull();
  });

  it("a failing callback is reported by the bus, not thrown at the publisher", async () => {
    const scorer = new AnomalyScorer({ seed: 1 });
    scorer.train(baseline);
    const bus = new EventBus();
    new AnomalyService({ scorer, onScore: () => { throw new Error("risk store down"); } }).attach(bus);
    const { handlerErrors } = await bus.publish(generateAttack("off_hours_only", victim, attackTime, 4)[0]!);
    expect(handlerErrors).toHaveLength(1);
  });

  it("a saved model reloads and scores identically", async () => {
    const original = new AnomalyScorer({ seed: 1 });
    original.train(baseline);
    const restored = AnomalyScorer.fromJSON(JSON.parse(JSON.stringify(original.toJSON())));
    restored.warmUp(baseline); // per-user history is not part of the saved model
    const probe = generateAttack("data_exfiltration", victim, attackTime, 2)[0]!;
    expect(restored.observe(probe).score).toBe(original.observe(probe).score);
  });
});
