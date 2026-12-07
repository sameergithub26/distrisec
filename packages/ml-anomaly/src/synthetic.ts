import type { SecurityEvent } from "@distrisec/shared";
import { mulberry32 } from "./prng.js";

/**
 * Deterministic synthetic traffic: realistic-ish "normal" behaviour per
 * user, plus injectable attacks. Used to train and evaluate the model now,
 * and by the Phase 9 attack simulator later.
 *
 * Honest caveat: this data is written by us, with attacks we imagined. High
 * scores on it prove the pipeline works end to end, NOT that the model
 * would catch real attackers. Real validation needs real traffic.
 */

export interface SyntheticUser {
  principalId: string;
  homeCountry: string;
  /** Centre of the user's working hours, in UTC hours (0-24). */
  workCenterHourUtc: number;
  usualResources: string[];
  ip: string;
  eventsPerDay: number;
  /** Typical records touched per event. */
  typicalRecords: number;
}

export type AttackKind = "account_takeover" | "data_exfiltration" | "credential_stuffing" | "off_hours_only";

const COUNTRIES = ["IN", "GB", "US", "DE", "SG", "AU"];
const DAY_MS = 86_400_000;

function makeRng(seed: number) {
  const rng = mulberry32(seed);
  const gauss = () => Math.sqrt(-2 * Math.log(1 - rng())) * Math.cos(2 * Math.PI * rng());
  const hex = (n: number) => Array.from({ length: n }, () => Math.floor(rng() * 16).toString(16)).join("");
  const uuid = () => `${hex(8)}-${hex(4)}-4${hex(3)}-a${hex(3)}-${hex(12)}`;
  return { rng, gauss, uuid };
}

export function makeUsers(n: number, seed: number, overrides: Partial<SyntheticUser>[] = []): SyntheticUser[] {
  const { rng, gauss, uuid } = makeRng(seed);
  return Array.from({ length: n }, (_, i) => ({
    principalId: uuid(),
    homeCountry: COUNTRIES[Math.floor(rng() * COUNTRIES.length)]!,
    workCenterHourUtc: 4 + rng() * 16,
    usualResources: Array.from({ length: 4 + Math.floor(rng() * 4) }, (_, k) => `db-${i}-${k}`),
    ip: `10.${i % 250}.${Math.floor(rng() * 250)}.${1 + Math.floor(rng() * 250)}`,
    eventsPerDay: Math.max(3, Math.round(8 + gauss() * 2)),
    typicalRecords: Math.round(30 + rng() * 150),
    ...overrides[i],
  }));
}

function event(u: SyntheticUser, uuid: () => string, at: Date, f: Partial<SecurityEvent> & { records: number }): SecurityEvent {
  const { records, ...rest } = f;
  return {
    id: uuid(),
    timestamp: at.toISOString(),
    principalId: u.principalId,
    sessionId: null,
    deviceId: null,
    action: "read",
    resourceType: "database",
    resourceId: u.usualResources[0]!,
    ip: u.ip,
    country: u.homeCountry,
    result: "allow",
    riskScoreAtDecision: null,
    metadata: { recordsAccessed: records },
    ...rest,
  };
}

/** `days` days of normal behaviour ending at `endTime`, sorted by time. */
export function generateBaseline(users: SyntheticUser[], opts: { days: number; endTime: Date; seed: number }): SecurityEvent[] {
  const { rng, gauss, uuid } = makeRng(opts.seed);
  const out: SecurityEvent[] = [];
  const endDay = Math.floor(opts.endTime.getTime() / DAY_MS) * DAY_MS;

  for (const u of users) {
    const mobileIps = [1, 2, 3].map((k) => `172.16.${Math.floor(rng() * 250)}.${k}`);
    for (let d = opts.days; d >= 1; d--) {
      const n = Math.max(1, Math.round(u.eventsPerDay + gauss() * 2));
      for (let k = 0; k < n; k++) {
        const hour = (((u.workCenterHourUtc + gauss() * 2) % 24) + 24) % 24;
        const at = new Date(endDay - d * DAY_MS + hour * 3_600_000 + rng() * 60_000);
        if (at >= opts.endTime) continue;
        // Natural variety: occasional one-off resources, a second IP, a trip, a denial.
        const resource =
          rng() < 0.04 ? `shared-${Math.floor(rng() * 30)}` : u.usualResources[Math.floor(rng() ** 2 * u.usualResources.length)]!;
        const roll = rng();
        out.push(
          event(u, uuid, at, {
            resourceId: resource,
            ip: rng() < 0.08 ? mobileIps[Math.floor(rng() * 3)]! : u.ip,
            country: rng() < 0.015 ? COUNTRIES[Math.floor(rng() * COUNTRIES.length)]! : u.homeCountry,
            result: roll < 0.03 ? "deny" : roll < 0.04 ? "step_up_required" : "allow",
            records: Math.max(1, Math.round(u.typicalRecords * Math.exp(0.5 * gauss()))),
          }),
        );
      }
    }
  }
  return out.sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp));
}

/** UTC time of day roughly opposite the user's working hours, on the day of `day`. */
export function offHoursFor(u: SyntheticUser, day: Date): Date {
  const base = Math.floor(day.getTime() / DAY_MS) * DAY_MS;
  return new Date(base + ((u.workCenterHourUtc + 12) % 24) * 3_600_000);
}

/** The events of one attack, starting at `at`. */
export function generateAttack(kind: AttackKind, u: SyntheticUser, at: Date, seed: number): SecurityEvent[] {
  const { rng, uuid } = makeRng(seed);
  const t = (minutes: number) => new Date(at.getTime() + minutes * 60_000);
  const foreign = COUNTRIES.filter((c) => c !== u.homeCountry)[Math.floor(rng() * (COUNTRIES.length - 1))]!;
  const attackerIp = `198.51.100.${1 + Math.floor(rng() * 250)}`;

  switch (kind) {
    case "account_takeover": // attacker abroad, new IP, new sensitive resource, odd hour, lots of data
      return [0, 1, 2, 3, 4].map((m) =>
        event(u, uuid, t(m), { ip: attackerIp, country: foreign, resourceId: "payroll-secrets", records: 20_000 + Math.floor(rng() * 5_000) }),
      );
    case "data_exfiltration": // everything looks normal except the volume
      return [0, 1, 2].map((m) => event(u, uuid, t(m * 10), { records: 500_000 + Math.floor(rng() * 1_500_000) }));
    case "credential_stuffing": // a script hammering the login, mostly failing
      return Array.from({ length: 30 }, (_, i) =>
        event(u, uuid, new Date(at.getTime() + i * 4_000), { ip: attackerIp, action: "login", resourceId: "auth-service", result: "deny", records: 0 }),
      );
    case "off_hours_only": // the subtle one: only the time of day is wrong
      return [event(u, uuid, at, { records: u.typicalRecords })];
  }
}
