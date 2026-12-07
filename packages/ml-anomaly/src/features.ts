import type { SecurityEvent } from "@distrisec/shared";

/**
 * The eight numbers the model sees for every event. The ORDER matters (the
 * trained forest refers to features by position), so it is fixed here.
 *
 * Every feature is RELATIVE TO THE PRINCIPAL'S OWN HISTORY, not an absolute
 * measurement. That is the key design decision: "3am" is normal for a night
 * shift worker and alarming for a 9-to-5 developer, and a single global
 * model can only tell the difference if it's shown "how far is this from
 * THIS person's usual" instead of "what hour is it". It also means one
 * model serves every user, including ones with little history.
 */
export const FEATURE_NAMES = [
  "hourDeviation", // hours between this event and the user's usual time of day (0-12)
  "countryIsNew", // 1 if this user has never been seen in this country before
  "ipIsNew", // 1 if this user has never used this IP before
  "resourceIsNew", // 1 if this user has never touched this resource before
  "logGapMinutes", // log(1 + minutes since the user's previous event)
  "burstCount", // how many events the user made in the previous 5 minutes
  "logRecords", // log(1 + records accessed by this event)
  "wasDenied", // 1 if the request was not a plain allow
] as const;

export type FeatureName = (typeof FEATURE_NAMES)[number];

/** Need this many events before a "usual hour" is meaningful. */
const MIN_EVENTS_FOR_HOUR_BASELINE = 5;
const BURST_WINDOW_MS = 5 * 60_000;

interface PrincipalState {
  count: number;
  lastMs: number;
  countries: Set<string>;
  ips: Set<string>;
  resources: Set<string>;
  /** Running sums for the circular mean of hour-of-day (see below). */
  sinSum: number;
  cosSum: number;
  recentMs: number[];
}

function newState(): PrincipalState {
  return {
    count: 0,
    lastMs: 0,
    countries: new Set(),
    ips: new Set(),
    resources: new Set(),
    sinSum: 0,
    cosSum: 0,
    recentMs: [],
  };
}

function fractionalUtcHour(ms: number): number {
  const d = new Date(ms);
  return d.getUTCHours() + d.getUTCMinutes() / 60 + d.getUTCSeconds() / 3600;
}

/**
 * Turns a stream of SecurityEvents into feature vectors, remembering what
 * each principal has done so far.
 *
 * The state is what makes the features "relative to history", and it
 * implies two rules:
 *   1. Events must be fed in time order, one principal's events at least.
 *   2. extract() computes the features from history BEFORE this event,
 *      then adds the event to the history. An event must never be compared
 *      against itself (otherwise "is this country new?" is always "no").
 *
 * Cold start: with no history there's nothing to be relative TO, so a
 * principal's first event gets neutral zeros for the history-dependent
 * features rather than "everything is new". (A principal's first few
 * events will naturally look a bit unusual; the model has seen that during
 * training too, which is part of why it doesn't over-react to it.)
 *
 * Known limitations of this in-memory version: the "seen before" sets grow
 * without bound, and the state is lost on restart (after a restart,
 * warmUp() on the scorer re-learns it from recent events).
 */
export class FeatureExtractor {
  private states = new Map<string, PrincipalState>();

  extract(event: SecurityEvent): number[] {
    const ts = Date.parse(event.timestamp);
    if (!Number.isFinite(ts)) throw new Error(`Event ${event.id} has an invalid timestamp`);

    const st = this.states.get(event.principalId) ?? newState();
    const hasHistory = st.count > 0;

    // 1. hourDeviation. Hours of the day wrap around (23:00 is close to
    // 01:00), so a plain average of hours is wrong: averaging 23 and 1
    // gives 12, the opposite side of the clock. The circular mean puts each
    // hour on a circle, averages the points, and reads the angle back.
    let hourDeviation = 0;
    if (st.count >= MIN_EVENTS_FOR_HOUR_BASELINE) {
      const meanAngle = Math.atan2(st.sinSum, st.cosSum);
      const meanHour = ((meanAngle * 24) / (2 * Math.PI) + 24) % 24;
      const diff = Math.abs(fractionalUtcHour(ts) - meanHour);
      hourDeviation = Math.min(diff, 24 - diff);
    }

    // 2-4. "Never seen before" flags. Only meaningful once there IS a history.
    const countryIsNew = hasHistory && event.country && !st.countries.has(event.country) ? 1 : 0;
    const ipIsNew = hasHistory && event.ip && !st.ips.has(event.ip) ? 1 : 0;
    const resourceIsNew = hasHistory && !st.resources.has(event.resourceId) ? 1 : 0;

    // 5. Time since last event, on a log scale: the difference between 1
    // and 10 minutes matters far more than between 1000 and 1010.
    const logGapMinutes = hasHistory ? Math.log1p(Math.max(0, (ts - st.lastMs) / 60_000)) : 0;

    // 6. Burstiness: a human makes a handful of requests in five minutes,
    // a script makes hundreds.
    const burstCount = st.recentMs.filter((t) => t > ts - BURST_WINDOW_MS).length;

    // 7. Volume, log scale so 2 million doesn't drown out everything else.
    const records = event.metadata["recordsAccessed"];
    const logRecords = typeof records === "number" && records > 0 ? Math.log1p(records) : 0;

    // 8. Denied / stepped-up requests are rare in normal use.
    const wasDenied = event.result === "allow" ? 0 : 1;

    // ---- now fold this event into the history ----
    const angle = (fractionalUtcHour(ts) * 2 * Math.PI) / 24;
    st.sinSum += Math.sin(angle);
    st.cosSum += Math.cos(angle);
    st.count += 1;
    st.lastMs = Math.max(st.lastMs, ts);
    if (event.country) st.countries.add(event.country);
    if (event.ip) st.ips.add(event.ip);
    st.resources.add(event.resourceId);
    st.recentMs = st.recentMs.filter((t) => t > ts - BURST_WINDOW_MS);
    st.recentMs.push(ts);
    this.states.set(event.principalId, st);

    return [hourDeviation, countryIsNew, ipIsNew, resourceIsNew, logGapMinutes, burstCount, logRecords, wasDenied];
  }

  /** How many events we've seen for a principal. */
  eventCount(principalId: string): number {
    return this.states.get(principalId)?.count ?? 0;
  }
}
