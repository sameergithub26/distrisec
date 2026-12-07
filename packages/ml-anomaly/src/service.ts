import type { SecurityEvent } from "@distrisec/shared";
import type { EventBus, Unsubscribe } from "@distrisec/event-pipeline";
import type { AnomalyScore, AnomalyScorer } from "./scorer.js";

export interface AnomalyResult extends AnomalyScore {
  event: SecurityEvent;
}

export interface AnomalyServiceOptions {
  scorer: AnomalyScorer;
  /**
   * Called with every scored event. In practice this is where the score is
   * handed to the risk engine:
   *     onScore: (r) => risk.recordAnomalyScore(r.event.principalId, r.score)
   */
  onScore: (result: AnomalyResult) => void | Promise<void>;
  /** Principals to skip entirely (e.g. the gateway's unknown-principal sentinel). */
  ignoredPrincipalIds?: string[];
}

/**
 * Subscribes to the event bus and scores every event with the trained
 * model. Mirrors DetectionService from Phase 4: the bus carries events, this
 * service turns them into verdicts, and a callback passes the verdicts on.
 */
export class AnomalyService {
  private ignored: Set<string>;

  constructor(private options: AnomalyServiceOptions) {
    this.ignored = new Set(options.ignoredPrincipalIds ?? []);
  }

  attach(bus: EventBus): Unsubscribe {
    return bus.subscribe((event) => this.handleEvent(event).then(() => undefined));
  }

  /**
   * Scores one event. Returns null (no verdict) if the model hasn't been
   * trained yet or the principal is ignored: declining to judge beats
   * guessing, the same principle the rule-based detectors follow.
   */
  async handleEvent(event: SecurityEvent): Promise<AnomalyResult | null> {
    if (this.ignored.has(event.principalId)) return null;
    if (!this.options.scorer.isTrained) return null;

    const result: AnomalyResult = { event, ...this.options.scorer.observe(event) };
    await this.options.onScore(result);
    return result;
  }
}
