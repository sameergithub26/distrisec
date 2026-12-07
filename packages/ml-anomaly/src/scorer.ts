import type { SecurityEvent } from "@distrisec/shared";
import { FeatureExtractor } from "./features.js";
import { IsolationForest, type IsolationForestOptions, type SerializedForest } from "./isolation-forest.js";

export interface AnomalyScore {
  /** Final 0-1 score (forest score raised by the extrapolation guard). */
  score: number;
  /** The textbook isolation forest score, before the guard. */
  forestScore: number;
  /** How far outside the training range the worst feature fell (0 = inside). */
  extrapolation: number;
  features: number[];
}

export interface TrainingSummary {
  rows: number;
  principals: number;
  /** The model's own score for each training row, for choosing alert thresholds. */
  trainingScores: number[];
}

/**
 * Trains an isolation forest on a baseline of normal events, then scores
 * new events one at a time as they arrive.
 *
 * Lifecycle:
 *   train(baselineEvents)  - learn what normal looks like (unsupervised)
 *   observe(event)         - score one new event, and remember it
 *
 * The baseline is assumed to be MOSTLY normal. An isolation forest
 * tolerates some contamination (a handful of past incidents in the
 * baseline just make the model slightly less sensitive to that kind of
 * thing) but it learns whatever it's shown: train it on a log that is
 * full of attacks and it will call attacks normal.
 */
export class AnomalyScorer {
  private forest: IsolationForest;
  private extractor = new FeatureExtractor();

  constructor(options: IsolationForestOptions = {}) {
    this.forest = new IsolationForest(options);
  }

  get isTrained(): boolean {
    return this.forest.isFitted;
  }

  train(baseline: SecurityEvent[]): TrainingSummary {
    const sorted = [...baseline].sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp));

    // A fresh extractor, so training doesn't inherit stale history. After
    // training it STAYS as the live extractor: its per-user history is
    // exactly the "what this user normally does" that observe() needs.
    this.extractor = new FeatureExtractor();
    const rows = sorted.map((e) => this.extractor.extract(e));
    this.forest.fit(rows);

    return {
      rows: rows.length,
      principals: new Set(sorted.map((e) => e.principalId)).size,
      trainingScores: rows.map((r) => this.forest.scoreWithGuard(r)),
    };
  }

  /** Feeds events into the per-user history WITHOUT scoring them or changing the model. */
  warmUp(events: SecurityEvent[]): void {
    const sorted = [...events].sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp));
    for (const e of sorted) this.extractor.extract(e);
  }

  observe(event: SecurityEvent): AnomalyScore {
    if (!this.isTrained) throw new Error("AnomalyScorer.observe called before train()");
    const features = this.extractor.extract(event);
    const forestScore = this.forest.score(features);
    const extrapolation = this.forest.extrapolationExcess(features);
    return { score: this.forest.scoreWithGuard(features), forestScore, extrapolation, features };
  }

  /** Persists the trained model (not the per-user history; see warmUp). */
  toJSON(): { forest: SerializedForest } {
    return { forest: this.forest.toJSON() };
  }

  static fromJSON(json: { forest: SerializedForest }): AnomalyScorer {
    const scorer = new AnomalyScorer();
    scorer.forest = IsolationForest.fromJSON(json.forest);
    return scorer;
  }
}
