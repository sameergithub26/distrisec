/**
 * Evaluation helpers: how do we know whether the model is any good?
 * (These will be reused by the Phase 9 attack simulator.)
 */

/** The q-th quantile (0-1) of a list of numbers, by nearest rank. */
export function quantile(values: number[], q: number): number {
  if (values.length === 0) throw new Error("quantile of an empty list");
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil(q * sorted.length) - 1));
  return sorted[idx]!;
}

/** Fraction of scores strictly above the threshold. */
export function rateAbove(scores: number[], threshold: number): number {
  if (scores.length === 0) return 0;
  return scores.filter((s) => s > threshold).length / scores.length;
}

/**
 * Area under the ROC curve, computed as what it actually means: the
 * probability that a randomly chosen ATTACK scores higher than a randomly
 * chosen NORMAL event (ties count half). 1.0 = perfect separation, 0.5 =
 * no better than a coin flip, below 0.5 = worse than useless.
 *
 * It's useful because it doesn't depend on picking a threshold. O(n*m),
 * which is fine at the sizes we evaluate.
 */
export function auc(attackScores: number[], normalScores: number[]): number {
  if (attackScores.length === 0 || normalScores.length === 0) {
    throw new Error("auc needs at least one attack score and one normal score");
  }
  let wins = 0;
  for (const a of attackScores) {
    for (const n of normalScores) {
      if (a > n) wins += 1;
      else if (a === n) wins += 0.5;
    }
  }
  return wins / (attackScores.length * normalScores.length);
}
