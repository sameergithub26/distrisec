import { describe, it, expect } from "vitest";
import { IsolationForest, averagePathLength, guardScore } from "../isolation-forest.js";
import { mulberry32 } from "../prng.js";

/** Seeded standard-normal sampler (Box-Muller) so tests are reproducible. */
function gaussian(seed: number): () => number {
  const rng = mulberry32(seed);
  return () => Math.sqrt(-2 * Math.log(1 - rng())) * Math.cos(2 * Math.PI * rng());
}

function blob(n: number, dims: number, seed: number): number[][] {
  const g = gaussian(seed);
  return Array.from({ length: n }, () => Array.from({ length: dims }, () => g()));
}

describe("averagePathLength c(n)", () => {
  it("matches the closed-form values used in the paper", () => {
    expect(averagePathLength(0)).toBe(0);
    expect(averagePathLength(1)).toBe(0);
    expect(averagePathLength(2)).toBe(1);
    expect(averagePathLength(256)).toBeCloseTo(10.245, 2);
  });

  it("grows with n, but slowly (logarithmically)", () => {
    expect(averagePathLength(100)).toBeGreaterThan(averagePathLength(10));
    expect(averagePathLength(10_000)).toBeLessThan(averagePathLength(100) * 3);
  });
});

describe("IsolationForest scoring", () => {
  const train = blob(1000, 3, 11);
  const forest = new IsolationForest({ seed: 1 });
  forest.fit(train);

  it("every score lies strictly between 0 and 1", () => {
    for (const x of [[0, 0, 0], [1, 1, 1], [9, 9, 9], [-9, 4, 0]]) {
      const s = forest.score(x);
      expect(s).toBeGreaterThan(0);
      expect(s).toBeLessThan(1);
    }
  });

  it("scores a far outlier clearly higher than a point in the middle of the crowd", () => {
    expect(forest.score([6, 6, 6])).toBeGreaterThan(0.65);
    expect(forest.score([0, 0, 0])).toBeLessThan(0.5);
    expect(forest.score([6, 6, 6])).toBeGreaterThan(forest.score([0, 0, 0]) + 0.2);
  });

  it("scores points progressively higher the further they are from the crowd", () => {
    const scores = [0, 1.5, 3, 5, 8].map((d) => forest.score([d, d, d]));
    for (let i = 1; i < scores.length; i++) {
      expect(scores[i]!).toBeGreaterThanOrEqual(scores[i - 1]! - 0.02); // tolerate tiny noise
    }
  });

  it("separates 10 injected outliers from 500 fresh normal points", () => {
    const normals = blob(500, 3, 99).map((x) => forest.score(x));
    const outliers = Array.from({ length: 10 }, (_, i) => forest.score([7 + i * 0.3, -7, 6]));
    const sortedNormals = [...normals].sort((a, b) => a - b);
    const p95 = sortedNormals[Math.floor(sortedNormals.length * 0.95)]!;
    // every outlier beats 95% of normals
    for (const s of outliers) expect(s).toBeGreaterThan(p95);
  });
});

describe("determinism and persistence", () => {
  const data = blob(300, 4, 5);

  it("the same seed builds the identical forest", () => {
    const a = new IsolationForest({ seed: 42 });
    const b = new IsolationForest({ seed: 42 });
    a.fit(data);
    b.fit(data);
    for (const x of [[0, 0, 0, 0], [3, 3, 3, 3], [-5, 2, 0, 9]]) {
      expect(a.score(x)).toBe(b.score(x));
    }
  });

  it("different seeds build different (but similar) forests", () => {
    const a = new IsolationForest({ seed: 1 });
    const b = new IsolationForest({ seed: 2 });
    a.fit(data);
    b.fit(data);
    const x = [3, 3, 3, 3];
    expect(a.score(x)).not.toBe(b.score(x));
    expect(Math.abs(a.score(x) - b.score(x))).toBeLessThan(0.1);
  });

  it("survives a JSON round trip with identical scores, guard included", () => {
    const a = new IsolationForest({ seed: 3 });
    a.fit(data);
    const restored = IsolationForest.fromJSON(JSON.parse(JSON.stringify(a.toJSON())));
    for (const x of [[0, 0, 0, 0], [4, -4, 4, -4], [100, 0, 0, 0]]) {
      expect(restored.score(x)).toBe(a.score(x));
      expect(restored.scoreWithGuard(x)).toBe(a.scoreWithGuard(x));
    }
  });
});

describe("input validation", () => {
  it("refuses to fit on fewer than 2 rows", () => {
    expect(() => new IsolationForest().fit([[1, 2]])).toThrow(/at least 2/);
  });

  it("refuses ragged rows", () => {
    expect(() => new IsolationForest().fit([[1, 2], [1]])).toThrow(/same number of features/);
  });

  it("refuses NaN and Infinity, which would silently corrupt every split", () => {
    expect(() => new IsolationForest().fit([[1, 2], [NaN, 3]])).toThrow(/non-finite/);
    expect(() => new IsolationForest().fit([[1, 2], [Infinity, 3]])).toThrow(/non-finite/);
  });

  it("refuses rows with no features", () => {
    expect(() => new IsolationForest().fit([[], []])).toThrow(/at least one feature/);
  });

  it("refuses to score before fitting", () => {
    expect(() => new IsolationForest().score([1])).toThrow(/before fit/);
  });
});

describe("degenerate training data", () => {
  it("copes with a constant column", () => {
    const rows = blob(200, 2, 4).map(([a, b]) => [a!, b!, 5]);
    const f = new IsolationForest({ seed: 1 });
    f.fit(rows);
    expect(Number.isFinite(f.score([0, 0, 5]))).toBe(true);
  });

  it("copes with all-identical rows without looping forever", () => {
    const f = new IsolationForest({ seed: 1 });
    f.fit([[1, 1], [1, 1], [1, 1], [1, 1]]);
    expect(Number.isFinite(f.score([1, 1]))).toBe(true);
  });

  it("copes with the minimum of two rows", () => {
    const f = new IsolationForest({ seed: 1 });
    f.fit([[0, 0], [1, 1]]);
    expect(Number.isFinite(f.score([0.5, 0.5]))).toBe(true);
  });
});

describe("the extrapolation weakness, and the guard that fixes it", () => {
  // Three informative features plus one that is ALWAYS 0 in training.
  const train = blob(1000, 3, 7).map(([a, b, c]) => [a!, b!, c!, 0]);
  const forest = new IsolationForest({ seed: 1 });
  forest.fit(train);

  it("DOCUMENTED WEAKNESS: the plain algorithm cannot see a change in a feature that was constant in training", () => {
    const baseline = forest.score([0, 0, 0, 0]);
    expect(forest.score([0, 0, 0, 1])).toBeCloseTo(baseline, 5);
    expect(forest.score([0, 0, 0, 50])).toBeCloseTo(baseline, 5);
  });

  it("the guard catches it", () => {
    expect(forest.scoreWithGuard([0, 0, 0, 1])).toBeGreaterThanOrEqual(0.85);
    expect(forest.scoreWithGuard([0, 0, 0, 50])).toBeGreaterThanOrEqual(0.85);
  });

  it("the guard says nothing about points inside the training range", () => {
    expect(forest.extrapolationExcess([0, 0, 0, 0])).toBe(0);
    expect(forest.scoreWithGuard([0, 0, 0, 0])).toBe(forest.score([0, 0, 0, 0]));
  });

  it("the guard never lowers a score the forest already considered high", () => {
    const x = [6, 6, 6, 0];
    expect(forest.scoreWithGuard(x)).toBeGreaterThanOrEqual(forest.score(x));
  });

  it("guardScore: nothing inside the range, neutral when barely outside, capped at 0.9", () => {
    expect(guardScore(0)).toBe(0);
    expect(guardScore(0.01)).toBeCloseTo(0.504, 3);
    expect(guardScore(1)).toBeCloseTo(0.9, 5);
    expect(guardScore(1000)).toBeCloseTo(0.9, 5);
  });
});
