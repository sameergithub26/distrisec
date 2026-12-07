import { mulberry32 } from "./prng.js";

/**
 * Isolation Forest (Liu, Ting & Zhou, 2008), implemented from scratch.
 *
 * THE IDEA. Anomalies are "few and different", so they're easy to isolate.
 * Build many random binary trees: at each node pick a random feature and a
 * random split value between that feature's min and max in the node, and
 * recurse. A point in a dense crowd needs many splits before it's alone;
 * an odd point gets cut off after only a few. Average the number of splits
 * (the "path length") over all trees: SHORT average path = ANOMALOUS.
 *
 * THE SCORE. s = 2^(-E[h(x)] / c(n)), where E[h(x)] is the average path
 * length and c(n) is the average path length of an unsuccessful search in
 * a binary search tree of n points - used to normalise so scores are
 * comparable regardless of sample size. Interpretation:
 *     s close to 1    -> very likely anomalous
 *     s well below .5 -> very normal
 *     s around  .5    -> nothing stands out
 *
 * NO LABELS NEEDED. It's trained on (mostly) normal data and never sees an
 * example of an attack - which is exactly our situation, since we can't
 * enumerate every attack in advance.
 */

type TreeNode =
  | { type: "leaf"; size: number }
  | { type: "split"; feature: number; value: number; left: TreeNode; right: TreeNode };

export interface IsolationForestOptions {
  /** Number of trees. More = smoother scores, slower. 100 is the paper's default. */
  nTrees?: number;
  /** Points sampled (without replacement) to build each tree. 256 is the paper's default. */
  sampleSize?: number;
  /** Seed for reproducibility. */
  seed?: number;
}

export interface SerializedForest {
  nTrees: number;
  sampleSize: number;
  psi: number;
  trees: TreeNode[];
  /** Per-feature training minimum, used by the extrapolation guard. */
  featureMin: number[];
  /** Per-feature training maximum, used by the extrapolation guard. */
  featureMax: number[];
}

const EULER_MASCHERONI = 0.5772156649;

/**
 * c(n): the expected path length of an unsuccessful search in a binary
 * search tree built from n points. Used (a) to normalise the final score
 * and (b) to account for the part of a path we DIDN'T build: when a leaf
 * still holds `size` points because we hit the depth limit, those points
 * would have needed roughly c(size) more splits to separate.
 */
export function averagePathLength(n: number): number {
  if (n <= 1) return 0;
  if (n === 2) return 1;
  return 2 * (Math.log(n - 1) + EULER_MASCHERONI) - (2 * (n - 1)) / n;
}

/**
 * Converts an "excess" (how far outside its training range a value fell,
 * as a fraction of that range) into an anomaly score on the same 0-1 scale
 * as the forest's own score.
 *
 * Inside the range -> 0 (the guard says nothing). Just barely outside ->
 * ~0.5 (neutral: "can't tell"). A full range-width outside, or any change
 * at all in a feature that never varied in training -> 0.9 (very
 * suspicious). Capped at 0.9 so the guard can't claim certainty.
 */
export function guardScore(excess: number): number {
  if (excess <= 0) return 0;
  return 0.5 + 0.4 * Math.min(1, excess);
}

function buildTree(rows: number[][], depth: number, maxDepth: number, rng: () => number): TreeNode {
  if (depth >= maxDepth || rows.length <= 1) {
    return { type: "leaf", size: rows.length };
  }

  const nFeatures = rows[0]!.length;
  const mins = new Array<number>(nFeatures).fill(Infinity);
  const maxs = new Array<number>(nFeatures).fill(-Infinity);
  for (const row of rows) {
    for (let f = 0; f < nFeatures; f++) {
      const v = row[f]!;
      if (v < mins[f]!) mins[f] = v;
      if (v > maxs[f]!) maxs[f] = v;
    }
  }

  // Only features that actually vary in this node can be split on. If none
  // do, every remaining point is identical and can never be separated.
  const splittable: number[] = [];
  for (let f = 0; f < nFeatures; f++) if (maxs[f]! > mins[f]!) splittable.push(f);
  if (splittable.length === 0) return { type: "leaf", size: rows.length };

  const feature = splittable[Math.floor(rng() * splittable.length)]!;
  const lo = mins[feature]!;
  const hi = maxs[feature]!;
  let value = lo + rng() * (hi - lo);
  // Guard against a degenerate split that would leave one side empty.
  if (value <= lo || value >= hi) value = (lo + hi) / 2;

  const left: number[][] = [];
  const right: number[][] = [];
  for (const row of rows) (row[feature]! < value ? left : right).push(row);

  return {
    type: "split",
    feature,
    value,
    left: buildTree(left, depth + 1, maxDepth, rng),
    right: buildTree(right, depth + 1, maxDepth, rng),
  };
}

function pathLength(node: TreeNode, x: number[], depth: number): number {
  if (node.type === "leaf") return depth + averagePathLength(node.size);
  return pathLength(x[node.feature]! < node.value ? node.left : node.right, x, depth + 1);
}

export class IsolationForest {
  private trees: TreeNode[] = [];
  private psi = 0;
  private featureMin: number[] = [];
  private featureMax: number[] = [];
  private readonly nTrees: number;
  private readonly sampleSize: number;
  private readonly seed: number;

  constructor(options: IsolationForestOptions = {}) {
    this.nTrees = options.nTrees ?? 100;
    this.sampleSize = options.sampleSize ?? 256;
    this.seed = options.seed ?? 1;
  }

  get isFitted(): boolean {
    return this.trees.length > 0;
  }

  fit(data: number[][]): void {
    if (data.length < 2) throw new Error("IsolationForest needs at least 2 training rows");
    const width = data[0]!.length;
    if (width === 0) throw new Error("Training rows must have at least one feature");
    for (const row of data) {
      if (row.length !== width) throw new Error("All training rows must have the same number of features");
      for (const v of row) {
        if (!Number.isFinite(v)) throw new Error("Training data contains a non-finite value (NaN/Infinity)");
      }
    }

    this.featureMin = new Array<number>(width).fill(Infinity);
    this.featureMax = new Array<number>(width).fill(-Infinity);
    for (const row of data) {
      for (let f = 0; f < width; f++) {
        if (row[f]! < this.featureMin[f]!) this.featureMin[f] = row[f]!;
        if (row[f]! > this.featureMax[f]!) this.featureMax[f] = row[f]!;
      }
    }

    const rng = mulberry32(this.seed);
    this.psi = Math.min(this.sampleSize, data.length);
    // Trees are deliberately shallow: we only need to isolate ANOMALIES,
    // which separate early. Going deeper just spends time splitting up the
    // normal crowd, which tells us nothing.
    const maxDepth = Math.ceil(Math.log2(this.psi));

    this.trees = [];
    for (let t = 0; t < this.nTrees; t++) {
      this.trees.push(buildTree(this.subsample(data, this.psi, rng), 0, maxDepth, rng));
    }
  }

  /** Anomaly score in (0, 1); higher = more anomalous. */
  score(x: number[]): number {
    if (!this.isFitted) throw new Error("IsolationForest.score called before fit");
    let total = 0;
    for (const tree of this.trees) total += pathLength(tree, x, 0);
    const meanPath = total / this.trees.length;
    return 2 ** (-meanPath / averagePathLength(this.psi));
  }

  /**
   * THE EXTRAPOLATION GUARD (an extension beyond the original paper).
   *
   * An isolation forest can only split on a feature that VARIED in the
   * training data. If a feature was constant in training (say "is this a
   * brand-new country", which is 0 for every user in a clean baseline),
   * no tree ever splits on it, so a point where that feature suddenly
   * changes looks exactly as normal as any other point. Measured: a
   * feature that was always 0 in training scored the same 0.397 whether
   * it was 0, 1, or 50 at scoring time.
   *
   * This returns the largest "excess" over all features: how far a value
   * lies outside the range seen in training, divided by that range's
   * width. For a feature that never varied (width 0) the width is taken
   * as 1, so any change counts as a full excess. 0 means "inside the
   * range on every feature".
   */
  extrapolationExcess(x: number[]): number {
    if (!this.isFitted) throw new Error("IsolationForest.extrapolationExcess called before fit");
    let worst = 0;
    for (let f = 0; f < x.length; f++) {
      const lo = this.featureMin[f]!;
      const hi = this.featureMax[f]!;
      const width = hi - lo > 0 ? hi - lo : 1;
      const excess = Math.max(0, lo - x[f]!, x[f]! - hi) / width;
      if (excess > worst) worst = excess;
    }
    return worst;
  }

  /**
   * The forest's own score, raised by the extrapolation guard when a value
   * falls outside anything seen in training. This is the score the rest of
   * the system uses; score() alone remains the textbook algorithm.
   */
  scoreWithGuard(x: number[]): number {
    return Math.max(this.score(x), guardScore(this.extrapolationExcess(x)));
  }

  /** Partial Fisher-Yates: k distinct rows chosen uniformly at random. */
  private subsample(data: number[][], k: number, rng: () => number): number[][] {
    const indices = data.map((_, i) => i);
    for (let i = 0; i < k; i++) {
      const j = i + Math.floor(rng() * (indices.length - i));
      [indices[i], indices[j]] = [indices[j]!, indices[i]!];
    }
    return indices.slice(0, k).map((i) => data[i]!);
  }

  toJSON(): SerializedForest {
    return {
      nTrees: this.nTrees,
      sampleSize: this.sampleSize,
      psi: this.psi,
      trees: this.trees,
      featureMin: this.featureMin,
      featureMax: this.featureMax,
    };
  }

  static fromJSON(json: SerializedForest): IsolationForest {
    const forest = new IsolationForest({ nTrees: json.nTrees, sampleSize: json.sampleSize });
    forest.trees = json.trees;
    forest.psi = json.psi;
    forest.featureMin = json.featureMin;
    forest.featureMax = json.featureMax;
    return forest;
  }
}
