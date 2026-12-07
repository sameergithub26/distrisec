/**
 * Small seeded pseudo-random number generator (mulberry32).
 *
 * Math.random() can't be seeded, which would make every model and every
 * test run different and every failure unreproducible. A seeded generator
 * means "seed 42" always builds the exact same forest, so a test failure
 * can be replayed and a trained model can be rebuilt identically.
 * Returns floats in [0, 1).
 */
export function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
