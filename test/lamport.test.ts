import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { keccak256, toHex, type Hex } from "viem";
import { isSeedWords, newSeedWords, pkh, rebuildCommitment, seedFromWords, sign, sk, verify, wordsFromSeed, type Signature } from "../src/lamport";

type Vector = { name: string; seed: Hex; n: number; message: Hex; commitment: Hex; signature: Hex[] };
const vectors: Vector[] = JSON.parse(readFileSync(new URL("../vectors/lamport.json", import.meta.url), "utf8"));
const pairs = (flat: Hex[]): Signature => Array.from({ length: 256 }, (_, i) => [flat[2 * i], flat[2 * i + 1]] as [Hex, Hex]);

describe("test vectors", () => {
  for (const v of vectors) {
    it(`${v.name}: commitment, signature and verification match`, () => {
      expect(pkh(v.seed, v.n)).toBe(v.commitment);
      expect(sign(v.seed, v.n, v.message).flat()).toEqual(v.signature);
      expect(rebuildCommitment(v.message, pairs(v.signature))).toBe(v.commitment);
      expect(verify(v.message, pairs(v.signature), v.commitment)).toBe(true);
    });
  }
});

describe("properties", () => {
  const seed = keccak256(toHex("properties"));
  const m = keccak256(toHex("pay alice"));

  it("reveals exactly one secret per bit, chosen by the bit", () => {
    const sig = sign(seed, 0, m);
    const bits = BigInt(m);
    sig.forEach(([revealed, otherPub], i) => {
      const b = Number((bits >> BigInt(255 - i)) & 1n) as 0 | 1;
      expect(revealed).toBe(sk(seed, 0, i, b));
      expect(otherPub).toBe(keccak256(sk(seed, 0, i, (1 - b) as 0 | 1)));
    });
  });

  it("rejects another message, a tampered secret and another key", () => {
    const sig = sign(seed, 0, m);
    expect(verify(keccak256(toHex("pay mallory")), sig, pkh(seed, 0))).toBe(false);
    const t = sig.map((p) => [...p] as [Hex, Hex]);
    t[100][0] = keccak256(toHex("guess"));
    expect(verify(m, t, pkh(seed, 0))).toBe(false);
    expect(verify(m, sign(seed, 1, m), pkh(seed, 0))).toBe(false);
  });

  it("derives a different key for every index", () => {
    expect(new Set([0, 1, 2, 3].map((n) => pkh(seed, n))).size).toBe(4);
  });

  it("round-trips 24 words to a 32-byte seed", () => {
    const w = newSeedWords();
    expect(isSeedWords(w)).toBe(true);
    expect(seedFromWords(w)).toMatch(/^0x[0-9a-f]{64}$/);
    expect(wordsFromSeed(seedFromWords(w))).toBe(w);
  });
});
