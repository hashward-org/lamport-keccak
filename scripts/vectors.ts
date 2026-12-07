/**
 * Writes vectors/lamport.json: deterministic keys, commitments and signatures any implementation can check
 * itself against. Run: npm run vectors
 */
import { writeFileSync } from "node:fs";
import { keccak256, toHex } from "viem";
import { pkh, sign } from "../src/lamport";

const cases = [
  { name: "key 0", seed: keccak256(toHex("lamport-keccak vector 1")), n: 0, message: keccak256(toHex("hello")) },
  { name: "key 7", seed: keccak256(toHex("lamport-keccak vector 2")), n: 7, message: keccak256(toHex("withdraw 0.01 ETH")) },
  { name: "all-zero digest", seed: keccak256(toHex("lamport-keccak vector 3")), n: 1, message: `0x${"00".repeat(32)}` as const },
  { name: "all-one digest", seed: keccak256(toHex("lamport-keccak vector 4")), n: 2, message: `0x${"ff".repeat(32)}` as const },
];

const out = cases.map((c) => ({ ...c, commitment: pkh(c.seed, c.n), signature: sign(c.seed, c.n, c.message).flat() }));
writeFileSync(new URL("../vectors/lamport.json", import.meta.url), JSON.stringify(out, null, 1) + "\n");
console.log(`wrote ${out.length} vectors`);
