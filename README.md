# lamport-keccak

Lamport one-time signatures over keccak256, as used by [Hashward](https://www.hashward.org) to protect vaults on Robinhood Chain from quantum computers.

- [**SPEC.md**](SPEC.md): the exact scheme, from 24 words to an on-chain check, including the digest every Hashward contract signs
- [**src/lamport.ts**](src/lamport.ts): TypeScript reference (key derivation, signing, verification, BIP-39 words)
- [**solidity/LamportVerify.sol**](solidity/LamportVerify.sol): the Solidity check every Hashward contract runs
- [**vectors/lamport.json**](vectors/lamport.json): deterministic keys, commitments and signatures to test any implementation against

## Why Lamport

Wallets today are secured by elliptic-curve signatures. A large quantum computer running Shor's algorithm can derive the private key from the public key, and every address that has sent a transaction has published its public key.

A Lamport signature relies only on a hash function being one-way. Shor's algorithm doesn't apply, and Grover's algorithm still leaves about 2^128 work against keccak256. The cost: each key may sign only once, and a signature is 16 KB. Hashward handles the first by committing to the next key inside every signed message, and the second by verifying on a low-cost chain.

## In 20 lines

```ts
import { keccak256, concat, numberToHex, type Hex } from "viem";

const sk = (seed: Hex, n: number, i: number, b: 0 | 1) =>
  keccak256(concat([seed, numberToHex(n, { size: 4 }), numberToHex(i, { size: 2 }), numberToHex(b, { size: 1 })]));

function sign(seed: Hex, n: number, m: Hex) {
  const bits = BigInt(m);
  return Array.from({ length: 256 }, (_, i) => {
    const b = Number((bits >> BigInt(255 - i)) & 1n) as 0 | 1;
    return [sk(seed, n, i, b), keccak256(sk(seed, n, i, (1 - b) as 0 | 1))];
  });
}
```

The full version, with verification and word handling, is [src/lamport.ts](src/lamport.ts).

## Use

```sh
npm install
npm test            # checks the reference against the vectors and its own properties
forge test          # checks the Solidity verifier against the same vectors
npm run vectors     # regenerates vectors/lamport.json
```

The vectors are also accepted by `verify()` on Hashward's deployed v1 proof vault, [`0x9303b0c6…98a29D`](https://robinhoodchain.blockscout.com/address/0x9303b0c612B71981d7C705fe18A919B1bd98a29D) on Robinhood Chain: a public, pure function you can call for free.

## Related

- [hashward-contracts](https://github.com/hashward-org/hashward-contracts): the vaults, controllers and agent accounts that use this scheme
- [hashward-sdk](https://github.com/hashward-org/hashward-sdk): sign, send and verify from TypeScript or the command line
- [Lamport Lab](https://www.hashward.org/lab): sign with a throwaway key in your browser and try to forge it

## License

[MIT](LICENSE)
