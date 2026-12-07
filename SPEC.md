# Lamport-keccak specification

Version 1. This is the exact scheme every Hashward contract verifies. All hashing is keccak256; `‖` is byte concatenation; integers are big-endian.

## 1. Seed

A seed is 32 bytes of randomness. It is stored as 24 BIP-39 English words, whose entropy *is* the seed:

```
seed = bip39_mnemonic_to_entropy(words)        // 32 bytes
```

No elliptic-curve key is ever derived from the seed.

## 2. Keys

Key number `n` (a `uint32`) has 512 secrets: one per bit position `i` (0 to 255) and side `b` (0 or 1).

```
sk(n, i, b)  = keccak256(seed ‖ uint32(n) ‖ uint16(i) ‖ uint8(b))     // 32 + 4 + 2 + 1 = 39 bytes in
pub(n, i, b) = keccak256(sk(n, i, b))
```

## 3. Commitment

The public key is never stored. Its commitment is:

```
pkh(n) = keccak256(pub(n,0,0) ‖ pub(n,0,1) ‖ pub(n,1,0) ‖ pub(n,1,1) ‖ … ‖ pub(n,255,0) ‖ pub(n,255,1))     // 16,384 bytes in
```

## 4. Signing

To sign a 32-byte digest `m` with key `n`, take each bit `m_i`, most significant first (`i = 0` is the top bit of the first byte), and output the pair:

```
sig[i] = ( sk(n, i, m_i),  pub(n, i, 1 - m_i) )        for i = 0 … 255
```

The signature is 256 pairs of 32-byte values: 16 KB. In Solidity it is a `bytes32[2][256]`.

## 5. Verification

```
for i in 0 … 255:
    revealed = keccak256(sig[i][0])
    if m_i == 0:  pubs[2i] = revealed,   pubs[2i+1] = sig[i][1]
    else:         pubs[2i] = sig[i][1],  pubs[2i+1] = revealed
accept  iff  keccak256(pubs[0] ‖ … ‖ pubs[511]) == commitment
```

Reference implementations: [`src/lamport.ts`](src/lamport.ts) and [`solidity/LamportVerify.sol`](solidity/LamportVerify.sol). Both are checked against [`vectors/lamport.json`](vectors/lamport.json).

## 6. One key, one message

A signature reveals half of a key's secrets. A second signature of a *different* message with the same key reveals more, and an attacker who sees both can mix them to sign messages neither signer intended. So:

- Every digest a Hashward contract accepts includes the **next** key's commitment, and the contract switches to that key in the same transaction.
- A signature that reaches the chain spends its key even when the action it asked for can't apply.
- A signer must record each digest before signing and refuse a different one for the same key. A transaction that reverts publishes its signature without spending the key: re-send that exact message, never a new one.

## 7. Security

Forging a signature for a new message means finding a preimage of keccak256 for at least one revealed position. Shor's algorithm, which breaks elliptic-curve and RSA keys, doesn't apply to hash functions. Grover's algorithm speeds up preimage search quadratically, which leaves about 2^128 work against a 256-bit hash. Security rests only on keccak256 being one-way.

## 8. Domains

Hashward uses one set of words for several contracts without ever sharing a key: each contract kind derives its own seed.

| Use | Seed |
| --- | --- |
| Vault v1 | `seed` |
| Vault v2 | `keccak256(seed ‖ "HASHWARD_VAULT_V2")` |
| Controller, main key | `keccak256(seed ‖ "HASHWARD_CONTROLLER_MAIN")` |
| Controller, backup key | `keccak256(seed ‖ "HASHWARD_CONTROLLER_BACKUP")` |
| Agent account owner | `keccak256(seed ‖ "HASHWARD_AGENT")` |

The strings are their ASCII bytes. Each contract also binds its digests to itself with a domain constant, the chain id, its own address and a nonce (all `abi.encode`, then keccak256):

| Contract | Digest fields, in order |
| --- | --- |
| Vault v1 | `keccak256("HASHWARD_VAULT_V1")`, chainid, vault, nonce, to, value, `keccak256(data)`, nextPkh |
| Vault v2 | `keccak256("HASHWARD_VAULT_V2")`, chainid, vault, nonce, `uint8` action, `keccak256(data)`, arg, nextPkh |
| Controller, main | `keccak256("HASHWARD_CONTROLLER_V1")`, chainid, controller, nonce, `uint8` action, target, value, `keccak256(data)`, arg, nextPkh |
| Controller, backup | `keccak256("HASHWARD_CONTROLLER_V1")`, chainid, controller, backupNonce, `uint8` 5, newPkh, nextBackupPkh |
| Agent account | `keccak256("HASHWARD_AGENT_V1")`, chainid, account, nonce, `keccak256(data)`, nextPkh |
