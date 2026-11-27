# Architecture & Security Design — `ergo-bitcoin-spv`

## 1. System Topology (Zero-Contention eUTXO Design)

```text
           Bitcoin Miners (PoW)
                    │  80-byte raw headers
                    ▼
    ┌───────────────────────────────────────────┐
    │      BitcoinHeaderRelay (Singleton)       │
    │  Token: (relayNftId, 1)                   │
    │  R4: tipHashInternal (32B)                │
    │  R5: Coll(tipHeight, curNBits, epochT)    │
    │  R6: Coll[Long] (last <= 11 timestamps)   │
    │  R7: BigInt (exact 256-bit cumWork)       │
    │  R8: AvlTree (0x07, key=8B, val=96B)      │
    └────────────────────┬──────────────────────┘
                         │ read-only CONTEXT.dataInputs(0)
            ┌────────────┴────────────┐
            ▼                         ▼
   ┌──────────────────┐      ┌──────────────────┐
   │ BitcoinSpvEscrow │      │ BitcoinSpvEscrow │  ... N concurrent escrows
   │  R4: targetSpk   │      │  R4: targetSpk   │      per Ergo block!
   │  R5: terms(3)    │      │  R5: terms(3)    │
   │  R6: buyerHash   │      │  R6: buyerHash   │
   │  R7: sellerHash  │      │  R7: sellerHash  │
   └──────────────────┘      └──────────────────┘
```

Because `BitcoinSpvEscrow` reads the relay box exclusively via `CONTEXT.dataInputs(0)`, **no escrow settlement contends with header updates or with other escrows**.

---

## 2. Register & Context Extension ABI

### `BitcoinHeaderRelay` (`2,867 B` ErgoTree, Sigma v6 `treeVersion = 3`)

| Slot | Type | Meaning |
| :--- | :--- | :--- |
| `tokens(0)` | `(Coll[Byte], Long)` | Singleton relay NFT `(relayNftId, 1L)` preserved identically on `OUTPUTS(0)`. |
| `R4` | `Coll[Byte]` | 32-byte `tipHash` in Bitcoin **internal** byte order (raw `double-SHA256` output). |
| `R5` | `Coll[Long]` | `Coll(tipHeight, currentNBits, epochStartTime)` (3 elements). |
| `R6` | `Coll[Long]` | Chronological sliding window of up to 11 recent block timestamps (oldest → newest). |
| `R7` | `BigInt` | Exact cumulative chainwork `sum(floor(2^256 / (target + 1)))`. |
| `R8` | `AvlTree` | `AllOperationsAllowed (0x07)`, `keyLength = 8`, `valueLengthOpt = Some(96)`. Maps `be64(height + 1L) -> blockHashInternal(32B) || merkleRootInternal(32B) || cumWorkBE(32B)`. Key offset `+ 1L` avoids Ergo `BatchAVLProver`'s reserved `-inf` all-zero key at Genesis (`height = 0`). |

**Context Extension Variables (Append / Reorg):**
- `var(0): Coll[Byte]` — Concatenated 80-byte raw Bitcoin headers (`1..6` headers, exact multiple of 80 bytes).
- `var(1): Coll[Byte]` — For Append (`mode = 0`): raw AVL+ batch insert proof. For Reorg (`mode = 1`): `u16be(lookupLen) || lookupProof || u16be(updateLen) || updateProof || insertProof`.
- `var(2): Coll[Long]` — Append: `Coll(0L)`. Reorg: `Coll(1L, forkHeight, forkNBits, forkEpochStart)`.
- `var(3): Coll[Long]` — Reorg only: up to 11 timestamps ending at `forkHeight`.

**Storage-Rent Refresh / Top-Up (0 Context Vars):**
Allowed whenever `OUTPUTS(0)` preserves `propositionBytes`, `tokens`, and `R4..R8` identically, enforces `OUTPUTS(0).creationInfo._1 >= HEIGHT - 5` (anti-backdating), and either increases ERG by `>= minTopUp` or executes at `HEIGHT >= SELF.creationInfo._1 + storageRentRefreshAge`.

---

### `BitcoinSpvEscrow` (`2,931 B` ErgoTree, Sigma v6 `treeVersion = 3`)

| Slot | Type | Meaning |
| :--- | :--- | :--- |
| `R4` | `Coll[Byte]` | Exact target Bitcoin `scriptPubKey` bytes (e.g. P2WPKH `0014<20B>` or P2TR `5120<32B>`). |
| `R5` | `Coll[Long]` | `Coll(minSatoshis, minConfirmations, refundHeight)`. |
| `R6` | `Coll[Byte]` | `blake2b256(buyerErgoTreeBytes)` (`32 B`). |
| `R7` | `Coll[Byte]` | `blake2b256(sellerErgoTreeBytes)` (`32 B`). |

**Context Extension Variables (SPV Claim, `CONTEXT.dataInputs(0)` = authenticated `BitcoinHeaderRelay`):**
- `var(0): Coll[Byte]` — Canonical **stripped** (non-witness) Bitcoin payment transaction bytes (`size != 64`, `<= 16` inputs, `<= 16` outputs).
- `var(1): Coll[Byte]` — Concatenated 32-byte Merkle siblings for payment `txid` (`depth * 32` bytes, `depth <= 16`).
- `var(2): Coll[Byte]` — `u16be(cbLen) || strippedCoinbaseTx || coinbaseSiblings` (exact same `depth`).
- `var(3): Coll[Byte]` — `be64(btcHeight) || be64(txIndex) || be64(targetVout) || avlLookupProof`.

---

## 3. Cryptographic & Compiler Invariants

1. **Byte-Order Discipline:** All hashes stored in registers, AVL values, and Merkle calculations use Bitcoin **internal** byte order (`double-SHA256` output). Reversal to big-endian numeric order happens solely during the PoW check (`hashBE <= target`). Display-order hex is purely a presentation projection.
2. **Exact 256-Bit Signed Work Identity:** Because `twoTo254 = 2^254 < 2^255`, for any valid Bitcoin target `T = target + 1 < 2^253`, both `q = twoTo254 / T` and `r * 4 < 2^255` stay strictly within ErgoScript's signed 256-bit `BigInt` domain, matching `floor(2^256 / (target + 1))` exactly.
3. **Sigma IR Hoisting Safety:** Every `getVar` extraction uses `.getOrElse(...)` and bounds-guarded slices so that the Sigma IR scheduler can never hoist an unchecked `.get` or `byteArrayToLong(slice(0, 8))` into the top-level `BlockValue` and break the `0-var` Timeout Refund or Rent-Refresh branches.
4. **CVE-2017-12842 Leaf-vs-Internal-Node Spoofing Defense:**
   - Rejects any 64-byte stripped payment or coinbase transaction (`size != 64`).
   - Requires a paired coinbase inclusion proof at index `0` and the **exact same Merkle depth** as the payment transaction, verifying `cbBytes.size >= 42`, `vin_count == 1`, `prevout_hash == 0x00*32`, and `prevout_vout == 0xffffffff`.
5. **Exact Confirmation Boundary:** A transaction included at `btcHeight` has `1` confirmation when `tipHeight == btcHeight`, so `confs = tipHeight - btcHeight + 1 >= minConfirmations`. Both `k - 1` (rejected) and `k` (accepted) are covered in `BitcoinSpvSpec`.

---

## 4. Known Trade-Offs & Future Extensions

- **2016-Block Retarget Formula:** `BitcoinHeaderRelay` enforces immutable `nBits` throughout each 2016-block difficulty period and permits a new valid `nBits <= powLimit` at `height % 2016 == 0`. Enforcing Bitcoin Core's exact `[timespan/4, timespan*4]` retarget arithmetic (including the historical off-by-one `nActualTimespan` over 2015 intervals) is a straightforward follow-up if deploying across multi-epoch spans without checkpoints.
- **Reorg Window Continuity:** During a reorg at `forkHeight`, the caller provides the `<= 11` timestamps ending at `forkHeight` in `var(3)` (the contract authenticates `forkHash` and `forkWork` from `AvlTree`, and enforces strictly higher cumulative work). Storing `nTime` inside the AVL+ entry value (`104 B`) would additionally authenticate every historical timestamp directly inside the tree if desired.
- **Multi-Output Escrow Extension:** The reference escrow settles a single `targetVout` to `expectedSpk` for `minSatoshis`. Extending to sum multiple outputs or emit a partial-fill receipt is directly composable.
