# Ergo On-Chain Bitcoin SPV Relay & Guardianless BTC→ERG Settlement

> **Zero-fork, zero-multisig, guardianless Bitcoin light client & atomic BTC→ERG settlement running natively on Ergo Sigma v6 (`treeVersion = 3`).**

[![CI](https://github.com/a-shannon/ergo-bitcoin-spv/actions/workflows/ci.yml/badge.svg)](https://github.com/a-shannon/ergo-bitcoin-spv/actions/workflows/ci.yml)
[![Interactive Playground](https://img.shields.io/badge/Interactive-Playground-f97316)](https://a-shannon.github.io/ergo-bitcoin-spv/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

## Why This Matters

Most cross-chain bridges rely on a committee of trusted signers ("guards" or a federation multisig). Because Ergo natively supports **SHA-256**, **256-bit `BigInt` arithmetic**, **read-only `CONTEXT.dataInputs`**, and **33-byte authenticated `AvlTree` digests**, an Ergo smart contract can verify Bitcoin's Proof-of-Work header chain and transaction inclusion proofs **directly at Ergo L1 consensus**—with **zero bridge guards**.

---

## Live Browser Any-Bitcoin-Mainnet-TxID Verifier & CLI (`verify-btc-tx`)

- **Live Browser Verifier & Nautilus Testnet Settler:** Open **[`a-shannon.github.io/ergo-bitcoin-spv/`](https://a-shannon.github.io/ergo-bitcoin-spv/)**, paste **ANY confirmed Bitcoin Mainnet `txid`** (legacy, SegWit, or Taproot, including live blocks at `tip - 3`!), generate bit-exact **Ergo `BatchAVLProver (0x07)`** proofs 100% client-side in pure JS ([`docs/ergo-avl-prover.js`](docs/ergo-avl-prover.js) + [`docs/ergo-btc-spv-sdk.js`](docs/ergo-btc-spv-sdk.js), verified **7/7 byte-for-byte against Scala `sigma-state 6.0.3`**), and execute the 3-step guardianless relay + escrow settlement on Ergo Testnet via Nautilus!
- **Scala CLI:** Verify any live Bitcoin Mainnet transaction directly inside `SigmaPropVerifier 6.0.3`:
  ```bash
  sbt "run verify-btc-tx f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16"
  ```

---

## Two Cooperating Plain-Purpose Contracts

| Contract | Plain Role | ErgoTree Size | Measured Sigma v6 Block Cost |
| :--- | :--- | ---: | ---: |
| **`BitcoinHeaderRelay`** | Tracks the heaviest Bitcoin Proof-of-Work chain in a singleton NFT box (`AvlTree 0x07`). Verifies 1–6 consecutive 80-byte headers per tx, double-SHA256 PoW, compact `nBits`, exact Bitcoin Core MedianTimePast, exact overflow-free 256-bit chainwork, strictly-greater-work fork reorgs, and permissionless storage-rent refresh. | **2,867 B** (`< 4 KB`) | **3,567** (`0.36%` of 1M) for 3 real Mainnet headers<br>**2,787** (`0.28%`) for 2-block winning reorg<br>**269** (`0.03%`) for rent refresh |
| **`BitcoinSpvEscrow`** | Locks ERG for a buyer who pays a specific Bitcoin `scriptPubKey` (`P2WPKH` / `P2TR` / etc.) with at least `minSatoshis`. Reads `BitcoinHeaderRelay` as a read-only `CONTEXT.dataInputs(0)` (zero UTXO contention!), checks `k` confirmations, verifies paired coinbase + payment Merkle proofs at identical depth (CVE-2017-12842 defense), parses the complete stripped Bitcoin transaction canonically, and releases ERG—or refunds the seller after `refundHeight`. | **2,931 B** (`< 4 KB`) | **3,271** (`0.33%` of 1M) for full SPV claim (`578 B` ext)<br>**1,599** (`0.16%`) for seller timeout refund (`0 B` ext) |

> **Reference Node Parity:** Both contracts are verified **2/2 byte-for-byte identical** against the official Ergo v6 reference node (`ergo-6.0.3.jar` `/script/p2sAddress` with `treeVersion = 3` and `/script/addressToTree`).

---

## Live On-Chain Ergo Testnet Proofs (Mined & Confirmed in Block `#670,421`!)

Not just local simulations — a real guardianless **`BitcoinHeaderRelay` (`2,867 B` ErgoTree, Singleton NFT `1a9a4440a66e9d4c599ecb1d5adc12aba5d9047f09e978425edb47e171b28571`)** verified **real Bitcoin Mainnet Blocks `#0` → `#1` → `#2` → `#3`** (double-SHA256 PoW, exact 256-bit Bitcoin Core chainwork, MedianTimePast, and `AvlTree 0x07` insertion) live on Ergo Testnet Block `#670,421` with **`proofBytes = 0 B` (ZERO bridge guards, ZERO signatures on the relay box!)**:

| Step | Action | Mined Block | Sigma v6 Cost | Relay Proof | Ergo Testnet TxId |
| :--- | :--- | :---: | ---: | :---: | :--- |
| **SPV-1** | Mint Singleton Relay NFT @ **Real BTC Mainnet Genesis `#0`** | `#670,421` | `403` (`0.04%`) | `56 B` (mint) | [`3e714003…29c7b4e1`](https://testnet.ergoplatform.com/en/transactions/3e714003525b31ad91a78cff0b88302dce3972ed2a57e4ca247a3b9129c7b4e1) |
| **SPV-2** | **Verify Real BTC Mainnet Blocks `#1`, `#2`, `#3` (Permissionless)** | `#670,421` | **`3,567` (`0.36%`)** | **`0 B`** | [`5e99f88e…5a9cd1bb`](https://testnet.ergoplatform.com/en/transactions/5e99f88e1fdef99f91472868aca29741e8c0b5a1f7b7e4ee6696ec225a9cd1bb) |
| **SPV-3** | **EIP-39 Anti-Backdating Relay Top-Up (`+0.10 tERG`)** | `#670,421` | **`254` (`0.03%`)** | **`0 B`** | [`cbc8c07a…c37de220`](https://testnet.ergoplatform.com/en/transactions/cbc8c07a7ef35413693be4932dc2244aeb3c523c442e27a3824bd880c37de220) |

### Historic Block `#670,503` Proof — First Bitcoin Transaction in History (Satoshi → Hal Finney, Block `#170`) Verified & Settled on Ergo L1 via `CONTEXT.dataInputs(0)`!

A guardianless **`BitcoinSpvEscrow` (`2,931 B`)** reading a live **`BitcoinHeaderRelay` (`4a4627aa…aaa8`, anchored at `#169` → `#170` → `#171` → `#172`, 3 real PoW confirmations)** via `CONTEXT.dataInputs(0)` verified **Satoshi Nakamoto → Hal Finney (`10 BTC`, Jan 12 2009, txid `f4184fc5…9e16`, paired coinbase `b1fea524…5082`, CVE-2017-12842 depth check, full stripped-tx parsing)** and settled with **`proofBytes = 0 B` (0 bridge guards, 0 multisig!)**:

| Step | Action | Mined Block | Sigma v6 Cost | Escrow / Relay Proof | Ergo Testnet TxId |
| :--- | :--- | :---: | ---: | :---: | :--- |
| **HAL-1** | Mint Relay @ **Real BTC Mainnet `#169`** + Lock Hal Finney SPV Escrow (10 BTC, 3 confs) | `#670,503` | `403` (`0.04%`) | `56 B` (mint) | [`bb12ab90…edbeca97`](https://testnet.ergoplatform.com/en/transactions/bb12ab9031a825be71a2beb9393f3447ba2c567f5ff1f7bb51fdfb04edbeca97) |
| **HAL-2** | **Verify Real BTC Mainnet `#170`, `#171`, `#172` (exact 11-block MTP `#159..#169`)** | `#670,503` | **`3,686` (`0.37%`)** | **`0 B`** | [`d6c940b1…cbbdaa0e`](https://testnet.ergoplatform.com/en/transactions/d6c940b185f57c10c766fb6a69bf5b87c5646cb63b13b0e5c3ad931ecbbdaa0e) |
| **HAL-3** | **★ Guardianless SPV Escrow Claim (`CONTEXT.dataInputs(0)` · Satoshi→Hal Finney `#170`!)** | `#670,503` | **`3,247` (`0.32%`)** | **`0 B`** | [`b01ab531…60402ef4a`](https://testnet.ergoplatform.com/en/transactions/b01ab531af5d710d1402daa6901ad450929366bcf0cecbb52848d9460402ef4a) |
| **HAL-NEG** | **Live Split-Output Attack (`vout=1`, Satoshi's 40 BTC change, wrong scriptPubKey)** | Rejected | Blocked | **`HTTP 400`** | Live `ergo-6.1.3` node rejected (`Scripts of all transaction inputs should pass verification`) |

---

## Live Interactive Playground

Try the browser-native **[Bitcoin SPV Interactive Lab](https://a-shannon.github.io/ergo-bitcoin-spv/)** (zero backend, real WebCrypto `double-SHA256`):
1. **Real Mainnet Header Inspector:** Verify real Bitcoin Mainnet Blocks `#0` (Genesis) through `#3` live in your browser (`double-SHA256`, compact `nBits`, exact 256-bit chainwork, MedianTimePast).
2. **Fork & Reorg Simulator:** Pit competing Bitcoin chains against the on-chain AVL+ relay and watch equal-work ties get rejected while strictly heavier forks seamlessly update the active chain.
3. **Guardianless BTC→ERG Escrow & Attack Lab:** Toggle realistic attacks (`k - 1` confirmations, split-output vout spoof, trailing bytes, CVE-2017-12842 depth truncation, fake coinbase, payout diversion) and inspect every ErgoScript invariant live.

---

## Security Highlights

- **Exact Overflow-Free 256-Bit Bitcoin Core Chainwork on Signed 256-Bit ErgoScript `BigInt`:**
  ErgoScript `BigInt` is signed 256-bit (`[-2^255, 2^255 - 1]`), so `2^256` cannot be written directly. Using `twoTo254 = 2^254` and `denom = target + 1`:
  ```scala
  val q    = twoTo254 / denom
  val r    = twoTo254 % denom
  val work = q * 4.toBigInt + (r * 4.toBigInt) / denom
  ```
  This equals Bitcoin Core's `GetBlockProof` = `floor(2^256 / (target + 1))` **bit-for-bit with zero overflow** for every Bitcoin target `< 2^253` (mainnet `powLimit` is `< 2^224`).
- **Exact O(11) Bitcoin Core MedianTimePast (No On-Chain Sorting):**
  ```scala
  curWin.filter({ (ts: Long) => ts < nTime }).size > (curWin.size / 2)
  ```
  Mathematically identical to `nTime > sorted(m / 2)` for every 1..11-element window, even with duplicate timestamps.
- **Authenticated Reorg Ancestor Work:**
  Each AVL+ entry stores `be64(height + 1L) -> blockHashInternal(32B) || merkleRoot(32B) || cumWorkBE(32B)` (`96 B`). A reorg proves the exact ancestor block hash and cumulative work at `forkHeight` directly from the authenticated `AvlTree`, requiring `finalWork > oldCumWork` (equal-work ties never flip).
- **CVE-2017-12842 Paired-Coinbase Defense:**
  `BitcoinSpvEscrow` rejects 64-byte stripped transactions and enforces a paired coinbase inclusion proof at the **exact same Merkle depth** matching all 5 canonical coinbase predicates (`size >= 42`, `size != 64`, `vin_count == 1`, `prevout_hash == 0x00*32`, `prevout_vout == 0xffffffff`).
- **Complete Canonical Bitcoin Transaction Parser:**
  Parses every input and output from byte 0 through the final 4-byte `nLockTime`, enforces minimal `CompactSize`, rejects `satoshis > 21,000,000 BTC`, rejects trailing garbage bytes, and binds ONE single output `targetVout` to **both** `expectedSpk` and `sats >= minSats`.
- **Zero-Contention Reads & Storage-Rent Safety:**
  Unlimited escrows can settle in the same Ergo block by referencing the relay box as `CONTEXT.dataInputs(0)`. The relay box also supports permissionless storage-rent refresh (`creationInfo._1 >= HEIGHT - 5`) and ERG top-ups.

---

## Quick Start

```bash
# Run all Sigma v6 unit, mainnet-header, reorg, and adversarial escrow tests
sbt test

# Run the CLI demo (compiles both ErgoTrees + verifies real Bitcoin Mainnet Blocks #0..#3)
sbt "run demo"

# Optional: Verify 2/2 byte-for-byte parity against a local Ergo v6 reference node
sbt "run node-parity http://127.0.0.1:9052"
```

---

## Scope & Honest Limitations

- This repository is a **reference specification, executable Sigma v6 test suite, and educational playground**. It has **not** undergone an external third-party security audit and is **not** deployed with live mainnet funds.
- **SPV Security Model:** Like all Bitcoin SPV clients, `BitcoinHeaderRelay` verifies Proof-of-Work headers (not full Bitcoin UTXO execution). It does not enforce Bitcoin's 2016-block retarget *timespan clamping formula* on retarget boundaries yet (a retarget block `height % 2016 == 0` may update `nBits` within `[1, powLimit]`; adding exact 4x-clamped retarget arithmetic is a clean extension documented in [DESIGN.md](DESIGN.md)).
- **Bounded Stripped Tx Parser:** The on-chain parser supports canonical stripped Bitcoin transactions with up to 16 inputs and 16 outputs (and script lengths `< 65,536` bytes), which covers standard P2WPKH / P2TR / P2SH / multisig payment transactions while staying strictly under `4,096 B` ErgoTree size and `0.33%` block cost.

## License

MIT — see [LICENSE](LICENSE).
