# Ergo On-Chain Bitcoin SPV Relay, Guardianless Escrow & Standalone Cash-to-BTC Onramp

> **Zero-fork, zero-multisig, zero-oracle Bitcoin light client, atomic BTC→ERG settlement, and standalone Cash-to-BTC Secured Onramp (`rsBTC` / `USE` / `SigUSD` collateral fallback) running natively on Ergo Sigma v6 (`treeVersion = 3`).**

[![CI](https://github.com/a-shannon/ergo-bitcoin-spv/actions/workflows/ci.yml/badge.svg)](https://github.com/a-shannon/ergo-bitcoin-spv/actions/workflows/ci.yml)
[![Cash-to-BTC Onramp App](https://img.shields.io/badge/Standalone-Cash--to--BTC_Onramp-22c55e)](https://a-shannon.github.io/ergo-bitcoin-spv/onramp.html)
[![Interactive Playground](https://img.shields.io/badge/Interactive-SPV_Lab-f97316)](https://a-shannon.github.io/ergo-bitcoin-spv/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

## Why This Matters

Most cross-chain bridges rely on a committee of trusted signers ("guards" or a federation multisig). Because Ergo natively supports **SHA-256**, **256-bit `BigInt` arithmetic**, **read-only `CONTEXT.dataInputs`**, and **33-byte authenticated `AvlTree` digests**, an Ergo smart contract can verify Bitcoin's Proof-of-Work header chain (including exact 2016-block difficulty retargets) and transaction inclusion proofs **directly at Ergo L1 consensus**—with **zero bridge guards and zero price oracles**.

---

## ★ Standalone Cash-to-BTC Secured Onramp (`rsBTC` / `USE` / `SigUSD` Collateral Fallback · Zero Oracle)

Open the standalone, zero-dependency app at **[`a-shannon.github.io/ergo-bitcoin-spv/onramp.html`](https://a-shannon.github.io/ergo-bitcoin-spv/onramp.html)** (works both hosted on GitHub Pages and opened directly offline from disk via [`docs/onramp.html`](docs/onramp.html) + [`docs/ergo-btc-onramp-sdk.js`](docs/ergo-btc-onramp-sdk.js)):

- **Two Practical Real-World Modes:**
  1. **Mode 1 — Direct Cash Desk (Attended / Face-to-Face):** Seller locks `rsBTC` (`7a51950e…`, Rosen Bridge `dec=8`), unfreezable `USE` (`a55b8735…`, DexyUSD `dec=3`), `SigUSD` (`03faf2cb…`, SigmaUSD V2 `dec=2`), or any Ergo native token directly into `CashToBtcOnrampLock`. Buyer runs the fail-closed Pre-Cash Verifier (confirmed, unspent, matching **both** `R9` payout hash **and** `R7` cooperative-release key, unique fresh BTC destination, bounded fallback deadline) before paying cash.
  2. **Mode 2 — Remote P2P with Refundable Anti-Grief Bond:** Seller posts `OPEN_OFFER (state 0)`; Buyer takes (`0b`, depositing `buyerBondNano` and pinning `minBtcHeight >= relayTip + 1` via `CONTEXT.dataInputs(0)`); Seller confirms fiat receipt (`1a`, transitioning to `CashToBtcOnrampLock` and atomically refunding 100% of `buyerBondNano`); expired/cancelled offers unwind permissionlessly (`1b`, `0 B` proof, returning 100% of tokens to Seller and 100% of `buyerBondNano` to Buyer).
- **Zero-ERG Buyer Fallback (`2b`, `0 B` Proof, Zero Oracle):** If Seller fails to settle a valid BTC SPV proof before `btcDeadline`, even a brand-new **`0.000 ERG` Buyer wallet** can broadcast a single-input self-funded `0 B` proof claim (deducting canonical miner fee `<= 0.002 ERG` from the lock box ERG buffer) to receive **100% of `rsBTC` or `USE` collateral**.
- **Permissionless SPV BTC Delivery Unlock (`2a`, `0 B` Proof):** Once native BTC (`bc1q…` / `bc1p…` / `1…` / `3…`) reaches `minConfs` confirmations on the live `BitcoinHeaderRelay`, anyone can unlock 100% of Seller's collateral back to Seller with `proofBytes = 0 B`.

---

## Live Browser Any-Bitcoin-Mainnet-TxID Verifier & CLI (`verify-btc-tx`)

- **Live Browser Verifier & Nautilus Testnet Settler:** Open **[`a-shannon.github.io/ergo-bitcoin-spv/`](https://a-shannon.github.io/ergo-bitcoin-spv/)**, paste **ANY confirmed Bitcoin Mainnet `txid`** (legacy, SegWit, or Taproot, including live blocks at `tip - 3`!), generate bit-exact **Ergo `BatchAVLProver (0x07)`** proofs 100% client-side in pure JS ([`docs/ergo-avl-prover.js`](docs/ergo-avl-prover.js) + [`docs/ergo-btc-spv-sdk.js`](docs/ergo-btc-spv-sdk.js), verified byte-for-byte against Scala `sigma-state 6.0.3`), and execute the 3-step guardianless relay + escrow settlement on Ergo Testnet via Nautilus!
- **Scala CLI:** Verify any live Bitcoin Mainnet transaction directly inside `SigmaPropVerifier 6.0.3`:
  ```bash
  sbt "run verify-btc-tx f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16"
  ```

---

## Four Cooperating Plain-Purpose Contracts (All Worst-Case Boxes Strictly `< 4,096 B`)

| Contract | Plain Role | ErgoTree / Worst Box | Measured Sigma v6 Block Cost |
| :--- | :--- | ---: | ---: |
| **`BitcoinHeaderRelay`** | Tracks the heaviest Bitcoin Proof-of-Work chain in a singleton NFT box (`AvlTree 0x07`). Verifies 1–6 consecutive 80-byte headers per tx, double-SHA256 PoW, exact Bitcoin Core 2016-block retarget (`#32,256` verified!), exact MedianTimePast (with `SELF.R6` reorg overlap auth) + future-time upper bound (`nTime <= preHeader.timestamp / 1000L + 10800L`), exact 256-bit chainwork, strictly-greater-work intra-epoch reorgs (`<= 5` blks), and permissionless storage-rent refresh. | **3,439 B** / **3,693 B** | **3,588** (`0.36%`) 3 Mainnet headers<br>**2,165** (`0.22%`) real retarget `#32,256`<br>**277** (`0.03%`) rent refresh |
| **`CashToBtcOnrampLock`** | Holds Seller's `rsBTC` / `USE` collateral (`state 2`) with strict `OUTPUTS(0).tokens == SELF.tokens`, global `INPUTS(0).id == SELF.id`, disjoint deadlines (`2a < btcDeadline`, `2b >= btcDeadline`), zero-ERG self-funded canonical miner fee, SPV BTC unlock (`0 B` proof), non-delivery fallback (`0 B` proof), and bonus `2c` Coop Instant Release. | **3,104 B** / **3,437 B** | **3,344–3,541** (`0.35%`) `2a` SPV unlock (`0 B`)<br>**1,791** (`0.18%`) `2b` 0-ERG fallback (`0 B`)<br>**2,199** (`0.22%`) `2c` Coop release |
| **`CashToBtcOnrampOffer`** | Mode 2 remote P2P offer & pending-cash state machine (`state 0 ↔ 1 → Lock`): `0a` SellerCancel, `0b` BuyerTake (`+buyerBondNano`, pins `minBtcHeight >= relayTip + 1` via `dataInputs(0)`), `1a` SellerConfirmCash (`HEIGHT < cashDeadline`, atomic bond refund), and `1b` permissionless timeout / early BuyerCancel (`0 B`, 100% tokens + 100% bond refunded). | **1,396 B** / **1,736 B** | **1,267** (`0.13%`) `0b` BuyerTake<br>**975** (`0.10%`) `1a` ConfirmCash<br>**460** (`0.05%`) `1b` Timeout (`0 B`) |
| **`BitcoinSpvEscrow`** | Guardianless BTC→ERG atomic escrow reading `BitcoinHeaderRelay` via `CONTEXT.dataInputs(0)` with `INPUTS(0).id == SELF.id`, `txIndex >= 1`, paired CVE-2017-12842 coinbase depth check, and canonical stripped-tx parsing. | **2,768 B** / **3,030 B** | **3,240** (`0.32%`) SPV claim (`0 B`)<br>**1,610** (`0.16%`) timeout refund |

> **Red-Team Bytecode Audit (`ergo-redteam-lab v0.5.0`):** **4/4 contracts pass with `0 ERROR`s and `0` CSE warnings** (`BitcoinSpvEscrow` & `CashToBtcOnrampOffer`: `0 ERROR, 0 WARNING`).

---

## ★ Live Blocks `#672,939` & `#672,943` Proofs — Hardened v2 `BitcoinHeaderRelay` (`nTime <= preHeader + 3h`)

Verified live on `ergo-6.1.3` Testnet with the hardened v2 **`BitcoinHeaderRelay` (`3,439 B` ErgoTree)** enforcing `nTime <= CONTEXT.preHeader.timestamp / 1000L + 10800L` (including a live on-chain A/B test on the **exact same relay box** proving rejection of a PoW-valid year-2096 header `nTime = 4,000,000,000` and `0 B` acceptance of the normal-time control):

| Step | Action | Mined Block | Sigma v6 Cost | Proof | Ergo Testnet TxId |
| :--- | :--- | :---: | ---: | :---: | :--- |
| **V2-SPV-1** | Mint Hardened v2 Relay (`5658ed76…364f`) @ Real BTC Genesis `#0` | `#672,939` | `403` | `56 B` | [`f274c714…f446bf`](https://testnet.ergoplatform.com/en/transactions/f274c714d49b6c224e50fae372d4b63ed8c7fc7d0a089efd039b11bdf2f446bf) |
| **V2-SPV-2** | **Verify REAL BTC Mainnet `#1..#3` on Hardened v2 Relay (Permissionless)** | `#672,939` | **`3,588`** | **`0 B`** | [`2c1eb1b7…fc7694`](https://testnet.ergoplatform.com/en/transactions/2c1eb1b7177a9ee430af200c431335d2c71ecaf91b1cbe1baea4911205fc7694) |
| **V2-AB-1** | Mint Hardened v2 Future-Time Probe Relay (`f00fc987…eccc`) | `#672,943` | `403` | `56 B` | [`66500ee7…423676`](https://testnet.ergoplatform.com/en/transactions/66500ee72079e92c99a450f10ff5ff928a060f68b4d774d785e7ef4499423676) |
| **V2-AB-NEG** | **Live Attack: PoW-Valid Far-Future Header (`nTime = 4,000,000,000`)** | Rejected | Blocked | **`HTTP 400`** | Live `ergo-6.1.3` node rejected (`Scripts of all transaction inputs should pass verification`) |
| **V2-AB-2** | **Live Control: PoW-Valid Normal-Time Append on Exact Same Box** | `#672,943` | **`1,539`** | **`0 B`** | [`9b29a743…ceca1f`](https://testnet.ergoplatform.com/en/transactions/9b29a74384cede5a2ef07ddf1c6e299b8630c127e144c701cd4d60071bceca1f) |

---

## ★ Live Block `#671,615` Ergo Testnet Proofs — Complete Cash-to-BTC Onramp (`10 / 10` TXs Mined!)

Executed live on `ergo-6.1.3` Testnet against **real modern Bitcoin Mainnet SegWit Block `#977,926`** (`txid cb360214…5e7f`, `0.11705478 BTC → bc1q0y356csjsefu3gtqe505he6p40a8dm7kd6ayht`, `22 B` P2WPKH, Merkle depth `7` paired coinbase), with real EIP-4 test tokens **`t-USE` (`46d68648…`, `dec=3`)** and **`t-rsBTC` (`b76de876…`, `dec=8`)**, and live hardened **`BitcoinHeaderRelay` NFT `8c075db6…056f`**:

| Step | Action | Mined Block | Sigma v6 Cost | Proof | Ergo Testnet TxId |
| :--- | :--- | :---: | ---: | :---: | :--- |
| **ONRAMP-1..3** | Mint Hardened Relay @ BTC `#977,925` + Mint EIP-4 `t-USE` (`1,000.000`) & `t-rsBTC` (`1.00000000`) | `#671,615` | `403` | `56 B` | [`d84bef73…b0b80`](https://testnet.ergoplatform.com/en/transactions/d84bef7358a4b0ad25b7100f58ea6c6061d013599b049f1c4b9eabfba62b0b80) · [`afced1f7…cc6b6`](https://testnet.ergoplatform.com/en/transactions/afced1f76d9e43d60e9e86d394be3cb49530993d4d3c5e759a5eb416750cc6b6) · [`02a9f120…5a278`](https://testnet.ergoplatform.com/en/transactions/02a9f12084ef64b1fde4f85b7b9ecac59885493fd95e3d2ff77ede6fc0f5a278) |
| **ONRAMP-4..5** | Mode 2 Post `OPEN_OFFER` (`1,000.000 t-USE`) → **`0b BuyerTakeOffer`** (`+0.05 tERG` bond, `minBtcH=977,926`) | `#671,615` | **`1,267`** | `112 B` | [`a757e621…02ce2`](https://testnet.ergoplatform.com/en/transactions/a757e62100814fb1c484619d11277749665fe3d5bdc9fae13abdb6c9a5f02ce2) · [`d90c2553…608a6`](https://testnet.ergoplatform.com/en/transactions/d90c25532b19c505ffc16d09f346f13beb6b7bacc7a48364db8ef178b93608a6) |
| **ONRAMP-6** | Mode 2 **`1a SellerConfirmCash`** → `CashToBtcOnrampLock` + **atomic `0.05 tERG` bond refund** | `#671,615` | **`975`** | `56 B` | [`992c1e04…b1059`](https://testnet.ergoplatform.com/en/transactions/992c1e04a4cdda60a56d5af225aaf8804f4d0702e72e67acdb0262bde9fb1059) |
| **ONRAMP-7** | **Relay REAL BTC Mainnet `#977,926..#977,928` (Permissionless)** | `#671,615` | **`3,760`** | **`0 B`** | [`c72d4766…2ae9c`](https://testnet.ergoplatform.com/en/transactions/c72d476685fff98d5c943d0ea35136c54c7e0c50c87ae645ebdafd39f832ae9c) |
| **ONRAMP-8** | **★ Mode 2 `2a SPV Unlock` (BTC `#977,926` SegWit → Seller recovers `1,000.000 t-USE`, 1-input!)** | `#671,615` | **`3,541`** | **`0 B`** | [`b3164005…9e6e45`](https://testnet.ergoplatform.com/en/transactions/b3164005dc47f0b42bea734aed98642265f1f22072a066a6659a940d329e6e45) |
| **ONRAMP-9..10** | **★ Mode 1 Direct Lock (`1.00000000 t-rsBTC`) → `2b 0.000 ERG Buyer Fallback` (`3WyMahY2…`, 0 oracle!)** | `#671,615` | **`1,791`** | **`0 B`** | [`c88e104e…8fced`](https://testnet.ergoplatform.com/en/transactions/c88e104e122af29b430b8701e71a5968a1c69ee5dcaf9814cf859978ad48fced) · [`301fe567…805de`](https://testnet.ergoplatform.com/en/transactions/301fe56747f222c57ded89e2b8177471562718c6f482a488ac62872f153805de) |
| **ONRAMP-NEG** | **3 Live `ergo-6.1.3` Attacks:** `t-USE` token-stripping (`2a`), early fallback (`2b`), wrong `vout=1` (`2a`) | Rejected | Blocked | **`3× HTTP 400`** | Live node consensus rejected all 3 hostile transactions |

---

## Earlier Live Ergo Testnet Proofs (Blocks `#670,421` & `#670,503`)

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

## Full-Chain AVL+ Depth Benchmark (`1` → `970,000` Headers Held)

Measured directly inside `SigmaPropVerifier 6.0.3` via [`RelayDepthCostSpec.scala`](src/test/scala/ergo/spv/RelayDepthCostSpec.scala) (benchmark test contributed by **`cannon_q`**) for a **6-header batch append** as the relay's `AvlTree (0x07)` fills to full Bitcoin Mainnet chain depth (no retarget boundary):

| Headers Already Held in `AvlTree` | Accepted | Total `ContextExtension` Size (incl. `480 B` for 6 headers) | Sigma v6 Block Cost (`% of 1,000,000`) |
| ---: | :---: | ---: | ---: |
| `1` | `true` | **`643 B`** | **`6,592`** (`0.66%`) |
| `1,000` | `true` | **`955 B`** | **`6,691`** (`0.67%`) |
| `100,000` | `true` | **`1,198 B`** | **`6,777`** (`0.68%`) |
| **`970,000`** | `true` | **`1,302 B`** | **`6,797`** (`0.68%`) |

Reproduce in ~6 s: `sbt "testOnly ergo.spv.RelayDepthCostSpec"`.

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

- This repository is a **reference specification, executable Sigma v6 test suite, and standalone Cash-to-BTC Onramp web application**. It has **not** undergone an external third-party security audit and is **not** endorsed for high-value mainnet funds.
- **Exact Retarget & Single-Tx Reorg Scope:** `BitcoinHeaderRelay` enforces Bitcoin Core's **exact 2016-block difficulty retarget calculation** (4x timespan clamping + bijective canonical compact target check, verified on real Bitcoin Mainnet `#32,255 -> #32,256`), future-time upper bound (`nTime <= CONTEXT.preHeader.timestamp / 1000L + 10800L`), and overlapping `6..10` ancestor MTP timestamps against `SELF.R6` on reorgs. Single-transaction reorgs are bounded to forks up to `5` blocks deep within the active 2016-block difficulty epoch; deeper or cross-epoch reorgs require an extended multi-step fork-candidate relay (see e.g. `YOLO-Sigmachain/yolo-peg` for one dual-AVL approach keeping each accepted header with its own chain-tree digest).
- **Fiat-Leg Trust Boundaries:** Ergo L1 proves collateral locking and Bitcoin SPV delivery — not off-chain fiat transfers. Mode 1 is an attended cash handoff (Seller exposure between locking state 2 and receiving cash); Mode 2 requires Seller reputation/trust to sign `1a SellerConfirmCash` after receiving a bank wire (timeout `1b` returns 100% of Seller's tokens and 100% of Buyer's Ergo bond). Always use a **fresh unused Bitcoin address per order** so concurrent orders cannot share one BTC payment.
- **Bounded Stripped Tx Parser:** The on-chain parser supports canonical stripped Bitcoin transactions with `1..16` inputs and `1..16` outputs (Merkle depth `<= 16`, script lengths `< 65,536` bytes, stripped length `!= 64` bytes), staying strictly under `4,096 B` worst-case serialized box size and `0.35%` block cost.

## License

MIT — see [LICENSE](LICENSE).
