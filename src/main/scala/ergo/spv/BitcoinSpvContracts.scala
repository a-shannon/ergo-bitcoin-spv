package ergo.spv

import org.ergoplatform.ErgoAddressEncoder
import scorex.util.encode.Base16
import sigma.Extensions.ArrayOps
import sigma.VersionContext
import sigma.ast.ErgoTree
import sigma.ast.syntax._
import sigma.compiler.SigmaCompiler
import sigma.compiler.ir.CompiletimeIRContext
import sigma.crypto.CryptoConstants
import sigma.data.{CAnyValue, CBigInt, CGroupElement}
import sigma.serialization.ErgoTreeSerializer
import sigmastate.interpreter.Interpreter.ScriptEnv

/**
  * Zero-fork Ergo Sigma v6 (`treeVersion = 3`) Trustless Bitcoin SPV Relay, Guardianless Settlement,
  * and Standalone Cash-to-BTC Secured Onramp (`rsBTC` / `USE` collateral fallback, zero oracle).
  *
  * Four cooperating contracts verified natively by Ergo consensus with ZERO bridge guards or price/dispute oracles:
  *   1. `BitcoinHeaderRelayScript`:
  *        Stateful singleton tracking the best-work Bitcoin header chain inside a 33-byte `AvlTree (0x07)`
  *        mapping `be64(height + 1) -> blockHashInternal(32B) || merkleRoot(32B) || cumWorkBE(32B)`.
  *        Enforces:
  *          - Exact 80-byte Bitcoin header format & double-SHA256 PoW (`hash <= target <= powLimit`)
  *          - Exact Bitcoin Core 2016-block difficulty retarget calculation (clamped `[302400, 4838400]` timespan,
  *            bijective canonical compact `nBits` truncation check) and strict mid-epoch immutability
  *          - Exact Bitcoin Core MedianTimePast (`nTime > median(prev 11)`) and future-time upper bound
  *            (`nTime <= CONTEXT.preHeader.timestamp / 1000L + 10800L`: 2h Bitcoin Core rule + 1h Ergo header drift slack)
  *          - Exact overflow-free 256-bit Bitcoin Core chainwork `floor(2^256 / (target + 1))`
  *          - Strictly-greater-work fork reorg (`newWork > oldWork`, ties never switch!) with atomic orphan AVL removal
  *            for shorter higher-work reorgs
  *          - Permissionless anti-backdating storage-rent refresh (`creationInfo._1 >= HEIGHT - 5`)
  *   2. `BitcoinSpvEscrowScript`:
  *        Guardianless BTC->ERG escrow reading `BitcoinHeaderRelay` as `CONTEXT.dataInputs(0)`, hardened with
  *        global `INPUTS(0).id == SELF.id` (no double-satisfaction) and `txIndex >= 1L` (no coinbase spoof).
  *   3. `CashToBtcOnrampLockScript`:
  *        State `CASH_LOCKED` collateral vault (used directly in Mode 1 Cash Desk & post-confirm in Mode 2 P2P):
  *          - Conserves `SELF.tokens` (`rsBTC`, `USE`, or native tokens) identically on every spend
  *          - Disjoint deadlines: `2a` SPV BTC delivery unlock (`HEIGHT < btcDeadline`, `btcHeight >= minBtcHeight`,
  *            `txIndex >= 1L`, `0 B` proof) vs `2b` Non-delivery fallback (`HEIGHT >= btcDeadline`, `0 B` proof)
  *          - Zero-ERG buyer self-funded claim via strictly non-divertible canonical `minerFeePropBytes` (`<= 0.002 ERG`)
  *          - Bonus `2c` Cooperative Instant Release (`proveDlog(buyerPk)`, `nonInfinity` guarded)
  *   4. `CashToBtcOnrampOfferScript`:
  *        Mode 2 Remote P2P (`state 0 OPEN_OFFER` -> `state 1 PENDING_CASH` -> `CashToBtcOnrampLock`):
  *          - `0a` Seller Cancel (`proveDlog(sellerPk)`)
  *          - `0b` Buyer Take Offer (`proveDlog(nextBuyerPk)`, exact `+buyerBondNano`, authenticates relay tip
  *            via `CONTEXT.dataInputs(0)` to enforce `minBtcHeight >= relayTipHeight + 1L`)
  *          - `1a` Seller Confirm Cash (`proveDlog(sellerPk)` -> creates `CashToBtcOnrampLock` by `lockTreeHash`,
  *            immediately refunds 100% of `buyerBondNano` to `buyerPropHash`)
  *          - `1b` Permissionless No-Cash Timeout (`HEIGHT >= cashDeadline`) or early Buyer Cancel (`proveDlog(buyerPk)`),
  *            refunding 100% of `buyerBondNano` (zero seller extortion gain, strictly non-divertible canonical miner fee)
  */
object BitcoinSpvContracts {

  val DefaultMinTopUpErg: Long   = 100_000_000L
  val DefaultRentRefreshAge: Int = 788_400
  val DefaultMaxClaimFee: Long   = 2_000_000L

  /** Canonical Ergo mainnet & testnet miner-fee proposition bytes (standard EIP/ErgoScript fee tree). */
  val CanonicalMinerFeePropBytesHex: String =
    "1005040004000e36100204a00b08cd0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ea02d192a39a8cc7a701730073011001020402d19683030193a38cc7b2a57300000193c2b2a57301007473027303830108cdeeac93b1a57304"
  val CanonicalMinerFeePropBytes: Array[Byte] = Base16.decode(CanonicalMinerFeePropBytesHex).get

  val InfinityGroupElement: CGroupElement =
    CGroupElement(CryptoConstants.dlogGroup.identity)

  def compileV6(source: String, env: ScriptEnv = Map.empty): (ErgoTree, Array[Byte]) = {
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      implicit val IR: CompiletimeIRContext = new CompiletimeIRContext
      val compiler = SigmaCompiler(ErgoAddressEncoder.MainnetNetworkPrefix)
      val compiled = compiler.compile(env, source)
      val prop     = compiled.buildTree.asSigmaProp
      val header   = ErgoTree.headerWithVersion(ErgoTree.ConstantSegregationHeader, VersionContext.V6SoftForkVersion)
      val tree     = ErgoTree.fromProposition(header, prop)
      val bytes    = ErgoTreeSerializer.DefaultSerializer.serializeErgoTree(tree)
      (tree, bytes)
    }
  }

  def p2sAddress(tree: ErgoTree, mainnet: Boolean): String = {
    val prefix = if (mainnet) ErgoAddressEncoder.MainnetNetworkPrefix else ErgoAddressEncoder.TestnetNetworkPrefix
    ErgoAddressEncoder(prefix).fromProposition(tree).get.toString
  }

  // =================================================================================================
  // 1. BITCOIN HEADER RELAY SCRIPT (Singleton `relayNftId`, `AvlTree 0x07`, 1..6 headers/tx)
  //    Hardened with:
  //      - Global `INPUTS(0).id == SELF.id`
  //      - Exact Bitcoin Core 2016-block difficulty retarget calculation & canonical compact check
  //      - Atomic orphan AVL key removal on shorter higher-work fork reorgs
  // =================================================================================================
  val BitcoinHeaderRelayScript: String =
    """{
      |  val isFirstInput = INPUTS(0).id == SELF.id
      |  val hasSelfNft =
      |    isFirstInput &&
      |    SELF.tokens.size > 0 &&
      |    SELF.tokens(0)._1 == relayNftId &&
      |    SELF.tokens(0)._2 == 1L
      |
      |  val tipHash      = SELF.R4[Coll[Byte]].getOrElse(Coll[Byte]())
      |  val tipMeta      = SELF.R5[Coll[Long]].getOrElse(Coll[Long]()) // Coll(tipHeight, currentNBits, epochStartTime)
      |  val recentTimes  = SELF.R6[Coll[Long]].getOrElse(Coll[Long]()) // up to 11 recent timestamps (oldest -> newest)
      |  val cumWork      = SELF.R7[BigInt].getOrElse(0.toBigInt)
      |  val headersTree  = SELF.R8[AvlTree].get
      |
      |  val stateShapeOk = tipHash.size == 32 && tipMeta.size == 3 && recentTimes.size >= 1 && recentTimes.size <= 11
      |  val tipHeight    = tipMeta.getOrElse(0, 0L)
      |  val curNBits     = tipMeta.getOrElse(1, 0L)
      |  val epochStartT  = tipMeta.getOrElse(2, 0L)
      |
      |  val hasSucc = OUTPUTS.size > 0
      |  val succ    = OUTPUTS(0)
      |
      |  val succCoreOk =
      |    hasSucc &&
      |    succ.propositionBytes == SELF.propositionBytes &&
      |    succ.tokens == SELF.tokens &&
      |    succ.R8[AvlTree].isDefined
      |
      |  // Branch 0: Permissionless Storage-Rent Refresh / Top-Up (zero Bitcoin state change)
      |  val isRefreshOrTopUp =
      |    hasSelfNft &&
      |    stateShapeOk &&
      |    succCoreOk &&
      |    succ.creationInfo._1 >= HEIGHT - 5 &&
      |    succ.R4[Coll[Byte]].getOrElse(Coll[Byte]()) == tipHash &&
      |    succ.R5[Coll[Long]].getOrElse(Coll[Long]()) == tipMeta &&
      |    succ.R6[Coll[Long]].getOrElse(Coll[Long]()) == recentTimes &&
      |    succ.R7[BigInt].getOrElse(0.toBigInt) == cumWork &&
      |    succ.R8[AvlTree].get == headersTree &&
      |    (
      |      succ.value >= SELF.value + minTopUp ||
      |      (HEIGHT >= SELF.creationInfo._1 + storageRentRefreshAge && succ.value >= SELF.value)
      |    )
      |
      |  // Branch 1 & 2: Append Header Batch (mode = 0) OR Competing Higher-Work Fork Reorg (mode = 1)
      |  val headersRaw = getVar[Coll[Byte]](0).getOrElse(Coll[Byte]())
      |  val avlPacked  = getVar[Coll[Byte]](1).getOrElse(Coll[Byte]())
      |  val meta       = getVar[Coll[Long]](2).getOrElse(Coll[Long]())
      |
      |  val isRelayUpdate = if (!isRefreshOrTopUp && hasSelfNft && stateShapeOk && succCoreOk && succ.value >= SELF.value && headersRaw.size >= 80) {
      |    val count = headersRaw.size / 80
      |    val batchShapeOk =
      |      headersRaw.size % 80 == 0 &&
      |      count <= 6 &&
      |      meta.size >= 1
      |
      |    if (batchShapeOk) {
      |      val mode = meta(0)
      |      val isAppend = mode == 0L && meta.size == 1
      |      val isReorg  = mode == 1L && meta.size == 4 && avlPacked.size >= 4
      |
      |      val reorgSetup = if (isReorg) {
      |        val forkH          = meta(1)
      |        val forkNBits      = meta(2)
      |        val forkEpochStart = meta(3)
      |        val b0 = avlPacked(0)
      |        val b1 = avlPacked(1)
      |        val u0 = if (b0 < 0) b0.toInt + 256 else b0.toInt
      |        val u1 = if (b1 < 0) b1.toInt + 256 else b1.toInt
      |        val lookupLen = u0 * 256 + u1
      |        // Prevent attacker-forged forkNBits / forkEpochStart on intra-epoch reorgs!
      |        val sameEpoch = (forkH / 2016L) == (tipHeight / 2016L)
      |        val anchorRuleOk = if (sameEpoch) (forkNBits == curNBits && forkEpochStart == epochStartT) else false
      |        val validBounds = anchorRuleOk && forkH >= 0L && forkH < tipHeight && (2 + lookupLen + 2 <= avlPacked.size)
      |        if (validBounds) {
      |          val lookupProof = avlPacked.slice(2, 2 + lookupLen)
      |          val ancOpt      = headersTree.get(longToByteArray(forkH + 1L), lookupProof)
      |          if (ancOpt.isDefined && ancOpt.get.size == 96) {
      |            val ancVal   = ancOpt.get
      |            val ancHash  = ancVal.slice(0, 32)
      |            val ancWork  = byteArrayToBigInt(ancVal.slice(64, 96))
      |            val forkWin  = getVar[Coll[Long]](3).getOrElse(Coll(0L))
      |            // Authenticate the suffix of forkWin overlapping SELF.R6 (t_{tip-10}..t_{forkH}, i.e., 6..10 of 11 timestamps!)
      |            val dReorg    = (tipHeight - forkH).toInt
      |            val overlap   = if (dReorg < recentTimes.size) recentTimes.size - dReorg else 0
      |            val overlapOk =
      |              if (overlap == 0) true
      |              else forkWin.size >= overlap && forkWin.slice(forkWin.size - overlap, forkWin.size) == recentTimes.slice(0, overlap)
      |            val winOk    = forkWin.size >= 1 && forkWin.size <= 11 && overlapOk
      |            ((winOk, ancHash), ((Coll(forkH, forkNBits, forkEpochStart), ancWork), forkWin))
      |          } else {
      |            ((false, tipHash), ((Coll(0L, 0L, 0L), 0.toBigInt), recentTimes))
      |          }
      |        } else {
      |          ((false, tipHash), ((Coll(0L, 0L, 0L), 0.toBigInt), recentTimes))
      |        }
      |      } else {
      |        ((isAppend, tipHash), ((Coll(tipHeight, curNBits, epochStartT), cumWork), recentTimes))
      |      }
      |
      |      if (reorgSetup._1._1) {
      |        val revIdx         = Coll(31,30,29,28,27,26,25,24,23,22,21,20,19,18,17,16,15,14,13,12,11,10,9,8,7,6,5,4,3,2,1,0)
      |        val pos32          = Coll(0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31)
      |        val slots          = Coll(0, 1, 2, 3, 4, 5)
      |        // Bitcoin Core MAX_FUTURE_BLOCK_TIME (+7200s) + 3600s Ergo preHeader.timestamp skew slack
      |        val maxAllowedTime = (CONTEXT.preHeader.timestamp / 1000L) + 10800L
      |
      |        val initAcc = (
      |          (true, reorgSetup._1._2),
      |          (reorgSetup._2._1, (reorgSetup._2._2, Coll[(Coll[Byte], Coll[Byte])]()))
      |        )
      |
      |        val res = slots.fold(initAcc, { (st: ((Boolean, Coll[Byte]), ((Coll[Long], BigInt), (Coll[Long], Coll[(Coll[Byte], Coll[Byte])]))), i: Int) =>
      |          if (!st._1._1 || i >= count) {
      |            st
      |          } else {
      |            val curHash   = st._1._2
      |            val curMeta   = st._2._1._1
      |            val curWork   = st._2._1._2
      |            val curWin    = st._2._2._1
      |            val curOps    = st._2._2._2
      |            val curH      = curMeta(0)
      |            val curNB     = curMeta(1)
      |            val curEp     = curMeta(2)
      |
      |            val hdr      = headersRaw.slice(i * 80, (i + 1) * 80)
      |            val prevH    = hdr.slice(4, 36)
      |            val mRoot    = hdr.slice(36, 68)
      |            val t0       = if (hdr(68) < 0) hdr(68).toLong + 256L else hdr(68).toLong
      |            val t1       = if (hdr(69) < 0) hdr(69).toLong + 256L else hdr(69).toLong
      |            val t2       = if (hdr(70) < 0) hdr(70).toLong + 256L else hdr(70).toLong
      |            val t3       = if (hdr(71) < 0) hdr(71).toLong + 256L else hdr(71).toLong
      |            val nTime    = t0 + t1 * 256L + t2 * 65536L + t3 * 16777216L
      |
      |            val nb0      = if (hdr(72) < 0) hdr(72).toLong + 256L else hdr(72).toLong
      |            val nb1      = if (hdr(73) < 0) hdr(73).toLong + 256L else hdr(73).toLong
      |            val nb2      = if (hdr(74) < 0) hdr(74).toLong + 256L else hdr(74).toLong
      |            val nbExp    = if (hdr(75) < 0) hdr(75).toInt + 256 else hdr(75).toInt
      |            val mant     = nb0 + nb1 * 256L + nb2 * 65536L
      |            val nBits    = mant + nbExp.toLong * 16777216L
      |
      |            val nextH    = curH + 1L
      |            val prevOk   = prevH == curHash
      |            val mtpOk    = curWin.filter({ (ts: Long) => ts < nTime }).size > (curWin.size / 2)
      |            val timeOk   = mtpOk && nTime <= maxAllowedTime
      |            val nBitsShapeOk =
      |              nb2 < 128L &&
      |              mant > 0L &&
      |              nbExp >= 3 &&
      |              nbExp <= 32
      |
      |            val isRetarget = (nextH % 2016L) == 0L
      |
      |            if (prevOk && timeOk && nBitsShapeOk && (isRetarget || nBits == curNB)) {
      |              val startPos = 32 - nbExp
      |              val targetBE = pos32.map({ (p: Int) =>
      |                if (p == startPos) hdr(74)
      |                else if (p == startPos + 1) hdr(73)
      |                else if (p == startPos + 2) hdr(72)
      |                else 0.toByte
      |              })
      |              val targetValid = targetBE(0) >= 0.toByte
      |              val target      = if (targetValid) byteArrayToBigInt(targetBE) else 0.toBigInt
      |
      |              // Exact Bitcoin Core 2016-block difficulty retarget verification!
      |              val retargetOk = if (!isRetarget) {
      |                true
      |              } else {
      |                val prevTime = curWin(curWin.size - 1)
      |                val rawSpan  = prevTime - curEp
      |                val clamped  = if (rawSpan < 302400L) 302400L else if (rawSpan > 4838400L) 4838400L else rawSpan
      |                val oldExp   = (curNB / 16777216L).toInt
      |                val oldR2    = (curNB / 65536L) % 256L
      |                val oldR1    = (curNB / 256L) % 256L
      |                val oldR0    = curNB % 256L
      |                val oldB2    = (if (oldR2 >= 128L) oldR2 - 256L else oldR2).toByte
      |                val oldB1    = (if (oldR1 >= 128L) oldR1 - 256L else oldR1).toByte
      |                val oldB0    = (if (oldR0 >= 128L) oldR0 - 256L else oldR0).toByte
      |                val oldStart = 32 - oldExp
      |                val oldBE    = pos32.map({ (p: Int) =>
      |                  if (p == oldStart) oldB2
      |                  else if (p == oldStart + 1) oldB1
      |                  else if (p == oldStart + 2) oldB0
      |                  else 0.toByte
      |                })
      |                val oldTgt   = byteArrayToBigInt(oldBE)
      |                val calcTgt  = (oldTgt * clamped.toBigInt) / 1209600L.toBigInt
      |                val expTgt   = if (calcTgt > powLimit) powLimit else calcTgt
      |                val stepBE   = pos32.map({ (p: Int) => if (p == startPos + 2) 1.toByte else 0.toByte })
      |                val step     = byteArrayToBigInt(stepBE)
      |                val canonOk  = (nbExp == 3) || (mant >= 32768L)
      |                canonOk && target <= expTgt && (expTgt - target) < step
      |              }
      |
      |              val hashInt     = sha256(sha256(hdr))
      |              val hashPosOk   = hashInt(31) >= 0.toByte
      |              val hashBE      = revIdx.map({ (idx: Int) => hashInt(idx) })
      |              val hashNum     = if (hashPosOk) byteArrayToBigInt(hashBE) else powLimit + 1.toBigInt
      |
      |              val powOk       = retargetOk && targetValid && target > 0.toBigInt && target <= powLimit && hashPosOk && hashNum <= target
      |
      |              if (powOk) {
      |                val denom   = target + 1.toBigInt
      |                val q       = twoTo254 / denom
      |                val r       = twoTo254 % denom
      |                val work    = q * 4.toBigInt + (r * 4.toBigInt) / denom
      |                val nextW   = curWork + work
      |                val nextWin = if (curWin.size == 11) curWin.slice(1, 11) ++ Coll(nTime) else curWin ++ Coll(nTime)
      |                val nextEp  = if (isRetarget) nTime else curEp
      |                val rawW    = nextW.toBytes
      |                val padLen  = 32 - rawW.size
      |                val work32  = pos32.map({ (p: Int) => if (p < padLen) 0.toByte else rawW(p - padLen) })
      |                val entry   = (longToByteArray(nextH + 1L), hashInt ++ mRoot ++ work32)
      |                ((true, hashInt), ((Coll(nextH, nBits, nextEp), nextW), (nextWin, curOps ++ Coll(entry))))
      |              } else {
      |                ((false, curHash), st._2)
      |              }
      |            } else {
      |              ((false, curHash), st._2)
      |            }
      |          }
      |        })
      |
      |        val finalOk   = res._1._1
      |        val finalHash = res._1._2
      |        val finalMeta = res._2._1._1
      |        val finalWork = res._2._1._2
      |        val finalWin  = res._2._2._1
      |        val finalOps  = res._2._2._2
      |
      |        if (finalOk && finalWork > cumWork) {
      |          val nextTreeOpt = if (isAppend) {
      |            headersTree.insert(finalOps, avlPacked)
      |          } else {
      |            val forkH = meta(1)
      |            val b0    = avlPacked(0)
      |            val b1    = avlPacked(1)
      |            val u0    = if (b0 < 0) b0.toInt + 256 else b0.toInt
      |            val u1    = if (b1 < 0) b1.toInt + 256 else b1.toInt
      |            val lLen  = u0 * 256 + u1
      |            val upOff = 2 + lLen
      |            val b2    = avlPacked(upOff)
      |            val b3    = avlPacked(upOff + 1)
      |            val u2    = if (b2 < 0) b2.toInt + 256 else b2.toInt
      |            val u3    = if (b3 < 0) b3.toInt + 256 else b3.toInt
      |            val upLen = u2 * 256 + u3
      |            val tailOff = upOff + 2 + upLen
      |
      |            if (tailOff <= avlPacked.size) {
      |              val upProof   = avlPacked.slice(upOff + 2, tailOff)
      |              val tailProof = avlPacked.slice(tailOff, avlPacked.size)
      |              val newTipH   = forkH + count.toLong
      |              val overlap   = if (tipHeight - forkH < count.toLong) (tipHeight - forkH).toInt else count
      |              val upOps     = finalOps.slice(0, overlap)
      |              val inOps     = finalOps.slice(overlap, count)
      |              val t1Opt     = if (upOps.size > 0) headersTree.update(upOps, upProof) else headersTree.insert(Coll[(Coll[Byte], Coll[Byte])](), Coll[Byte]())
      |              if (t1Opt.isDefined) {
      |                if (inOps.size > 0) {
      |                  t1Opt.get.insert(inOps, tailProof)
      |                } else if (newTipH < tipHeight) {
      |                  // Shorter higher-work reorg: remove orphaned AVL height keys atomically!
      |                  val orphanCnt = (tipHeight - newTipH).toInt
      |                  if (orphanCnt <= 6) {
      |                    val orphanKeys = slots.filter({ (k: Int) => k < orphanCnt }).map({ (k: Int) =>
      |                      longToByteArray(newTipH + 1L + k.toLong + 1L)
      |                    })
      |                    t1Opt.get.remove(orphanKeys, tailProof)
      |                  } else {
      |                    headersTree.remove(Coll(Coll[Byte]()), Coll[Byte]()) // guaranteed None
      |                  }
      |                } else {
      |                  t1Opt
      |                }
      |              } else {
      |                t1Opt
      |              }
      |            } else {
      |              headersTree.remove(Coll(Coll[Byte]()), Coll[Byte]()) // guaranteed None
      |            }
      |          }
      |
      |          nextTreeOpt.isDefined &&
      |          succ.R4[Coll[Byte]].getOrElse(Coll[Byte]()) == finalHash &&
      |          succ.R5[Coll[Long]].getOrElse(Coll[Long]()) == finalMeta &&
      |          succ.R6[Coll[Long]].getOrElse(Coll[Long]()) == finalWin &&
      |          succ.R7[BigInt].getOrElse(0.toBigInt) == finalWork &&
      |          succ.R8[AvlTree].get == nextTreeOpt.get
      |        } else {
      |          false
      |        }
      |      } else {
      |        false
      |      }
      |    } else {
      |      false
      |    }
      |  } else {
      |    false
      |  }
      |
      |  sigmaProp(isRefreshOrTopUp || isRelayUpdate)
      |}""".stripMargin

  // =================================================================================================
  // Shared Hardened Bitcoin SPV Payment Verification Expression
  //   - Authenticates `BitcoinHeaderRelay` in `CONTEXT.dataInputs(0)` via `relayNftId`
  //   - Enforces `txIndex >= 1L` (never accepts coinbase as payment!)
  //   - Enforces `btcHeight >= minBtcHeight` (anti-replay floor) AND `confs >= minConfs`
  //   - Enforces paired coinbase Merkle proof at identical depth (CVE-2017-12842 5-predicate profile)
  //   - Canonical complete stripped tx parser (minimal CompactSize, 1..16 ins/outs, exact targetVout binding)
  // =================================================================================================
  private val SpvPaymentCheckBody: String =
    """    val relay     = CONTEXT.dataInputs(0)
      |    val relayAuth =
      |      relay.tokens.size > 0 &&
      |      relay.tokens(0)._1 == relayNftId &&
      |      relay.tokens(0)._2 == 1L &&
      |      relay.R8[AvlTree].isDefined
      |
      |    if (relayAuth) {
      |      val relayMeta   = relay.R5[Coll[Long]].getOrElse(Coll[Long]())
      |      val headersTree = relay.R8[AvlTree].get
      |      val strippedTx  = getVar[Coll[Byte]](0).getOrElse(Coll[Byte]())
      |      val txSibs      = getVar[Coll[Byte]](1).getOrElse(Coll[Byte]())
      |      val cbPacked    = getVar[Coll[Byte]](2).getOrElse(Coll[Byte]())
      |      val metaAndAvl  = getVar[Coll[Byte]](3).getOrElse(Coll[Byte]())
      |
      |      val shapesOk =
      |        relayMeta.size == 3 &&
      |        strippedTx.size >= 10 &&
      |        strippedTx.size != 64 &&
      |        txSibs.size % 32 == 0 &&
      |        cbPacked.size >= 44 &&
      |        metaAndAvl.size > 24
      |
      |      if (shapesOk) {
      |        val tipHeight  = relayMeta(0)
      |        val safeMeta   = if (metaAndAvl.size >= 24) metaAndAvl else longToByteArray(0L) ++ longToByteArray(0L) ++ longToByteArray(0L)
      |        val btcHeight  = byteArrayToLong(safeMeta.slice(0, 8))
      |        val txIndex    = byteArrayToLong(safeMeta.slice(8, 16))
      |        val targetVout = byteArrayToLong(safeMeta.slice(16, 24))
      |        val avlProof   = if (metaAndAvl.size > 24) metaAndAvl.slice(24, metaAndAvl.size) else Coll[Byte]()
      |
      |        val confsOk =
      |          txIndex >= 1L &&
      |          btcHeight >= minBtcHeight &&
      |          tipHeight >= btcHeight &&
      |          (tipHeight - btcHeight + 1L) >= minConfs
      |
      |        val hdrValOpt = if (confsOk) headersTree.get(longToByteArray(btcHeight + 1L), avlProof) else headersTree.get(Coll[Byte](), Coll[Byte]())
      |
      |        if (confsOk && hdrValOpt.isDefined && hdrValOpt.get.size == 96) {
      |          val expectedRoot = hdrValOpt.get.slice(32, 64)
      |          val safeCb = if (cbPacked.size >= 2) cbPacked else Coll(0.toByte, 0.toByte)
      |          val c0     = if (safeCb(0) < 0) safeCb(0).toInt + 256 else safeCb(0).toInt
      |          val c1     = if (safeCb(1) < 0) safeCb(1).toInt + 256 else safeCb(1).toInt
      |          val cbLen  = c0 * 256 + c1
      |
      |          val cbBoundsOk = (2 + cbLen <= cbPacked.size)
      |          if (cbBoundsOk) {
      |            val cbBytes = cbPacked.slice(2, 2 + cbLen)
      |            val cbSibs  = cbPacked.slice(2 + cbLen, cbPacked.size)
      |            val depth   = txSibs.size / 32
      |
      |            // All 5 pinned CVE-2017-12842 coinbase profile predicates + identical Merkle depth!
      |            val cbValid =
      |              if (cbBytes.size >= 42 && cbBytes.size != 64 && cbSibs.size == txSibs.size && depth >= 1 && depth <= 16) {
      |                cbBytes(4) == 1.toByte &&
      |                cbBytes.slice(5, 37).forall({ (b: Byte) => b == 0.toByte }) &&
      |                cbBytes.slice(37, 41).forall({ (b: Byte) => b == -1.toByte })
      |              } else false
      |
      |            if (cbValid) {
      |              val levels = Coll(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15)
      |              val cbRoot = levels.fold(sha256(sha256(cbBytes)), { (cur: Coll[Byte], lvl: Int) =>
      |                if (lvl < depth) {
      |                  val sib = cbSibs.slice(lvl * 32, (lvl + 1) * 32)
      |                  sha256(sha256(cur ++ sib))
      |                } else cur
      |              })
      |
      |              val txFold = levels.fold((sha256(sha256(strippedTx)), txIndex), { (st: (Coll[Byte], Long), lvl: Int) =>
      |                if (lvl < depth) {
      |                  val sib     = txSibs.slice(lvl * 32, (lvl + 1) * 32)
      |                  val isRight = (st._2 % 2L) == 1L
      |                  val nextH   = if (isRight) sha256(sha256(sib ++ st._1)) else sha256(sha256(st._1 ++ sib))
      |                  (nextH, st._2 / 2L)
      |                } else st
      |              })
      |
      |              val merkleOk = (cbRoot == expectedRoot) && (txFold._1 == expectedRoot) && (txFold._2 == 0L)
      |
      |              if (merkleOk) {
      |                val slots16 = Coll(0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15)
      |                val inCntRaw = if (strippedTx.size >= 5) {
      |                  val b = strippedTx(4)
      |                  if (b < 0) b.toInt + 256 else b.toInt
      |                } else 0
      |                val inCntOk = inCntRaw >= 1 && inCntRaw <= 16
      |
      |                val afterInputs = if (inCntOk) {
      |                  slots16.fold((true, 5), { (st: (Boolean, Int), idx: Int) =>
      |                    if (!st._1 || idx >= inCntRaw) st
      |                    else {
      |                      val off = st._2
      |                      if (off + 37 > strippedTx.size) (false, off)
      |                      else {
      |                        val tag = if (strippedTx(off + 36) < 0) strippedTx(off + 36).toInt + 256 else strippedTx(off + 36).toInt
      |                        val lenParse = if (tag < 253) {
      |                          (true, (tag, 1))
      |                        } else if (tag == 253 && off + 39 <= strippedTx.size) {
      |                          val lo = if (strippedTx(off + 37) < 0) strippedTx(off + 37).toInt + 256 else strippedTx(off + 37).toInt
      |                          val hi = if (strippedTx(off + 38) < 0) strippedTx(off + 38).toInt + 256 else strippedTx(off + 38).toInt
      |                          val v  = lo + hi * 256
      |                          (v >= 253, (v, 3))
      |                        } else {
      |                          (false, (0, 0))
      |                        }
      |                        val nextOff = off + 36 + lenParse._2._2 + lenParse._2._1 + 4
      |                        (lenParse._1 && nextOff <= strippedTx.size, nextOff)
      |                      }
      |                    }
      |                  })
      |                } else {
      |                  (false, 0)
      |                }
      |
      |                if (afterInputs._1 && afterInputs._2 + 1 <= strippedTx.size) {
      |                  val outCntOff = afterInputs._2
      |                  val outCntRaw = if (strippedTx(outCntOff) < 0) strippedTx(outCntOff).toInt + 256 else strippedTx(outCntOff).toInt
      |                  val outCntOk  = outCntRaw >= 1 && outCntRaw <= 16 && targetVout >= 0L && targetVout < outCntRaw.toLong
      |
      |                  if (outCntOk) {
      |                    val afterOutputs = slots16.fold(((true, outCntOff + 1), false), { (st: ((Boolean, Int), Boolean), idx: Int) =>
      |                      if (!st._1._1 || idx >= outCntRaw) st
      |                      else {
      |                        val off = st._1._2
      |                        if (off + 9 > strippedTx.size) ((false, off), false)
      |                        else {
      |                          val s7 = if (strippedTx(off + 7) < 0) strippedTx(off + 7).toLong + 256L else strippedTx(off + 7).toLong
      |                          val s6 = if (strippedTx(off + 6) < 0) strippedTx(off + 6).toLong + 256L else strippedTx(off + 6).toLong
      |                          val s5 = if (strippedTx(off + 5) < 0) strippedTx(off + 5).toLong + 256L else strippedTx(off + 5).toLong
      |                          val s4 = if (strippedTx(off + 4) < 0) strippedTx(off + 4).toLong + 256L else strippedTx(off + 4).toLong
      |                          val s3 = if (strippedTx(off + 3) < 0) strippedTx(off + 3).toLong + 256L else strippedTx(off + 3).toLong
      |                          val s2 = if (strippedTx(off + 2) < 0) strippedTx(off + 2).toLong + 256L else strippedTx(off + 2).toLong
      |                          val s1 = if (strippedTx(off + 1) < 0) strippedTx(off + 1).toLong + 256L else strippedTx(off + 1).toLong
      |                          val s0 = if (strippedTx(off) < 0) strippedTx(off).toLong + 256L else strippedTx(off).toLong
      |                          val satsOkRange = s7 == 0L
      |                          val sats =
      |                            s0 +
      |                            s1 * 256L +
      |                            s2 * 65536L +
      |                            s3 * 16777216L +
      |                            s4 * 4294967296L +
      |                            s5 * 1099511627776L +
      |                            s6 * 281474976710656L
      |
      |                          val tag = if (strippedTx(off + 8) < 0) strippedTx(off + 8).toInt + 256 else strippedTx(off + 8).toInt
      |                          val spkParse = if (tag < 253) {
      |                            (true, (tag, 1))
      |                          } else if (tag == 253 && off + 11 <= strippedTx.size) {
      |                            val lo = if (strippedTx(off + 9) < 0) strippedTx(off + 9).toInt + 256 else strippedTx(off + 9).toInt
      |                            val hi = if (strippedTx(off + 10) < 0) strippedTx(off + 10).toInt + 256 else strippedTx(off + 10).toInt
      |                            val v  = lo + hi * 256
      |                            (v >= 253, (v, 3))
      |                          } else {
      |                            (false, (0, 0))
      |                          }
      |                          val spkStart = off + 8 + spkParse._2._2
      |                          val nextOff  = spkStart + spkParse._2._1
      |                          val boundsOk = spkParse._1 && satsOkRange && sats <= 2100000000000000L && nextOff <= strippedTx.size
      |                          val matchedHere =
      |                            if (boundsOk && idx.toLong == targetVout) {
      |                              sats >= minSats && strippedTx.slice(spkStart, nextOff) == expectedSpk
      |                            } else {
      |                              st._2
      |                            }
      |                          ((boundsOk, nextOff), matchedHere)
      |                        }
      |                      }
      |                    })
      |
      |                    afterOutputs._1._1 &&
      |                    afterOutputs._2 &&
      |                    (afterOutputs._1._2 + 4 == strippedTx.size)
      |                  } else {
      |                    false
      |                  }
      |                } else {
      |                  false
      |                }
      |              } else {
      |                false
      |              }
      |            } else {
      |              false
      |            }
      |          } else {
      |            false
      |          }
      |        } else {
      |          false
      |        }
      |      } else {
      |        false
      |      }
      |    } else {
      |      false
      |    }""".stripMargin

  // =================================================================================================
  // 2. GUARDIANLESS BITCOIN SPV ESCROW SCRIPT (BTC -> ERG Atomic Swap)
  //    Hardened with global `INPUTS(0).id == SELF.id` (no double-satisfaction) & `txIndex >= 1L`.
  // =================================================================================================
  val BitcoinSpvEscrowScript: String =
    s"""{
       |  val isFirstInput   = INPUTS(0).id == SELF.id
       |  val expectedSpk    = SELF.R4[Coll[Byte]].getOrElse(Coll[Byte]())
       |  val terms          = SELF.R5[Coll[Long]].getOrElse(Coll[Long]()) // Coll(minSatoshis, minConfirmations, refundHeight)
       |  val buyerPropHash  = SELF.R6[Coll[Byte]].getOrElse(Coll[Byte]())
       |  val sellerPropHash = SELF.R7[Coll[Byte]].getOrElse(Coll[Byte]())
       |
       |  val termsOk        = isFirstInput && terms.size == 3 && buyerPropHash.size == 32 && sellerPropHash.size == 32
       |  val minSats        = terms.getOrElse(0, 0L)
       |  val minConfs       = terms.getOrElse(1, 1L)
       |  val refundHeight   = terms.getOrElse(2, 0L)
       |  val minBtcHeight   = 0L
       |
       |  // Branch 0: Timeout Refund to Seller after HEIGHT >= refundHeight (zero Bitcoin proof needed)
       |  val isTimeoutRefund =
       |    termsOk &&
       |    HEIGHT.toLong >= refundHeight &&
       |    OUTPUTS.size >= 1 &&
       |    blake2b256(OUTPUTS(0).propositionBytes) == sellerPropHash &&
       |    OUTPUTS(0).value >= SELF.value
       |
       |  // Branch 1: Guardianless Bitcoin SPV Claim via CONTEXT.dataInputs(0) == BitcoinHeaderRelayBox!
       |  val isSpvClaim = if (!isTimeoutRefund && termsOk && CONTEXT.dataInputs.size > 0 && OUTPUTS.size >= 1) {
       |    val payoutOk =
       |      blake2b256(OUTPUTS(0).propositionBytes) == buyerPropHash &&
       |      OUTPUTS(0).value >= SELF.value
       |
       |    if (payoutOk) {
       |$SpvPaymentCheckBody
       |    } else {
       |      false
       |    }
       |  } else {
       |    false
       |  }
       |
       |  sigmaProp(isTimeoutRefund || isSpvClaim)
       |}""".stripMargin

  // =================================================================================================
  // 3. CASH-TO-BTC SECURED ONRAMP LOCK SCRIPT (`state = CASH_LOCKED`, `rsBTC` / `USE` Collateral)
  //    Used directly in Mode 1 (Cash Desk / Attended) & as successor of `CashToBtcOnrampOfferScript` (Mode 2 P2P).
  //    - Strict token conservation (`OUTPUTS(0).tokens == SELF.tokens`) for rsBTC, USE, or any native token!
  //    - Disjoint deadlines: `2a` SPV Unlock (`HEIGHT < btcDeadline`), `2b` Non-Delivery Fallback (`HEIGHT >= btcDeadline`)
  //    - Zero-ERG buyer self-funded claim via canonical non-divertible `minerFeePropBytes` (`<= maxClaimFee`)
  //    - Bonus `2c` Coop Instant Release (`proveDlog(buyerPk)`, `nonInfinity` guarded)
  //    - Global `INPUTS(0).id == SELF.id` (zero cross-input double-satisfaction!)
  // =================================================================================================
  val CashToBtcOnrampLockScript: String =
    s"""{
       |  val isFirstInput   = INPUTS(0).id == SELF.id
       |  val expectedSpk    = SELF.R4[Coll[Byte]].getOrElse(Coll[Byte]())
       |  val terms          = SELF.R5[Coll[Long]].getOrElse(Coll[Long]()) // Coll(minSats, minConfs, minBtcHeight, btcDeadline)
       |  val sellerPk       = SELF.R6[GroupElement].getOrElse(infPoint)
       |  val buyerPk        = SELF.R7[GroupElement].getOrElse(infPoint)
       |  val sellerPropHash = SELF.R8[Coll[Byte]].getOrElse(Coll[Byte]())
       |  val buyerPropHash  = SELF.R9[Coll[Byte]].getOrElse(Coll[Byte]())
       |
       |  val minSats        = terms.getOrElse(0, 0L)
       |  val minConfs       = terms.getOrElse(1, 0L)
       |  val minBtcHeight   = terms.getOrElse(2, 0L)
       |  val btcDeadline    = terms.getOrElse(3, 0L)
       |
       |  val termsOk =
       |    isFirstInput &&
       |    expectedSpk.size >= 22 &&
       |    expectedSpk.size <= 67 &&
       |    terms.size == 4 &&
       |    minSats > 0L &&
       |    minConfs >= 1L &&
       |    minBtcHeight >= 0L &&
       |    btcDeadline > 0L &&
       |    sellerPk != infPoint &&
       |    buyerPk != infPoint &&
       |    sellerPropHash.size == 32 &&
       |    buyerPropHash.size == 32 &&
       |    OUTPUTS.size >= 1
       |
       |  // Safe CSE-free optional self-funded canonical miner fee (allows a 0.000 ERG buyer/seller to settle!)
       |  val out0 = OUTPUTS(0)
       |  val out1 = OUTPUTS.getOrElse(1, out0)
       |  val selfFundedFeeOk =
       |    OUTPUTS.size == 2 &&
       |    out1.propositionBytes == minerFeePropBytes &&
       |    out1.value > 0L &&
       |    out1.value <= maxClaimFee &&
       |    out0.value >= SELF.value - out1.value &&
       |    out0.value >= 1000000L
       |  val valueConservedOk = (out0.value >= SELF.value) || selfFundedFeeOk
       |  val tokensConserved  = out0.tokens == SELF.tokens
       |
       |  val toSellerOk =
       |    termsOk &&
       |    tokensConserved &&
       |    valueConservedOk &&
       |    blake2b256(out0.propositionBytes) == sellerPropHash
       |
       |  // Branch 2b: Non-Delivery Fallback (HEIGHT >= btcDeadline) -> 100% rsBTC / USE to Buyer (0 B proof, zero oracle!)
       |  val isNonDeliveryClaim =
       |    termsOk &&
       |    HEIGHT.toLong >= btcDeadline &&
       |    tokensConserved &&
       |    valueConservedOk &&
       |    blake2b256(out0.propositionBytes) == buyerPropHash
       |
       |  // Branch 2a: SPV Native BTC Delivery Unlock (HEIGHT < btcDeadline) -> 100% rsBTC / USE back to Seller (0 B proof!)
       |  val isSpvUnlock = if (toSellerOk && HEIGHT.toLong < btcDeadline && CONTEXT.dataInputs.size > 0) {
       |$SpvPaymentCheckBody
       |  } else {
       |    false
       |  }
       |
       |  // Branch 2c: Bonus Cooperative Instant Release (Buyer signs proveDlog(buyerPk) to release collateral early!)
       |  sigmaProp(isNonDeliveryClaim || isSpvUnlock) || (sigmaProp(toSellerOk) && proveDlog(buyerPk))
       |}""".stripMargin

  // =================================================================================================
  // 4. CASH-TO-BTC REMOTE P2P OFFER SCRIPT (`state = 0 OPEN_OFFER`, `state = 1 PENDING_CASH`)
  //    Transitions cleanly into `CashToBtcOnrampLockScript` (`lockTreeHash`) upon `SellerConfirmCash`:
  //      - `0a`: Seller cancels untaken offer (`proveDlog(sellerPk)`)
  //      - `0b`: Buyer takes offer (`proveDlog(nextBuyerPk)`), deposits exact `+buyerBondNano`,
  //              authenticates `BitcoinHeaderRelay` in `CONTEXT.dataInputs(0)` so `minBtcHeight >= relayTip + 1L`
  //      - `1a`: Seller confirms cash (`proveDlog(sellerPk)`) -> creates `CashToBtcOnrampLock` + immediately
  //              refunds 100% of `buyerBondNano` to `buyerPropHash`
  //      - `1b`: Permissionless `HEIGHT >= cashDeadline` timeout OR early Buyer Cancel (`proveDlog(buyerPk)`),
  //              returning 100% of `SELF.tokens` to Seller AND 100% of `buyerBondNano` to Buyer (zero seller extortion!)
  // =================================================================================================
  val CashToBtcOnrampOfferScript: String =
    """{
      |  val isFirstInput   = INPUTS(0).id == SELF.id
      |  val expectedSpk    = SELF.R4[Coll[Byte]].getOrElse(Coll[Byte]())
      |  val terms          = SELF.R5[Coll[Long]].getOrElse(Coll[Long]())
      |  // R5 = Coll(state, minSats, minConfs, minBtcHeight, buyerBondNano, cashWindowOrDeadline, btcWindowBlocks)
      |  val sellerPk       = SELF.R6[GroupElement].getOrElse(infPoint)
      |  val buyerPk        = SELF.R7[GroupElement].getOrElse(infPoint)
      |  val sellerPropHash = SELF.R8[Coll[Byte]].getOrElse(Coll[Byte]())
      |  val buyerPropHash  = SELF.R9[Coll[Byte]].getOrElse(Coll[Byte]())
      |
      |  val state          = terms.getOrElse(0, -1L)
      |  val minSats        = terms.getOrElse(1, 0L)
      |  val minConfs       = terms.getOrElse(2, 0L)
      |  val minBtcHeight   = terms.getOrElse(3, 0L)
      |  val buyerBondNano  = terms.getOrElse(4, -1L)
      |  val cashWinOrDl    = terms.getOrElse(5, 0L)
      |  val btcWin         = terms.getOrElse(6, 0L)
      |
      |  val baseTermsOk =
      |    isFirstInput &&
      |    terms.size == 7 &&
      |    minSats > 0L &&
      |    minConfs >= 1L &&
      |    (buyerBondNano == 0L || buyerBondNano >= 1000000L) &&
      |    btcWin > 0L &&
      |    btcWin <= 2160L &&
      |    sellerPk != infPoint &&
      |    sellerPropHash.size == 32 &&
      |    OUTPUTS.size >= 1
      |
      |  val out0 = OUTPUTS(0)
      |  val out1 = OUTPUTS.getOrElse(1, out0)
      |  val out2 = OUTPUTS.getOrElse(2, out0)
      |
      |  // CSE-safe successor reads (never bare .get on OUTPUTS(0) registers!)
      |  val nSpk      = out0.R4[Coll[Byte]].getOrElse(Coll[Byte]())
      |  val nTerms    = out0.R5[Coll[Long]].getOrElse(Coll[Long]())
      |  val nSellerPk = out0.R6[GroupElement].getOrElse(infPoint)
      |  val nBuyerPk  = out0.R7[GroupElement].getOrElse(infPoint)
      |  val nSellerH  = out0.R8[Coll[Byte]].getOrElse(Coll[Byte]())
      |  val nBuyerH   = out0.R9[Coll[Byte]].getOrElse(Coll[Byte]())
      |
      |  // Branch 0a: Seller cancels untaken OPEN_OFFER (state == 0)
      |  val isSellerCancel = baseTermsOk && state == 0L
      |
      |  // Branch 0b: Buyer takes OPEN_OFFER (state 0 -> 1), deposits exact +buyerBondNano, pins minBtcHeight >= relayTip + 1
      |  val relayOkForTake = if (state == 0L && CONTEXT.dataInputs.size > 0) {
      |    val relay     = CONTEXT.dataInputs(0)
      |    val relayMeta = relay.R5[Coll[Long]].getOrElse(Coll[Long]())
      |    val tipH      = relayMeta.getOrElse(0, -1L)
      |    val nMinBtcH  = nTerms.getOrElse(3, -1L)
      |    relay.tokens.size > 0 &&
      |    relay.tokens(0)._1 == relayNftId &&
      |    relay.tokens(0)._2 == 1L &&
      |    relayMeta.size == 3 &&
      |    tipH >= 0L &&
      |    nMinBtcH >= tipH + 1L
      |  } else false
      |
      |  val nCashDl = nTerms.getOrElse(5, 0L)
      |  val isBuyerTake =
      |    baseTermsOk &&
      |    state == 0L &&
      |    cashWinOrDl > 0L &&
      |    cashWinOrDl <= 2160L &&
      |    relayOkForTake &&
      |    out0.propositionBytes == SELF.propositionBytes &&
      |    out0.tokens == SELF.tokens &&
      |    out0.value == SELF.value + buyerBondNano &&
      |    nSpk.size >= 22 &&
      |    nSpk.size <= 67 &&
      |    nSellerPk == sellerPk &&
      |    nBuyerPk != infPoint &&
      |    nSellerH == sellerPropHash &&
      |    nBuyerH.size == 32 &&
      |    nCashDl > HEIGHT.toLong &&
      |    nCashDl <= HEIGHT.toLong + cashWinOrDl &&
      |    nTerms == Coll(1L, minSats, minConfs, nTerms.getOrElse(3, -1L), buyerBondNano, nCashDl, btcWin)
      |
      |  // Branch 1a: Seller confirms cash received (state 1 -> CashToBtcOnrampLock!) + immediately refunds buyerBondNano
      |  val nBtcDl = nTerms.getOrElse(3, 0L)
      |  val bondRefundOnConfirmOk =
      |    if (buyerBondNano == 0L) true
      |    else OUTPUTS.size >= 2 && blake2b256(out1.propositionBytes) == buyerPropHash && out1.value >= buyerBondNano
      |
      |  val isSellerConfirmCash =
      |    baseTermsOk &&
      |    state == 1L &&
      |    HEIGHT.toLong < cashWinOrDl &&
      |    buyerPk != infPoint &&
      |    buyerPropHash.size == 32 &&
      |    expectedSpk.size >= 22 &&
      |    expectedSpk.size <= 67 &&
      |    blake2b256(out0.propositionBytes) == lockTreeHash &&
      |    out0.tokens == SELF.tokens &&
      |    out0.value >= SELF.value - buyerBondNano &&
      |    out0.value >= 1000000L &&
      |    nSpk == expectedSpk &&
      |    nSellerPk == sellerPk &&
      |    nBuyerPk == buyerPk &&
      |    nSellerH == sellerPropHash &&
      |    nBuyerH == buyerPropHash &&
      |    nBtcDl >= HEIGHT.toLong + btcWin &&
      |    nBtcDl <= HEIGHT.toLong + btcWin + 30L &&
      |    nTerms == Coll(minSats, minConfs, minBtcHeight, nBtcDl) &&
      |    bondRefundOnConfirmOk
      |
      |  // Branch 1b: No-Cash Timeout (HEIGHT >= cashDeadline, permissionless!) OR early Buyer Cancel (proveDlog(buyerPk))
      |  // ALWAYS returns 100% of SELF.tokens to Seller AND 100% of buyerBondNano to Buyer (zero seller extortion!)
      |  // Optional self-funded fee comes strictly from Seller's base ERG to canonical minerFeePropBytes (<= maxClaimFee).
      |  val sellerBase = SELF.value - buyerBondNano
      |  val unwindOutputsOk = if (state == 1L && buyerBondNano > 0L) {
      |    val sellerDirect = out0.value >= sellerBase
      |    val sellerSelfFee =
      |      OUTPUTS.size == 3 &&
      |      out2.propositionBytes == minerFeePropBytes &&
      |      out2.value > 0L &&
      |      out2.value <= maxClaimFee &&
      |      out0.value >= sellerBase - out2.value &&
      |      out0.value >= 1000000L
      |    OUTPUTS.size >= 2 &&
      |    blake2b256(out0.propositionBytes) == sellerPropHash &&
      |    out0.tokens == SELF.tokens &&
      |    (sellerDirect || sellerSelfFee) &&
      |    blake2b256(out1.propositionBytes) == buyerPropHash &&
      |    out1.value >= buyerBondNano
      |  } else if (state == 1L) {
      |    val sellerDirect = out0.value >= SELF.value
      |    val sellerSelfFee =
      |      OUTPUTS.size == 2 &&
      |      out1.propositionBytes == minerFeePropBytes &&
      |      out1.value > 0L &&
      |      out1.value <= maxClaimFee &&
      |      out0.value >= SELF.value - out1.value &&
      |      out0.value >= 1000000L
      |    blake2b256(out0.propositionBytes) == sellerPropHash &&
      |    out0.tokens == SELF.tokens &&
      |    (sellerDirect || sellerSelfFee)
      |  } else false
      |
      |  val unwindCoreOk =
      |    baseTermsOk &&
      |    state == 1L &&
      |    buyerPk != infPoint &&
      |    buyerPropHash.size == 32 &&
      |    unwindOutputsOk
      |
      |  val isNoCashTimeout = unwindCoreOk && HEIGHT.toLong >= cashWinOrDl
      |
      |  (sigmaProp(isSellerCancel || isSellerConfirmCash) && proveDlog(sellerPk)) ||
      |  (sigmaProp(isBuyerTake) && proveDlog(nBuyerPk)) ||
      |  sigmaProp(isNoCashTimeout) ||
      |  (sigmaProp(unwindCoreOk) && proveDlog(buyerPk))
      |}""".stripMargin

  def relayEnv(
      relayNftId: Array[Byte],
      powLimit: BigInt = BitcoinWire.MainnetPowLimit,
      minTopUp: Long = DefaultMinTopUpErg,
      storageRentRefreshAge: Int = DefaultRentRefreshAge
  ): ScriptEnv =
    Map(
      "relayNftId"            -> CAnyValue(relayNftId.toColl),
      "powLimit"              -> CAnyValue[sigma.BigInt](CBigInt(powLimit.bigInteger)),
      "twoTo254"              -> CAnyValue[sigma.BigInt](CBigInt(BitcoinWire.TwoTo254.bigInteger)),
      "minTopUp"              -> CAnyValue(minTopUp),
      "storageRentRefreshAge" -> CAnyValue(storageRentRefreshAge)
    )

  def escrowEnv(relayNftId: Array[Byte]): ScriptEnv =
    Map("relayNftId" -> CAnyValue(relayNftId.toColl))

  def onrampLockEnv(
      relayNftId: Array[Byte],
      minerFeePropBytes: Array[Byte] = CanonicalMinerFeePropBytes,
      maxClaimFee: Long = DefaultMaxClaimFee
  ): ScriptEnv =
    Map(
      "relayNftId"        -> CAnyValue(relayNftId.toColl),
      "infPoint"          -> CAnyValue[sigma.GroupElement](InfinityGroupElement),
      "minerFeePropBytes" -> CAnyValue(minerFeePropBytes.toColl),
      "maxClaimFee"       -> CAnyValue(maxClaimFee)
    )

  def onrampOfferEnv(
      relayNftId: Array[Byte],
      lockTreeHash: Array[Byte],
      minerFeePropBytes: Array[Byte] = CanonicalMinerFeePropBytes,
      maxClaimFee: Long = DefaultMaxClaimFee
  ): ScriptEnv =
    Map(
      "relayNftId"        -> CAnyValue(relayNftId.toColl),
      "lockTreeHash"      -> CAnyValue(lockTreeHash.toColl),
      "infPoint"          -> CAnyValue[sigma.GroupElement](InfinityGroupElement),
      "minerFeePropBytes" -> CAnyValue(minerFeePropBytes.toColl),
      "maxClaimFee"       -> CAnyValue(maxClaimFee)
    )
}
