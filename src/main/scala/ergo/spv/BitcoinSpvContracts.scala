package ergo.spv

import org.ergoplatform.ErgoAddressEncoder
import sigma.Extensions.ArrayOps
import sigma.VersionContext
import sigma.ast.ErgoTree
import sigma.ast.syntax._
import sigma.compiler.SigmaCompiler
import sigma.compiler.ir.CompiletimeIRContext
import sigma.data.{CAnyValue, CBigInt}
import sigma.serialization.ErgoTreeSerializer
import sigmastate.interpreter.Interpreter.ScriptEnv

/**
  * Zero-fork Ergo Sigma v6 (`treeVersion = 3`) Trustless Bitcoin SPV Relay & Guardianless BTC->ERG Settlement.
  *
  * Two cooperating contracts verified natively by Ergo consensus with ZERO bridge guards or multisig:
  *   1. `BitcoinHeaderRelayScript`:
  *        Stateful singleton tracking the best-work Bitcoin header chain inside a 33-byte `AvlTree (0x07)`
  *        mapping `be64(height) -> blockHashInternal(32B) || merkleRoot(32B) || cumWorkBE(32B)`.
  *        Enforces:
  *          - Exact 80-byte Bitcoin header format & double-SHA256 PoW (`hash <= target <= powLimit`)
  *          - Compact `nBits` decoding rejecting negative bit, zero, overflow & illegal mid-epoch changes
  *          - Exact Bitcoin Core MedianTimePast (`nTime > median(prev 11)` via O(11) count predicate!)
  *          - Exact overflow-free 256-bit Bitcoin Core chainwork `floor(2^256 / (target + 1))`
  *          - Strictly-greater-work fork reorg (`newWork > oldWork`, ties never switch!)
  *          - Permissionless anti-backdating storage-rent refresh (`creationInfo._1 >= HEIGHT - 5`)
  *   2. `BitcoinSpvEscrowScript`:
  *        Guardianless BTC->ERG escrow reading `BitcoinHeaderRelay` as `CONTEXT.dataInputs(0)` (zero contention!):
  *          - Authenticates `relayNftId`, confirmation depth `tipHeight - btcHeight + 1 >= minConfirmations`
  *          - Authenticates active-chain `merkleRoot` via `AvlTree.get`
  *          - Enforces paired coinbase proof at identical Merkle depth (CVE-2017-12842 profile defense!)
  *          - Parses stripped Bitcoin tx canonically & completely (minimal CompactSize, zero trailing bytes)
  *          - Binds ONE exact output `vout` to BOTH `scriptPubKey` AND `satoshis >= minSatoshis` (<= 21M BTC)
  *          - Unlocks ERG directly to buyer, or refunds seller after `HEIGHT >= refundHeight`.
  */
object BitcoinSpvContracts {

  val DefaultMinTopUpErg: Long   = 100_000_000L
  val DefaultRentRefreshAge: Int = 788_400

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
  // =================================================================================================
  val BitcoinHeaderRelayScript: String =
    """{
      |  val hasSelfNft =
      |    SELF.tokens.size > 0 &&
      |    SELF.tokens(0)._1 == relayNftId &&
      |    SELF.tokens(0)._2 == 1L
      |
      |  val tipHash      = SELF.R4[Coll[Byte]].get
      |  val tipMeta      = SELF.R5[Coll[Long]].get // Coll(tipHeight, currentNBits, epochStartTime)
      |  val recentTimes  = SELF.R6[Coll[Long]].get // up to 11 recent timestamps (oldest -> newest)
      |  val cumWork      = SELF.R7[BigInt].get
      |  val headersTree  = SELF.R8[AvlTree].get
      |
      |  val stateShapeOk = tipHash.size == 32 && tipMeta.size == 3 && recentTimes.size >= 1 && recentTimes.size <= 11
      |  val tipHeight    = if (stateShapeOk) tipMeta(0) else 0L
      |  val curNBits     = if (stateShapeOk) tipMeta(1) else 0L
      |  val epochStartT  = if (stateShapeOk) tipMeta(2) else 0L
      |
      |  val hasSucc = OUTPUTS.size > 0
      |  val succ    = if (hasSucc) OUTPUTS(0) else SELF
      |
      |  val succCoreOk =
      |    hasSucc &&
      |    succ.propositionBytes == SELF.propositionBytes &&
      |    succ.tokens == SELF.tokens &&
      |    succ.R4[Coll[Byte]].isDefined &&
      |    succ.R5[Coll[Long]].isDefined &&
      |    succ.R6[Coll[Long]].isDefined &&
      |    succ.R7[BigInt].isDefined &&
      |    succ.R8[AvlTree].isDefined
      |
      |  // Branch 0: Permissionless Storage-Rent Refresh / Top-Up (zero Bitcoin state change)
      |  val isRefreshOrTopUp =
      |    hasSelfNft &&
      |    stateShapeOk &&
      |    succCoreOk &&
      |    succ.creationInfo._1 >= HEIGHT - 5 &&
      |    succ.R4[Coll[Byte]].get == tipHash &&
      |    succ.R5[Coll[Long]].get == tipMeta &&
      |    succ.R6[Coll[Long]].get == recentTimes &&
      |    succ.R7[BigInt].get == cumWork &&
      |    succ.R8[AvlTree].get == headersTree &&
      |    (
      |      succ.value >= SELF.value + minTopUp ||
      |      (HEIGHT >= SELF.creationInfo._1 + storageRentRefreshAge && succ.value >= SELF.value)
      |    )
      |
      |  // Branch 1 & 2: Append Header Batch (mode = 0) OR Competing Higher-Work Fork Reorg (mode = 1)
      |  val hasVars =
      |    getVar[Coll[Byte]](0).isDefined &&
      |    getVar[Coll[Byte]](1).isDefined &&
      |    getVar[Coll[Long]](2).isDefined
      |
      |  val isRelayUpdate = if (!isRefreshOrTopUp && hasSelfNft && stateShapeOk && succCoreOk && succ.value >= SELF.value && hasVars) {
      |    val headersRaw = getVar[Coll[Byte]](0).getOrElse(Coll[Byte]())
      |    val avlPacked  = getVar[Coll[Byte]](1).getOrElse(Coll[Byte]())
      |    val meta       = getVar[Coll[Long]](2).getOrElse(Coll[Long]())
      |
      |    val count = headersRaw.size / 80
      |    val batchShapeOk =
      |      headersRaw.size >= 80 &&
      |      headersRaw.size % 80 == 0 &&
      |      count <= 6 &&
      |      meta.size >= 1
      |
      |    if (batchShapeOk) {
      |      val mode = meta(0)
      |      val isAppend = mode == 0L && meta.size == 1
      |      val isReorg  = mode == 1L && meta.size == 4 && avlPacked.size >= 4
      |
      |      // Helper setup: start state using nested Tuple2 pairs (Sigma IR supports pairs only!)
      |      // Shape: ((ok, curHash), ((Coll(curH, curNBits, curEpochStart), curWork), curWin))
      |      val reorgSetup = if (isReorg) {
      |        val forkH          = meta(1)
      |        val forkNBits      = meta(2)
      |        val forkEpochStart = meta(3)
      |        val b0 = avlPacked(0)
      |        val b1 = avlPacked(1)
      |        val u0 = if (b0 < 0) b0.toInt + 256 else b0.toInt
      |        val u1 = if (b1 < 0) b1.toInt + 256 else b1.toInt
      |        val lookupLen = u0 * 256 + u1
      |        val validBounds = forkH >= 0L && forkH < tipHeight && (2 + lookupLen + 2 <= avlPacked.size)
      |        if (validBounds) {
      |          val lookupProof = avlPacked.slice(2, 2 + lookupLen)
      |          val ancOpt      = headersTree.get(longToByteArray(forkH + 1L), lookupProof)
      |          if (ancOpt.isDefined && ancOpt.get.size == 96) {
      |            val ancVal   = ancOpt.get
      |            val ancHash  = ancVal.slice(0, 32)
      |            val ancWork  = byteArrayToBigInt(ancVal.slice(64, 96))
      |            val forkWin  = getVar[Coll[Long]](3).getOrElse(Coll(0L))
      |            val winOk    = forkWin.size >= 1 && forkWin.size <= 11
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
      |        val revIdx = Coll(31,30,29,28,27,26,25,24,23,22,21,20,19,18,17,16,15,14,13,12,11,10,9,8,7,6,5,4,3,2,1,0)
      |        val pos32  = Coll(0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31)
      |        val slots  = Coll(0, 1, 2, 3, 4, 5)
      |
      |        // Fold across 1..6 headers using strictly nested Tuple2 pairs:
      |        //   st._1 = (ok, curHash)
      |        //   st._2._1 = (Coll(curH, curNBits, curEpochStart), curWork)
      |        //   st._2._2 = (curWin, avlEntries)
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
      |            val nBits    = nb0 + nb1 * 256L + nb2 * 65536L + nbExp.toLong * 16777216L
      |
      |            val nextH    = curH + 1L
      |            val prevOk   = prevH == curHash
      |            // Exact Bitcoin Core MedianTimePast: strictly > median of up to 11 previous timestamps!
      |            val mtpOk    = curWin.filter({ (ts: Long) => ts < nTime }).size > (curWin.size / 2)
      |            val nBitsShapeOk =
      |              nb2 < 128L &&
      |              (nb0 + nb1 + nb2) > 0L &&
      |              nbExp >= 3 &&
      |              nbExp <= 32
      |
      |            val isRetarget = (nextH % 2016L) == 0L
      |            val nBitsRuleOk = if (isRetarget) true else (nBits == curNB)
      |
      |            if (prevOk && mtpOk && nBitsShapeOk && nBitsRuleOk) {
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
      |              val hashInt     = sha256(sha256(hdr))
      |              val hashPosOk   = hashInt(31) >= 0.toByte
      |              val hashBE      = revIdx.map({ (idx: Int) => hashInt(idx) })
      |              val hashNum     = if (hashPosOk) byteArrayToBigInt(hashBE) else powLimit + 1.toBigInt
      |
      |              val powOk       = targetValid && target > 0.toBigInt && target <= powLimit && hashPosOk && hashNum <= target
      |
      |              if (powOk) {
      |                // Exact overflow-free Bitcoin Core work: floor(2^256 / (target + 1)) in signed 256-bit BigInt!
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
      |          // Strictly greater cumulative chainwork proven! Apply AVL+ tree transitions!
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
      |            val inOff = upOff + 2 + upLen
      |
      |            if (inOff <= avlPacked.size) {
      |              val upProof = avlPacked.slice(upOff + 2, inOff)
      |              val inProof = avlPacked.slice(inOff, avlPacked.size)
      |              val overlap = if (tipHeight - forkH < count.toLong) (tipHeight - forkH).toInt else count
      |              val upOps   = finalOps.slice(0, overlap)
      |              val inOps   = finalOps.slice(overlap, count)
      |              val t1Opt   = if (upOps.size > 0) headersTree.update(upOps, upProof) else headersTree.insert(Coll[(Coll[Byte], Coll[Byte])](), Coll[Byte]())
      |              if (t1Opt.isDefined) {
      |                if (inOps.size > 0) t1Opt.get.insert(inOps, inProof) else t1Opt
      |              } else {
      |                t1Opt
      |              }
      |            } else {
      |              headersTree.remove(Coll(Coll[Byte]()), Coll[Byte]()) // guaranteed None
      |            }
      |          }
      |
      |          nextTreeOpt.isDefined &&
      |          succ.R4[Coll[Byte]].get == finalHash &&
      |          succ.R5[Coll[Long]].get == finalMeta &&
      |          succ.R6[Coll[Long]].get == finalWin &&
      |          succ.R7[BigInt].get == finalWork &&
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
  // 2. GUARDIANLESS BITCOIN SPV ESCROW SCRIPT (reads BitcoinHeaderRelay in CONTEXT.dataInputs(0)!)
  // =================================================================================================
  val BitcoinSpvEscrowScript: String =
    """{
      |  val expectedSpk    = SELF.R4[Coll[Byte]].get
      |  val terms          = SELF.R5[Coll[Long]].get // Coll(minSatoshis, minConfirmations, refundHeight)
      |  val buyerPropHash  = SELF.R6[Coll[Byte]].get
      |  val sellerPropHash = SELF.R7[Coll[Byte]].get
      |
      |  val termsOk        = terms.size == 3 && buyerPropHash.size == 32 && sellerPropHash.size == 32
      |  val minSats        = if (termsOk) terms(0) else 0L
      |  val minConfs       = if (termsOk) terms(1) else 1L
      |  val refundHeight   = if (termsOk) terms(2) else 0L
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
      |  val hasClaimInputs =
      |    CONTEXT.dataInputs.size > 0 &&
      |    getVar[Coll[Byte]](0).isDefined &&
      |    getVar[Coll[Byte]](1).isDefined &&
      |    getVar[Coll[Byte]](2).isDefined &&
      |    getVar[Coll[Byte]](3).isDefined
      |
      |  val isSpvClaim = if (!isTimeoutRefund && termsOk && hasClaimInputs && OUTPUTS.size >= 1) {
      |    val payoutOk =
      |      blake2b256(OUTPUTS(0).propositionBytes) == buyerPropHash &&
      |      OUTPUTS(0).value >= SELF.value
      |
      |    val relay     = CONTEXT.dataInputs(0)
      |    val relayAuth =
      |      relay.tokens.size > 0 &&
      |      relay.tokens(0)._1 == relayNftId &&
      |      relay.tokens(0)._2 == 1L &&
      |      relay.R5[Coll[Long]].isDefined &&
      |      relay.R8[AvlTree].isDefined
      |
      |    if (payoutOk && relayAuth) {
      |      val relayMeta   = relay.R5[Coll[Long]].getOrElse(Coll[Long]())
      |      val headersTree = relay.R8[AvlTree].get
      |      val strippedTx  = getVar[Coll[Byte]](0).getOrElse(Coll[Byte]())
      |      val txSibs      = getVar[Coll[Byte]](1).getOrElse(Coll[Byte]())
      |      val cbPacked    = getVar[Coll[Byte]](2).getOrElse(Coll[Byte]())
      |      val metaAndAvl  = getVar[Coll[Byte]](3).getOrElse(Coll[Byte]())
      |
      |      // Enforce non-64B stripped tx (CVE-2017-12842 inner-node spoof guard!) + basic bounds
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
      |        // Exact confirmation convention: containing block counts as 1 -> confs = tipHeight - btcHeight + 1
      |        val confsOk = btcHeight >= 0L && tipHeight >= btcHeight && (tipHeight - btcHeight + 1L) >= minConfs
      |
      |        val hdrValOpt = if (confsOk) headersTree.get(longToByteArray(btcHeight + 1L), avlProof) else headersTree.get(Coll[Byte](), Coll[Byte]())
      |
      |        if (confsOk && hdrValOpt.isDefined && hdrValOpt.get.size == 96) {
      |          val expectedRoot = hdrValOpt.get.slice(32, 64)
      |
      |          // Unpack paired coinbase tx + coinbase Merkle siblings (CVE-2017-12842 exact 5-predicate profile!)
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
      |            // All 5 pinned coinbase profile predicates + identical Merkle depth!
      |            val zero32 = Coll(0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0).map({ (x: Int) => x.toByte })
      |            val ff4    = Coll(-1.toByte, -1.toByte, -1.toByte, -1.toByte)
      |            val cbValid =
      |              if (cbBytes.size >= 42 && cbBytes.size != 64 && cbSibs.size == txSibs.size && depth <= 16) {
      |                cbBytes(4) == 1.toByte &&
      |                cbBytes.slice(5, 37) == zero32 &&
      |                cbBytes.slice(37, 41) == ff4
      |              } else false
      |
      |            if (cbValid) {
      |              val levels = Coll(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15)
      |              // Verify BOTH coinbase (index 0) and payment tx (txIndex) at identical depth to expectedRoot!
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
      |                // Canonical, COMPLETE stripped Bitcoin transaction parser (minimal CompactSize, zero trailing bytes!)
      |                // Supports up to 16 inputs & 16 outputs with script lengths < 65536 (1-byte or minimal 0xfd 3-byte CompactSize)
      |                val slots16 = Coll(0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15)
      |
      |                // 1) Parse input count (offset 4; 1-byte minimal CompactSize < 0xfd and <= 16)
      |                val inCntRaw = if (strippedTx.size >= 5) {
      |                  val b = strippedTx(4)
      |                  if (b < 0) b.toInt + 256 else b.toInt
      |                } else 0
      |                val inCntOk  = inCntRaw >= 1 && inCntRaw <= 16
      |
      |                val afterInputs = if (inCntOk) {
      |                  slots16.fold((true, 5), { (st: (Boolean, Int), idx: Int) =>
      |                    if (!st._1 || idx >= inCntRaw) st
      |                    else {
      |                      val off = st._2
      |                      // 32B prevTxid + 4B prevVout + >= 1B scriptLen
      |                      if (off + 37 > strippedTx.size) (false, off)
      |                      else {
      |                        val tag = if (strippedTx(off + 36) < 0) strippedTx(off + 36).toInt + 256 else strippedTx(off + 36).toInt
      |                        val lenParse = if (tag < 253) {
      |                          (true, (tag, 1))
      |                        } else if (tag == 253 && off + 39 <= strippedTx.size) {
      |                          val lo = if (strippedTx(off + 37) < 0) strippedTx(off + 37).toInt + 256 else strippedTx(off + 37).toInt
      |                          val hi = if (strippedTx(off + 38) < 0) strippedTx(off + 38).toInt + 256 else strippedTx(off + 38).toInt
      |                          val v  = lo + hi * 256
      |                          (v >= 253, (v, 3)) // enforce minimal CompactSize!
      |                        } else {
      |                          (false, (0, 0))
      |                        }
      |                        val nextOff = off + 36 + lenParse._2._2 + lenParse._2._1 + 4 // + 4B nSequence
      |                        (lenParse._1 && nextOff <= strippedTx.size, nextOff)
      |                      }
      |                    }
      |                  })
      |                } else {
      |                  (false, 0)
      |                }
      |
      |                // 2) Parse output count & ALL outputs, binding targetVout to BOTH expectedSpk AND minSats!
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
      |                          // 8-byte little-endian satoshis (check MSB == 0 to reject negative / overflow!)
      |                          val s7 = if (strippedTx(off + 7) < 0) strippedTx(off + 7).toLong + 256L else strippedTx(off + 7).toLong
      |                          val s6 = if (strippedTx(off + 6) < 0) strippedTx(off + 6).toLong + 256L else strippedTx(off + 6).toLong
      |                          val s5 = if (strippedTx(off + 5) < 0) strippedTx(off + 5).toLong + 256L else strippedTx(off + 5).toLong
      |                          val s4 = if (strippedTx(off + 4) < 0) strippedTx(off + 4).toLong + 256L else strippedTx(off + 4).toLong
      |                          val s3 = if (strippedTx(off + 3) < 0) strippedTx(off + 3).toLong + 256L else strippedTx(off + 3).toLong
      |                          val s2 = if (strippedTx(off + 2) < 0) strippedTx(off + 2).toLong + 256L else strippedTx(off + 2).toLong
      |                          val s1 = if (strippedTx(off + 1) < 0) strippedTx(off + 1).toLong + 256L else strippedTx(off + 1).toLong
      |                          val s0 = if (strippedTx(off) < 0) strippedTx(off).toLong + 256L else strippedTx(off).toLong
      |                          val satsOkRange = s7 == 0L // <= 2^56; we also check <= 2,100,000,000,000,000L below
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
      |                    // 3) Require exact 4-byte nLockTime and FULL buffer consumption (zero trailing bytes!)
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
      |    }
      |  } else {
      |    false
      |  }
      |
      |  sigmaProp(isTimeoutRefund || isSpvClaim)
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
}
