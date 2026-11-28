package ergo.spv

import org.ergoplatform.ErgoBox.{R4, R5, R6, R7, R8, R9, TokenId}
import org.ergoplatform._
import org.ergoplatform.validation.ValidationRules
import org.scalatest.funsuite.AnyFunSuite
import scorex.crypto.hash.Blake2b256
import scorex.util.{ModifierId, bytesToId}
import scorex.util.encode.Base16
import sigma.Extensions.ArrayOps
import sigma.ast._
import sigma.crypto.CryptoConstants
import sigma.data.{AvlTreeData, CBigInt, CGroupElement, Digest32Coll}
import sigma.interpreter.{ContextExtension, ProverResult}
import sigma.serialization.ErgoTreeSerializer
import sigma.{Colls, Header, VersionContext}
import sigmastate.crypto.DLogProtocol.DLogProverInput
import sigmastate.eval.CPreHeader

/**
  * Comprehensive Security, Consensus & Box-Size Verification Suite for:
  *   - Hardened `BitcoinHeaderRelayScript` (real Mainnet 2016-block retarget #32,255 -> #32,256,
  *     forged retarget rejection, shorter higher-work reorg orphan AVL removal + subsequent append)
  *   - Hardened `BitcoinSpvEscrowScript` (global INPUTS(0).id == SELF.id double-satisfaction defense,
  *     txIndex >= 1L coinbase payment spoof rejection)
  *   - `CashToBtcOnrampOfferScript` & `CashToBtcOnrampLockScript` (Standalone Cash-to-BTC Secured Onramp
  *     with rsBTC / USE native token conservation, zero oracle, zero-ERG buyer self-funded fallback,
  *     disjoint deadlines, anti-replay minBtcHeight, CSE-safe 1-output claims, and all 14+ negative attacks!)
  */
class CashToBtcOnrampSpec extends AnyFunSuite {

  private val CostLimit: Long       = 1_000_000L
  private val OneErg: Long          = 1_000_000_000L
  private val DummyTxId: ModifierId = bytesToId(BitcoinWire.sha256("CASH_TO_BTC_ONRAMP_SPEC_V1".getBytes("UTF-8")))
  private val MinerFeeTree: ErgoTree =
    ErgoTreeSerializer.DefaultSerializer.deserializeErgoTree(BitcoinSpvContracts.CanonicalMinerFeePropBytes)

  private def preHeader(h: Int): CPreHeader =
    CPreHeader(
      version = 3.toByte,
      parentId = BitcoinWire.sha256(BitcoinWire.be64(h.toLong)).toColl,
      timestamp = 1764600000000L + h.toLong * 120_000L,
      nBits = 19857408L,
      height = h,
      minerPk = CGroupElement(CryptoConstants.dlogGroup.generator),
      votes = Array[Byte](0, 0, 0).toColl
    )

  private def p2pkTree(sec: DLogProverInput): ErgoTree =
    ErgoTree.fromProposition(ErgoTree.defaultHeaderWithVersion(VersionContext.V6SoftForkVersion), sec.publicImage)

  private def verifyTx(
      inputs: IndexedSeq[ErgoBox],
      selfIdx: Int,
      outputs: IndexedSeq[ErgoBoxCandidate],
      height: Int,
      ext: ContextExtension = ContextExtension.empty,
      dataInputs: IndexedSeq[ErgoBox] = IndexedSeq.empty,
      secrets: Seq[DLogProverInput] = Seq.empty
  ): (Boolean, Long, Int) =
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      val uInputs = inputs.zipWithIndex.map { case (b, idx) =>
        new UnsignedInput(b.id, if (idx == selfIdx) ext else ContextExtension.empty)
      }
      val utx = new UnsignedErgoLikeTransaction(uInputs, dataInputs.map(b => DataInput(b.id)), outputs)
      def ctxFor(tx: ErgoLikeTransactionTemplate[_ <: UnsignedInput]) =
        new ErgoLikeContext(
          AvlTreeData.dummy,
          Colls.emptyColl[Header],
          preHeader(height),
          dataInputs,
          inputs,
          tx,
          selfIdx.toShort,
          ext,
          ValidationRules.currentSettings,
          CostLimit,
          0L,
          VersionContext.V6SoftForkVersion
        )
      val prover   = new SigmaPropProver(secrets)
      val verifier = new SigmaPropVerifier() { override type CTX = ErgoLikeContext }
      prover.prove(inputs(selfIdx).ergoTree, ctxFor(utx), utx.messageToSign) match {
        case scala.util.Failure(_) => (false, 0L, 0)
        case scala.util.Success(pres) =>
          val pr = ProverResult(pres.proof, ext)
          val stx = utx.toSigned(inputs.indices.map(i => if (i == selfIdx) pr else ProverResult.empty))
          verifier.verify(inputs(selfIdx).ergoTree, ctxFor(stx), pr, stx.messageToSign) match {
            case scala.util.Failure(_)            => (false, 0L, pres.proof.length)
            case scala.util.Success((ok, cost))   => (ok, cost, pres.proof.length)
          }
      }
    }

  private def packCoinbase(cbBytes: Array[Byte], cbSibs: Array[Byte]): Array[Byte] =
    Array(((cbBytes.length >> 8) & 0xff).toByte, (cbBytes.length & 0xff).toByte) ++ cbBytes ++ cbSibs

  private def packMetaAndAvl(btcHeight: Long, txIndex: Long, targetVout: Long, avlLookupProof: Array[Byte]): Array[Byte] =
    BitcoinWire.be64(btcHeight) ++ BitcoinWire.be64(txIndex) ++ BitcoinWire.be64(targetVout) ++ avlLookupProof

  // ===============================================================================================
  // 1. WHOLE-BOX CONSENSUS SIZE CHECK (Ergo MaxBoxSize = 4,096 B across ALL 4 contracts!)
  // ===============================================================================================
  test("1. All 4 compiled contracts and worst-case serialized ErgoBoxes (67 B spk + 2 tokens) fit strictly within 4,096 B MaxBoxSize") {
    val relayNft = BitcoinWire.sha256("BOX_SIZE_AUDIT_RELAY_NFT".getBytes("UTF-8"))
    val tok1: (TokenId, Long) = (Digest32Coll @@ BitcoinWire.sha256("RSBTC_TOK".getBytes("UTF-8")).toColl, 100_000_000L)
    val tok2: (TokenId, Long) = (Digest32Coll @@ BitcoinWire.sha256("USE_TOK".getBytes("UTF-8")).toColl, 1_000_000L)

    val (relayTree, relayBytes)   = BitcoinSpvContracts.compileV6(BitcoinSpvContracts.BitcoinHeaderRelayScript, BitcoinSpvContracts.relayEnv(relayNft))
    val (escrowTree, escrowBytes) = BitcoinSpvContracts.compileV6(BitcoinSpvContracts.BitcoinSpvEscrowScript, BitcoinSpvContracts.escrowEnv(relayNft))
    val (lockTree, lockBytes)     = BitcoinSpvContracts.compileV6(BitcoinSpvContracts.CashToBtcOnrampLockScript, BitcoinSpvContracts.onrampLockEnv(relayNft))
    val lockHash                  = Blake2b256.hash(lockBytes)
    val (offerTree, offerBytes)   = BitcoinSpvContracts.compileV6(BitcoinSpvContracts.CashToBtcOnrampOfferScript, BitcoinSpvContracts.onrampOfferEnv(relayNft, lockHash))

    val sellerSec = DLogProverInput.random()
    val buyerSec  = DLogProverInput.random()
    val maxSpk67  = Array.fill[Byte](67)(0x41.toByte)
    val h32       = Array.fill[Byte](32)(0x55.toByte)

    val worstRelayBox = new ErgoBox(
      OneErg, relayTree, Colls.fromItems((Digest32Coll @@ relayNft.toColl) -> 1L),
      Map(
        R4 -> ByteArrayConstant(h32),
        R5 -> LongArrayConstant(Array(999999L, 0x17034219L, 1764000000L)),
        R6 -> LongArrayConstant((1L to 11L).map(i => 1764000000L + i * 600L).toArray),
        R7 -> BigIntConstant(CBigInt((BigInt(1) << 250).bigInteger)),
        R8 -> AvlTreeConstant(new BitcoinWire.BitcoinHeaderAvlProver().currentTreeData)
      ), DummyTxId, 0.toShort, 1_900_000
    )
    val worstEscrowBox = new ErgoBox(
      OneErg, escrowTree, Colls.fromItems(tok1, tok2),
      Map(R4 -> ByteArrayConstant(maxSpk67), R5 -> LongArrayConstant(Array(100_000_000L, 6L, 2_000_000L)), R6 -> ByteArrayConstant(h32), R7 -> ByteArrayConstant(h32)),
      DummyTxId, 0.toShort, 1_900_000
    )
    val worstLockBox = new ErgoBox(
      OneErg, lockTree, Colls.fromItems(tok1, tok2),
      Map(
        R4 -> ByteArrayConstant(maxSpk67),
        R5 -> LongArrayConstant(Array(100_000_000L, 6L, 999999L, 2_000_000L)),
        R6 -> GroupElementConstant(CGroupElement(sellerSec.publicImage.value)),
        R7 -> GroupElementConstant(CGroupElement(buyerSec.publicImage.value)),
        R8 -> ByteArrayConstant(h32),
        R9 -> ByteArrayConstant(h32)
      ), DummyTxId, 0.toShort, 1_900_000
    )
    val worstOfferBox = new ErgoBox(
      OneErg, offerTree, Colls.fromItems(tok1, tok2),
      Map(
        R4 -> ByteArrayConstant(maxSpk67),
        R5 -> LongArrayConstant(Array(1L, 100_000_000L, 6L, 999999L, 50_000_000L, 2_000_000L, 144L)),
        R6 -> GroupElementConstant(CGroupElement(sellerSec.publicImage.value)),
        R7 -> GroupElementConstant(CGroupElement(buyerSec.publicImage.value)),
        R8 -> ByteArrayConstant(h32),
        R9 -> ByteArrayConstant(h32)
      ), DummyTxId, 0.toShort, 1_900_000
    )

    info(f"[SIZE AUDIT] BitcoinHeaderRelay   : tree=${relayBytes.length}%4d B | worstBox=${worstRelayBox.bytes.length}%4d B / 4096 B")
    info(f"[SIZE AUDIT] BitcoinSpvEscrow     : tree=${escrowBytes.length}%4d B | worstBox=${worstEscrowBox.bytes.length}%4d B / 4096 B")
    info(f"[SIZE AUDIT] CashToBtcOnrampLock  : tree=${lockBytes.length}%4d B | worstBox=${worstLockBox.bytes.length}%4d B / 4096 B")
    info(f"[SIZE AUDIT] CashToBtcOnrampOffer : tree=${offerBytes.length}%4d B | worstBox=${worstOfferBox.bytes.length}%4d B / 4096 B")

    assert(worstRelayBox.bytes.length <= 4096, s"Relay box exceeded 4096 B: ${worstRelayBox.bytes.length}")
    assert(worstEscrowBox.bytes.length <= 4096, s"Escrow box exceeded 4096 B: ${worstEscrowBox.bytes.length}")
    assert(worstLockBox.bytes.length <= 4096, s"OnrampLock box exceeded 4096 B: ${worstLockBox.bytes.length}")
    assert(worstOfferBox.bytes.length <= 4096, s"OnrampOffer box exceeded 4096 B: ${worstOfferBox.bytes.length}")
  }

  // ===============================================================================================
  // 2. REAL BITCOIN MAINNET 2016-BLOCK RETARGET (#30,240 -> #32,255 -> #32,256) + FORGED RETARGET ATTACK
  // ===============================================================================================
  test("2. BitcoinHeaderRelay enforces exact Bitcoin Core 2016-block retarget on real Mainnet #32,256 & rejects forged powLimit nBits") {
    val h30240 = BitcoinWire.parseHeader(BitcoinWire.MainnetBlock30240Raw80)
    val seqHdr = BitcoinWire.MainnetRetarget32245To32256.map { case (h, raw) => h -> BitcoinWire.parseHeader(raw) }.toMap
    val h32255 = seqHdr(32255)
    val h32256 = seqHdr(32256)

    // Verify off-chain formula matches real Bitcoin Mainnet block #32,256 exact nBits (0x1d00d86a)!
    val computedBits = BitcoinWire.computeNextRetargetNBits(h32255.nBits, h30240.nTime, h32255.nTime)
    assert(computedBits == h32256.nBits, f"Retarget nBits mismatch: 0x$computedBits%08x != 0x${h32256.nBits}%08x")

    val relayNft = BitcoinWire.sha256("RETARGET_TEST_NFT".getBytes("UTF-8"))
    val (relayTree, _) = BitcoinSpvContracts.compileV6(BitcoinSpvContracts.BitcoinHeaderRelayScript, BitcoinSpvContracts.relayEnv(relayNft))
    val tok: (TokenId, Long) = (Digest32Coll @@ relayNft.toColl, 1L)

    val mtpWin = (32245 to 32255).map(h => seqHdr(h).nTime).toArray
    val w32255 = BitcoinWire.headerWork(BitcoinWire.decodeCompactTarget(h32255.nBits).get) * BigInt(32256)
    val w32256 = w32255 + BitcoinWire.headerWork(BitcoinWire.decodeCompactTarget(h32256.nBits).get)

    val avl     = new BitcoinWire.BitcoinHeaderAvlProver()
    val initAvl = avl.bootstrapAnchor(32255, h32255, w32255)
    val (postAvl, insProof) = avl.insertBatch(32256, Seq(h32256 -> w32256)).get

    val relayBox = new ErgoBox(
      OneErg, relayTree, Colls.fromItems(tok),
      Map(
        R4 -> ByteArrayConstant(h32255.hashInternal),
        R5 -> LongArrayConstant(Array(32255L, h32255.nBits, h30240.nTime)),
        R6 -> LongArrayConstant(mtpWin),
        R7 -> BigIntConstant(CBigInt(w32255.bigInteger)),
        R8 -> AvlTreeConstant(initAvl)
      ), DummyTxId, 0.toShort, 1_900_000
    )
    val postWin = (mtpWin.toSeq :+ h32256.nTime).takeRight(11).toArray
    val relaySucc = new ErgoBoxCandidate(
      OneErg, relayTree, 1_900_001, Colls.fromItems(tok),
      Map(
        R4 -> ByteArrayConstant(h32256.hashInternal),
        R5 -> LongArrayConstant(Array(32256L, h32256.nBits, h32256.nTime)),
        R6 -> LongArrayConstant(postWin),
        R7 -> BigIntConstant(CBigInt(w32256.bigInteger)),
        R8 -> AvlTreeConstant(postAvl)
      )
    )
    val ext = ContextExtension(Map(
      0.toByte -> ByteArrayConstant(h32256.raw80),
      1.toByte -> ByteArrayConstant(insProof),
      2.toByte -> LongArrayConstant(Array(0L))
    ))
    val (ok, cost, pLen) = verifyTx(IndexedSeq(relayBox), 0, IndexedSeq(relaySucc), 1_900_001, ext)
    assert(ok && pLen == 0, s"Real Mainnet retarget #32,256 failed: ok=$ok pLen=$pLen")
    info(f"[REAL BITCOIN MAINNET RETARGET #32,255 -> #32,256 (0x1d00ffff -> 0x1d00d86a)] ok=true | cost=$cost | proof=0B")

    // NEGATIVE ATTACK: Attacker tries forging an EASY powLimit header (0x1f7fffff) at retarget height 32,256!
    val easyLimit = BigInt("007fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", 16)
    val (easyTree, _) = BitcoinSpvContracts.compileV6(BitcoinSpvContracts.BitcoinHeaderRelayScript, BitcoinSpvContracts.relayEnv(relayNft, powLimit = easyLimit))
    val easyRelayBox = new ErgoBox(
      OneErg, easyTree, Colls.fromItems(tok),
      Map(
        R4 -> ByteArrayConstant(h32255.hashInternal),
        R5 -> LongArrayConstant(Array(32255L, h32255.nBits, h30240.nTime)),
        R6 -> LongArrayConstant(mtpWin),
        R7 -> BigIntConstant(CBigInt(w32255.bigInteger)),
        R8 -> AvlTreeConstant(initAvl)
      ), DummyTxId, 0.toShort, 1_900_000
    )
    val forgedEasy = BitcoinWire.mineSyntheticHeader(h32255.hashInternal, h32256.merkleRootInternal, h32255.nTime + 600L, 0x1f7fffffL, powLimit = easyLimit)
    val wForged    = w32255 + BitcoinWire.headerWork(BitcoinWire.decodeCompactTarget(forgedEasy.nBits, easyLimit).get)
    val avlBad     = new BitcoinWire.BitcoinHeaderAvlProver()
    avlBad.bootstrapAnchor(32255, h32255, w32255)
    val (badPostAvl, badProof) = avlBad.insertBatch(32256, Seq(forgedEasy -> wForged)).get
    val badSucc = new ErgoBoxCandidate(
      OneErg, easyTree, 1_900_001, Colls.fromItems(tok),
      Map(
        R4 -> ByteArrayConstant(forgedEasy.hashInternal),
        R5 -> LongArrayConstant(Array(32256L, forgedEasy.nBits, forgedEasy.nTime)),
        R6 -> LongArrayConstant((mtpWin.toSeq :+ forgedEasy.nTime).takeRight(11).toArray),
        R7 -> BigIntConstant(CBigInt(wForged.bigInteger)),
        R8 -> AvlTreeConstant(badPostAvl)
      )
    )
    val badExt = ContextExtension(Map(
      0.toByte -> ByteArrayConstant(forgedEasy.raw80),
      1.toByte -> ByteArrayConstant(badProof),
      2.toByte -> LongArrayConstant(Array(0L))
    ))
    val (badOk, _, _) = verifyTx(IndexedSeq(easyRelayBox), 0, IndexedSeq(badSucc), 1_900_001, badExt)
    assert(!badOk, "Forged easy nBits at 2016-block retarget MUST be rejected by consensus!")
  }

  // ===============================================================================================
  // 2B. BITCOIN MAX_FUTURE_BLOCK_TIME UPPER BOUND (nTime <= preHeader.timestamp / 1000L + 10800L)
  // ===============================================================================================
  test("2b. BitcoinHeaderRelay rejects far-future nTime (4,000,000,000 & +10801s) and accepts exact +10800s boundary") {
    val synLimit = BigInt("00ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", 16)
    val easyBits = 0x2000ffffL
    val relayNft = BitcoinWire.sha256("FUTURE_TIME_BOUND_NFT".getBytes("UTF-8"))
    val (relayTree, _) = BitcoinSpvContracts.compileV6(BitcoinSpvContracts.BitcoinHeaderRelayScript, BitcoinSpvContracts.relayEnv(relayNft, powLimit = synLimit))
    val tok: (TokenId, Long) = (Digest32Coll @@ relayNft.toColl, 1L)

    val testErgoH = 1_900_001
    val preSec    = preHeader(testErgoH).timestamp / 1000L
    val maxTime   = preSec + 10800L

    val g0 = BitcoinWire.mineSyntheticHeader(new Array[Byte](32), BitcoinWire.sha256("FT_G0".getBytes), preSec - 600L, easyBits, synLimit)
    val wG = BitcoinWire.headerWork(BitcoinWire.decodeCompactTarget(easyBits, synLimit).get)

    def tryAppendWithTime(nTime: Long): Boolean = {
      val avl     = new BitcoinWire.BitcoinHeaderAvlProver()
      val initAvl = avl.bootstrapAnchor(100, g0, wG)
      val hdr     = BitcoinWire.mineSyntheticHeader(g0.hashInternal, BitcoinWire.sha256(s"FT_$nTime".getBytes), nTime, easyBits, synLimit)
      val (postAvl, insProof) = avl.insertBatch(101, Seq(hdr -> (wG * 2))).get
      val box = new ErgoBox(
        OneErg, relayTree, Colls.fromItems(tok),
        Map(
          R4 -> ByteArrayConstant(g0.hashInternal),
          R5 -> LongArrayConstant(Array(100L, easyBits, g0.nTime)),
          R6 -> LongArrayConstant(Array(g0.nTime)),
          R7 -> BigIntConstant(CBigInt(wG.bigInteger)),
          R8 -> AvlTreeConstant(initAvl)
        ), DummyTxId, 0.toShort, 1_900_000
      )
      val succ = new ErgoBoxCandidate(
        OneErg, relayTree, testErgoH, Colls.fromItems(tok),
        Map(
          R4 -> ByteArrayConstant(hdr.hashInternal),
          R5 -> LongArrayConstant(Array(101L, easyBits, g0.nTime)),
          R6 -> LongArrayConstant(Array(g0.nTime, hdr.nTime)),
          R7 -> BigIntConstant(CBigInt((wG * 2).bigInteger)),
          R8 -> AvlTreeConstant(postAvl)
        )
      )
      val ext = ContextExtension(Map(
        0.toByte -> ByteArrayConstant(hdr.raw80),
        1.toByte -> ByteArrayConstant(insProof),
        2.toByte -> LongArrayConstant(Array(0L))
      ))
      verifyTx(IndexedSeq(box), 0, IndexedSeq(succ), testErgoH, ext)._1
    }

    assert(!tryAppendWithTime(4_000_000_000L), "Far-future nTime = 4,000,000,000 (year 2096) MUST be rejected!")
    assert(!tryAppendWithTime(maxTime + 1L),   "nTime = preHeader.timestamp/1000 + 10801s MUST be rejected!")
    assert(tryAppendWithTime(maxTime),         "Exact boundary nTime = preHeader.timestamp/1000 + 10800s MUST pass!")
  }

  // ===============================================================================================
  // 3. REORG MTP OVERLAP AUTHENTICATION + OFF-CHAIN AVL PROVER ORPHAN CLEANUP
  // ===============================================================================================
  test("3. Reorg rejects forged forkWin MTP timestamps against SELF.R6 & AVL prover cleans orphaned heights") {
    val synLimit = BigInt("00ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", 16)
    val easyBits = 0x2000ffffL // target = 0x00ffff << 232 (valid under synLimit)
    val relayNft = BitcoinWire.sha256("SHORT_REORG_NFT".getBytes("UTF-8"))
    val (relayTree, _) = BitcoinSpvContracts.compileV6(BitcoinSpvContracts.BitcoinHeaderRelayScript, BitcoinSpvContracts.relayEnv(relayNft, powLimit = synLimit))
    val tok: (TokenId, Long) = (Digest32Coll @@ relayNft.toColl, 1L)

    val g0 = BitcoinWire.mineSyntheticHeader(new Array[Byte](32), BitcoinWire.sha256("G0".getBytes), 1700000000L, easyBits, synLimit)
    val a1 = BitcoinWire.mineSyntheticHeader(g0.hashInternal, BitcoinWire.sha256("A1".getBytes), 1700000600L, easyBits, synLimit)
    val wG = BitcoinWire.headerWork(BitcoinWire.decodeCompactTarget(easyBits, synLimit).get)
    val avl = new BitcoinWire.BitcoinHeaderAvlProver()
    avl.bootstrapAnchor(10, g0, wG)
    val (avlAt11, _) = avl.insertBatch(11, Seq(a1 -> (wG * 2))).get

    val relayAt11 = new ErgoBox(
      OneErg, relayTree, Colls.fromItems(tok),
      Map(
        R4 -> ByteArrayConstant(a1.hashInternal),
        R5 -> LongArrayConstant(Array(11L, easyBits, 1700000000L)),
        R6 -> LongArrayConstant(Array(g0.nTime, a1.nTime)),
        R7 -> BigIntConstant(CBigInt((wG * 2).bigInteger)),
        R8 -> AvlTreeConstant(avlAt11)
      ), DummyTxId, 0.toShort, 1_900_000
    )

    // Competing 2-block branch from forkH=10 (b1 has nTime BEFORE g0.nTime -> would fail real MTP, so attacker tries forging forkWin = Coll(1600000000L)!)
    val b1BadTime = BitcoinWire.mineSyntheticHeader(g0.hashInternal, BitcoinWire.sha256("B1_BADT".getBytes), 1699999000L, easyBits, synLimit)
    val b2BadTime = BitcoinWire.mineSyntheticHeader(b1BadTime.hashInternal, BitcoinWire.sha256("B2_BADT".getBytes), 1699999500L, easyBits, synLimit)
    val avlReorgBad = new BitcoinWire.BitcoinHeaderAvlProver()
    avlReorgBad.bootstrapAnchor(10, g0, wG)
    avlReorgBad.insertBatch(11, Seq(a1 -> (wG * 2))).get
    val (postBadTree, lookupBad, updBad, insBad) = avlReorgBad.proveReorg(10, 11, Seq(b1BadTime -> (wG * 2), b2BadTime -> (wG * 3))).get
    val avlPackedBad = avlReorgBad.u16Be(lookupBad.length) ++ lookupBad ++ avlReorgBad.u16Be(updBad.length) ++ updBad ++ insBad
    val badReorgSucc = new ErgoBoxCandidate(
      OneErg, relayTree, 1_900_001, Colls.fromItems(tok),
      Map(
        R4 -> ByteArrayConstant(b2BadTime.hashInternal),
        R5 -> LongArrayConstant(Array(12L, easyBits, 1700000000L)),
        R6 -> LongArrayConstant(Array(1600000000L, b1BadTime.nTime, b2BadTime.nTime)),
        R7 -> BigIntConstant(CBigInt((wG * 3).bigInteger)),
        R8 -> AvlTreeConstant(postBadTree)
      )
    )
    val forgedWinExt = ContextExtension(Map(
      0.toByte -> ByteArrayConstant(b1BadTime.raw80 ++ b2BadTime.raw80),
      1.toByte -> ByteArrayConstant(avlPackedBad),
      2.toByte -> LongArrayConstant(Array(1L, 10L, easyBits, 1700000000L)),
      3.toByte -> LongArrayConstant(Array(1600000000L)) // FORGED forkWin! SELF.R6(0) was 1700000000L!
    ))
    val (badMtpOk, _, _) = verifyTx(IndexedSeq(relayAt11), 0, IndexedSeq(badReorgSucc), 1_900_001, forgedWinExt)
    assert(!badMtpOk, "Reorg with forged forkWin contradicting SELF.R6 MUST be rejected by consensus!")

    // Off-chain AVL prover test: shorter reorg removes orphaned height 12 atomically so subsequent append succeeds
    val a2 = BitcoinWire.mineSyntheticHeader(a1.hashInternal, BitcoinWire.sha256("A2".getBytes), 1700001200L, easyBits, synLimit)
    avl.insertBatch(12, Seq(a2 -> (wG * 3))).get
    val b1 = BitcoinWire.mineSyntheticHeader(g0.hashInternal, BitcoinWire.sha256("B1".getBytes), 1700000700L, easyBits, synLimit)
    val (_, _, _, rmProof) = avl.proveReorg(10, 12, Seq(b1 -> (wG * 4))).get
    assert(rmProof.nonEmpty, "Shorter reorg must produce non-empty AVL remove proof for orphaned height 12")
    val b2 = BitcoinWire.mineSyntheticHeader(b1.hashInternal, BitcoinWire.sha256("B2".getBytes), 1700001300L, easyBits, synLimit)
    val (_, appProof) = avl.insertBatch(12, Seq(b2 -> (wG * 5))).get
    assert(appProof.nonEmpty, "Append at height 12 after shorter reorg orphan cleanup succeeded cleanly!")
  }

  // ===============================================================================================
  // 4. FULL CASH-TO-BTC SECURED ONRAMP LIFECYCLE (MODE 2 P2P + MODE 1 DIRECT + ZERO-ERG BUYER + 14 ATTACKS!)
  // ===============================================================================================
  test("4. Full Cash-to-BTC Onramp (rsBTC/USE): 0a/0b/1a/1b/2a/2b/2c + 0-ERG self-funded buyer + all security attacks") {
    val relayNft = BitcoinWire.sha256("ONRAMP_RELAY_NFT_V1".getBytes("UTF-8"))
    val synLimit = BigInt("00ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", 16)
    val synBits  = 0x2000ffffL
    val (relayTree, _)      = BitcoinSpvContracts.compileV6(BitcoinSpvContracts.BitcoinHeaderRelayScript, BitcoinSpvContracts.relayEnv(relayNft, powLimit = synLimit))
    val (lockTree, lockB)   = BitcoinSpvContracts.compileV6(BitcoinSpvContracts.CashToBtcOnrampLockScript, BitcoinSpvContracts.onrampLockEnv(relayNft))
    val lockHash            = Blake2b256.hash(lockB)
    val (offerTree, offerB) = BitcoinSpvContracts.compileV6(BitcoinSpvContracts.CashToBtcOnrampOfferScript, BitcoinSpvContracts.onrampOfferEnv(relayNft, lockHash))
    val (escrowTree, _)     = BitcoinSpvContracts.compileV6(BitcoinSpvContracts.BitcoinSpvEscrowScript, BitcoinSpvContracts.escrowEnv(relayNft))

    val sellerSec   = DLogProverInput.random()
    val buyerSec    = DLogProverInput.random()
    val attackerSec = DLogProverInput.random()
    val sellerTree  = p2pkTree(sellerSec)
    val buyerTree   = p2pkTree(buyerSec)
    val atkTree     = p2pkTree(attackerSec)
    val sellerH     = Blake2b256.hash(sellerTree.bytes)
    val buyerH      = Blake2b256.hash(buyerTree.bytes)

    val useTokenId: TokenId   = Digest32Coll @@ BitcoinWire.sha256("MOCK_USE_TOKEN".getBytes("UTF-8")).toColl
    val rsBtcTokenId: TokenId = Digest32Coll @@ BitcoinWire.sha256("MOCK_RSBTC_TOKEN".getBytes("UTF-8")).toColl
    val useColl               = Colls.fromItems(useTokenId -> 1_000_000L) // 1,000.000 USE (dec=3)
    val rsBtcColl             = Colls.fromItems(rsBtcTokenId -> 10_000_000L) // 0.10000000 rsBTC (dec=8)
    val relayTok: (TokenId, Long) = (Digest32Coll @@ relayNft.toColl, 1L)

    // Build synthetic Bitcoin chain: anchor #100 -> payment block #101 (modern P2WPKH!) -> confs #102, #103
    val buyerSpk   = BitcoinWire.p2wpkhScript(BitcoinWire.sha256("BUYER_FRESH_BC1Q_ADDR".getBytes("UTF-8")).take(20))
    val changeSpk  = BitcoinWire.p2wpkhScript(BitcoinWire.sha256("SELLER_CHANGE_ADDR".getBytes("UTF-8")).take(20))
    val minSats    = 10_000_000L // 0.10 BTC
    val cbTx       = BitcoinWire.buildCanonicalCoinbaseTx(101, 312_500_000L, changeSpk)
    val payTx      = BitcoinWire.serializeStrippedTx(
      2L,
      Seq(BitcoinWire.TxIn(BitcoinWire.sha256("PREV_BTC_UTXO".getBytes("UTF-8")), 0L, Array.emptyByteArray)),
      Seq(BitcoinWire.TxOut(minSats, buyerSpk), BitcoinWire.TxOut(50_000_000L, changeSpk)),
      0L
    )
    val txids  = Seq(BitcoinWire.doubleSha256(cbTx), BitcoinWire.doubleSha256(payTx))
    val cbBr   = BitcoinWire.merkleProofForIndex(txids, 0)
    val payBr  = BitcoinWire.merkleProofForIndex(txids, 1)

    val w1 = BitcoinWire.headerWork(BitcoinWire.decodeCompactTarget(synBits, synLimit).get)
    val h100 = BitcoinWire.mineSyntheticHeader(new Array[Byte](32), BitcoinWire.sha256("M100".getBytes), 1764000000L, synBits, synLimit)
    val h101 = BitcoinWire.mineSyntheticHeader(h100.hashInternal, payBr.rootInternal, 1764000600L, synBits, synLimit)
    val h102 = BitcoinWire.mineSyntheticHeader(h101.hashInternal, BitcoinWire.sha256("M102".getBytes), 1764001200L, synBits, synLimit)
    val h103 = BitcoinWire.mineSyntheticHeader(h102.hashInternal, BitcoinWire.sha256("M103".getBytes), 1764001800L, synBits, synLimit)

    val avl0 = new BitcoinWire.BitcoinHeaderAvlProver()
    val treeAt100 = avl0.bootstrapAnchor(100, h100, w1)
    val relayAt100 = new ErgoBox(
      OneErg, relayTree, Colls.fromItems(relayTok),
      Map(
        R4 -> ByteArrayConstant(h100.hashInternal),
        R5 -> LongArrayConstant(Array(100L, synBits, 1764000000L)),
        R6 -> LongArrayConstant(Array(1764000000L)),
        R7 -> BigIntConstant(CBigInt(w1.bigInteger)),
        R8 -> AvlTreeConstant(treeAt100)
      ), DummyTxId, 0.toShort, 1_900_000
    )

    val (treeAt103, _) = avl0.insertBatch(101, Seq(h101 -> (w1 * 2), h102 -> (w1 * 3), h103 -> (w1 * 4))).get
    val lookup101      = avl0.proveLookup(101).get
    val relayAt103 = new ErgoBox(
      OneErg, relayTree, Colls.fromItems(relayTok),
      Map(
        R4 -> ByteArrayConstant(h103.hashInternal),
        R5 -> LongArrayConstant(Array(103L, synBits, 1764000000L)),
        R6 -> LongArrayConstant(Array(1764000000L, 1764000600L, 1764001200L, 1764001800L)),
        R7 -> BigIntConstant(CBigInt((w1 * 4).bigInteger)),
        R8 -> AvlTreeConstant(treeAt103)
      ), DummyTxId, 1.toShort, 1_900_010
    )

    // ---------------------------------------------------------------------------------------------
    // MODE 2 REMOTE P2P: State 0 (OPEN_OFFER) -> 0a Cancel & 0b BuyerTakeOffer
    // ---------------------------------------------------------------------------------------------
    val sellerBaseErg = 10_000_000L // 0.01 ERG (covers minBox + self-funded miner fee buffer!)
    val buyerBondNano = 50_000_000L // 0.05 ERG anti-grief bond
    val offerBox0 = new ErgoBox(
      sellerBaseErg, offerTree, useColl,
      Map(
        R4 -> ByteArrayConstant(Array.emptyByteArray),
        R5 -> LongArrayConstant(Array(0L, minSats, 3L, 0L, buyerBondNano, 36L, 72L)),
        R6 -> GroupElementConstant(CGroupElement(sellerSec.publicImage.value)),
        R7 -> GroupElementConstant(BitcoinSpvContracts.InfinityGroupElement),
        R8 -> ByteArrayConstant(sellerH),
        R9 -> ByteArrayConstant(Array.emptyByteArray)
      ), DummyTxId, 2.toShort, 1_900_000
    )

    // 0a. Seller cancels untaken offer
    val cancelOut = new ErgoBoxCandidate(sellerBaseErg, sellerTree, 1_900_001, useColl)
    val (ok0a, cost0a, _) = verifyTx(IndexedSeq(offerBox0), 0, IndexedSeq(cancelOut), 1_900_001, secrets = Seq(sellerSec))
    assert(ok0a, "0a SellerCancelOffer should succeed")
    // Attacker cannot cancel offer
    val (bad0a, _, _) = verifyTx(IndexedSeq(offerBox0), 0, IndexedSeq(cancelOut), 1_900_001, secrets = Seq(attackerSec))
    assert(!bad0a, "Attacker must NOT cancel Seller's OPEN_OFFER")

    // 0b. Buyer takes offer (state 0 -> 1, +buyerBondNano exact, minBtcHeight = 101 >= relayTip(100) + 1!)
    val pendingCand = new ErgoBoxCandidate(
      sellerBaseErg + buyerBondNano, offerTree, 1_900_005, useColl,
      Map(
        R4 -> ByteArrayConstant(buyerSpk),
        R5 -> LongArrayConstant(Array(1L, minSats, 3L, 101L, buyerBondNano, 1_900_005L + 36L, 72L)),
        R6 -> GroupElementConstant(CGroupElement(sellerSec.publicImage.value)),
        R7 -> GroupElementConstant(CGroupElement(buyerSec.publicImage.value)),
        R8 -> ByteArrayConstant(sellerH),
        R9 -> ByteArrayConstant(buyerH)
      )
    )
    val (ok0b, cost0b, _) = verifyTx(IndexedSeq(offerBox0), 0, IndexedSeq(pendingCand), 1_900_005, dataInputs = IndexedSeq(relayAt100), secrets = Seq(buyerSec))
    assert(ok0b, "0b BuyerTakeOffer should succeed")
    info(s"[ONRAMP 0b BuyerTakeOffer] ok=true | cost=$cost0b | minBtcHeight=101 pinned from relay@100")

    // NEGATIVE: 0b with minBtcHeight = 100 (<= relayTip 100) MUST FAIL!
    val badMinHCand = new ErgoBoxCandidate(
      sellerBaseErg + buyerBondNano, offerTree, 1_900_005, useColl,
      pendingCand.additionalRegisters.toMap.updated(R5, LongArrayConstant(Array(1L, minSats, 3L, 100L, buyerBondNano, 1_900_005L + 36L, 72L)))
    )
    assert(!verifyTx(IndexedSeq(offerBox0), 0, IndexedSeq(badMinHCand), 1_900_005, dataInputs = IndexedSeq(relayAt100), secrets = Seq(buyerSec))._1, "minBtcHeight <= relayTip must be rejected")

    // NEGATIVE: Double-satisfaction on two identical OPEN_OFFER boxes spent together!
    val offerBox0Clone = new ErgoBox(offerBox0.value, offerBox0.ergoTree, offerBox0.additionalTokens, offerBox0.additionalRegisters, DummyTxId, 99.toShort, 1_900_000)
    assert(!verifyTx(IndexedSeq(offerBox0, offerBox0Clone), 1, IndexedSeq(pendingCand), 1_900_005, dataInputs = IndexedSeq(relayAt100), secrets = Seq(buyerSec))._1, "Cross-input double-satisfaction on state 0 MUST be rejected by INPUTS(0).id == SELF.id!")

    // ---------------------------------------------------------------------------------------------
    // STATE 1 (PENDING_CASH): 1b NoCashTimeout & BuyerCancel + 1a SellerConfirmCash -> OnrampLock
    // ---------------------------------------------------------------------------------------------
    val pendingBox = pendingCand.toBox(DummyTxId, 3.toShort)

    // NEGATIVE: Seller cannot unilaterally cancel state 1 before cashDeadline!
    assert(!verifyTx(IndexedSeq(pendingBox), 0, IndexedSeq(new ErgoBoxCandidate(sellerBaseErg, sellerTree, 1_900_010, useColl), new ErgoBoxCandidate(buyerBondNano, buyerTree, 1_900_010)), 1_900_010, secrets = Seq(sellerSec))._1, "Seller must NOT unwind state 1 before cashDeadline")

    // 1b-early: Buyer voluntarily cancels state 1 -> full tokens to Seller, full buyerBondNano to Buyer!
    val unwindSellerOut = new ErgoBoxCandidate(sellerBaseErg - 1_100_000L, sellerTree, 1_900_010, useColl)
    val unwindBuyerOut  = new ErgoBoxCandidate(buyerBondNano, buyerTree, 1_900_010)
    val minerFeeOut     = new ErgoBoxCandidate(1_100_000L, MinerFeeTree, 1_900_010)
    val (ok1bBuyer, cost1bBuyer, _) = verifyTx(IndexedSeq(pendingBox), 0, IndexedSeq(unwindSellerOut, unwindBuyerOut, minerFeeOut), 1_900_010, secrets = Seq(buyerSec))
    assert(ok1bBuyer, "1b early BuyerCancel with canonical miner fee should succeed")

    // NEGATIVE: Diverting the 1.1M fee to attacker instead of canonical MinerFeeTree MUST FAIL!
    val divertedFeeOut = new ErgoBoxCandidate(1_100_000L, atkTree, 1_900_010)
    assert(!verifyTx(IndexedSeq(pendingBox), 0, IndexedSeq(unwindSellerOut, unwindBuyerOut, divertedFeeOut), 1_900_010, secrets = Seq(buyerSec))._1, "Diverted unwind fee to non-MinerFee output MUST be rejected!")

    // 1b-timeout: Permissionless NoCashTimeout at HEIGHT == cashDeadline (0 B proof!), full buyerBondNano returned to Buyer!
    val cashDeadlineH = 1_900_005 + 36
    val (ok1bTo, cost1bTo, pf1bTo) = verifyTx(IndexedSeq(pendingBox), 0, IndexedSeq(unwindSellerOut, unwindBuyerOut, minerFeeOut), cashDeadlineH)
    assert(ok1bTo && pf1bTo == 0, s"1b permissionless NoCashTimeout failed: ok=$ok1bTo pf=$pf1bTo")
    info(s"[ONRAMP 1b Permissionless NoCashTimeout] ok=true | cost=$cost1bTo | proof=0B | full buyerBondNano refunded!")

    // 1a. Seller confirms cash received -> transitions to CashToBtcOnrampLock + refunds full buyerBondNano in OUTPUTS(1)!
    val confirmH    = 1_900_012
    val btcDeadline = confirmH.toLong + 72L
    val lockedCand = new ErgoBoxCandidate(
      sellerBaseErg, lockTree, confirmH, useColl,
      Map(
        R4 -> ByteArrayConstant(buyerSpk),
        R5 -> LongArrayConstant(Array(minSats, 3L, 101L, btcDeadline)),
        R6 -> GroupElementConstant(CGroupElement(sellerSec.publicImage.value)),
        R7 -> GroupElementConstant(CGroupElement(buyerSec.publicImage.value)),
        R8 -> ByteArrayConstant(sellerH),
        R9 -> ByteArrayConstant(buyerH)
      )
    )
    val bondRefundOut = new ErgoBoxCandidate(buyerBondNano, buyerTree, confirmH)
    val (ok1a, cost1a, _) = verifyTx(IndexedSeq(pendingBox), 0, IndexedSeq(lockedCand, bondRefundOut), confirmH, secrets = Seq(sellerSec))
    assert(ok1a, "1a SellerConfirmCash -> OnrampLock should succeed")
    info(s"[ONRAMP 1a SellerConfirmCash -> OnrampLock] ok=true | cost=$cost1a | buyerBond refunded immediately!")

    // NEGATIVE: Seller tries omitting buyerBondNano refund on 1a, setting btcDeadline = HEIGHT + 99999, OR confirming at HEIGHT >= cashDeadline!
    assert(!verifyTx(IndexedSeq(pendingBox), 0, IndexedSeq(lockedCand), confirmH, secrets = Seq(sellerSec))._1, "1a omitting buyerBondNano refund MUST fail")
    assert(!verifyTx(IndexedSeq(pendingBox), 0, IndexedSeq(lockedCand, bondRefundOut), cashDeadlineH, secrets = Seq(sellerSec))._1, "1a SellerConfirmCash at HEIGHT >= cashDeadline MUST fail (disjoint deadlines!)")
    val stallLockCand = new ErgoBoxCandidate(
      sellerBaseErg, lockTree, confirmH, useColl,
      lockedCand.additionalRegisters.toMap.updated(R5, LongArrayConstant(Array(minSats, 3L, 101L, confirmH.toLong + 99999L)))
    )
    assert(!verifyTx(IndexedSeq(pendingBox), 0, IndexedSeq(stallLockCand, bondRefundOut), confirmH, secrets = Seq(sellerSec))._1, "1a infinite btcDeadline stall MUST fail")

    // ---------------------------------------------------------------------------------------------
    // STATE 2 (CashToBtcOnrampLock): 2a SPV Unlock, 2b Zero-ERG Buyer Fallback, 2c Coop Release + Attacks
    // ---------------------------------------------------------------------------------------------
    val lockedBox = lockedCand.toBox(DummyTxId, 4.toShort)

    // 2a. SPV Native BTC Delivery Unlock (HEIGHT < btcDeadline, 0 B Schnorr proof, 1-output plain P2PK CSE test!)
    val sellerUnlockOut = new ErgoBoxCandidate(sellerBaseErg, sellerTree, confirmH + 10, useColl)
    val spvExt = ContextExtension(Map(
      0.toByte -> ByteArrayConstant(payTx),
      1.toByte -> ByteArrayConstant(payBr.siblingsFlat),
      2.toByte -> ByteArrayConstant(packCoinbase(cbTx, cbBr.siblingsFlat)),
      3.toByte -> ByteArrayConstant(packMetaAndAvl(101L, 1L, 0L, lookup101))
    ))
    val (ok2a, cost2a, pf2a) = verifyTx(IndexedSeq(lockedBox), 0, IndexedSeq(sellerUnlockOut), confirmH + 10, spvExt, IndexedSeq(relayAt103))
    assert(ok2a && pf2a == 0, s"2a SpvBtcDeliveryUnlock failed: ok=$ok2a pf=$pf2a")
    info(f"[ONRAMP 2a SPV Unlock (1,000 USE, 1-out plain P2PK)] ok=true | cost=$cost2a (${cost2a / 10000.0}%.2f%%) | proof=0B")

    // NEGATIVE: 2a DISJOINTNESS — SPV unlock at HEIGHT == btcDeadline MUST FAIL (no post-deadline race!)
    assert(!verifyTx(IndexedSeq(lockedBox), 0, IndexedSeq(sellerUnlockOut), btcDeadline.toInt, spvExt, IndexedSeq(relayAt103))._1, "2a at HEIGHT >= btcDeadline MUST be rejected (disjoint deadlines!)")

    // NEGATIVE: 2a HISTORICAL BTC REPLAY — box with minBtcHeight = 102 rejects Block #101 tx!
    val replayBox = new ErgoBox(
      sellerBaseErg, lockTree, useColl,
      lockedBox.additionalRegisters.toMap.updated(R5, LongArrayConstant(Array(minSats, 3L, 102L, btcDeadline))),
      DummyTxId, 5.toShort, confirmH
    )
    assert(!verifyTx(IndexedSeq(replayBox), 0, IndexedSeq(sellerUnlockOut), confirmH + 10, spvExt, IndexedSeq(relayAt103))._1, "Historical BTC replay (btcHeight 101 < minBtcHeight 102) MUST be rejected!")

    // NEGATIVE: 2a COINBASE-AS-PAYMENT SPOOF (`txIndex = 0`) MUST FAIL!
    val cbSpoofExt = ContextExtension(Map(
      0.toByte -> ByteArrayConstant(cbTx),
      1.toByte -> ByteArrayConstant(cbBr.siblingsFlat),
      2.toByte -> ByteArrayConstant(packCoinbase(cbTx, cbBr.siblingsFlat)),
      3.toByte -> ByteArrayConstant(packMetaAndAvl(101L, 0L, 0L, lookup101))
    ))
    val cbTargetBox = new ErgoBox(
      sellerBaseErg, lockTree, useColl,
      lockedBox.additionalRegisters.toMap.updated(R4, ByteArrayConstant(changeSpk)),
      DummyTxId, 6.toShort, confirmH
    )
    assert(!verifyTx(IndexedSeq(cbTargetBox), 0, IndexedSeq(sellerUnlockOut), confirmH + 10, cbSpoofExt, IndexedSeq(relayAt103))._1, "Coinbase txIndex=0 spoof MUST be rejected!")

    // NEGATIVE: 2a TOKEN STRIPPING (attempting to omit USE tokens from OUTPUTS(0)) MUST FAIL!
    val strippedOut = new ErgoBoxCandidate(sellerBaseErg, sellerTree, confirmH + 10, Colls.emptyColl)
    assert(!verifyTx(IndexedSeq(lockedBox), 0, IndexedSeq(strippedOut), confirmH + 10, spvExt, IndexedSeq(relayAt103))._1, "Stripping USE/rsBTC tokens on SPV unlock MUST fail!")

    // NEGATIVE: 2a SPLIT-OUTPUT ATTACK (`vout = 1` changeSpk) MUST FAIL!
    val splitExt = spvExt.copy(values = spvExt.values.toMap.updated(3.toByte, ByteArrayConstant(packMetaAndAvl(101L, 1L, 1L, lookup101))))
    assert(!verifyTx(IndexedSeq(lockedBox), 0, IndexedSeq(sellerUnlockOut), confirmH + 10, splitExt, IndexedSeq(relayAt103))._1, "Split-output vout=1 attack MUST fail!")

    // 2b. ZERO-ERG BUYER SELF-FUNDED NON-DELIVERY FALLBACK (Direct Cash rsBTC box, HEIGHT == btcDeadline, 0 B proof!)
    val directRsBtcBox = new ErgoBox(
      sellerBaseErg, lockTree, rsBtcColl,
      Map(
        R4 -> ByteArrayConstant(buyerSpk),
        R5 -> LongArrayConstant(Array(minSats, 3L, 101L, btcDeadline)),
        R6 -> GroupElementConstant(CGroupElement(sellerSec.publicImage.value)),
        R7 -> GroupElementConstant(CGroupElement(buyerSec.publicImage.value)),
        R8 -> ByteArrayConstant(sellerH),
        R9 -> ByteArrayConstant(buyerH)
      ), DummyTxId, 7.toShort, confirmH
    )
    val zeroErgBuyerOut = new ErgoBoxCandidate(sellerBaseErg - 1_100_000L, buyerTree, btcDeadline.toInt, rsBtcColl)
    val claimFeeOut     = new ErgoBoxCandidate(1_100_000L, MinerFeeTree, btcDeadline.toInt)
    val (ok2b, cost2b, pf2b) = verifyTx(IndexedSeq(directRsBtcBox), 0, IndexedSeq(zeroErgBuyerOut, claimFeeOut), btcDeadline.toInt)
    assert(ok2b && pf2b == 0, s"2b Zero-ERG Buyer self-funded rsBTC fallback failed: ok=$ok2b pf=$pf2b")
    info(s"[ONRAMP 2b Zero-ERG Buyer Self-Funded rsBTC Fallback] ok=true | cost=$cost2b | proof=0B | zero oracle!")

    // NEGATIVE: 2b EARLY CLAIM (HEIGHT == btcDeadline - 1) MUST FAIL!
    assert(!verifyTx(IndexedSeq(directRsBtcBox), 0, IndexedSeq(zeroErgBuyerOut, claimFeeOut), btcDeadline.toInt - 1)._1, "Early non-delivery claim at btcDeadline - 1 MUST fail!")

    // NEGATIVE: 2b DIVERTED FEE TO ATTACKER MUST FAIL!
    assert(!verifyTx(IndexedSeq(directRsBtcBox), 0, IndexedSeq(zeroErgBuyerOut, new ErgoBoxCandidate(1_100_000L, atkTree, btcDeadline.toInt)), btcDeadline.toInt)._1, "Diverting claim fee to attacker MUST fail!")

    // NEGATIVE: 2b EXCESSIVE FEE (> maxClaimFee = 2M nanoERG) MUST FAIL!
    val tooBigFeeOut = new ErgoBoxCandidate(2_500_000L, MinerFeeTree, btcDeadline.toInt)
    val shrunkBuyer  = new ErgoBoxCandidate(sellerBaseErg - 2_500_000L, buyerTree, btcDeadline.toInt, rsBtcColl)
    assert(!verifyTx(IndexedSeq(directRsBtcBox), 0, IndexedSeq(shrunkBuyer, tooBigFeeOut), btcDeadline.toInt)._1, "Fee above maxClaimFee MUST fail!")

    // 2c. BONUS COOP INSTANT RELEASE (Buyer signs proveDlog(buyerPk) -> returns rsBTC to Seller!)
    val coopSellerOut = new ErgoBoxCandidate(sellerBaseErg - 1_100_000L, sellerTree, confirmH + 2, rsBtcColl)
    val (ok2c, cost2c, _) = verifyTx(IndexedSeq(directRsBtcBox), 0, IndexedSeq(coopSellerOut, claimFeeOut), confirmH + 2, secrets = Seq(buyerSec))
    assert(ok2c, "2c CoopInstantRelease should succeed with Buyer signature")
    info(s"[ONRAMP 2c CoopInstantRelease] ok=true | cost=$cost2c")

    // NEGATIVE: INFINITY buyerPk trap in direct state-2 box MUST BE REJECTED AT SPEND TIME!
    val infTrapBox = new ErgoBox(
      sellerBaseErg, lockTree, rsBtcColl,
      directRsBtcBox.additionalRegisters.toMap.updated(R7, GroupElementConstant(BitcoinSpvContracts.InfinityGroupElement)),
      DummyTxId, 8.toShort, confirmH
    )
    assert(!verifyTx(IndexedSeq(infTrapBox), 0, IndexedSeq(coopSellerOut, claimFeeOut), confirmH + 2, secrets = Seq.empty)._1, "Point-at-infinity buyerPk MUST NOT be spendable with zero secret!")

    // NEGATIVE: Cross-input double-satisfaction on hardened BitcoinSpvEscrowScript!
    val esc1 = new ErgoBox(OneErg, escrowTree, Colls.emptyColl, Map(R4 -> ByteArrayConstant(buyerSpk), R5 -> LongArrayConstant(Array(minSats, 3L, 1_900_000L)), R6 -> ByteArrayConstant(buyerH), R7 -> ByteArrayConstant(sellerH)), DummyTxId, 10.toShort, 1_899_000)
    val esc2 = new ErgoBox(OneErg, escrowTree, Colls.emptyColl, esc1.additionalRegisters, DummyTxId, 11.toShort, 1_899_000)
    val singleRefund = new ErgoBoxCandidate(OneErg, sellerTree, 1_900_001)
    assert(!verifyTx(IndexedSeq(esc1, esc2), 1, IndexedSeq(singleRefund), 1_900_001)._1, "Double-satisfaction across two BitcoinSpvEscrow inputs MUST be rejected!")
  }
}
