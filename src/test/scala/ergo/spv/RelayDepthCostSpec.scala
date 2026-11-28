package ergo.spv

import org.ergoplatform.ErgoBox.{R4, R5, R6, R7, R8, TokenId}
import org.ergoplatform._
import org.ergoplatform.validation.ValidationRules
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers
import scorex.util.{ModifierId, bytesToId}
import sigma.Extensions.ArrayOps
import sigma.{Colls, Header, VersionContext}
import sigma.ast._
import sigma.crypto.CryptoConstants
import sigma.data.{AvlTreeData, CBigInt, CGroupElement, Digest32Coll}
import sigma.interpreter.{ContextExtension, ProverResult}
import sigma.serialization.SigmaSerializer
import sigmastate.eval.CPreHeader

/**
  * Cost and context-extension size of a 6-header append when the relay AVL+ tree already holds N headers
  * (up to 970,000 headers — full Bitcoin Mainnet chain scale).
  *
  * Contributed by cannon_q.
  */
class RelayDepthCostSpec extends AnyFlatSpec with Matchers {

  private val CostLimit = 1_000_000L
  private val OneErg    = 1_000_000_000L
  private val DummyTxId: ModifierId = bytesToId(BitcoinWire.sha256("DEPTH".getBytes("UTF-8")))
  private val RelayNft  = BitcoinWire.sha256("ERGO_BTC_SPV_RELAY_NFT".getBytes("UTF-8"))
  private def tok(id: Array[Byte]): (TokenId, Long) = (Digest32Coll @@ id.toColl, 1L)

  private def preHeader(h: Int) = CPreHeader(3.toByte, BitcoinWire.sha256(BitcoinWire.be64(h.toLong)).toColl,
    1764500000000L + h.toLong * 120000L, 19857408L, h,
    CGroupElement(CryptoConstants.dlogGroup.generator), Array[Byte](0, 0, 0).toColl)

  private def extBytes(ext: ContextExtension): Int = {
    val w = SigmaSerializer.startWriter(); ContextExtension.serializer.serialize(ext, w); w.toBytes.length
  }

  private def verify(inputBox: ErgoBox, out: ErgoBoxCandidate, height: Int, ext: ContextExtension): (Boolean, Long) =
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      val utx = new UnsignedErgoLikeTransaction(IndexedSeq(new UnsignedInput(inputBox.id, ext)), IndexedSeq.empty, IndexedSeq(out))
      def ctx(tx: ErgoLikeTransactionTemplate[_ <: UnsignedInput]) =
        new ErgoLikeContext(AvlTreeData.dummy, Colls.emptyColl[Header], preHeader(height), IndexedSeq.empty,
          IndexedSeq(inputBox), tx, 0, ext, ValidationRules.currentSettings, CostLimit, 0L, VersionContext.V6SoftForkVersion)
      val pres = new SigmaPropProver(Seq.empty).prove(inputBox.ergoTree, ctx(utx), utx.messageToSign).get
      val pr   = ProverResult(pres.proof, ext)
      val stx  = utx.toSigned(IndexedSeq(pr))
      val (ok, cost) = new SigmaPropVerifier() { override type CTX = ErgoLikeContext }
        .verify(inputBox.ergoTree, ctx(stx), pr, stx.messageToSign).get
      (ok, cost)
    }

  private val fastPowLimit = BigInt("00ffff0000000000000000000000000000000000000000000000000000000000", 16)
  private val fastNBits    = 0x1f00ffffL
  private val t0           = 1_700_000_000L
  private val (relayTree, _) = BitcoinSpvContracts.compileV6(BitcoinSpvContracts.BitcoinHeaderRelayScript,
    BitcoinSpvContracts.relayEnv(RelayNft, powLimit = fastPowLimit))
  private val step = BitcoinWire.headerWork(BitcoinWire.decodeCompactTarget(fastNBits, fastPowLimit).get)

  // Tip at height `held - 1` (tree holds `held` rows), then append 6 headers. Heights chosen to avoid a retarget.
  private def run(held: Int): (Boolean, Long, Int) = {
    val anchor = BitcoinWire.mineSyntheticHeader(new Array[Byte](32), BitcoinWire.sha256("A".getBytes("UTF-8")), t0, fastNBits, fastPowLimit)
    val avl = new BitcoinWire.BitcoinHeaderAvlProver()
    if (held > 1) avl.insertBatch(0, Seq.fill(held - 1)(anchor -> step)).get
    val tipH  = held - 1
    val tipW  = step * held
    val tree0 = avl.insertBatch(tipH, Seq(anchor -> tipW)).get._1

    var prev = anchor.hashInternal
    val hdrs = (1 to 6).map { i =>
      val h = BitcoinWire.mineSyntheticHeader(prev, BitcoinWire.sha256(s"H$i".getBytes("UTF-8")), t0 + 600L * i, fastNBits, fastPowLimit)
      prev = h.hashInternal; h
    }
    val (tree1, ins) = avl.insertBatch(tipH + 1, hdrs.zipWithIndex.map { case (h, i) => h -> (tipW + step * (i + 1)) }).get
    val hE = 1_950_000
    val box = new ErgoBox(OneErg, relayTree, Colls.fromItems(tok(RelayNft)), Map(
      R4 -> ByteArrayConstant(anchor.hashInternal), R5 -> LongArrayConstant(Array(tipH.toLong, fastNBits, t0)),
      R6 -> LongArrayConstant(Array(t0)), R7 -> BigIntConstant(CBigInt(tipW.bigInteger)),
      R8 -> AvlTreeConstant(tree0)), DummyTxId, 0.toShort, hE)
    val out = new ErgoBoxCandidate(OneErg, relayTree, hE + 1, Colls.fromItems(tok(RelayNft)), Map(
      R4 -> ByteArrayConstant(hdrs.last.hashInternal), R5 -> LongArrayConstant(Array(tipH + 6L, fastNBits, t0)),
      R6 -> LongArrayConstant((t0 +: hdrs.map(_.nTime)).toArray), R7 -> BigIntConstant(CBigInt((tipW + step * 6).bigInteger)),
      R8 -> AvlTreeConstant(tree1)))
    val ext = ContextExtension(Map(0.toByte -> ByteArrayConstant(hdrs.flatMap(_.raw80.toSeq).toArray),
      1.toByte -> ByteArrayConstant(ins), 2.toByte -> LongArrayConstant(Array(0L))))
    val (ok, cost) = verify(box, out, hE + 1, ext)
    (ok, cost, extBytes(ext))
  }

  "BitcoinHeaderRelay 6-header append" should "be measured as the tree fills" in {
    // No appended height is a multiple of 2016, so no retarget step runs.
    Seq(1, 1000, 100000, 970000).foreach { held =>
      val (ok, cost, ext) = run(held)
      info(f"held=$held%7d  accepted=$ok  ext=$ext%5d B  cost=$cost%6d")
      ok shouldBe true
    }
  }
}
