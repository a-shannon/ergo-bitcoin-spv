package ergo.spv

import org.ergoplatform.ErgoBox.{R4, R5, R6, R7, R8, TokenId}
import org.ergoplatform._
import org.ergoplatform.validation.ValidationRules
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers
import scorex.crypto.hash.Blake2b256
import scorex.util.{ModifierId, bytesToId}
import scorex.util.encode.Base16
import sigma.Extensions.ArrayOps
import sigma.{Colls, Header, VersionContext}
import sigma.ast._
import sigma.crypto.CryptoConstants
import sigma.data.{AvlTreeData, CBigInt, CGroupElement, Digest32Coll}
import sigma.interpreter.{ContextExtension, ProverResult}
import sigma.serialization.{SigmaSerializer, ValueSerializer}
import sigmastate.crypto.DLogProtocol.DLogProverInput
import sigmastate.eval.CPreHeader

import java.nio.file.{Files, Paths}
import scala.sys.process._

/**
  * Bit-for-bit JavaScript <-> Scala (`sigma-state 6.0.3`) parity test for:
  *   - `docs/ergo-avl-prover.js` (Pure-JS `BatchAVLProver` port)
  *   - `docs/ergo-btc-spv-sdk.js` (Pure-JS ErgoTree singleton-NFT patching, SegWit stripping,
  *     AvlTree 0x07 proofs & Sigma context extensions)
  *
  * Executes Node.js on the pure-JS browser SDK and verifies EVERY emitted byte against
  * official Scala `BatchAVLProver` AND `SigmaPropVerifier (6.0.3)`!
  */
class JsAvlAndSpvParitySpec extends AnyFlatSpec with Matchers {

  private def decodeConstant(hex: String): EvaluatedValue[_ <: SType] =
    ValueSerializer.deserialize(Base16.decode(hex).get).asInstanceOf[EvaluatedValue[_ <: SType]]

  "Pure-JS ergo-avl-prover.js & ergo-btc-spv-sdk.js" should
    "match Scala compileV6 ErgoTrees, BatchAVLProver digests/proofs, and pass SigmaPropVerifier 6.0.3 (0 B proof)" in {
      val testNft = BitcoinWire.sha256("JS_PARITY_TEST_NFT_V1".getBytes("UTF-8"))
      val testNftHex = Base16.encode(testNft)

      // 1) Verify exact pure-JS template patching against BitcoinSpvContracts.compileV6
      val (relayTree, relayBytes) =
        BitcoinSpvContracts.compileV6(BitcoinSpvContracts.BitcoinHeaderRelayScript, BitcoinSpvContracts.relayEnv(testNft))
      val (escrowTree, escrowBytes) =
        BitcoinSpvContracts.compileV6(BitcoinSpvContracts.BitcoinSpvEscrowScript, BitcoinSpvContracts.escrowEnv(testNft))

      // Build a synthetic self-contained 4-block chain (anchor #0 + #1,#2,#3 using real BTC Mainnet Genesis..#3!)
      val gen = BitcoinWire.parseHeader(BitcoinWire.MainnetGenesisRaw80)
      val b1  = BitcoinWire.parseHeader(BitcoinWire.MainnetBlock1Raw80)
      val b2  = BitcoinWire.parseHeader(BitcoinWire.MainnetBlock2Raw80)
      val b3  = BitcoinWire.parseHeader(BitcoinWire.MainnetBlock3Raw80)

      val w0 = BitcoinWire.headerWork(BitcoinWire.decodeCompactTarget(gen.nBits).get)
      val w1 = w0 + BitcoinWire.headerWork(BitcoinWire.decodeCompactTarget(b1.nBits).get)
      val w2 = w1 + BitcoinWire.headerWork(BitcoinWire.decodeCompactTarget(b2.nBits).get)
      val w3 = w2 + BitcoinWire.headerWork(BitcoinWire.decodeCompactTarget(b3.nBits).get)

      val scalaAvl = new BitcoinWire.BitcoinHeaderAvlProver()
      val scalaInitAvl = scalaAvl.bootstrapAnchor(0, gen, w0)
      val (scalaPostAvl, scalaInsProof) = scalaAvl.insertBatch(1, Seq(b1 -> w1, b2 -> w2, b3 -> w3)).get
      val scalaLookupProof = scalaAvl.proveLookup(1).get

      // Run Node.js against our pure-JS files (skip cleanly only if node is absent in an offline runner)
      val nodeCheck = TryProcess("node", "--version")
      assume(nodeCheck.isDefined, "Node.js required for JS<->Scala parity check")

      val avlJsPath = Paths.get("docs/ergo-avl-prover.js").toAbsolutePath.toString.replace("\\", "/")
      val spvJsPath = Paths.get("docs/ergo-btc-spv-sdk.js").toAbsolutePath.toString.replace("\\", "/")
      val script =
        s"""
           |const avl = require('$avlJsPath');
           |const spv = require('$spvJsPath');
           |const blake2b256 = avl.blake2b256;
           |
           |(async () => {
           |  const nft = '${testNftHex}';
           |  const rTree = spv.relayErgoTreeHex(nft);
           |  const eTree = spv.escrowErgoTreeHex(nft);
           |
           |  const gen = await spv.parseHeader(Buffer.from('${Base16.encode(gen.raw80)}', 'hex'));
           |  const b1  = await spv.parseHeader(Buffer.from('${Base16.encode(b1.raw80)}', 'hex'));
           |  const b2  = await spv.parseHeader(Buffer.from('${Base16.encode(b2.raw80)}', 'hex'));
           |  const b3  = await spv.parseHeader(Buffer.from('${Base16.encode(b3.raw80)}', 'hex'));
           |
           |  const w0 = spv.headerWork(spv.decodeNBits(gen.nBits));
           |  const w1 = w0 + spv.headerWork(spv.decodeNBits(b1.nBits));
           |  const w2 = w1 + spv.headerWork(spv.decodeNBits(b2.nBits));
           |  const w3 = w2 + spv.headerWork(spv.decodeNBits(b3.nBits));
           |
           |  const be64 = n => { const b = new Uint8Array(8); let x = BigInt(n); for (let i = 7; i >= 0; i--) { b[i] = Number(x & 0xffn); x >>= 8n; } return b; };
           |  const w32 = v => { const b = new Uint8Array(32); let x = BigInt(v); for (let i = 31; i >= 0; i--) { b[i] = Number(x & 0xffn); x >>= 8n; } return b; };
           |  const cat = (...a) => Uint8Array.from(Buffer.concat(a.map(x => Buffer.from(x))));
           |
           |  const p = new avl.BatchAVLProver(8, 96, blake2b256);
           |  p.insert(be64(1), cat(gen.hashInternal, gen.merkleRootInternal, w32(w0)));
           |  p.generateProof();
           |  const initDigest = p.digestHex();
           |  p.insert(be64(2), cat(b1.hashInternal, b1.merkleRootInternal, w32(w1)));
           |  p.insert(be64(3), cat(b2.hashInternal, b2.merkleRootInternal, w32(w2)));
           |  p.insert(be64(4), cat(b3.hashInternal, b3.merkleRootInternal, w32(w3)));
           |  const insProof = avl.toHex(p.generateProof());
           |  const postDigest = p.digestHex();
           |  p.lookup(be64(2));
           |  const lkProof = avl.toHex(p.generateProof());
           |  const avlConst = avl.toHex(avl.encodeAvlTreeConstant(p.digest(), 0x07, 8, 96));
           |
           |  console.log('RTREE=' + rTree);
           |  console.log('ETREE=' + eTree);
           |  console.log('INIT_DIGEST=' + initDigest);
           |  console.log('POST_DIGEST=' + postDigest);
           |  console.log('INS_PROOF=' + insProof);
           |  console.log('LK_PROOF=' + lkProof);
           |  console.log('AVL_CONST=' + avlConst);
           |})();
           |""".stripMargin

      val tmpFile = Files.createTempFile("ergo-btc-js-parity-", ".js")
      try {
        Files.write(tmpFile, script.getBytes("UTF-8"))
        val out = Seq("node", tmpFile.toAbsolutePath.toString).!!
        def field(k: String): String =
          out.linesIterator.find(_.startsWith(k + "=")).getOrElse(fail(s"Missing $k in:\n$out")).stripPrefix(k + "=").trim

        // EXACT 100% BYTE-FOR-BYTE PARITY ASSERTIONS!
        field("RTREE") shouldBe Base16.encode(relayBytes)
        field("ETREE") shouldBe Base16.encode(escrowBytes)
        field("INIT_DIGEST") shouldBe Base16.encode(scalaInitAvl.digest.toArray)
        field("POST_DIGEST") shouldBe Base16.encode(scalaPostAvl.digest.toArray)
        field("INS_PROOF") shouldBe Base16.encode(scalaInsProof)
        field("LK_PROOF") shouldBe Base16.encode(scalaLookupProof)
        field("AVL_CONST") shouldBe Base16.encode(ValueSerializer.serialize(AvlTreeConstant(scalaPostAvl)))

        // Verify the JS-generated `insProof` + `AvlTreeConstant` directly inside Ergo SigmaPropVerifier 6.0.3!
        val jsAvlConst = decodeConstant(field("AVL_CONST"))
        val jsInsProof = Base16.decode(field("INS_PROOF")).get
        val dummyId: ModifierId = bytesToId(BitcoinWire.sha256("JS_PARITY_TX".getBytes("UTF-8")))
        val tok: (TokenId, Long) = (Digest32Coll @@ testNft.toColl, 1L)
        val box0 = new ErgoBox(1_000_000_000L, relayTree, Colls.fromItems(tok), Map(
          R4 -> ByteArrayConstant(gen.hashInternal),
          R5 -> LongArrayConstant(Array(0L, gen.nBits, gen.nTime)),
          R6 -> LongArrayConstant(Array(gen.nTime)),
          R7 -> BigIntConstant(CBigInt(w0.bigInteger)),
          R8 -> AvlTreeConstant(scalaInitAvl)
        ), dummyId, 0.toShort, 1900000)
        val succ = new ErgoBoxCandidate(1_000_000_000L, relayTree, 1900001, Colls.fromItems(tok), Map(
          R4 -> ByteArrayConstant(b3.hashInternal),
          R5 -> LongArrayConstant(Array(3L, b3.nBits, gen.nTime)),
          R6 -> LongArrayConstant(Array(gen.nTime, b1.nTime, b2.nTime, b3.nTime)),
          R7 -> BigIntConstant(CBigInt(w3.bigInteger)),
          R8 -> jsAvlConst
        ))
        val ext = ContextExtension(Map(
          0.toByte -> ByteArrayConstant(b1.raw80 ++ b2.raw80 ++ b3.raw80),
          1.toByte -> ByteArrayConstant(jsInsProof),
          2.toByte -> LongArrayConstant(Array(0L))
        ))
        val preHdr = CPreHeader(3.toByte, BitcoinWire.sha256(BitcoinWire.be64(1900001L)).toColl, 1764500000000L, 19857408L, 1900001, CGroupElement(CryptoConstants.dlogGroup.generator), Array[Byte](0, 0, 0).toColl)
        VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
          val utx = new UnsignedErgoLikeTransaction(IndexedSeq(new UnsignedInput(box0.id, ext)), IndexedSeq.empty, IndexedSeq(succ))
          def ctx(tx: ErgoLikeTransactionTemplate[_ <: UnsignedInput]) =
            new ErgoLikeContext(AvlTreeData.dummy, Colls.emptyColl[Header], preHdr, IndexedSeq.empty, IndexedSeq(box0), tx, 0, ext, ValidationRules.currentSettings, 1_000_000L, 0L, VersionContext.V6SoftForkVersion)
          val prover   = new SigmaPropProver(Seq.empty)
          val verifier = new SigmaPropVerifier() { override type CTX = ErgoLikeContext }
          val pres     = prover.prove(relayTree, ctx(utx), utx.messageToSign).get
          val pr       = ProverResult(pres.proof, ext)
          val stx      = utx.toSigned(IndexedSeq(pr))
          val (ok, cost) = verifier.verify(relayTree, ctx(stx), pr, stx.messageToSign).get
          ok shouldBe true
          pres.proof.length shouldBe 0
          println(f"[JS<->SCALA PARITY] 7/7 BYTE-FOR-BYTE EXACT | SigmaPropVerifier PASS=true | cost=$cost | proof=0 B")
        }
      } finally {
        Files.deleteIfExists(tmpFile)
      }
    }

  private def TryProcess(cmd: String*): Option[String] =
    scala.util.Try(cmd.!!).toOption
}
