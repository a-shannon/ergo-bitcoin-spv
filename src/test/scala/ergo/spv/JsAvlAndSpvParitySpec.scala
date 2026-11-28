package ergo.spv

import org.ergoplatform.ErgoBox.{R4, R5, R6, R7, R8, R9, TokenId}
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

  "Pure-JS ergo-btc-onramp-sdk.js" should
    "match CashToBtcOnrampLock & Offer ErgoTrees, decode Bech32/Bech32m/Base58 BTC addresses, and pass Scala 6.0.3 on 0-ERG fallback & unwind" in {
      val nodeCheck = TryProcess("node", "--version")
      assume(nodeCheck.isDefined, "Node.js required for JS<->Scala parity check")

      val testNft    = BitcoinWire.sha256("ONRAMP_JS_PARITY_NFT_V1".getBytes("UTF-8"))
      val testNftHex = Base16.encode(testNft)
      val (lockTree, lockBytes)   = BitcoinSpvContracts.compileV6(BitcoinSpvContracts.CashToBtcOnrampLockScript, BitcoinSpvContracts.onrampLockEnv(testNft))
      val lockHash                = Blake2b256.hash(lockBytes)
      val (offerTree, offerBytes) = BitcoinSpvContracts.compileV6(BitcoinSpvContracts.CashToBtcOnrampOfferScript, BitcoinSpvContracts.onrampOfferEnv(testNft, lockHash))

      val sellerSec  = DLogProverInput.random()
      val buyerSec   = DLogProverInput.random()
      val sellerTree = ErgoTree.fromProposition(ErgoTree.defaultHeaderWithVersion(VersionContext.V6SoftForkVersion), sellerSec.publicImage)
      val buyerTree  = ErgoTree.fromProposition(ErgoTree.defaultHeaderWithVersion(VersionContext.V6SoftForkVersion), buyerSec.publicImage)
      val sellerH    = Blake2b256.hash(sellerTree.bytes)
      val buyerH     = Blake2b256.hash(buyerTree.bytes)
      val rsBtcIdHex = "7a51950e5f548549ec1aa63ffdc38279505b11e7e803d01bcf8347e0123c88b0"
      val rsBtcTok: (TokenId, Long) = (Digest32Coll @@ Base16.decode(rsBtcIdHex).get.toColl, 10_000_000L)
      val dummyId: ModifierId = bytesToId(BitcoinWire.sha256("JS_ONRAMP_PARITY_TX".getBytes("UTF-8")))

      val onrampJsPath = Paths.get("docs/ergo-btc-onramp-sdk.js").toAbsolutePath.toString.replace("\\", "/")
      val script =
        s"""
           |const sdk = require('$onrampJsPath');
           |const assert = require('node:assert/strict');
           |
           |const nft = '$testNftHex';
           |const lockTreeHex = sdk.onrampLockErgoTreeHex(nft);
           |const offerTreeHex = sdk.onrampOfferErgoTreeHex(nft);
           |
           |// Verify BIP-173 Bech32 (P2WPKH), BIP-350 Bech32m (P2TR Taproot), and Base58Check (P2PKH + P2SH) vectors!
           |const p2wpkh = sdk.decodeBitcoinAddressToScriptPubKey('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4');
           |assert.equal(p2wpkh.scriptPubKeyHex, '0014751e76e8199196d454941c45d1b3a323f1433bd6');
           |const p2tr = sdk.decodeBitcoinAddressToScriptPubKey('bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0');
           |assert.equal(p2tr.scriptPubKeyHex, '512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798');
           |const p2pkh = sdk.decodeBitcoinAddressToScriptPubKey('1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa');
           |assert.equal(p2pkh.scriptPubKeyHex, '76a91462e907b15cbf27d5425399ebf6f0fb50ebb88f1888ac');
           |const p2sh = sdk.decodeBitcoinAddressToScriptPubKey('3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy');
           |assert.equal(p2sh.scriptPubKeyHex, 'a914b472a266d0bd89c13706a4132ccfb16f7c3b9fcb87');
           |// Reject Bitcoin testnet addresses & odd-length raw hex by default!
           |assert.throws(() => sdk.decodeBitcoinAddressToScriptPubKey('tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx'));
           |assert.throws(() => sdk.decodeBitcoinAddressToScriptPubKey('0014751e76e8199196d454941c45d1b3a323f1433bd'));
           |
           |// Verify fail-closed Buyer Pre-Cash Verifier (positive + ALL critical attack rejections)!
           |const sellerPkHex = '${Base16.encode(CGroupElement(sellerSec.publicImage.value).getEncoded.toArray)}';
           |const buyerPkHex  = '${Base16.encode(CGroupElement(buyerSec.publicImage.value).getEncoded.toArray)}';
           |const lockBox = {
           |  boxId: '${"11".repeat(32)}',
           |  value: '10000000',
           |  ergoTree: lockTreeHex,
           |  creationHeight: 1900000,
           |  inclusionHeight: 1900001,
           |  spentTransactionId: null,
           |  isUnspent: true,
           |  assets: [{ tokenId: '$rsBtcIdHex', amount: '10000000' }],
           |  additionalRegisters: {
           |    R4: sdk.encodeByteArrayConst(Buffer.from(p2wpkh.scriptPubKeyHex, 'hex')),
           |    R5: sdk.encodeLongArrayConst([10000000n, 3n, 900000n, 1900072n]),
           |    R6: sdk.encodeGroupElementConst(sellerPkHex),
           |    R7: sdk.encodeGroupElementConst(buyerPkHex),
           |    R8: sdk.encodeByteArrayConst(Buffer.from('${Base16.encode(sellerH)}', 'hex')),
           |    R9: sdk.encodeByteArrayConst(Buffer.from('${Base16.encode(buyerH)}', 'hex'))
           |  }
           |};
           |const goodExpected = {
           |  relayNftHex: nft,
           |  buyerErgoTreeHex: '${Base16.encode(buyerTree.bytes)}',
           |  expectedBtcAddress: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
           |  minSats: 10000000,
           |  collateralTokenId: '$rsBtcIdHex',
           |  minCollateralRaw: 10000000,
           |  currentBtcTipHeight: 899999,
           |  currentErgoHeight: 1900005,
           |  maxRemainingBlocks: 288
           |};
           |const ver = sdk.verifyLockBoxForBuyer(lockBox, goodExpected);
           |assert.equal(ver.ok, true, 'Buyer verifier failed: ' + JSON.stringify(ver.checks));
           |// Negative 1: Rogue R7 (sellerPk masquerading as buyerPk to steal via 2c!) MUST FAIL!
           |const rogueR7Box = { ...lockBox, additionalRegisters: { ...lockBox.additionalRegisters, R7: sdk.encodeGroupElementConst(sellerPkHex) } };
           |assert.equal(sdk.verifyLockBoxForBuyer(rogueR7Box, goodExpected).ok, false, 'Rogue R7 MUST FAIL');
           |// Negative 2: Already-spent box MUST FAIL!
           |assert.equal(sdk.verifyLockBoxForBuyer({ ...lockBox, spentTransactionId: '${"22".repeat(32)}', isUnspent: false }, goodExpected).ok, false, 'Spent box MUST FAIL');
           |// Negative 3: Unconfirmed box MUST FAIL!
           |assert.equal(sdk.verifyLockBoxForBuyer({ ...lockBox, inclusionHeight: 0 }, goodExpected).ok, false, 'Unconfirmed box MUST FAIL');
           |// Negative 4: Blank buyer address MUST FAIL!
           |assert.equal(sdk.verifyLockBoxForBuyer(lockBox, { ...goodExpected, buyerErgoTreeHex: '' }).ok, false, 'Blank buyer MUST FAIL');
           |// Negative 5: Years-away deadline (> maxRemainingBlocks) MUST FAIL!
           |const farDlBox = { ...lockBox, additionalRegisters: { ...lockBox.additionalRegisters, R5: sdk.encodeLongArrayConst([10000000n, 3n, 900000n, 2900000n]) } };
           |assert.equal(sdk.verifyLockBoxForBuyer(farDlBox, goodExpected).ok, false, 'Years-away deadline MUST FAIL');
           |// Negative 6: Sentinel placeholder relay NFT MUST FAIL!
           |assert.equal(sdk.verifyLockBoxForBuyer(lockBox, { ...goodExpected, relayNftHex: sdk.SENTINEL_NFT_HEX }).ok, false, 'Sentinel relay MUST FAIL');
           |// Negative 7: Duplicate active BTC destination MUST FAIL!
           |assert.equal(sdk.verifyLockBoxForBuyer(lockBox, { ...goodExpected, activeLockSpks: [{ boxId: '${"33".repeat(32)}', spkHex: p2wpkh.scriptPubKeyHex }] }).ok, false, 'Duplicate active BTC address MUST FAIL');
           |
           |// Verify buyerBondNano = 0n stays 0n (NOT overwritten to 50M!), & counterfeit Offer ErgoTree rejected in 0b!
           |const zeroBondOfferTx = sdk.buildPostOfferEip12({
           |  utxos: [{ boxId: '${"44".repeat(32)}', transactionId: '${"44".repeat(32)}', index: 0, ergoTree: '${Base16.encode(sellerTree.bytes)}', creationHeight: 1900000, value: '20000000', assets: [{ tokenId: '$rsBtcIdHex', amount: '10000000' }], additionalRegisters: {} }],
           |  relayNftHex: nft,
           |  sellerErgoTreeHex: '${Base16.encode(sellerTree.bytes)}',
           |  collateralTokenId: '$rsBtcIdHex',
           |  collateralRawAmount: 10000000n,
           |  sellerBaseErgNano: 10000000n,
           |  minSats: 10000000n,
           |  buyerBondNano: 0n,
           |  creationHeight: 1900000
           |});
           |const decodedZeroOffer = sdk.parseOfferBox({ ...zeroBondOfferTx.outputs[0], boxId: '${"55".repeat(32)}' });
           |assert.equal(decodedZeroOffer.buyerBondNano, 0n, 'buyerBondNano=0n must NOT become 50M!');
           |assert.throws(() => sdk.buildBuyerTakeOfferEip12({
           |  relayNftHex: nft,
           |  offerBox: { ...zeroBondOfferTx.outputs[0], boxId: '${"55".repeat(32)}', ergoTree: '${Base16.encode(sellerTree.bytes)}' },
           |  relayDataBox: { boxId: '${"66".repeat(32)}', additionalRegisters: { R5: sdk.encodeLongArrayConst([899999n, 0x1d00ffffn, 1231006505n]) } },
           |  buyerUtxos: [], buyerErgoTreeHex: '${Base16.encode(buyerTree.bytes)}', buyerBtcAddress: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4', creationHeight: 1900001
           |}), /Counterfeit/);
           |
           |// Verify Lossless BigInt JSON (> 2^53) in buildNonDeliveryClaimTx!
           |const bigTokBox = { ...lockBox, assets: [{ tokenId: '$rsBtcIdHex', amount: '9007199254740993' }] };
           |const bigClaim = sdk.buildNonDeliveryClaimTx({ lockBox: bigTokBox, buyerErgoTreeHex: '${Base16.encode(buyerTree.bytes)}', creationHeight: 1900072 });
           |assert.ok(bigClaim.signedNodeTxJson.includes('"amount":9007199254740993'), 'Lossless BigInt JSON precision broken!');
           |
           |// Build 0-ERG Buyer Fallback (2b) AND Permissionless NoCashTimeout Unwind (1b) in pure JS!
           |const claim = sdk.buildNonDeliveryClaimTx({
           |  lockBox,
           |  buyerErgoTreeHex: '${Base16.encode(buyerTree.bytes)}',
           |  creationHeight: 1900072
           |});
           |const pendingBox = {
           |  boxId: '${"77".repeat(32)}',
           |  value: '60000000',
           |  ergoTree: offerTreeHex,
           |  creationHeight: 1900005,
           |  assets: [{ tokenId: '$rsBtcIdHex', amount: '10000000' }],
           |  additionalRegisters: {
           |    R4: sdk.encodeByteArrayConst(Buffer.from(p2wpkh.scriptPubKeyHex, 'hex')),
           |    R5: sdk.encodeLongArrayConst([1n, 10000000n, 3n, 900000n, 50000000n, 1900041n, 72n]),
           |    R6: sdk.encodeGroupElementConst(sellerPkHex),
           |    R7: sdk.encodeGroupElementConst(buyerPkHex),
           |    R8: sdk.encodeByteArrayConst(Buffer.from('${Base16.encode(sellerH)}', 'hex')),
           |    R9: sdk.encodeByteArrayConst(Buffer.from('${Base16.encode(buyerH)}', 'hex'))
           |  }
           |};
           |const unwind = sdk.buildNoCashUnwindTx({
           |  pendingBox,
           |  sellerErgoTreeHex: '${Base16.encode(sellerTree.bytes)}',
           |  buyerErgoTreeHex: '${Base16.encode(buyerTree.bytes)}',
           |  creationHeight: 1900041
           |});
           |
           |console.log('LOCK_TREE=' + lockTreeHex);
           |console.log('OFFER_TREE=' + offerTreeHex);
           |console.log('LOCK_TMPL_HASH=' + sdk.ONRAMP_LOCK_TEMPLATE_HASH);
           |console.log('OFFER_TMPL_HASH=' + sdk.ONRAMP_OFFER_TEMPLATE_HASH);
           |console.log('CLAIM_OUT0_VAL=' + claim.signedNodeTx.outputs[0].value);
           |console.log('CLAIM_OUT1_VAL=' + claim.signedNodeTx.outputs[1].value);
           |console.log('CLAIM_OUT1_TREE=' + claim.signedNodeTx.outputs[1].ergoTree);
           |console.log('UNWIND_OUT0_VAL=' + unwind.signedNodeTx.outputs[0].value);
           |console.log('UNWIND_OUT1_VAL=' + unwind.signedNodeTx.outputs[1].value);
           |console.log('UNWIND_OUT2_VAL=' + unwind.signedNodeTx.outputs[2].value);
           |""".stripMargin

      val tmpFile = Files.createTempFile("ergo-onramp-js-parity-", ".js")
      try {
        Files.write(tmpFile, script.getBytes("UTF-8"))
        val out = Seq("node", tmpFile.toAbsolutePath.toString).!!
        def field(k: String): String =
          out.linesIterator.find(_.startsWith(k + "=")).getOrElse(fail(s"Missing $k in:\n$out")).stripPrefix(k + "=").trim

        field("LOCK_TREE") shouldBe Base16.encode(lockBytes)
        field("OFFER_TREE") shouldBe Base16.encode(offerBytes)
        field("LOCK_TMPL_HASH") shouldBe Base16.encode(Blake2b256.hash(lockTree.template))
        field("OFFER_TMPL_HASH") shouldBe Base16.encode(Blake2b256.hash(offerTree.template))

        // Execute BOTH JS-built Zero-ERG Buyer Fallback (2b) AND JS-built NoCashTimeout Unwind (1b) directly in Scala SigmaPropVerifier 6.0.3!
        val spkBytes = Base16.decode("0014751e76e8199196d454941c45d1b3a323f1433bd6").get
        val lockBoxScala = new ErgoBox(
          10_000_000L, lockTree, Colls.fromItems(rsBtcTok),
          Map(
            R4 -> ByteArrayConstant(spkBytes),
            R5 -> LongArrayConstant(Array(10_000_000L, 3L, 900_000L, 1_900_072L)),
            R6 -> GroupElementConstant(CGroupElement(sellerSec.publicImage.value)),
            R7 -> GroupElementConstant(CGroupElement(buyerSec.publicImage.value)),
            R8 -> ByteArrayConstant(sellerH),
            R9 -> ByteArrayConstant(buyerH)
          ), dummyId, 0.toShort, 1_900_000
        )
        val out0 = new ErgoBoxCandidate(field("CLAIM_OUT0_VAL").toLong, buyerTree, 1_900_072, Colls.fromItems(rsBtcTok))
        val feeTree = sigma.serialization.ErgoTreeSerializer.DefaultSerializer.deserializeErgoTree(Base16.decode(field("CLAIM_OUT1_TREE")).get)
        val out1 = new ErgoBoxCandidate(field("CLAIM_OUT1_VAL").toLong, feeTree, 1_900_072)

        val pendingBoxScala = new ErgoBox(
          60_000_000L, offerTree, Colls.fromItems(rsBtcTok),
          Map(
            R4 -> ByteArrayConstant(spkBytes),
            R5 -> LongArrayConstant(Array(1L, 10_000_000L, 3L, 900_000L, 50_000_000L, 1_900_041L, 72L)),
            R6 -> GroupElementConstant(CGroupElement(sellerSec.publicImage.value)),
            R7 -> GroupElementConstant(CGroupElement(buyerSec.publicImage.value)),
            R8 -> ByteArrayConstant(sellerH),
            R9 -> ByteArrayConstant(buyerH)
          ), dummyId, 1.toShort, 1_900_005
        )
        val uOut0 = new ErgoBoxCandidate(field("UNWIND_OUT0_VAL").toLong, sellerTree, 1_900_041, Colls.fromItems(rsBtcTok))
        val uOut1 = new ErgoBoxCandidate(field("UNWIND_OUT1_VAL").toLong, buyerTree, 1_900_041)
        val uOut2 = new ErgoBoxCandidate(field("UNWIND_OUT2_VAL").toLong, feeTree, 1_900_041)

        VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
          val prover   = new SigmaPropProver(Seq.empty)
          val verifier = new SigmaPropVerifier() { override type CTX = ErgoLikeContext }

          val preHdr2b = CPreHeader(3.toByte, BitcoinWire.sha256(BitcoinWire.be64(1_900_072L)).toColl, 1764500000000L, 19857408L, 1_900_072, CGroupElement(CryptoConstants.dlogGroup.generator), Array[Byte](0, 0, 0).toColl)
          val utx2b = new UnsignedErgoLikeTransaction(IndexedSeq(new UnsignedInput(lockBoxScala.id, ContextExtension.empty)), IndexedSeq.empty, IndexedSeq(out0, out1))
          def ctx2b(tx: ErgoLikeTransactionTemplate[_ <: UnsignedInput]) =
            new ErgoLikeContext(AvlTreeData.dummy, Colls.emptyColl[Header], preHdr2b, IndexedSeq.empty, IndexedSeq(lockBoxScala), tx, 0, ContextExtension.empty, ValidationRules.currentSettings, 1_000_000L, 0L, VersionContext.V6SoftForkVersion)
          val pres2b = prover.prove(lockTree, ctx2b(utx2b), utx2b.messageToSign).get
          val pr2b   = ProverResult(pres2b.proof, ContextExtension.empty)
          val stx2b  = utx2b.toSigned(IndexedSeq(pr2b))
          val (ok2b, cost2b) = verifier.verify(lockTree, ctx2b(stx2b), pr2b, stx2b.messageToSign).get
          ok2b shouldBe true
          pres2b.proof.length shouldBe 0

          val preHdr1b = CPreHeader(3.toByte, BitcoinWire.sha256(BitcoinWire.be64(1_900_041L)).toColl, 1764500000000L, 19857408L, 1_900_041, CGroupElement(CryptoConstants.dlogGroup.generator), Array[Byte](0, 0, 0).toColl)
          val utx1b = new UnsignedErgoLikeTransaction(IndexedSeq(new UnsignedInput(pendingBoxScala.id, ContextExtension.empty)), IndexedSeq.empty, IndexedSeq(uOut0, uOut1, uOut2))
          def ctx1b(tx: ErgoLikeTransactionTemplate[_ <: UnsignedInput]) =
            new ErgoLikeContext(AvlTreeData.dummy, Colls.emptyColl[Header], preHdr1b, IndexedSeq.empty, IndexedSeq(pendingBoxScala), tx, 0, ContextExtension.empty, ValidationRules.currentSettings, 1_000_000L, 0L, VersionContext.V6SoftForkVersion)
          val pres1b = prover.prove(offerTree, ctx1b(utx1b), utx1b.messageToSign).get
          val pr1b   = ProverResult(pres1b.proof, ContextExtension.empty)
          val stx1b  = utx1b.toSigned(IndexedSeq(pr1b))
          val (ok1b, cost1b) = verifier.verify(offerTree, ctx1b(stx1b), pr1b, stx1b.messageToSign).get
          ok1b shouldBe true
          pres1b.proof.length shouldBe 0

          println(f"[JS ONRAMP<->SCALA 6.0.3] 4/4 TREES + 2/2 TMPL HASHES + 7/7 NEG VERIFIER + 0-ERG 2b (cost=$cost2b, 0B) + UNWIND 1b (cost=$cost1b, 0B) PASS=true!")
        }
      } finally {
        Files.deleteIfExists(tmpFile)
      }
    }

  private def TryProcess(cmd: String*): Option[String] =
    scala.util.Try(cmd.!!).toOption
}
