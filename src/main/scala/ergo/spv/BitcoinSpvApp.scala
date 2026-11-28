package ergo.spv

import org.ergoplatform.ErgoBox.{R4, R5, R6, R7, R8, TokenId}
import org.ergoplatform._
import org.ergoplatform.validation.ValidationRules
import scorex.crypto.hash.Blake2b256
import scorex.util.{ModifierId, bytesToId}
import scorex.util.encode.Base16
import sigma.Extensions.ArrayOps
import sigma.{Colls, Header, VersionContext}
import sigma.ast._
import sigma.crypto.CryptoConstants
import sigma.data.{AvlTreeData, CBigInt, CGroupElement, Digest32Coll}
import sigma.interpreter.{ContextExtension, ProverResult}
import sigmastate.crypto.DLogProtocol.DLogProverInput
import sigmastate.eval.CPreHeader

import java.net.URI
import java.net.http.{HttpClient, HttpRequest, HttpResponse}
import java.time.Duration

/**
  * CLI for `ergo-bitcoin-spv`:
  *   - `demo` (default): compiles both Sigma v6 contracts, prints mainnet P2S addresses, and verifies
  *     real Bitcoin mainnet Genesis..Block#3 PoW & exact 256-bit chainwork!
  *   - `verify-btc-tx <txid> [--vout 0] [--api https://blockstream.info/api]`:
  *     fetches ANY confirmed real Bitcoin Mainnet tx (legacy or SegWit/Taproot), strips witness bytes,
  *     fetches real headers [H-11 .. H+2] + paired CVE-2017-12842 coinbase Merkle proof, and executes
  *     BOTH `BitcoinHeaderRelay` (0 B proof) AND `BitcoinSpvEscrow` (`CONTEXT.dataInputs(0)`, 0 B proof)
  *     natively inside Ergo's real Scala `SigmaPropVerifier (sigma-state 6.0.3)`!
  *   - `print-js-templates`: prints exact compiled Sigma v6 template ErgoTrees with 32B sentinel NFT placeholder
  *     for pure-JS browser patching.
  *   - `node-parity <nodeBaseUrl>`: verifies 100% byte-for-byte ErgoTree & P2S address parity
  *     against an official Ergo v6 reference node (`/script/p2sAddress` treeVersion=3 + `/script/addressToTree`).
  */
object BitcoinSpvApp {

  val TemplateSentinelNftHex: String =
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  val TemplateSentinelLockHashHex: String =
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

  def main(args: Array[String]): Unit = {
    args.headOption.getOrElse("demo").toLowerCase match {
      case "demo"               => runDemo()
      case "verify-btc-tx"      => runVerifyBtcTx(args.drop(1))
      case "print-js-templates" => runPrintJsTemplates()
      case "node-parity"        => runNodeParity(args.drop(1))
      case other =>
        System.err.println(s"Unknown command: $other (expected demo | verify-btc-tx <txid> | print-js-templates | node-parity <url>)")
        sys.exit(1)
    }
  }

  private def runDemo(): Unit = {
    println("=====================================================================================")
    println("  ERGO ON-CHAIN BITCOIN SPV RELAY & GUARDIANLESS SETTLEMENT (Sigma v6, treeVersion=3)")
    println("=====================================================================================")
    val sampleNft = BitcoinWire.sha256("ERGO_BTC_SPV_RELAY_DEMO_V1".getBytes("UTF-8"))
    val (relayTree, relayBytes) =
      BitcoinSpvContracts.compileV6(BitcoinSpvContracts.BitcoinHeaderRelayScript, BitcoinSpvContracts.relayEnv(sampleNft))
    val (escrowTree, escrowBytes) =
      BitcoinSpvContracts.compileV6(BitcoinSpvContracts.BitcoinSpvEscrowScript, BitcoinSpvContracts.escrowEnv(sampleNft))
    val (lockTree, lockBytes) =
      BitcoinSpvContracts.compileV6(BitcoinSpvContracts.CashToBtcOnrampLockScript, BitcoinSpvContracts.onrampLockEnv(sampleNft))
    val (offerTree, offerBytes) =
      BitcoinSpvContracts.compileV6(BitcoinSpvContracts.CashToBtcOnrampOfferScript, BitcoinSpvContracts.onrampOfferEnv(sampleNft, Blake2b256.hash(lockBytes)))

    println(f"[BitcoinHeaderRelay]    ErgoTree = ${relayBytes.length}%4d B | Mainnet P2S: ${BitcoinSpvContracts.p2sAddress(relayTree, mainnet = true).take(28)}...")
    println(f"[BitcoinSpvEscrow]      ErgoTree = ${escrowBytes.length}%4d B | Mainnet P2S: ${BitcoinSpvContracts.p2sAddress(escrowTree, mainnet = true).take(28)}...")
    println(f"[CashToBtcOnrampLock]   ErgoTree = ${lockBytes.length}%4d B | Mainnet P2S: ${BitcoinSpvContracts.p2sAddress(lockTree, mainnet = true).take(28)}...")
    println(f"[CashToBtcOnrampOffer]  ErgoTree = ${offerBytes.length}%4d B | Mainnet P2S: ${BitcoinSpvContracts.p2sAddress(offerTree, mainnet = true).take(28)}...")

    val realHeaders = Seq(
      0 -> BitcoinWire.parseHeader(BitcoinWire.MainnetGenesisRaw80),
      1 -> BitcoinWire.parseHeader(BitcoinWire.MainnetBlock1Raw80),
      2 -> BitcoinWire.parseHeader(BitcoinWire.MainnetBlock2Raw80),
      3 -> BitcoinWire.parseHeader(BitcoinWire.MainnetBlock3Raw80)
    )
    println("\nReal Bitcoin Mainnet Header Verification (Genesis #0 .. Block #3):")
    var cumWork = BigInt(0)
    realHeaders.foreach { case (h, hdr) =>
      val target = BitcoinWire.decodeCompactTarget(hdr.nBits).get
      val work   = BitcoinWire.headerWork(target)
      val workS  = BitcoinWire.headerWorkSigned256Formula(target)
      require(work == workS && hdr.hashNumericBE <= target)
      cumWork += work
      println(s"  Block #$h: ${hdr.displayHash} | nBits=0x${hdr.nBits.toHexString} | work=$work | cumWork=$cumWork")
    }
  }

  private def runPrintJsTemplates(): Unit = {
    val sentinel     = Base16.decode(TemplateSentinelNftHex).get
    val lockSentinel = Base16.decode(TemplateSentinelLockHashHex).get
    val (relayTree, relayBytes)  = BitcoinSpvContracts.compileV6(BitcoinSpvContracts.BitcoinHeaderRelayScript, BitcoinSpvContracts.relayEnv(sentinel))
    val (escrowTree, escrowBytes) = BitcoinSpvContracts.compileV6(BitcoinSpvContracts.BitcoinSpvEscrowScript, BitcoinSpvContracts.escrowEnv(sentinel))
    val (lockTree, lockBytes)   = BitcoinSpvContracts.compileV6(BitcoinSpvContracts.CashToBtcOnrampLockScript, BitcoinSpvContracts.onrampLockEnv(sentinel))
    val (offerTree, offerBytes)  = BitcoinSpvContracts.compileV6(BitcoinSpvContracts.CashToBtcOnrampOfferScript, BitcoinSpvContracts.onrampOfferEnv(sentinel, lockSentinel))
    val relayHex  = Base16.encode(relayBytes)
    val escrowHex = Base16.encode(escrowBytes)
    val lockHex   = Base16.encode(lockBytes)
    val offerHex  = Base16.encode(offerBytes)
    val lockTemplateHash  = Base16.encode(Blake2b256.hash(lockTree.template))
    val offerTemplateHash = Base16.encode(Blake2b256.hash(offerTree.template))
    val rCount  = relayHex.sliding(TemplateSentinelNftHex.length).count(_ == TemplateSentinelNftHex)
    val eCount  = escrowHex.sliding(TemplateSentinelNftHex.length).count(_ == TemplateSentinelNftHex)
    val lCount  = lockHex.sliding(TemplateSentinelNftHex.length).count(_ == TemplateSentinelNftHex)
    val o1Count = offerHex.sliding(TemplateSentinelNftHex.length).count(_ == TemplateSentinelNftHex)
    val o2Count = offerHex.sliding(TemplateSentinelLockHashHex.length).count(_ == TemplateSentinelLockHashHex)
    require(rCount == 1 && eCount == 1 && lCount == 1 && o1Count == 1 && o2Count == 1,
      s"Expected sentinels once each (relay=$rCount, escrow=$eCount, lock=$lCount, offerNft=$o1Count, offerLock=$o2Count)")
    println(s"RELAY_TEMPLATE_HEX=$relayHex")
    println(s"ESCROW_TEMPLATE_HEX=$escrowHex")
    println(s"ONRAMP_LOCK_TEMPLATE_HEX=$lockHex")
    println(s"ONRAMP_OFFER_TEMPLATE_HEX=$offerHex")
    println(s"ONRAMP_LOCK_TEMPLATE_HASH=$lockTemplateHash")
    println(s"ONRAMP_OFFER_TEMPLATE_HASH=$offerTemplateHash")
  }

  private def httpGet(client: HttpClient, url: String): String = {
    val req = HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(15)).GET().build()
    val res = client.send(req, HttpResponse.BodyHandlers.ofString())
    require(res.statusCode() == 200, s"GET $url -> HTTP ${res.statusCode()}: ${res.body().take(180)}")
    res.body().trim
  }

  private def runVerifyBtcTx(args: Array[String]): Unit = {
    val txid = args.headOption.getOrElse("f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16").trim.toLowerCase
    val voutIdx = args.indexOf("--vout") match {
      case i if i >= 0 && i + 1 < args.length => args(i + 1).toInt
      case _                                  => 0
    }
    val apiBase = args.indexOf("--api") match {
      case i if i >= 0 && i + 1 < args.length => args(i + 1).stripSuffix("/")
      case _                                  => "https://blockstream.info/api"
    }

    val client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build()
    println("=====================================================================================")
    println(s"  ERGO L1 LIVE BITCOIN MAINNET TX VERIFIER (Sigma v6, treeVersion=3)")
    println(s"  BTC TxID: $txid | vout=$voutIdx | api=$apiBase")
    println("=====================================================================================")

    val txJson    = httpGet(client, s"$apiBase/tx/$txid")
    val blkHeight = """"block_height"\s*:\s*(\d+)""".r.findFirstMatchIn(txJson).getOrElse(sys.error("Unconfirmed or unknown tx")).group(1).toInt
    val blkHash   = """"block_hash"\s*:\s*"([0-9a-fA-F]{64})"""".r.findFirstMatchIn(txJson).get.group(1)

    val rawTxHex      = httpGet(client, s"$apiBase/tx/$txid/hex")
    val rawTxBytes    = Base16.decode(rawTxHex).get
    val strippedTx    = BitcoinWire.stripSegWitWitness(rawTxBytes)
    val computedTxid  = BitcoinWire.toDisplayHex(BitcoinWire.doubleSha256(strippedTx))
    require(computedTxid.equalsIgnoreCase(txid), s"Stripped txid mismatch: $computedTxid != $txid")

    // Parse vout satoshis & scriptPubKey from strippedTx
    val (inCnt, afterInCnt) = BitcoinWire.readCompactSize(strippedTx, 4)
    var off = afterInCnt
    var ii = 0L
    while (ii < inCnt) {
      off += 36
      val (sLen, a) = BitcoinWire.readCompactSize(strippedTx, off)
      off = a + sLen.toInt + 4
      ii += 1L
    }
    val (outCnt, afterOutCnt) = BitcoinWire.readCompactSize(strippedTx, off)
    require(inCnt >= 1 && inCnt <= 16 && outCnt >= 1 && outCnt <= 16, s"Escrow script supports 1..16 inputs/outputs (got in=$inCnt, out=$outCnt)")
    require(voutIdx >= 0 && voutIdx < outCnt.toInt, s"vout=$voutIdx out of range [0, $outCnt)")
    off = afterOutCnt
    var targetSats = 0L
    var targetSpk  = Array.emptyByteArray
    var oi = 0
    while (oi < outCnt.toInt) {
      var s = 0L
      for (b <- 0 until 8) s |= ((strippedTx(off + b) & 0xffL) << (b * 8))
      off += 8
      val (spkLen, a) = BitcoinWire.readCompactSize(strippedTx, off)
      val spk = java.util.Arrays.copyOfRange(strippedTx, a, a + spkLen.toInt)
      off = a + spkLen.toInt
      if (oi == voutIdx) { targetSats = s; targetSpk = spk }
      oi += 1
    }

    val mpJson   = httpGet(client, s"$apiBase/tx/$txid/merkle-proof")
    val txPos    = """"pos"\s*:\s*(\d+)""".r.findFirstMatchIn(mpJson).get.group(1).toLong
    val txSibs   = """"merkle"\s*:\s*\[([^\]]*)\]""".r.findFirstMatchIn(mpJson).get.group(1)
      .split(",").map(_.trim.stripPrefix("\"").stripSuffix("\"")).filter(_.nonEmpty).flatMap(BitcoinWire.fromDisplayHex)

    val cbTxid    = httpGet(client, s"$apiBase/block/$blkHash/txid/0")
    val cbRawHex  = httpGet(client, s"$apiBase/tx/$cbTxid/hex")
    val cbStripped = BitcoinWire.stripSegWitWitness(Base16.decode(cbRawHex).get)
    val cbMpJson  = httpGet(client, s"$apiBase/tx/$cbTxid/merkle-proof")
    val cbSibs    = """"merkle"\s*:\s*\[([^\]]*)\]""".r.findFirstMatchIn(cbMpJson).get.group(1)
      .split(",").map(_.trim.stripPrefix("\"").stripSuffix("\"")).filter(_.nonEmpty).flatMap(BitcoinWire.fromDisplayHex)

    // Fetch real headers [H-11 .. H+2]
    val winStart = math.max(0, blkHeight - 11)
    val headers = (winStart to (blkHeight + 2)).map { h =>
      val hh  = httpGet(client, s"$apiBase/block-height/$h")
      val raw = Base16.decode(httpGet(client, s"$apiBase/block/$hh/header")).get
      h -> BitcoinWire.parseHeader(raw)
    }.toMap

    val anchorH = blkHeight - 1
    val anchor  = headers(anchorH)
    val h0      = headers(blkHeight)
    val h1      = headers(blkHeight + 1)
    val h2      = headers(blkHeight + 2)
    val mtpWin  = (winStart to anchorH).map(h => headers(h).nTime).toArray

    val wAnchor = BitcoinWire.headerWork(BitcoinWire.decodeCompactTarget(anchor.nBits).get)
    val w0      = wAnchor + BitcoinWire.headerWork(BitcoinWire.decodeCompactTarget(h0.nBits).get)
    val w1      = w0 + BitcoinWire.headerWork(BitcoinWire.decodeCompactTarget(h1.nBits).get)
    val w2      = w1 + BitcoinWire.headerWork(BitcoinWire.decodeCompactTarget(h2.nBits).get)

    val relayNft = BitcoinWire.sha256(("ERGO_LIVE_BTC_TX_" + txid).getBytes("UTF-8"))
    val (relayTree, relayBytes)   = BitcoinSpvContracts.compileV6(BitcoinSpvContracts.BitcoinHeaderRelayScript, BitcoinSpvContracts.relayEnv(relayNft))
    val (escrowTree, escrowBytes) = BitcoinSpvContracts.compileV6(BitcoinSpvContracts.BitcoinSpvEscrowScript, BitcoinSpvContracts.escrowEnv(relayNft))

    val avl     = new BitcoinWire.BitcoinHeaderAvlProver()
    val initAvl = avl.bootstrapAnchor(anchorH, anchor, wAnchor)
    val (postAvl, insProof) = avl.insertBatch(blkHeight, Seq(h0 -> w0, h1 -> w1, h2 -> w2)).get
    val lookupProof         = avl.proveLookup(blkHeight).get

    // Verify BOTH BitcoinHeaderRelay (0 B proof) AND BitcoinSpvEscrow (dataInputs(0), 0 B proof) on real SigmaPropVerifier 6.0.3!
    val dummyId: ModifierId = bytesToId(BitcoinWire.sha256("LIVE_BTC_VERIFY_TX".getBytes("UTF-8")))
    def preHdr(h: Int): CPreHeader = CPreHeader(3.toByte, BitcoinWire.sha256(BitcoinWire.be64(h.toLong)).toColl, 1764500000000L, 19857408L, h, CGroupElement(CryptoConstants.dlogGroup.generator), Array[Byte](0, 0, 0).toColl)
    def verify(inBox: ErgoBox, outs: IndexedSeq[ErgoBoxCandidate], ext: ContextExtension, dataIns: IndexedSeq[ErgoBox] = IndexedSeq.empty): (Boolean, Long, Int) =
      VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
        val utx = new UnsignedErgoLikeTransaction(IndexedSeq(new UnsignedInput(inBox.id, ext)), dataIns.map(b => DataInput(b.id)), outs)
        def ctx(tx: ErgoLikeTransactionTemplate[_ <: UnsignedInput]) =
          new ErgoLikeContext(AvlTreeData.dummy, Colls.emptyColl[Header], preHdr(1900001), dataIns, IndexedSeq(inBox), tx, 0, ext, ValidationRules.currentSettings, 1_000_000L, 0L, VersionContext.V6SoftForkVersion)
        val prover   = new SigmaPropProver(Seq.empty)
        val verifier = new SigmaPropVerifier() { override type CTX = ErgoLikeContext }
        val pres     = prover.prove(inBox.ergoTree, ctx(utx), utx.messageToSign).get
        val pr       = ProverResult(pres.proof, ext)
        val stx      = utx.toSigned(IndexedSeq(pr))
        val (ok, cost) = verifier.verify(inBox.ergoTree, ctx(stx), pr, stx.messageToSign).get
        (ok, cost, pres.proof.length)
      }

    val tok: (TokenId, Long) = (Digest32Coll @@ relayNft.toColl, 1L)
    val relayBox0 = new ErgoBox(1_000_000_000L, relayTree, Colls.fromItems(tok), Map(
      R4 -> ByteArrayConstant(anchor.hashInternal),
      R5 -> LongArrayConstant(Array(anchorH.toLong, anchor.nBits, anchor.nTime)),
      R6 -> LongArrayConstant(mtpWin),
      R7 -> BigIntConstant(CBigInt(wAnchor.bigInteger)),
      R8 -> AvlTreeConstant(initAvl)
    ), dummyId, 0.toShort, 1900000)

    val postWin = (mtpWin.toSeq ++ Seq(h0.nTime, h1.nTime, h2.nTime)).takeRight(11).toArray
    val relaySucc = new ErgoBoxCandidate(1_000_000_000L, relayTree, 1900001, Colls.fromItems(tok), Map(
      R4 -> ByteArrayConstant(h2.hashInternal),
      R5 -> LongArrayConstant(Array((blkHeight + 2).toLong, h2.nBits, anchor.nTime)),
      R6 -> LongArrayConstant(postWin),
      R7 -> BigIntConstant(CBigInt(w2.bigInteger)),
      R8 -> AvlTreeConstant(postAvl)
    ))
    val relayExt = ContextExtension(Map(
      0.toByte -> ByteArrayConstant(h0.raw80 ++ h1.raw80 ++ h2.raw80),
      1.toByte -> ByteArrayConstant(insProof),
      2.toByte -> LongArrayConstant(Array(0L))
    ))
    val (relayOk, relayCost, relayPf) = verify(relayBox0, IndexedSeq(relaySucc), relayExt)
    require(relayOk && relayPf == 0, "BitcoinHeaderRelay verification failed!")

    val relayDataBox = new ErgoBox(1_000_000_000L, relayTree, Colls.fromItems(tok), relaySucc.additionalRegisters, dummyId, 1.toShort, 1900001)
    val buyerTree  = ErgoTree.fromProposition(ErgoTree.defaultHeaderWithVersion(VersionContext.V6SoftForkVersion), DLogProverInput.random().publicImage)
    val sellerTree = ErgoTree.fromProposition(ErgoTree.defaultHeaderWithVersion(VersionContext.V6SoftForkVersion), DLogProverInput.random().publicImage)
    val escrowBox = new ErgoBox(10_000_000_000L, escrowTree, Colls.emptyColl, Map(
      R4 -> ByteArrayConstant(targetSpk),
      R5 -> LongArrayConstant(Array(targetSats, 3L, 1950000L)),
      R6 -> ByteArrayConstant(Blake2b256.hash(buyerTree.bytes)),
      R7 -> ByteArrayConstant(Blake2b256.hash(sellerTree.bytes))
    ), dummyId, 2.toShort, 1900000)

    val cbLenBe = Array(((cbStripped.length >> 8) & 0xff).toByte, (cbStripped.length & 0xff).toByte)
    val claimExt = ContextExtension(Map(
      0.toByte -> ByteArrayConstant(strippedTx),
      1.toByte -> ByteArrayConstant(txSibs),
      2.toByte -> ByteArrayConstant(cbLenBe ++ cbStripped ++ cbSibs),
      3.toByte -> ByteArrayConstant(BitcoinWire.be64(blkHeight.toLong) ++ BitcoinWire.be64(txPos) ++ BitcoinWire.be64(voutIdx.toLong) ++ lookupProof)
    ))
    val payout = new ErgoBoxCandidate(10_000_000_000L, buyerTree, 1900001)
    val (claimOk, claimCost, claimPf) = verify(escrowBox, IndexedSeq(payout), claimExt, IndexedSeq(relayDataBox))
    require(claimOk && claimPf == 0, "BitcoinSpvEscrow verification failed!")

    println(s"  [BTC BLOCK]   #$blkHeight ($blkHash) | 3 confirmations verified (#$blkHeight..#${blkHeight + 2})")
    println(s"  [BTC TX]      in=$inCnt | out=$outCnt | stripped=${strippedTx.length} B (raw=${rawTxBytes.length} B, segwit=${rawTxBytes.length != strippedTx.length})")
    println(s"  [VOUT #$voutIdx]    $targetSats sats (${targetSats / 1e8} BTC) | scriptPubKey=${Base16.encode(targetSpk)}")
    println(s"  [CVE-12842]   paired coinbase=$cbTxid (${cbStripped.length} B) | identical Merkle depth=${txSibs.length / 32}")
    println(f"  [RELAY VER]   PASS=true | ErgoTree=${relayBytes.length} B | cost=$relayCost (${relayCost / 10000.0}%.2f%%) | proof=$relayPf B")
    println(f"  [ESCROW VER]  PASS=true | ErgoTree=${escrowBytes.length} B | cost=$claimCost (${claimCost / 10000.0}%.2f%%) | proof=$claimPf B | dataInputs(0)=relay")
    println("  RESULT: VERIFIED 100% GUARDIANLESSLY INSIDE ERGO SIGMA v6 (sigma-state 6.0.3)!")
  }

  private def jsonString(s: String): String =
    "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\r", "") + "\""

  private def runNodeParity(args: Array[String]): Unit = {
    val nodeUrl      = args.headOption.getOrElse("http://127.0.0.1:9052").stripSuffix("/")
    val sampleNftHex = Base16.encode(BitcoinWire.sha256("ERGO_BTC_SPV_RELAY_DEMO_V1".getBytes("UTF-8")))
    val powLimHex    = BitcoinWire.MainnetPowLimitHexBE
    val two254Hex    = Base16.encode(BitcoinWire.bigIntToBytes32BE(BitcoinWire.TwoTo254))

    val relaySrc =
      s"""{
         |  val relayNftId            = fromBase16("$sampleNftHex")
         |  val powLimit              = byteArrayToBigInt(fromBase16("$powLimHex"))
         |  val twoTo254              = byteArrayToBigInt(fromBase16("$two254Hex"))
         |  val minTopUp              = 100000000L
         |  val storageRentRefreshAge = 788400
         |${BitcoinSpvContracts.BitcoinHeaderRelayScript.stripPrefix("{")}""".stripMargin

    val escrowSrc =
      s"""{
         |  val relayNftId = fromBase16("$sampleNftHex")
         |${BitcoinSpvContracts.BitcoinSpvEscrowScript.stripPrefix("{")}""".stripMargin

    val minerHex = BitcoinSpvContracts.CanonicalMinerFeePropBytesHex
    val lockSrc =
      s"""{
         |  val relayNftId        = fromBase16("$sampleNftHex")
         |  val infPoint          = groupGenerator.exp(0.toBigInt)
         |  val minerFeePropBytes = fromBase16("$minerHex")
         |  val maxClaimFee       = ${BitcoinSpvContracts.DefaultMaxClaimFee}L
         |${BitcoinSpvContracts.CashToBtcOnrampLockScript.stripPrefix("{")}""".stripMargin

    val (_, lockLocalBytes) = BitcoinSpvContracts.compileV6(lockSrc)
    val lockHashHex         = Base16.encode(Blake2b256.hash(lockLocalBytes))
    val offerSrc =
      s"""{
         |  val relayNftId        = fromBase16("$sampleNftHex")
         |  val lockTreeHash      = fromBase16("$lockHashHex")
         |  val infPoint          = groupGenerator.exp(0.toBigInt)
         |  val minerFeePropBytes = fromBase16("$minerHex")
         |  val maxClaimFee       = ${BitcoinSpvContracts.DefaultMaxClaimFee}L
         |${BitcoinSpvContracts.CashToBtcOnrampOfferScript.stripPrefix("{")}""".stripMargin

    val contracts = Seq(
      "BitcoinHeaderRelay"   -> relaySrc,
      "BitcoinSpvEscrow"     -> escrowSrc,
      "CashToBtcOnrampLock"  -> lockSrc,
      "CashToBtcOnrampOffer" -> offerSrc
    )
    val client    = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build()

    contracts.foreach { case (name, src) =>
      val (localTree, localBytes) = BitcoinSpvContracts.compileV6(src)
      val localHex                = Base16.encode(localBytes)
      val localAddr               = BitcoinSpvContracts.p2sAddress(localTree, mainnet = false)

      val req1 = HttpRequest
        .newBuilder(URI.create(s"$nodeUrl/script/p2sAddress"))
        .timeout(Duration.ofSeconds(10))
        .header("Content-Type", "application/json")
        .POST(HttpRequest.BodyPublishers.ofString(s"""{"source": ${jsonString(src)}, "treeVersion": 3}"""))
        .build()
      val res1 = client.send(req1, HttpResponse.BodyHandlers.ofString())
      require(res1.statusCode() == 200, s"/script/p2sAddress HTTP ${res1.statusCode()}: ${res1.body()}")
      val nodeAddr = """"address"\s*:\s*"([^"]+)"""".r.findFirstMatchIn(res1.body()).get.group(1)

      val req2 = HttpRequest.newBuilder(URI.create(s"$nodeUrl/script/addressToTree/$nodeAddr")).GET().build()
      val res2 = client.send(req2, HttpResponse.BodyHandlers.ofString())
      require(res2.statusCode() == 200, s"/script/addressToTree HTTP ${res2.statusCode()}: ${res2.body()}")
      val nodeTreeHex = """"tree"\s*:\s*"([0-9a-fA-F]+)"""".r.findFirstMatchIn(res2.body()).get.group(1)

      val exact = nodeTreeHex.equalsIgnoreCase(localHex) && nodeAddr == localAddr
      println(f"  [$name%-22s] exactByteMatch=$exact%-5s | bytes=${localBytes.length}%4d | testnetP2S=${nodeAddr.take(24)}...")
      require(exact, s"Parity mismatch for $name!")
    }
    println("ALL 4/4 BITCOIN SPV & ONRAMP CONTRACTS VERIFIED 100% BYTE-FOR-BYTE AGAINST OFFICIAL ERGO v6 REFERENCE NODE!")
  }
}
