package ergo.spv

import scorex.util.encode.Base16
import java.net.URI
import java.net.http.{HttpClient, HttpRequest, HttpResponse}
import java.time.Duration

/**
  * CLI for `ergo-bitcoin-spv`:
  *   - `demo` (default): compiles both Sigma v6 contracts, prints mainnet P2S addresses, and verifies
  *     real Bitcoin mainnet Genesis..Block#3 PoW & exact 256-bit chainwork!
  *   - `node-parity <nodeBaseUrl>`: verifies 100% byte-for-byte ErgoTree & P2S address parity
  *     against an official Ergo v6 reference node (`/script/p2sAddress` treeVersion=3 + `/script/addressToTree`).
  */
object BitcoinSpvApp {

  def main(args: Array[String]): Unit = {
    args.headOption.getOrElse("demo").toLowerCase match {
      case "demo"        => runDemo()
      case "node-parity" => runNodeParity(args.drop(1))
      case other =>
        System.err.println(s"Unknown command: $other (expected demo | node-parity <url>)")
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

    println(f"[BitcoinHeaderRelay] ErgoTree = ${relayBytes.length}%4d B | Mainnet P2S: ${BitcoinSpvContracts.p2sAddress(relayTree, mainnet = true).take(28)}...")
    println(f"[BitcoinSpvEscrow]   ErgoTree = ${escrowBytes.length}%4d B | Mainnet P2S: ${BitcoinSpvContracts.p2sAddress(escrowTree, mainnet = true).take(28)}...")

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

    val contracts = Seq("BitcoinHeaderRelay" -> relaySrc, "BitcoinSpvEscrow" -> escrowSrc)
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
      println(f"  [$name%-20s] exactByteMatch=$exact%-5s | bytes=${localBytes.length}%4d | testnetP2S=${nodeAddr.take(24)}...")
      require(exact, s"Parity mismatch for $name!")
    }
    println("ALL 2/2 BITCOIN SPV CONTRACTS VERIFIED 100% BYTE-FOR-BYTE AGAINST OFFICIAL ERGO v6 REFERENCE NODE!")
  }
}
