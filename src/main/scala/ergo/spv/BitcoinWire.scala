package ergo.spv

import scorex.crypto.authds.{ADKey, ADValue}
import scorex.crypto.authds.avltree.batch.{BatchAVLProver, Insert, Lookup, Remove, Update}
import scorex.crypto.hash.{Blake2b256, Digest32}
import scorex.util.encode.Base16
import sigma.Extensions.ArrayOps
import sigma.data.{AvlTreeData, AvlTreeFlags}

import java.nio.{ByteBuffer, ByteOrder}
import java.security.MessageDigest
import scala.collection.mutable.ArrayBuffer
import scala.util.Try

/**
  * Canonical Bitcoin wire-format codec, PoW / compact nBits / exact 256-bit chainwork engine,
  * Merkle tree + paired coinbase prover (CVE-2017-12842 profile), real Bitcoin mainnet header
  * fixtures (Genesis #0 .. #3), and Ergo AVL+ header-registry prover (`AllOperationsAllowed 0x07`).
  *
  * Byte-order discipline:
  *   - All consensus hashes (`headerHash`, `prevBlockHash`, `merkleRoot`, `txid`) are stored in
  *     Bitcoin INTERNAL byte order (raw double-SHA256 output).
  *   - Human display-order hex (reversed 32 bytes) is strictly a projection helper (`toDisplayHex`).
  */
object BitcoinWire {

  val MaxBitcoinSupplySats: Long = 2_100_000_000_000_000L // 21,000,000 BTC * 1e8
  val MainnetPowLimitHexBE: String =
    "00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
  val MainnetPowLimit: BigInt = BigInt(MainnetPowLimitHexBE, 16)
  val TwoTo256: BigInt        = BigInt(1) << 256
  val TwoTo254: BigInt        = BigInt(1) << 254

  def sha256(data: Array[Byte]): Array[Byte] =
    MessageDigest.getInstance("SHA-256").digest(data)

  def doubleSha256(data: Array[Byte]): Array[Byte] =
    sha256(sha256(data))

  def reverseBytes(b: Array[Byte]): Array[Byte] = b.reverse

  def toDisplayHex(internal32: Array[Byte]): String = Base16.encode(internal32.reverse)

  def fromDisplayHex(displayHex: String): Array[Byte] = Base16.decode(displayHex).get.reverse

  def u32Le(v: Long): Array[Byte] = {
    val buf = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN)
    buf.putInt((v & 0xffffffffL).toInt)
    buf.array()
  }

  def u64Le(v: Long): Array[Byte] = {
    val buf = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN)
    buf.putLong(v)
    buf.array()
  }

  def be64(v: Long): Array[Byte] =
    ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(v).array()

  def readU32Le(bytes: Array[Byte], offset: Int): Long = {
    val b0 = bytes(offset) & 0xffL
    val b1 = bytes(offset + 1) & 0xffL
    val b2 = bytes(offset + 2) & 0xffL
    val b3 = bytes(offset + 3) & 0xffL
    b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)
  }

  /**
    * Read Bitcoin CompactSize varint at `offset`, returning `(value, nextOffset)`.
    */
  def readCompactSize(bytes: Array[Byte], offset: Int): (Long, Int) = {
    val first = bytes(offset) & 0xff
    if (first < 0xfd) (first.toLong, offset + 1)
    else if (first == 0xfd) {
      val v = (bytes(offset + 1) & 0xffL) | ((bytes(offset + 2) & 0xffL) << 8)
      (v, offset + 3)
    } else if (first == 0xfe) {
      (readU32Le(bytes, offset + 1), offset + 5)
    } else {
      val lo = readU32Le(bytes, offset + 1)
      val hi = readU32Le(bytes, offset + 5)
      (lo | (hi << 32), offset + 9)
    }
  }

  /**
    * Strip BIP-141 SegWit marker/flag and witness stacks from any serialized Bitcoin transaction,
    * returning the canonical stripped tx bytes whose `doubleSha256` equals the consensus `txid`!
    * Legacy (non-SegWit) transactions are returned unchanged.
    */
  def stripSegWitWitness(rawTx: Array[Byte]): Array[Byte] = {
    require(rawTx.length >= 10, s"Bitcoin tx too short: ${rawTx.length}")
    val isSegWit = (rawTx(4) & 0xff) == 0x00 && (rawTx(5) & 0xff) == 0x01
    if (!isSegWit) return rawTx.clone()

    val out = ArrayBuffer.empty[Byte]
    out ++= java.util.Arrays.copyOfRange(rawTx, 0, 4) // nVersion
    var off = 6
    val (inCnt, afterInCnt) = readCompactSize(rawTx, off)
    out ++= java.util.Arrays.copyOfRange(rawTx, off, afterInCnt)
    off = afterInCnt
    var i = 0L
    while (i < inCnt) {
      val start = off
      off += 36 // prevTxid(32) + prevVout(4)
      val (sLen, afterSLen) = readCompactSize(rawTx, off)
      off = afterSLen + sLen.toInt + 4 // scriptSig + nSequence
      out ++= java.util.Arrays.copyOfRange(rawTx, start, off)
      i += 1L
    }
    val (outCnt, afterOutCnt) = readCompactSize(rawTx, off)
    out ++= java.util.Arrays.copyOfRange(rawTx, off, afterOutCnt)
    off = afterOutCnt
    var j = 0L
    while (j < outCnt) {
      val start = off
      off += 8 // satoshis
      val (spkLen, afterSpkLen) = readCompactSize(rawTx, off)
      off = afterSpkLen + spkLen.toInt
      out ++= java.util.Arrays.copyOfRange(rawTx, start, off)
      j += 1L
    }
    // Skip witness stacks (1 stack per input)
    var w = 0L
    while (w < inCnt) {
      val (itemCnt, afterItemCnt) = readCompactSize(rawTx, off)
      off = afterItemCnt
      var k = 0L
      while (k < itemCnt) {
        val (itemLen, afterItemLen) = readCompactSize(rawTx, off)
        off = afterItemLen + itemLen.toInt
        k += 1L
      }
      w += 1L
    }
    require(off + 4 == rawTx.length, s"Malformed SegWit tx: expected lockTime at $off, len=${rawTx.length}")
    out ++= java.util.Arrays.copyOfRange(rawTx, off, off + 4) // nLockTime
    out.toArray
  }

  def encodeCompactSize(n: Long): Array[Byte] = {
    require(n >= 0L, s"Negative CompactSize: $n")
    if (n < 0xfdL) Array(n.toByte)
    else if (n <= 0xffffL) Array(0xfd.toByte, (n & 0xff).toByte, ((n >> 8) & 0xff).toByte)
    else if (n <= 0xffffffffL) Array(0xfe.toByte) ++ u32Le(n)
    else Array(0xff.toByte) ++ u64Le(n)
  }

  /**
    * Decode Bitcoin Core compact `nBits` (unsigned 32-bit) into exact 256-bit target.
    * Rejects negative bit (`0x00800000`), zero mantissa, and overflow beyond 32 bytes.
    */
  def decodeCompactTarget(nBits: Long, powLimit: BigInt = MainnetPowLimit): Option[BigInt] = {
    val exp      = ((nBits >>> 24) & 0xffL).toInt
    val mantissa = nBits & 0x007fffffL
    val negBit   = (nBits & 0x00800000L) != 0L
    if (mantissa == 0L || negBit) return None
    if (exp > 32) return None
    val target =
      if (exp <= 3) BigInt(mantissa >>> (8 * (3 - exp)))
      else BigInt(mantissa) << (8 * (exp - 3))
    if (target <= 0 || target >= TwoTo256 || target > powLimit) None
    else Some(target)
  }

  /**
    * Encode a positive 256-bit target into Bitcoin Core canonical compact `nBits` (`arith_uint256::GetCompact`).
    */
  def encodeCompactTarget(target: BigInt): Long = {
    require(target > 0 && target < TwoTo256, s"Invalid target: $target")
    val raw = target.toByteArray
    // Strip leading sign 0x00 byte if present
    val mag = if (raw.length > 1 && raw(0) == 0.toByte) raw.drop(1) else raw
    var size = mag.length
    var compact: Long =
      if (size <= 3) {
        var v = 0L
        for (b <- mag) v = (v << 8) | (b & 0xffL)
        v << (8 * (3 - size))
      } else {
        ((mag(0) & 0xffL) << 16) | ((mag(1) & 0xffL) << 8) | (mag(2) & 0xffL)
      }
    if ((compact & 0x00800000L) != 0L) {
      compact >>>= 8
      size += 1
    }
    ((size.toLong & 0xffL) << 24) | (compact & 0x007fffffL)
  }

  /** Exact Bitcoin Core 2016-block difficulty retarget calculation (`CalculateNextWorkRequired`). */
  def computeNextRetargetNBits(
      prevNBits: Long,
      epochStartTime: Long,
      prevTime: Long,
      powLimit: BigInt = MainnetPowLimit
  ): Long = {
    val rawSpan     = prevTime - epochStartTime
    val clampedSpan = math.max(302_400L, math.min(4_838_400L, rawSpan))
    val oldTarget   = decodeCompactTarget(prevNBits, powLimit).get
    val calcTarget  = (oldTarget * BigInt(clampedSpan)) / BigInt(1_209_600L)
    val bounded     = if (calcTarget > powLimit) powLimit else calcTarget
    encodeCompactTarget(bounded)
  }

  /** Exact 32-byte big-endian representation of an unsigned 256-bit integer. */
  def bigIntToBytes32BE(v: BigInt): Array[Byte] = {
    require(v >= 0 && v < TwoTo256, s"Out of uint256 range: $v")
    val raw = v.toByteArray
    val out = new Array[Byte](32)
    if (raw.length <= 32) System.arraycopy(raw, 0, out, 32 - raw.length, raw.length)
    else System.arraycopy(raw, raw.length - 32, out, 0, 32)
    out
  }

  /**
    * Exact Bitcoin Core `GetBlockProof` per-header work: `floor(2^256 / (target + 1))`.
    * Matches the exact overflow-free signed-256-bit ErgoScript identity:
    *   `val q = (2^254) / (target + 1); val r = (2^254) % (target + 1); q * 4 + (r * 4) / (target + 1)`
    */
  def headerWork(target: BigInt): BigInt = {
    val denom = target + 1
    TwoTo256 / denom
  }

  def headerWorkSigned256Formula(target: BigInt): BigInt = {
    val denom = target + 1
    val q     = TwoTo254 / denom
    val r     = TwoTo254 % denom
    (q * 4) + ((r * 4) / denom)
  }

  /** Bitcoin Core MedianTimePast: median of up to the previous 11 block timestamps. */
  def medianTimePast(recentTimestamps: Seq[Long]): Long = {
    require(recentTimestamps.nonEmpty && recentTimestamps.size <= 11)
    val sorted = recentTimestamps.sorted
    sorted(sorted.size / 2)
  }

  case class ParsedHeader(
      raw80: Array[Byte],
      version: Long,
      prevHashInternal: Array[Byte],
      merkleRootInternal: Array[Byte],
      nTime: Long,
      nBits: Long,
      nonce: Long,
      hashInternal: Array[Byte]
  ) {
    def hashNumericBE: BigInt = BigInt(1, hashInternal.reverse)
    def displayHash: String   = toDisplayHex(hashInternal)
  }

  def parseHeader(raw80: Array[Byte]): ParsedHeader = {
    require(raw80.length == 80, s"Bitcoin header must be exactly 80 bytes, got ${raw80.length}")
    ParsedHeader(
      raw80 = raw80.clone(),
      version = readU32Le(raw80, 0),
      prevHashInternal = java.util.Arrays.copyOfRange(raw80, 4, 36),
      merkleRootInternal = java.util.Arrays.copyOfRange(raw80, 36, 68),
      nTime = readU32Le(raw80, 68),
      nBits = readU32Le(raw80, 72),
      nonce = readU32Le(raw80, 76),
      hashInternal = doubleSha256(raw80)
    )
  }

  def buildHeader(
      version: Long,
      prevHashInternal: Array[Byte],
      merkleRootInternal: Array[Byte],
      nTime: Long,
      nBits: Long,
      nonce: Long
  ): Array[Byte] = {
    require(prevHashInternal.length == 32 && merkleRootInternal.length == 32)
    u32Le(version) ++ prevHashInternal ++ merkleRootInternal ++ u32Le(nTime) ++ u32Le(nBits) ++ u32Le(nonce)
  }

  /** Mine a valid 80-byte synthetic Bitcoin header at a given compact `nBits` (e.g. fast test difficulty). */
  def mineSyntheticHeader(
      prevHashInternal: Array[Byte],
      merkleRootInternal: Array[Byte],
      nTime: Long,
      nBits: Long,
      powLimit: BigInt = MainnetPowLimit,
      version: Long = 0x20000000L
  ): ParsedHeader = {
    val target = decodeCompactTarget(nBits, powLimit).getOrElse(throw new IllegalArgumentException(s"Invalid nBits: $nBits"))
    var nonce  = 0L
    while (nonce <= 0xffffffffL) {
      val raw = buildHeader(version, prevHashInternal, merkleRootInternal, nTime, nBits, nonce)
      val h   = parseHeader(raw)
      if (h.hashNumericBE <= target) return h
      nonce += 1L
    }
    throw new RuntimeException("Nonce exhausted during synthetic header mining")
  }

  // =================================================================================================
  // Real Bitcoin Mainnet Canonical 80-Byte Headers (Genesis #0 .. Block #3)
  // Source: Bitcoin Core mainnet chainparams / mainnet blocks 0..3
  // =================================================================================================
  val MainnetGenesisRaw80: Array[Byte] = Base16
    .decode(
      "010000000000000000000000000000000000000000000000000000000000000000000000" +
        "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a" +
        "29ab5f49ffff001d1dac2b7c"
    )
    .get

  val MainnetBlock1Raw80: Array[Byte] = Base16
    .decode(
      "010000006fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000" +
        "982051fd1e4ba744bbbe680e1fee14677ba1a3c3540bf7b1cdb606e857233e0e" +
        "61bc6649ffff001d01e36299"
    )
    .get

  val MainnetBlock2Raw80: Array[Byte] = Base16
    .decode(
      "010000004860eb18bf1b1620e37e9490fc8a427514416fd75159ab86688e9a8300000000" +
        "d5fdcc541e25de1c7a5addedf24858b8bb665c9f36ef744ee42c316022c90f9b" +
        "b0bc6649ffff001d08d2bd61"
    )
    .get

  val MainnetBlock3Raw80: Array[Byte] = Base16
    .decode(
      "01000000bddd99ccfda39da1b108ce1a5d70038d0a967bacb68b6b63065f626a00000000" +
        "44f672226090d85db9a9f2fbfe5f0f9609b387af7be5b7fbb7a1767c831c9e99" +
        "5dbe6649ffff001d05e0ed6d"
    )
    .get

  // Real Bitcoin Mainnet first historical difficulty retarget (#30,240 -> #32,255 -> #32,256: 0x1d00ffff -> 0x1d00d86a)
  val MainnetBlock30240Raw80: Array[Byte] = Base16
    .decode("01000000e6bf7fd7f7790a63786faa878d0dc7fd8f2ff365732e45862c66075100000000700d342f65c7b6834dffb615358a1897016f0448913372190cbe3d27a4b53355b1512b4bffff001dbfb02519")
    .get
  val MainnetRetarget32245To32256: Seq[(Int, Array[Byte])] = Seq(
    32245 -> Base16.decode("01000000817adcbac91f3f18e01658eabd8cc0733b56349200438512078bd7e40000000021bd3a279bd5867929a02853c01a9d6f5a6502d105843c90a5c17b5bf6fa7816a6d33a4bffff001d4fdba401").get,
    32246 -> Base16.decode("0100000064677842d317ddf4dcb6dd615137da6e39c09189be7efbc35418d6f20000000017a00ad259ce94ec23f0d220d010a2ad948e6d9655d1b950d7fc132753a1568a7dd53a4bffff001d1315f608").get,
    32247 -> Base16.decode("01000000d3861016c6fea1c6e3ab618482da6262a3f16e1a4295fc4d99ddd10200000000b45721dd740db05ed842cfb012dec18083508b851d1ce6c281b4e011d843e96acddf3a4bffff001dddd6332f").get,
    32248 -> Base16.decode("0100000062f481d3ac76c0464800c12b32a724aa05b85aefb735f104407c7643000000004b7a6e15f0331c1619d739d5ddbfedc10208b09c7e44543a7f8450a6cb13049d57e03a4bffff001deada8502").get,
    32249 -> Base16.decode("01000000de07b0f62ba82662b23f920a8429f019731043affa17819e4b23dcd4000000009bed3868aee66f1babd0aced30ea3c4272265e9032758b65b6f9ff50960ff384b6e03a4bffff001da8beb001").get,
    32250 -> Base16.decode("01000000bfeeabd547eb6fc8fa4152725030d8ca0e03ce03f912700601fa3ad2000000000cfc1c060eea439947fb50b9f082ef626f66608cd32b2c93604e8c05caabda96f1e13a4bffff001d5a661f02").get,
    32251 -> Base16.decode("0100000019179cf0fe8ef7d751e007c11dd8097d77d52d126f1afea9c7f83129000000003c5e7fd03948b4e413c69bcbf6208d407910d9d3e0bdde65c572d46e14b526f146e23a4bffff001d9e369a01").get,
    32252 -> Base16.decode("01000000a90a01b124aa4ab2a31923511e138939a4053a5f3f2be7186e820d3600000000fb6e3ed118edc6171a2e50a8484ba7c33fe6bd6efb49e90b8b7d0b0ea5e800b862e23a4bffff001d6db69d00").get,
    32253 -> Base16.decode("010000002d5d7f4a4dad16f92e4b59d1903f34cc6acf40254f64718f32b25e3d00000000c2a630dbfefd5a55a939d39388d1daad1ff2ca22de59ddfd1464b494e61acb0410e93a4bffff001de3c38c1e").get,
    32254 -> Base16.decode("01000000672ae405fdb9e4f2a37ffa660a328e138fa08a9ac7ae99382aee270e00000000342fedae2d72975552ac0797556817d11006ec322e2bf97ce88f91caf39525794fe93a4bffff001d94282401").get,
    32255 -> Base16.decode("0100000049c1daab3b6536ff1b2633c3a316a6e06ec287676cdeec4ca7baae6b00000000ac10b36b8f354b3353207de15940a5edbc05bb8364af75b4b5409e7823f2b48923ec3a4bffff001dbd5fa412").get,
    32256 -> Base16.decode("010000004b0360d834a330ec7833e30e1f523ee05a0793361e29a73421964f980000000027b64a020af294e903feed93768705336a20090612a043f47af462a2f5e5b564f8ee3a4b6ad8001dd3a43707").get
  )

  // =================================================================================================
  // Canonical Stripped Bitcoin Transaction Builder (no-witness serialization for txid & Merkle leaf)
  // =================================================================================================
  case class TxIn(prevTxidInternal: Array[Byte], prevVout: Long, scriptSig: Array[Byte], sequence: Long = 0xffffffffL)
  case class TxOut(valueSats: Long, scriptPubKey: Array[Byte])

  def serializeStrippedTx(version: Long, inputs: Seq[TxIn], outputs: Seq[TxOut], lockTime: Long = 0L): Array[Byte] = {
    val out = ArrayBuffer.empty[Byte]
    out ++= u32Le(version)
    out ++= encodeCompactSize(inputs.size.toLong)
    inputs.foreach { in =>
      require(in.prevTxidInternal.length == 32)
      out ++= in.prevTxidInternal
      out ++= u32Le(in.prevVout)
      out ++= encodeCompactSize(in.scriptSig.length.toLong)
      out ++= in.scriptSig
      out ++= u32Le(in.sequence)
    }
    out ++= encodeCompactSize(outputs.size.toLong)
    outputs.foreach { o =>
      require(o.valueSats >= 0L && o.valueSats <= MaxBitcoinSupplySats)
      out ++= u64Le(o.valueSats)
      out ++= encodeCompactSize(o.scriptPubKey.length.toLong)
      out ++= o.scriptPubKey
    }
    out ++= u32Le(lockTime)
    out.toArray
  }

  /** Standard Bitcoin P2WPKH scriptPubKey (`0x00 0x14 <20-byte-hash>`). */
  def p2wpkhScript(pubKeyHash20: Array[Byte]): Array[Byte] = {
    require(pubKeyHash20.length == 20)
    Array(0x00.toByte, 0x14.toByte) ++ pubKeyHash20
  }

  /** Standard Bitcoin Taproot P2TR scriptPubKey (`0x51 0x20 <32-byte-xonly-key>`). */
  def p2trScript(xOnlyKey32: Array[Byte]): Array[Byte] = {
    require(xOnlyKey32.length == 32)
    Array(0x51.toByte, 0x20.toByte) ++ xOnlyKey32
  }

  /**
    * Build a canonical stripped Bitcoin coinbase transaction matching the 5 CVE-2017-12842 predicates:
    *   size >= 42, size != 64, byte 4 == 0x01, bytes 5..36 == 0x00*32, bytes 37..40 == 0xffffffff.
    */
  def buildCanonicalCoinbaseTx(blockHeight: Int, rewardSats: Long, minerScript: Array[Byte]): Array[Byte] = {
    val heightScript = Array(0x03.toByte, (blockHeight & 0xff).toByte, ((blockHeight >> 8) & 0xff).toByte, ((blockHeight >> 16) & 0xff).toByte) ++
      "ERGO_SPV_CB".getBytes("UTF-8")
    val cbIn = TxIn(new Array[Byte](32), 0xffffffffL, heightScript, 0xffffffffL)
    val raw  = serializeStrippedTx(2L, Seq(cbIn), Seq(TxOut(rewardSats, minerScript)), 0L)
    require(raw.length >= 42 && raw.length != 64, s"Invalid coinbase length: ${raw.length}")
    raw
  }

  // =================================================================================================
  // Exact Bitcoin Merkle Tree (with odd-leaf duplication) + Branch Proof Encoder
  // =================================================================================================
  case class MerkleBranch(
      txIndex: Int,
      siblingsFlat: Array[Byte], // depth * 32 bytes
      depth: Int,
      rootInternal: Array[Byte]
  )

  def buildBitcoinMerkleTree(txidsInternal: Seq[Array[Byte]]): (Array[Byte], Vector[Vector[Array[Byte]]]) = {
    require(txidsInternal.nonEmpty && txidsInternal.forall(_.length == 32))
    val layers  = Vector.newBuilder[Vector[Array[Byte]]]
    var current = txidsInternal.toVector
    layers += current
    while (current.size > 1) {
      val padded = if (current.size % 2 == 1) current :+ current.last else current
      val next = (0 until padded.size by 2).map { i =>
        doubleSha256(padded(i) ++ padded(i + 1))
      }.toVector
      layers += next
      current = next
    }
    (current.head, layers.result())
  }

  def merkleProofForIndex(txidsInternal: Seq[Array[Byte]], txIndex: Int): MerkleBranch = {
    require(txIndex >= 0 && txIndex < txidsInternal.size)
    val (root, layers) = buildBitcoinMerkleTree(txidsInternal)
    val depth          = layers.size - 1
    val sibBuf         = ArrayBuffer.empty[Byte]
    var idx            = txIndex
    var lvl            = 0
    while (lvl < depth) {
      val layer  = layers(lvl)
      val sibIdx = if ((idx ^ 1) < layer.size) idx ^ 1 else idx // odd-leaf duplication rule!
      sibBuf ++= layer(sibIdx)
      idx = idx >> 1
      lvl += 1
    }
    MerkleBranch(txIndex, sibBuf.toArray, depth, root)
  }

  // =================================================================================================
  // Off-Chain Ergo AVL+ Bitcoin Header Registry Prover (`AllOperationsAllowed 0x07`)
  // Maps `key (8 bytes: be64(height)) -> value (96 bytes: blockHash(32B) || merkleRoot(32B) || cumWorkBE(32B))`
  // Storing exact 256-bit cumulative chainwork inside the AVL+ tree authenticates reorg ancestors!
  // =================================================================================================
  class BitcoinHeaderAvlProver {
    private val prover =
      new BatchAVLProver[Digest32, Blake2b256.type](keyLength = 8, valueLengthOpt = Some(96))

    private var activeHeaders = Map.empty[Int, (ParsedHeader, BigInt)]

    // Height key uses `height + 1L` because Ergo BatchAVLProver reserves all-zero key as -inf (Genesis height=0 -> key=1!)
    def heightKey(height: Int): ADKey = ADKey @@ be64(height.toLong + 1L)

    def encodeValue(h: ParsedHeader, cumWork: BigInt): ADValue =
      ADValue @@ (h.hashInternal ++ h.merkleRootInternal ++ bigIntToBytes32BE(cumWork))

    def currentTreeData: AvlTreeData =
      AvlTreeData(
        digest = prover.digest.toColl,
        treeFlags = AvlTreeFlags.AllOperationsAllowed,
        keyLength = 8,
        valueLengthOpt = Some(96)
      )

    /** Bootstrap genesis/anchor header before deploying the relay box (discards bootstrap proof). */
    def bootstrapAnchor(height: Int, header: ParsedHeader, cumWork: BigInt): AvlTreeData = {
      prover.performOneOperation(Insert(heightKey(height), encodeValue(header, cumWork))).get
      val _ = prover.generateProof()
      activeHeaders = activeHeaders.updated(height, (header, cumWork))
      currentTreeData
    }

    /** Append a batch of consecutive headers (heights `startHeight .. startHeight + headers.size - 1`). */
    def insertBatch(startHeight: Int, headersWithWork: Seq[(ParsedHeader, BigInt)]): Try[(AvlTreeData, Array[Byte])] = Try {
      headersWithWork.zipWithIndex.foreach { case ((hdr, work), i) =>
        val h = startHeight + i
        prover.performOneOperation(Insert(heightKey(h), encodeValue(hdr, work))).get
        activeHeaders = activeHeaders.updated(h, (hdr, work))
      }
      val proof = prover.generateProof()
      (currentTreeData, proof)
    }

    /** Prove lookup of one height in `headersTree` (for SPV Escrow `dataInputs(0)` or Reorg anchor). */
    def proveLookup(height: Int): Try[Array[Byte]] = Try {
      prover.performOneOperation(Lookup(heightKey(height))).get
      prover.generateProof()
    }

    /**
      * Reorg active chain from `forkHeight + 1` through `newTipHeight`:
      *   - Step 1: Lookup fork ancestor `forkHeight` (authenticates `forkHash` & `forkWork`)
      *   - Step 2: Update overlapping heights `(forkHeight + 1 .. min(oldTipHeight, forkHeight + newBranch.size))`
      *   - Step 3: Insert strictly higher new heights `(oldTipHeight + 1 .. forkHeight + newBranch.size)`
      */
    def proveReorg(
        forkHeight: Int,
        oldTipHeight: Int,
        newBranchWithWork: Seq[(ParsedHeader, BigInt)]
    ): Try[(AvlTreeData, Array[Byte], Array[Byte], Array[Byte])] = Try {
      require(newBranchWithWork.nonEmpty)
      prover.performOneOperation(Lookup(heightKey(forkHeight))).get
      val lookupProof = prover.generateProof()

      val overlapEnd  = math.min(oldTipHeight, forkHeight + newBranchWithWork.size)
      val updateCount = math.max(0, overlapEnd - forkHeight)
      val updateProof = if (updateCount > 0) {
        (0 until updateCount).foreach { i =>
          val h            = forkHeight + 1 + i
          val (hdr, work)  = newBranchWithWork(i)
          prover.performOneOperation(Update(heightKey(h), encodeValue(hdr, work))).get
          activeHeaders = activeHeaders.updated(h, (hdr, work))
        }
        prover.generateProof()
      } else Array.emptyByteArray

      val newTipHeight = forkHeight + newBranchWithWork.size
      val tailProof = if (newTipHeight > oldTipHeight) {
        (updateCount until newBranchWithWork.size).foreach { i =>
          val h           = forkHeight + 1 + i
          val (hdr, work) = newBranchWithWork(i)
          prover.performOneOperation(Insert(heightKey(h), encodeValue(hdr, work))).get
          activeHeaders = activeHeaders.updated(h, (hdr, work))
        }
        prover.generateProof()
      } else if (newTipHeight < oldTipHeight) {
        // Shorter higher-work reorg: remove orphaned height keys atomically so future appends never collide!
        ((newTipHeight + 1) to oldTipHeight).foreach { h =>
          prover.performOneOperation(Remove(heightKey(h))).get
          activeHeaders = activeHeaders - h
        }
        prover.generateProof()
      } else Array.emptyByteArray

      (currentTreeData, lookupProof, updateProof, tailProof)
    }

    def u16Be(n: Int): Array[Byte] = Array(((n >> 8) & 0xff).toByte, (n & 0xff).toByte)

    def packReorgProofs(lookupProof: Array[Byte], updateProof: Array[Byte], insertProof: Array[Byte]): Array[Byte] =
      u16Be(lookupProof.length) ++ lookupProof ++ u16Be(updateProof.length) ++ updateProof ++ insertProof
  }
}
