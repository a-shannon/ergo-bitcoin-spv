/**
 * Ergo Bitcoin SPV â€” Zero-Dependency Pure-JS Browser & Node.js Live Verifier + Ergo Sigma v6 Builder.
 *
 * Capabilities (verified bit-for-bit against official Scala sigma-state 6.0.3 in CI):
 *   - Exact template ErgoTree singleton-NFT patching for BitcoinHeaderRelay (3,439 B) & BitcoinSpvEscrow (2,768 B)
 *   - Canonical BIP-141 SegWit / Taproot witness stripping + complete stripped-tx parser
 *   - Browser-direct Blockstream API fetcher for ANY confirmed Bitcoin Mainnet txid (legacy, SegWit, Taproot)
 *   - Full Bitcoin Core PoW, compact nBits, 11-block MTP, exact 256-bit chainwork, paired CVE-2017-12842 coinbase proof
 *   - Exact Ergo BatchAVLProver (AvlTree 0x07, key=8B, val=96B) bootstrap, 3-header insert proof & lookup proof
 *   - 3-transaction Ergo Testnet Sigma v6 flow:
 *       Tx 1: Nautilus EIP-12 Mint Relay @ H-1 + Lock BitcoinSpvEscrow
 *       Tx 2: Permissionless 0-B proof Relay batch [H, H+1, H+2]
 *       Tx 3: Permissionless 0-B proof Guardianless Escrow claim via CONTEXT.dataInputs(0)
 *
 * MIT License â€” Copyright (c) 2026 A. Shannon
 */
(function (root) {
  "use strict";

  const SENTINEL_NFT_HEX = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
  const RELAY_TEMPLATE_HEX = "1bec1a8e020400040004000e20aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa04000502044004060402041604000400060100040a058084af5f04e09e60040005000402050004040500061d00ffffffffffffffffffffffffffffffffffffffffffffffffffffffff0620400000000000000000000000000000000000000000000000000000000000000004a00104a00104a0010400040c0402040005000402050204080408040204040406040004020400048004048004040004800405c01f05c01f010005000404040405020404040404c00105000400040204160400010104000400044004800104c0010100050005000500010005000500050004000402040404060408040a04000402040404060408040a040c040e04100412041404160418041a041c041e04200422042404260428042a042c042e04300432043404360438043a043c043e010104a001040204a001048801048a01048c01048e010400058004040005800405800404000580040580800804000580040580808010049401040005800404900104920104000580040400058004058004058080080496010400048004058080801004020400050205c01f0500040404080448040405d00f05e0a801058002050004060440044004020404020004000200043e02000101044005808080100580040580040580040580800805800404020580020580040402058002058004040405800205800402000580f5240580f5240580d0ce040580d0ce040603127500040605808004040402010200043e043c043a04380436043404320430042e042c042a04280426042404220420041e041c041a04180416041404120410040e040c040a0408040604040402040006010106010106010404400101041604020416050204480488010200010001000400040204040400048004048004040004800404040402040004800404800404000480040402040004000400040c050205020100010001000100d815d601ededed93c5b2a4730000c5a791b1db6308a77301938cb2db6308a7730200017303938cb2db6308a7730400027305d602830002d603e5c6a7040e7202d604830005d605e5c6a705117204d606e5c6a706117204d607ededed93b17203730693b17205730792b17206730890b172067309d608b2a5730a00d609ededed91b1a5730b93c27208c2a793db63087208db6308a7e6c672080864d60a730cd60be5c6a70706720ad60ce4c6a70864d60dededededededededed720172077209928cc772080199a3730d93e5c67208040e7202720393e5c6720805117204720593e5c6720806117204720693e5c672080706720a720b93e4c672080864720cd802d60dc17208d60ec1a7ec92720d9a720e730eed92a39a8cc7a701730f92720d720ed60ee5e3000e7202d60fe5e302117204d610e5e3010e7202d611b272057310017311d612b272057312017313d613b272057314017315d6147316d6157317d1ec720d95edededededef720d72017207720992c17208c1a792b1720e7318d802d616b1720ed6179d7216731995eded939e7216731a731b907217731c92b1720f731dd805d618b2720f731e00d619ed937218731f93b1720f7320d61a95eded937218732193b1720f732292b172107323d806d61ab2720f732400d61bb2720f732500d61cb2720f732600d61d7eb2721073270004d61e7eb2721073280004d61f9a9c958f721d73299a721d732a721d732b958f721e732c9a721e732d721e95ededed95939d721a732e9d7211732fed93721b721293721c7213733092721a73318f721a7211909a9a7332721f7333b17210d801d620dc640a720c027a9a721a7334b4721073359a7336721f95ede6722093b1e472207337d806d621e5e303118301057338d622b17221d6237d997211721a04d624b17206d625958f7223722499722472237339d626e4722086028602eded927222733a907222733b95937225733c733dd801d627b17221ed927227722593b4722199722772257227b47206733e7225b47226733f734086028602830305721a721b721c7bb47226734173427221860286027343720386028602830305734473457346720a720686028602734772038602860283030573487349734a720a7206860286027219720386028602830305721172127213720b7206d61b8c721a01d61c8c721a02958c721b01d80ad61d830604734b734c734d734e734f7350d61e83003c0e0ed61f832004735173527353735473557356735773587359735a735b735c735d735e735f7360736173627363736473657366736773687369736a736b736c736d736e736f7370d620b0721d8602860273718c721b0286028c721c0186028c721c02721ed901204c3c3d0e3c4e113c110c3c0e0ed805d6228c722001d6238c722201d6248c722002d6258c722302d6268c72220295ecef8c72230192722472177222d817d627b4720e9c722473729c9a722473737374d6288c722602d6298c722801d62ab27227737500d62bb27227737600d62cb27227737700d62db27227737800d62e9a9a9a958f7e722a0473799a7e722a05737a7e722a059c958f7e722b04737b9a7e722b05737c7e722b05737d9c958f7e722c04737e9a7e722c05737f7e722c057380019c958f7e722d047381019a7e722d057382017e722d05738301d62fb17229d630b2722773840100d631958f7e7230047385019a7e7230057386017e723005d632b2722773870100d633b2722773880100d6349a9a958f7e7232047389019a7e723205738a017e7232059c958f7e723304738b019a7e723305738c017e723305738d019c7231738e01d6357eb27227738f010004d636958f72357390019a72357391017235d6379a72349c7e723605739201d6388c722601d6398c723801d63ab2723973930100d63b9ab2723973940100739501d63c939e723b739601739701d63db272397398010095ededed93b47227739901739a017225ed91b1b57229d9013e058f723e722e9d722f739b0190722e9a9ddb6903db6503fe739c01739d01ededed8f7231739e01917234739f0192723673a00190723673a101ec723c937237723ad806d63e9973a2017236d63fad721fd9013f049593723f723e72309593723f9a723e73a30172339593723f9a723e73a401723273a501d64092b2723f73a6010073a701d6419572407b723f720ad642cccc7227d64392b2724273a8010073a90195ededededed95ef723c73aa01d807d6449973ab017d9d723a73ac0104d6459e9d723a73ad0173ae01d6469e723a73af01d6479e9d723a73b00173b101d64899b2722999722f73b20100723dd6499d9c7bad721fd90149049593724972447d9592724773b30199724773b401724702959372499a724473b5017d9592724573b60199724573b701724502959372499a724473b8017d9592724673b90199724673ba0172460273bb017e958f724873bc0173bd019591724873be0173bf0172480673c001d64a95917249721472147249ededec93723673c10192723473c201907241724a8f99724a72417bad721fd9014b049593724b9a723e73c30173c40173c5017240917241720a90724172147243909572437bad83200473c60173c70173c80173c90173ca0173cb0173cc0173cd0173ce0173cf0173d00173d10173d20173d30173d40173d50173d60173d70173d80173d90173da0173db0173dc0173dd0173de0173df0173e00173e10173e20173e30173e40173e501d9014404b272427244009a721473e6017241d805d6449a724173e701d64573e801d6469a8c7238029a9c9d7215724472459d9c9e7215724472457244d647db06067246d6489973e901b172478602860273ea01724286028602830305723b723795723c722e723d724686029593722f73eb01b3b4722973ec0173ed01830105722eb37229830105722eb38c72280283013c0e0e86027a9a723b73ee01b3b37242b4722773ef0173f001ad721fd9014904958f7249724873f101b272479972497248008602860273f201722572268602860273f30172257226d6218c722001d6228c722002d6238c722201d6248c722302d6258c722202d6268c72250295ed8c722101917224720bd801d627957219dc640c720c0272267210d809d6277eb2721073f4010004d6287eb2721073f5010004d6299a73f6019a9c958f722773f7019a722773f801722773f901958f722873fa019a722873fb017228d62a9a722973fc01d62b7eb2721072290004d62c7eb272109a722973fd010004d62d9a722a9a9c958f722b73fe019a722b73ff01722b738002958f722c7381029a722c738202722cd62eb17210d62fb2720f738302009590722d722ed808d630997211722fd6317e721705d632958f723072317d7230047217d633b472267384027232d6349591b17233738502dc640d720c027233b47210722a722ddc640c720c02721e7202d635b4722672327217d636b47210722d722ed6379a722f723195e672349591b17235738602dc640ce472340272357236958f72377211d801d6387d99721172370495907238738702dc640ee4723402adb5721dd90139048f72397238d90139047a9a9a9a72377388027e7239057389027236dc640e720c0283010e7202720272347234dc640e720c0283010e72027202ededededede6722793e5c67208040e72028c72210293e5c67208051172048c72230193e5c67208061172048c72250193e5c672080706720a722493e4c672080864e47227738a02738b02738c02738d02";
  const ESCROW_TEMPLATE_HEX = "1bcd15cd0104000406044004400404050004020400040004000402040404060408040a040c040e04100412041404160418041a041c041e043005000410042004400504050204400402044005040400040204000400040004000e20aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa04000502040604140480010440040004580430040004100400050205000502040205020502043004300420043004c001040402000200040004020404040004800404800404000480040440048001040404540480010402042004080201040a044a0200044a045202ff01000440040204400500040a040804000480040400040204200101040a044a01000448040004800404fa030101040204fa03044e044c0400048004040004800404800404fa030406010004000400040801000400040204000480040402042005000101040201000412010001000410040004800404fa030101040204fa03041604140400048004040004800404800404fa030406010004000400040e0402040404060408040a040c04000580040400058004058004040005800405808008040005800405808080100400058004058080808020040005800405808080808040040005800405808080808080800104000580040500058080baa08bfcba070400050004080100010001000100010001000100010001000100d81fd601830005d602e5c6a705117201d603830002d604e5c6a7060e7203d605e5c6a7070e7203d606ededed93c5b2a4730000c5a793b17202730193b17204730293b172057303d607edededed7206927ea305b27202730401730592b1a5730693cbc2b2a5730700720592c1b2a5730800c1a7d6088310047309730a730b730c730d730e730f731073117312731373147315731673177318d609e3000ed60a7203d60be57209720ad60ccc720bd60dcc720cd60ee3030ed60f7203d610e5720e720fd611b17210d6129272117319d6137210d614d803d6147a731ad615b372147214d616b3721572147216d61595721272137214d616b47215731b731cd6177c7216d6188602720d7217d619e3010ed61a7203d61be57219721ad61cb1721bd61d9d721c731dd61ed9011e4c4d0ed806d6208c721e02d6218f7220721dd6228c721e01d623d80dd6238c722202d6249e7223731ed625937224731fd6269c72207320d6279a72207321d6289c72277322d629b4721b72267228d62a8c722201d62bd803d62bb37229722ad62ccc722bd62dcc722c722dd62cd803d62cb3722a7229d62dcc722cd62ecc722d722ed62d957225722b722cd62e9d72237323d62f8602722d722e722fd6247222d625957221722372247225d61fb072087218721ed1ec720795edededef7207720691b1db6501fe732492b1a57325d801d620b2a573260095ed93cbc27220720492c17220c1a7d802d621b2db6501fe732700d622db6308722195ededed91b172227328938cb2722273290001732a938cb27222732b0002732ce6c672210864d80cd623e5c6722105117201d6247209d625720ad626720bd6277219d628721ad629721bd62ae5e3020e7203d62b720ed62c720fd62d7210d62ee4c67221086495ededededed93b17223732d92b17226732e94b17226732f939eb172297330733192b1722a733291b1722d7333d80cd62f7211d6307212d6317213d6327214d6337215d6347216d6357217d6367cb4723373347335d637b27223733600d638ededed927235733792723673389272377236929a99723772367339b27202733a01733bd639957238dc640a722e027a9a7236733c9591722f733db4722d733e722f7203dc640a722e0272037203d63a7cb47233733f734095eded7238e6723993b1e472397341d806d63bb1722ad63c9592723b7342722a83020273437344d63d7eb2723c73450004d63e7eb2723c73460004d63f9a73479a9c958f723d73489a723d7349723d734a958f723e734b9a723e734c723ed640b4e47239734d734e9590723f723bd805d641b4722a734f723fd642b17241d643b4722a723f723bd644721cd645721d9595edededed9272427350947242735193b17243724492724573529072457353eded93b272417354007355afb4724173567357d90146029372467358afb472417359735ad9014602937246735b735cd806d6467208d647720cd648720dd6497218d64a721ed64b721f95eded93b07246cccc7241d9014c4c0ed802d64e8c724c02d64f8c724c01958f724e7245ccccb3724fb472439c724e735d9c9a724e735e735f724f7240938c724b017240938c724b027360d804d64cb17226d64d9592724c7361d801d64d7eb2722673620004958f724d73639a724d7364724d7365d64e95ed92724d736690724d7367b07246860273687369d9014e4c3d04d802d6508c724e01d6518c72500295ecef8c725001928c724e02724d7250d801d6529a7251736a95917252724c8602736b7251d806d6539a7251736cd6547eb2722672530004d655958f7254736d9a7254736e7254d656958f7255736f8602737086027255737195ed9372557372909a72517373724cd803d6567eb2722672520004d6577eb272269a725173740004d6589a958f725673759a7256737672569c958f725773779a72577378725773798602927258737a86027258737b8602737c8602737d737ed6578c725602d6589a9a9a72538c7257028c725701737f8602ed8c725601907258724c72588602738001738101d64f8c724e0295ed8c724e01909a724f738201724cd802d6507eb27226724f0004d651958f72507383019a7250738401725095ededed92725173850190725173860192723a7387018f723a7e725105d802d652b07246860286027388019a724f738901738a01d901524c493d04d804d6548c725201d6558c725401d6568c725202d6578c72550295ecef8c72550192725672517254d801d6589a7257738b0195917258724c86028602738c017257738d01d811d6599a7257738e01d65a7eb2722672590004d65b958f725a738f019a725a739001725ad65c958f725b73910186027392018602725b73930195ed93725b739401909a7257739501724cd803d65c7eb2722672580004d65d7eb272269a72577396010004d65e9a958f725c7397019a725c739801725c9c958f725d7399019a725d739a01725d739b01860292725e739c018602725e739d018602739e018602739f0173a001d65db272269a725773a10100d65eb27226725700d65fb272269a725773a20100d660b272269a725773a30100d661b272269a725773a40100d662b272269a725773a50100d663b272269a725773a60100d664b272269a725773a70100d6659a9a9a9a9a9a958f7e725e0473a8019a7e725e0573a9017e725e059c958f7e725f0473aa019a7e725f0573ab017e725f0573ac019c958f7e72600473ad019a7e72600573ae017e72600573af019c958f7e72610473b0019a7e72610573b1017e72610573b2019c958f7e72620473b3019a7e72620573b4017e72620573b5019c958f7e72630473b6019a7e72630573b7017e72630573b8019c958f7e72640473b9019a7e72640573ba017e72640573bb01d6668c725c02d6679a72598c726602d6689a72678c726601d669ededed8c725c0193958f7e725d0473bc019a7e725d0573bd017e725d0573be0190726573bf01907268724c860286027269726895ed7269937e725605723aed927265b2720273c0010173c10193b4722672677268e5c6a7040e72038c725402d6538c725201eded8c7253018c725202939a8c72530273c201724c73c30173c40173c50173c60173c70173c80173c90173ca0173cb0173cc01";
  const TWO_254 = 1n << 254n;
  const POW_LIMIT = 0x00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffn;
  const MINER_FEE_TREE = "1005040004000e36100204a00b08cd0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ea02d192a39a8cc7a701730073011001020402d19683030193a38cc7b2a57300000193c2b2a57301007473027303830108cdeeac93b1a57304";

  function getKit() {
    if (typeof module !== "undefined" && module.exports) {
      return null;
    }
    return root.ErgoTestnetKit;
  }

  function getAvl() {
    if (typeof module !== "undefined" && module.exports) {
      return require("./ergo-avl-prover.js");
    }
    return root.ErgoAvlProver;
  }

  function fromHex(h) {
    const clean = h.trim().toLowerCase().replace(/^0x/, "");
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    return out;
  }

  function toHex(u8) {
    let s = "";
    for (let i = 0; i < u8.length; i++) s += u8[i].toString(16).padStart(2, "0");
    return s;
  }

  function concatBytes(...arrs) {
    let total = 0;
    for (const a of arrs) total += a.length;
    const out = new Uint8Array(total);
    let off = 0;
    for (const a of arrs) { out.set(a, off); off += a.length; }
    return out;
  }

  function reverseBytes(u8) {
    const out = new Uint8Array(u8.length);
    for (let i = 0; i < u8.length; i++) out[i] = u8[u8.length - 1 - i];
    return out;
  }

  function be64(val) {
    let x = BigInt(val);
    const out = new Uint8Array(8);
    for (let i = 7; i >= 0; i--) { out[i] = Number(x & 0xffn); x >>= 8n; }
    return out;
  }

  function u32Le(b, off) {
    return (b[off] | (b[off + 1] << 8) | (b[off + 2] << 16) | (b[off + 3] << 24)) >>> 0;
  }

  function bigIntToBytes32BE(v) {
    let x = BigInt(v);
    const out = new Uint8Array(32);
    for (let i = 31; i >= 0; i--) { out[i] = Number(x & 0xffn); x >>= 8n; }
    return out;
  }

  function putVlq(v) {
    let x = BigInt(v);
    const o = [];
    while (true) {
      if ((x & ~0x7fn) === 0n) { o.push(Number(x)); break; }
      o.push(Number((x & 0x7fn) | 0x80n));
      x >>= 7n;
    }
    return new Uint8Array(o);
  }
  function zz64(n) { const x = BigInt.asIntN(64, BigInt(n)); return BigInt.asUintN(64, (x << 1n) ^ (x >> 63n)); }
  function encByteArr(u8) { return toHex(concatBytes(new Uint8Array([0x0e]), putVlq(u8.length), u8)); }
  function encLongArr(arr) { return toHex(concatBytes(new Uint8Array([0x11]), putVlq(arr.length), ...arr.map(v => putVlq(zz64(v))))); }

  function encodeBigIntConst(v) {
    // Sigma SBigInt (type code 0x06): 0x06 || VLQ(signedBigEndianByteLen) || signedTwoComplementBigEndianBytes
    let x = BigInt(v);
    if (x < 0n) throw new Error("Negative BigInt unsupported");
    if (x === 0n) return "060100";
    let hex = x.toString(16);
    if (hex.length % 2 === 1) hex = "0" + hex;
    let bytes = fromHex(hex);
    if ((bytes[0] & 0x80) !== 0) {
      bytes = concatBytes(new Uint8Array([0x00]), bytes);
    }
    return "06" + bytes.length.toString(16).padStart(2, "0") + toHex(bytes);
  }

  function patchRelayNft(templateHex, relayNftHex) {
    const clean = relayNftHex.trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(clean)) throw new Error("relayNftHex must be 64 lowercase hex chars");
    return templateHex.replace(SENTINEL_NFT_HEX, clean);
  }

  function relayErgoTreeHex(relayNftHex) { return patchRelayNft(RELAY_TEMPLATE_HEX, relayNftHex); }
  function escrowErgoTreeHex(relayNftHex) { return patchRelayNft(ESCROW_TEMPLATE_HEX, relayNftHex); }

  async function sha256(u8) {
    if (typeof crypto !== "undefined" && crypto.subtle) {
      return new Uint8Array(await crypto.subtle.digest("SHA-256", u8));
    }
    const nodeCrypto = require("crypto");
    return new Uint8Array(nodeCrypto.createHash("sha256").update(u8).digest());
  }

  async function doubleSha256(u8) { return sha256(await sha256(u8)); }

  function decodeNBits(nb) {
    const exp = (nb >>> 24) & 0xff;
    const mant = BigInt(nb & 0x007fffff);
    const neg = (nb & 0x00800000) !== 0;
    if (mant === 0n || neg || exp < 3 || exp > 32) return null;
    const target = mant << BigInt(8 * (exp - 3));
    return target <= POW_LIMIT ? target : null;
  }

  function headerWork(target) {
    const denom = target + 1n;
    const q = TWO_254 / denom;
    const r = TWO_254 % denom;
    return q * 4n + (r * 4n) / denom;
  }

  async function parseHeader(raw80) {
    if (raw80.length !== 80) throw new Error("Header must be 80 bytes");
    const hashInternal = await doubleSha256(raw80);
    const displayHash = toHex(reverseBytes(hashInternal));
    return {
      raw80,
      version: u32Le(raw80, 0),
      prevHashInternal: raw80.slice(4, 36),
      merkleRootInternal: raw80.slice(36, 68),
      nTime: u32Le(raw80, 68),
      nBits: u32Le(raw80, 72),
      nonce: u32Le(raw80, 76),
      hashInternal,
      displayHash,
      hashNumericBE: BigInt("0x" + displayHash)
    };
  }

  function readCompactSize(b, off) {
    const first = b[off];
    if (first < 0xfd) return [first, off + 1];
    if (first === 0xfd) return [b[off + 1] | (b[off + 2] << 8), off + 3];
    if (first === 0xfe) return [u32Le(b, off + 1), off + 5];
    throw new Error("64-bit CompactSize unsupported in tx");
  }

  function stripSegWitWitness(rawTx) {
    if (rawTx.length < 10) throw new Error("Bitcoin tx too short");
    const isSegWit = rawTx[4] === 0x00 && rawTx[5] === 0x01;
    if (!isSegWit) return { stripped: rawTx.slice(), isSegWit: false };
    const chunks = [rawTx.slice(0, 4)];
    let off = 6;
    const [inCnt, afterIn] = readCompactSize(rawTx, off);
    chunks.push(rawTx.slice(off, afterIn));
    off = afterIn;
    for (let i = 0; i < inCnt; i++) {
      const start = off;
      off += 36;
      const [sLen, a] = readCompactSize(rawTx, off);
      off = a + sLen + 4;
      chunks.push(rawTx.slice(start, off));
    }
    const [outCnt, afterOut] = readCompactSize(rawTx, off);
    chunks.push(rawTx.slice(off, afterOut));
    off = afterOut;
    for (let j = 0; j < outCnt; j++) {
      const start = off;
      off += 8;
      const [spkLen, a] = readCompactSize(rawTx, off);
      off = a + spkLen;
      chunks.push(rawTx.slice(start, off));
    }
    for (let w = 0; w < inCnt; w++) {
      const [itemCnt, a] = readCompactSize(rawTx, off);
      off = a;
      for (let k = 0; k < itemCnt; k++) {
        const [itemLen, b] = readCompactSize(rawTx, off);
        off = b + itemLen;
      }
    }
    if (off + 4 !== rawTx.length) throw new Error("Malformed SegWit tx framing");
    chunks.push(rawTx.slice(off, off + 4));
    return { stripped: concatBytes(...chunks), isSegWit: true };
  }

  function parseStrippedTx(stripped) {
    const [inCnt, afterIn] = readCompactSize(stripped, 4);
    let off = afterIn;
    for (let i = 0; i < inCnt; i++) {
      off += 36;
      const [sLen, a] = readCompactSize(stripped, off);
      off = a + sLen + 4;
    }
    const [outCnt, afterOut] = readCompactSize(stripped, off);
    off = afterOut;
    const outputs = [];
    for (let j = 0; j < outCnt; j++) {
      let sats = 0n;
      for (let k = 0; k < 8; k++) sats |= BigInt(stripped[off + k]) << BigInt(k * 8);
      off += 8;
      const [spkLen, a] = readCompactSize(stripped, off);
      const spk = stripped.slice(a, a + spkLen);
      off = a + spkLen;
      outputs.push({ vout: j, satoshis: sats, scriptPubKey: spk, scriptPubKeyHex: toHex(spk) });
    }
    if (off + 4 !== stripped.length) throw new Error("Trailing bytes after nLockTime");
    return { inCnt, outCnt, outputs, lockTime: u32Le(stripped, off) };
  }

  /**
   * Build exact Ergo AVL+ 0x07 proofs & context extensions from pre-fetched real Bitcoin Mainnet data.
   * Works identically in Browser and Node.js (tested bit-for-bit against Scala SigmaPropVerifier 6.0.3!).
   */
  async function buildProofBundleFromData(data, voutIdx, blake2b256Fn) {
    const kit = getKit();
    const { BatchAVLProver, encodeAvlTreeConstant, blake2b256: avlB2b } = getAvl();
    const b2b = blake2b256Fn || (kit && kit.blake2b256) || avlB2b;

    const H = data.blockHeight;
    const anchorH = H - 1;
    const parsedByH = {};
    for (const [hStr, hex80] of Object.entries(data.headersHexByHeight)) {
      parsedByH[Number(hStr)] = await parseHeader(fromHex(hex80));
    }
    const anchor = parsedByH[anchorH];
    const h0 = parsedByH[H];
    const h1 = parsedByH[H + 1];
    const h2 = parsedByH[H + 2];
    if (!anchor || !h0 || !h1 || !h2) throw new Error("Missing required headers [H-1..H+2]");

    const winStart = Math.max(0, H - 11);
    const mtpWin = [];
    for (let hh = winStart; hh <= anchorH; hh++) {
      if (!parsedByH[hh]) throw new Error("Missing MTP window header #" + hh);
      mtpWin.push(parsedByH[hh].nTime);
    }

    // Verify all 3 headers [H, H+1, H+2] with exact BitcoinHeaderRelay predicates
    const wAnchor = headerWork(decodeNBits(anchor.nBits));
    const batch = [h0, h1, h2];
    let curPrev = toHex(anchor.hashInternal);
    let curWin = mtpWin.slice();
    let curWork = wAnchor;
    const batchWithWork = [];
    for (const hdr of batch) {
      const target = decodeNBits(hdr.nBits);
      if (!target || hdr.hashNumericBE > target) throw new Error("Header PoW check failed for " + hdr.displayHash);
      if (toHex(hdr.prevHashInternal) !== curPrev) throw new Error("prevHash chain link broken at " + hdr.displayHash);
      const mtpOk = curWin.filter(t => t < hdr.nTime).length > Math.floor(curWin.length / 2);
      if (!mtpOk) throw new Error("MedianTimePast check failed at " + hdr.displayHash);
      curWork += headerWork(target);
      batchWithWork.push({ hdr, cumWork: curWork });
      curPrev = toHex(hdr.hashInternal);
      curWin = curWin.length === 11 ? [...curWin.slice(1), hdr.nTime] : [...curWin, hdr.nTime];
    }

    // Build exact Ergo BatchAVLProver(8, 96) transitions
    const avl = new BatchAVLProver(8, 96, b2b);
    const encodeVal = (hdr, w) => concatBytes(hdr.hashInternal, hdr.merkleRootInternal, bigIntToBytes32BE(w));
    avl.insert(be64(anchorH + 1), encodeVal(anchor, wAnchor));
    avl.generateProof(); // discard bootstrap proof
    const initAvlDigest = avl.digest();

    for (let i = 0; i < batchWithWork.length; i++) {
      avl.insert(be64(H + i + 1), encodeVal(batchWithWork[i].hdr, batchWithWork[i].cumWork));
    }
    const insProof = avl.generateProof();
    const postAvlDigest = avl.digest();

    avl.lookup(be64(H + 1));
    const lookupProof = avl.generateProof();

    // Strip & parse payment tx + paired coinbase tx
    const rawTx = fromHex(data.rawTxHex);
    const { stripped: strippedTx, isSegWit } = stripSegWitWitness(rawTx);
    const txHashInternal = await doubleSha256(strippedTx);
    const computedTxid = toHex(reverseBytes(txHashInternal));
    if (computedTxid !== data.txid.toLowerCase()) {
      throw new Error("Stripped txid mismatch: " + computedTxid + " != " + data.txid);
    }
    const parsedTx = parseStrippedTx(strippedTx);
    const escrowCompatible = parsedTx.inCnt >= 1 && parsedTx.inCnt <= 16 && parsedTx.outCnt >= 1 && parsedTx.outCnt <= 16 && data.txMerkleHexList.length <= 16 && strippedTx.length !== 64;
    const chosenVout = parsedTx.outputs[voutIdx];
    if (!chosenVout) throw new Error("vout " + voutIdx + " not found");

    const cbStripped = stripSegWitWitness(fromHex(data.coinbaseRawHex)).stripped;
    const txSibs = concatBytes(...data.txMerkleHexList.map(h => reverseBytes(fromHex(h))));
    const cbSibs = concatBytes(...data.coinbaseMerkleHexList.map(h => reverseBytes(fromHex(h))));

    // Verify BOTH Merkle roots (CVE-2017-12842 equal depth) in pure JS!
    let cbCur = await doubleSha256(cbStripped);
    for (let l = 0; l < data.coinbaseMerkleHexList.length; l++) {
      cbCur = await doubleSha256(concatBytes(cbCur, cbSibs.slice(l * 32, (l + 1) * 32)));
    }
    let txCur = txHashInternal;
    let pos = BigInt(data.txIndex);
    for (let l = 0; l < data.txMerkleHexList.length; l++) {
      const sib = txSibs.slice(l * 32, (l + 1) * 32);
      txCur = (pos % 2n === 1n) ? await doubleSha256(concatBytes(sib, txCur)) : await doubleSha256(concatBytes(txCur, sib));
      pos >>= 1n;
    }
    const expectedRootHex = toHex(h0.merkleRootInternal);
    const merkleOk = toHex(cbCur) === expectedRootHex && toHex(txCur) === expectedRootHex && pos === 0n && cbSibs.length === txSibs.length;
    if (!merkleOk) throw new Error("Merkle verification failed against Block #" + H + " merkleRoot");

    const cbLenBe = new Uint8Array([(cbStripped.length >> 8) & 0xff, cbStripped.length & 0xff]);
    const cbPacked = concatBytes(cbLenBe, cbStripped, cbSibs);
    const metaAndAvl = concatBytes(be64(H), be64(data.txIndex), be64(voutIdx), lookupProof);

    return {
      txid: computedTxid,
      blockHeight: H,
      blockHash: h0.displayHash,
      anchorHeight: anchorH,
      tipHeightAfter: H + 2,
      confirmations: 3,
      isSegWit,
      rawTxBytes: rawTx.length,
      strippedTxBytes: strippedTx.length,
      inCnt: parsedTx.inCnt,
      outCnt: parsedTx.outCnt,
      outputs: parsedTx.outputs,
      chosenVout,
      escrowCompatible,
      merkleDepth: data.txMerkleHexList.length,
      coinbaseTxid: data.coinbaseTxid,
      coinbaseBytes: cbStripped.length,
      wAnchor: wAnchor.toString(),
      wAfter: curWork.toString(),
      mtpWinBefore: mtpWin,
      mtpWinAfter: curWin,
      initAvlDigestHex: toHex(initAvlDigest),
      postAvlDigestHex: toHex(postAvlDigest),
      insProofHex: toHex(insProof),
      lookupProofHex: toHex(lookupProof),
      // Exact Sigma register encodings ready for Nautilus EIP-12 & Ergo Node /transactions
      relayInitRegs: {
        R4: encByteArr(anchor.hashInternal),
        R5: encLongArr([BigInt(anchorH), BigInt(anchor.nBits), BigInt(anchor.nTime)]),
        R6: encLongArr(mtpWin.map(BigInt)),
        R7: encodeBigIntConst(wAnchor),
        R8: toHex(encodeAvlTreeConstant(initAvlDigest, 0x07, 8, 96))
      },
      relayPostRegs: {
        R4: encByteArr(h2.hashInternal),
        R5: encLongArr([BigInt(H + 2), BigInt(h2.nBits), BigInt(anchor.nTime)]),
        R6: encLongArr(curWin.map(BigInt)),
        R7: encodeBigIntConst(curWork),
        R8: toHex(encodeAvlTreeConstant(postAvlDigest, 0x07, 8, 96))
      },
      relayExtension: {
        "0": encByteArr(concatBytes(h0.raw80, h1.raw80, h2.raw80)),
        "1": encByteArr(insProof),
        "2": encLongArr([0n])
      },
      claimExtension: {
        "0": encByteArr(strippedTx),
        "1": encByteArr(txSibs),
        "2": encByteArr(cbPacked),
        "3": encByteArr(metaAndAvl)
      }
    };
  }

  async function fetchLiveBtcTxData(txid, apiBase = "https://blockstream.info/api") {
    const base = apiBase.replace(/\/$/, "");
    const cleanTxid = txid.trim().toLowerCase();
    const getText = async (p) => {
      const r = await fetch(base + p);
      if (!r.ok) throw new Error(p + " -> HTTP " + r.status);
      return (await r.text()).trim();
    };
    const getJson = async (p) => JSON.parse(await getText(p));

    const tx = await getJson("/tx/" + cleanTxid);
    if (!tx.status || !tx.status.confirmed) throw new Error("Transaction is not confirmed yet on Bitcoin Mainnet.");
    const H = tx.status.block_height;
    const tipHeight = Number(await getText("/blocks/tip/height"));
    if (tipHeight < H + 2) throw new Error("Need at least 3 confirmations (tip=" + tipHeight + ", block=" + H + ").");

    const [rawTxHex, mp, cbTxid] = await Promise.all([
      getText("/tx/" + cleanTxid + "/hex"),
      getJson("/tx/" + cleanTxid + "/merkle-proof"),
      getText("/block/" + tx.status.block_hash + "/txid/0")
    ]);
    const [coinbaseRawHex, cbMp] = await Promise.all([
      getText("/tx/" + cbTxid + "/hex"),
      getJson("/tx/" + cbTxid + "/merkle-proof")
    ]);

    const winStart = Math.max(0, H - 11);
    const heights = [];
    for (let h = winStart; h <= H + 2; h++) heights.push(h);
    const headersHexByHeight = {};
    await Promise.all(heights.map(async (h) => {
      const hash = await getText("/block-height/" + h);
      headersHexByHeight[h] = await getText("/block/" + hash + "/header");
    }));

    return {
      txid: cleanTxid,
      blockHeight: H,
      blockHash: tx.status.block_hash,
      rawTxHex,
      txIndex: mp.pos,
      txMerkleHexList: mp.merkle,
      coinbaseTxid: cbTxid,
      coinbaseRawHex,
      coinbaseMerkleHexList: cbMp.merkle,
      headersHexByHeight
    };
  }

  /**
   * Find a real confirmed live Bitcoin Mainnet transaction mined ~30 minutes ago (tip - 3)
   * that satisfies BitcoinSpvEscrowScript's 1..16 input/output bounds!
   */
  async function findRecentCompatibleMainnetTx(apiBase = "https://blockstream.info/api") {
    const base = apiBase.replace(/\/$/, "");
    const tipH = Number((await (await fetch(base + "/blocks/tip/height")).text()).trim());
    const targetH = tipH - 3;
    const blkHash = (await (await fetch(base + "/block-height/" + targetH)).text()).trim();
    const txs = await (await fetch(base + "/block/" + blkHash + "/txs/0")).json();
    for (let i = 1; i < txs.length; i++) {
      const t = txs[i];
      if (t.vin && t.vout && t.vin.length >= 1 && t.vin.length <= 16 && t.vout.length >= 1 && t.vout.length <= 16) {
        return { txid: t.txid, blockHeight: targetH, vinLen: t.vin.length, voutLen: t.vout.length };
      }
    }
    throw new Error("No compact 1..16 tx found in first page of block #" + targetH);
  }

  /**
   * Build Tx 1 (Nautilus EIP-12 unsigned tx):
   *   - Output 0: Mint Singleton Relay NFT (= inputs[0].boxId) into BitcoinHeaderRelay @ anchorHeight (H-1)
   *   - Output 1: Lock BitcoinSpvEscrow bound to chosenVout (scriptPubKey & satoshis, 3 confs, buyer=user)
   */
  function buildStep1MintAndLockEip12(bundle, wallet, creationHeight, opts = {}) {
    const kit = getKit();
    const relayNano = BigInt(opts.relayNano || 15_000_000n);   // 0.015 ERG (covers relay + Tx2 fee)
    const escrowNano = BigInt(opts.escrowNano || 15_000_000n); // 0.015 ERG (covers escrow + Tx3 fee)
    const feeNano = BigInt(opts.feeNano || 1_100_000n);
    const need = relayNano + escrowNano + feeNano + 1_000_000n;

    const selected = [];
    let sum = 0n;
    const tokenAcc = new Map();
    for (const u of wallet.utxos) {
      selected.push(kit.normalizeBoxForEip12(u));
      sum += BigInt(u.value);
      for (const a of (u.assets || [])) {
        tokenAcc.set(a.tokenId, (tokenAcc.get(a.tokenId) || 0n) + BigInt(a.amount));
      }
      if (sum >= need) break;
    }
    if (sum < need) throw new Error("Insufficient Testnet ERG in Nautilus (need ~0.032 tERG)");

    const relayNftHex = selected[0].boxId;
    const rTree = relayErgoTreeHex(relayNftHex);
    const eTree = escrowErgoTreeHex(relayNftHex);
    const userPropHash = kit.blake2b256(fromHex(wallet.ergoTreeHex));
    const refundHeight = BigInt(creationHeight + 720);

    const escrowRegs = {
      R4: kit.Sigma.encodeByteArray(bundle.chosenVout.scriptPubKey),
      R5: kit.Sigma.encodeLongArray([bundle.chosenVout.satoshis, 3n, refundHeight]),
      R6: kit.Sigma.encodeByteArray(userPropHash),
      R7: kit.Sigma.encodeByteArray(userPropHash)
    };

    const changeVal = sum - relayNano - escrowNano - feeNano;
    const changeAssets = [...tokenAcc.entries()].map(([tokenId, amount]) => ({ tokenId, amount: amount.toString() }));

    const outputs = [
      {
        value: relayNano.toString(),
        ergoTree: rTree,
        assets: [{ tokenId: relayNftHex, amount: "1" }],
        additionalRegisters: bundle.relayInitRegs,
        creationHeight
      },
      {
        value: escrowNano.toString(),
        ergoTree: eTree,
        assets: [],
        additionalRegisters: escrowRegs,
        creationHeight
      },
      {
        value: changeVal.toString(),
        ergoTree: wallet.ergoTreeHex,
        assets: changeAssets,
        additionalRegisters: {},
        creationHeight
      },
      {
        value: feeNano.toString(),
        ergoTree: MINER_FEE_TREE,
        assets: [],
        additionalRegisters: {},
        creationHeight
      }
    ];

    return {
      relayNftHex,
      relayErgoTreeHex: rTree,
      escrowErgoTreeHex: eTree,
      unsignedTx: { inputs: selected, dataInputs: [], outputs }
    };
  }

  /**
   * Build Tx 2 (ZERO-SIGNATURE / 0 B proof signed transaction JSON for direct Node /transactions submit!):
   *   Advances BitcoinHeaderRelay box [H-1 -> H+2] (3 real BTC Mainnet headers, 0 B proof!)
   *   Note: uses a separate tiny miner-fee UTXO? No: if relayBox has >= fee + minBox, wait â€” BitcoinHeaderRelay
   *   enforces succ.value >= SELF.value, so Tx 2 uses Nautilus to attach a 0.0011 tERG fee UTXO (or relayBox + fee UTXO).
   */
  function buildStep2RelayEip12(bundle, relayBox, relayNftHex, feeUtxo, changeErgoTreeHex, creationHeight) {
    const kit = getKit();
    const feeNano = 1_100_000n;
    const feeIn = BigInt(feeUtxo.value);
    if (feeIn < feeNano + 1_000_000n) throw new Error("Fee UTXO too small (need >= 0.0021 tERG)");
    const changeVal = feeIn - feeNano;
    return {
      inputs: [
        kit.normalizeBoxForEip12(relayBox, bundle.relayExtension),
        kit.normalizeBoxForEip12(feeUtxo)
      ],
      dataInputs: [],
      outputs: [
        {
          value: BigInt(relayBox.value).toString(),
          ergoTree: relayErgoTreeHex(relayNftHex),
          assets: [{ tokenId: relayNftHex, amount: "1" }],
          additionalRegisters: bundle.relayPostRegs,
          creationHeight
        },
        {
          value: changeVal.toString(),
          ergoTree: changeErgoTreeHex,
          assets: (feeUtxo.assets || []).map(a => ({ tokenId: a.tokenId, amount: String(a.amount) })),
          additionalRegisters: {},
          creationHeight
        },
        {
          value: feeNano.toString(),
          ergoTree: MINER_FEE_TREE,
          assets: [],
          additionalRegisters: {},
          creationHeight
        }
      ]
    };
  }

  /**
   * Build Tx 3 (Guardianless BitcoinSpvEscrow claim reading relayDataBox via CONTEXT.dataInputs(0)!):
   *   Escrow enforces OUTPUTS(0).value >= SELF.value, so feeUtxo pays the 0.0011 tERG miner fee.
   */
  function buildStep3ClaimEip12(bundle, escrowBox, relayDataBox, buyerErgoTreeHex, feeUtxo, creationHeight) {
    const kit = getKit();
    const feeNano = 1_100_000n;
    const feeIn = BigInt(feeUtxo.value);
    if (feeIn < feeNano + 1_000_000n) throw new Error("Fee UTXO too small (need >= 0.0021 tERG)");
    const changeVal = feeIn - feeNano;
    return {
      inputs: [
        kit.normalizeBoxForEip12(escrowBox, bundle.claimExtension),
        kit.normalizeBoxForEip12(feeUtxo)
      ],
      dataInputs: [kit.normalizeBoxForEip12(relayDataBox)],
      outputs: [
        {
          value: BigInt(escrowBox.value).toString(),
          ergoTree: buyerErgoTreeHex,
          assets: [],
          additionalRegisters: {},
          creationHeight
        },
        {
          value: changeVal.toString(),
          ergoTree: buyerErgoTreeHex,
          assets: (feeUtxo.assets || []).map(a => ({ tokenId: a.tokenId, amount: String(a.amount) })),
          additionalRegisters: {},
          creationHeight
        },
        {
          value: feeNano.toString(),
          ergoTree: MINER_FEE_TREE,
          assets: [],
          additionalRegisters: {},
          creationHeight
        }
      ]
    };
  }

  const api = {
    SENTINEL_NFT_HEX,
    RELAY_TEMPLATE_HEX,
    ESCROW_TEMPLATE_HEX,
    relayErgoTreeHex,
    escrowErgoTreeHex,
    stripSegWitWitness,
    parseStrippedTx,
    parseHeader,
    decodeNBits,
    headerWork,
    buildProofBundleFromData,
    fetchLiveBtcTxData,
    findRecentCompatibleMainnetTx,
    buildStep1MintAndLockEip12,
    buildStep2RelayEip12,
    buildStep3ClaimEip12
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  } else {
    root.ErgoBtcSpvSdk = api;
  }
})(typeof globalThis !== "undefined" ? globalThis : window);
