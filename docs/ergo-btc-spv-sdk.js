/**
 * Ergo Bitcoin SPV — Zero-Dependency Pure-JS Browser & Node.js Live Verifier + Ergo Sigma v6 Builder.
 *
 * Capabilities (verified bit-for-bit against official Scala sigma-state 6.0.3 in CI):
 *   - Exact template ErgoTree singleton-NFT patching for BitcoinHeaderRelay (2,867 B) & BitcoinSpvEscrow (2,931 B)
 *   - Canonical BIP-141 SegWit / Taproot witness stripping + complete stripped-tx parser
 *   - Browser-direct Blockstream API fetcher for ANY confirmed Bitcoin Mainnet txid (legacy, SegWit, Taproot)
 *   - Full Bitcoin Core PoW, compact nBits, 11-block MTP, exact 256-bit chainwork, paired CVE-2017-12842 coinbase proof
 *   - Exact Ergo BatchAVLProver (AvlTree 0x07, key=8B, val=96B) bootstrap, 3-header insert proof & lookup proof
 *   - 3-transaction Ergo Testnet Sigma v6 flow:
 *       Tx 1: Nautilus EIP-12 Mint Relay @ H-1 + Lock BitcoinSpvEscrow
 *       Tx 2: Permissionless 0-B proof Relay batch [H, H+1, H+2]
 *       Tx 3: Permissionless 0-B proof Guardianless Escrow claim via CONTEXT.dataInputs(0)
 *
 * MIT License — Copyright (c) 2026 A. Shannon
 */
(function (root) {
  "use strict";

  const SENTINEL_NFT_HEX = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
  const RELAY_TEMPLATE_HEX = "1bb016e901040004000e20aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa04000502044004060402041604000400040a058084af5f04e09e6004000500061d00ffffffffffffffffffffffffffffffffffffffffffffffffffffffff0620400000000000000000000000000000000000000000000000000000000000000004a00104a00104a0010400040c04020400050004020502040804080402040004020400048004048004040004800405000404040405020404040404c001050004020416040004400404040604800104c00101000500050005000601000100050005000500060100040205000404050004000402040404060408040a040c040e04100412041404160418041a041c041e04200422042404260428042a042c042e04300432043404360438043a043c043e04000402040404060408040a010104a001040204a001048801048a01048c01048e01040005800404000580040580040400058004058080080400058004058080801004940104000580040490010400058004049201040005800404960104000480040400050205c01f050005800405808008058080801004080448040405800205000406044001010402044004020404020004000200060100043e0200060100043e043c043a04380436043404320430042e042c042a04280426042404220420041e041c041a04180416041404120410040e040c040a040804060404040204000601010601010601040440010104040416040204160502044804880102000100010004000402040404000480040480040400048004040404020400048004048004040004800404020400040004000100010001000100d810d601db6308a7d602eded91b172017300938cb27201730100017302938cb27201730300027304d603e4c6a7040ed604e4c6a70511d605e4c6a70611d606ededed93b17203730593b17204730692b17205730790b172057308d60791b1a57309d608957207b2a5730a00a7d609ededededededed720793c27208c2a793db630872087201e6c67208040ee6c672080511e6c672080611e6c672080706e6c672080864d60ae4c6a70706d60be4c6a70864d60cededededededededed720272067209928cc772080199a3730b93e4c67208040e720393e4c672080511720493e4c672080611720593e4c672080706720a93e4c672080864720bd802d60cc17208d60dc1a7ec92720c9a720d730ced92a39a8cc7a701730d92720c720dd60de3000ed60e957206b27204730e00730fd60f7310d6107311d1ec720c95edededededef720c72027206720992c17208c1a7edede6720de6e3010ee6e30211d806d611830002d612e5720d7211d613b17212d6149d72137312d615e5e30211830005d616e5e3010e721195ededed9272137313939e721373147315907214731692b172157317d805d617b27215731800d618ed937217731993b17215731ad61995eded937217731b93b17215731c92b17216731dd804d619b27215731e00d61a7eb27216731f0004d61b7eb2721673200004d61c9a9c958f721a73219a721a7322721a7323958f721b73249a721b7325721b95eded92721973268f7219720e909a9a7327721c7328b17216d801d61ddc640a720b027a9a72197329b47216732a9a732b721c95ede6721d93b1e4721d732cd803d61ee5e30311830105732dd61fb1721ed620e4721d86028602ed92721f732e90721f732fb4722073307331860286028303057219b27215733200b272157333007bb4722073347335721e860286027336720386028602830305733773387339733a720586028602733b720386028602830305733c733d733e733f7205860286027218720386028602830305720e957206b272047340007341957206b272047342007343720a7205d61a8c721901d61b8c721902958c721a01d809d61c83003c0e0ed61d832004734473457346734773487349734a734b734c734d734e734f7350735173527353735473557356735773587359735a735b735c735d735e735f7360736173627363d61eb083060473647365736673677368736986028602736a8c721a0286028c721b0186028c721b02721cd9011e4c3c3d0e3c4e113c110c3c0e0ed805d6208c721e01d6218c722001d6228c721e02d6238c722102d6248c72200295ecef8c72210192722272147220d816d625b472129c7222736b9c9a7222736c736dd6268c722402d6278c722601d628b27225736e00d629b27225736f00d62ab27225737000d62bb27225737100d62c9a9a9a958f7e72280473729a7e72280573737e7228059c958f7e72290473749a7e72290573757e72290573769c958f7e722a0473779a7e722a0573787e722a0573799c958f7e722b04737a9a7e722b05737b7e722b05737cd62db17227d62eb27225737d00d62f958f7e722e04737e9a7e722e05737f7e722e05d630b2722573800100d631958f7e7230047381019a7e7230057382017e723005d632b2722573830100d633958f7e7232047384019a7e7232057385017e723205d6347eb272257386010004d635958f72347387019a72347388017234d6368c722401d6378c723601d6389ab2723773890100738a01d639939e7238738b01738c01d63a9a9a9a72319c7233738d019c722f738e019c7e723505738f0195ededed93b47225739001739101722391b1b57227d9013b058f723b722c9d722d739201ededed8f722f739301919a9a72317233722f73940192723573950190723573960195723973970193723ab2723773980100d806d63b997399017235d63cad721dd9013c049593723c723b722e9593723c9a723b739a0172329593723c9a723b739b017230739c01d63d92b2723c739d0100739e01d63e95723d7b723c739f01d63fcccc7225d64092b2723f73a0010073a10195edededed723d91723e73a20190723e720f7240909572407bad83200473a30173a40173a50173a60173a70173a80173a90173aa0173ab0173ac0173ad0173ae0173af0173b00173b10173b20173b30173b40173b50173b60173b70173b80173b90173ba0173bb0173bc0173bd0173be0173bf0173c00173c10173c201d9014104b2723f7241009a720f73c301723ed805d6419a723e73c401d64273c501d6439a8c7236029a9c9d7210724172429d9c9e7210724172427241d644db06067243d6459973c601b172448602860273c701723f860286028303057238723a957239722cb2723773c80100724386029593722d73c901b3b4722773ca0173cb01830105722cb37227830105722cb38c72260283013c0e0e86027a9a723873cc01b3b3723fb4722573cd0173ce01ad721dd9014604958f7246724573cf01b272449972467245008602860273d001722372248602860273d10172237224d61f8c721e01d6208c721e02d6218c722001d6228c722102d6238c722002d6248c72230295ed8c721f01917222720ad801d625957218dc640c720b0272247216d808d6257eb2721673d2010004d6267eb2721673d3010004d6279a73d4019a9c958f722573d5019a722573d601722573d701958f722673d8019a722673d9017226d6289a722773da01d6297eb2721672270004d62a7eb272169a722773db010004d62b9a72289a9c958f722973dc019a722973dd01722973de01958f722a73df019a722a73e001722ad62cb172169590722b722cd805d62d99720eb2721573e10100d62e958f722d7e7214057d722d047214d62fb4722473e201722ed6309591b1722f73e301dc640d720b02722fb472167228722bdc640c720b02721c7211d631b47224722e721495e672309591b1723173e401dc640ce47230027231b47216722b722c72307230dc640e720b0283010e72117211ededededede6722593e4c67208040e8c721f0293e4c6720805118c72210193e4c6720806118c72230193e4c672080706722293e4c672080864e4722573e50173e60173e70173e801";
  const ESCROW_TEMPLATE_HEX = "1bf016eb010406044004400404050004020400040004000402040404060408040a040c040e04100412041404160418041a041c041e043005000410042004400504050204400402044005040400040204000400040004000e20aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa0400050204060414048001044004000458043004000410040005000502040205020502043004300420043004c00104040200020004000402040404000480040480040400048004044004800104040454048001042004080201040a044a04000400040004000400040004000400040004000400040004000400040004000400040004000400040004000400040004000400040004000400040004000400044a045202ff02ff02ff02ff01000440040204400500040a040804000480040400040204200101040a044a01000448040004800404fa030101040204fa03044e044c0400048004040004800404800404fa030406010004000400040801000400040204000480040402042005000101040201000412010001000410040004800404fa030101040204fa03041604140400048004040004800404800404fa030406010004000400040e0402040404060408040a040c04000580040400058004058004040005800405808008040005800405808080100400058004058080808020040005800405808080808040040005800405808080808080800104000580040500058080baa08bfcba07040005000408010001000100010001000100010001000100d81fd601e4c6a70511d602e4c6a7060ed603e4c6a7070ed604eded93b17201730093b17202730193b172037302d605edededed7204927ea305957204b27201730300730492b1a5730593cbc2b2a5730600720392c1b2a5730700c1a7d606db6501fed60783100473087309730a730b730c730d730e730f73107311731273137314731573167317d608e3000ed609830002d60a7209d60be57208720ad60ccc720bd60dcc720cd60ee3030ed60f7209d610e5720e720fd611b17210d6129272117318d6137210d614d803d6147a7319d615b372147214d616b3721572147216d61595721272137214d616b47215731a731bd6177c7216d6188602720d7217d619e3010ed61a7209d61be57219721ad61cb1721bd61d9d721c731cd61ed9011e4c4d0ed806d6208c721e02d6218f7220721dd6228c721e01d623d80dd6238c722202d6249e7223731dd625937224731ed6269c7220731fd6279a72207320d6289c72277321d629b4721b72267228d62a8c722201d62bd803d62bb37229722ad62ccc722bd62dcc722c722dd62cd803d62cb3722a7229d62dcc722cd62ecc722d722ed62d957225722b722cd62e9d72237322d62f8602722d722e722fd6247222d625957221722372247225d61fb072077218721ed1ec720595edededef72057204edededed91b172067323e6e3000ee6e3010ee6e3020ee6e3030e92b1a57324d803d620b2a5732500d621b27206732600d622db6308722195eded93cbc27220720292c17220c1a7edededed91b172227327938cb27222732800017329938cb27222732a0002732be6c672210511e6c672210864d80dd623e5c672210511830005d6247208d6257209d626720ad627720bd6287219d629721ad62a721bd62be5e3020e7225d62c720ed62d720fd62e7210d62fe4c67221086495ededededed93b17223732c92b17227732d94b17227732e939eb1722a732f733092b1722b733191b1722e7332d80cd6307211d6317212d6327213d6337214d6347215d6357cb4723473337334d636b27223733500d637eded92723573369272367235929a99723672357337957204b272017338007339d638957237dc640a722f027a9a7235733a95917230733bb4722e733c72307225dc640a722f0272257225d6397216d63a7217d63b7cb47234733d733e95eded7237e6723893b1e47238733fd806d63cb1722bd63d9592723c7340722b83020273417342d63e7eb2723d73430004d63f7eb2723d73440004d6409a73459a9c958f723e73469a723e7347723e7348958f723f73499a723f734a723fd641b4e47238734b734c95907240723cd805d642b4722b734d7240d643b17242d644b4722b7240723cd645721cd646721d9595ededed927243734e947243734f93b1724472459072467350eded93b27242735100735293b4724273537354ad83200473557356735773587359735a735b735c735d735e735f7360736173627363736473657366736773687369736a736b736c736d736e736f73707371737273737374d90147047d72470293b4724273757376830402737773787379737a737bd806d6477207d648720cd649720dd64a7218d64b721ed64c721f95eded93b07247cccc7242d9014d4c0ed802d64f8c724d02d6508c724d01958f724f7246ccccb37250b472449c724f737c9c9a724f737d737e72507241938c724c017241938c724c02737fd804d64db17227d64e9592724d738001d801d64e7eb272277381010004958f724e7382019a724e738301724e738401d64f95ed92724e73850190724e738601b072478602738701738801d9014f4c3d04d802d6518c724f01d6528c72510295ecef8c725101928c724f02724e7251d801d6539a725273890195917253724d8602738a017252d806d6549a7252738b01d6557eb2722772540004d656958f7255738c019a7255738d017255d657958f7256738e018602738f018602725673900195ed937256739101909a7252739201724dd803d6577eb2722772530004d6587eb272279a72527393010004d6599a958f72577394019a725773950172579c958f72587396019a72587397017258739801860292725973990186027259739a018602739b018602739c01739d01d6588c725702d6599a9a9a72548c7258028c725801739e018602ed8c725701907259724d72598602739f0173a001d6508c724f0295ed8c724f01909a725073a101724dd802d6517eb2722772500004d652958f725173a2019a725173a301725195ededed92725273a40190725273a50192723b73a6018f723b7e725205d802d653b072478602860273a7019a725073a80173a901d901534c493d04d804d6558c725301d6568c725501d6578c725302d6588c72560295ecef8c72560192725772527255d801d6599a725873aa0195917259724d8602860273ab01725873ac01d811d65a9a725873ad01d65b7eb27227725a0004d65c958f725b73ae019a725b73af01725bd65d958f725c73b001860273b1018602725c73b20195ed93725c73b301909a725873b401724dd803d65d7eb2722772590004d65e7eb272279a725873b5010004d65f9a958f725d73b6019a725d73b701725d9c958f725e73b8019a725e73b901725e73ba01860292725f73bb018602725f73bc01860273bd01860273be0173bf01d65eb272279a725873c00100d65fb27227725800d660b272279a725873c10100d661b272279a725873c20100d662b272279a725873c30100d663b272279a725873c40100d664b272279a725873c50100d665b272279a725873c60100d6669a9a9a9a9a9a958f7e725f0473c7019a7e725f0573c8017e725f059c958f7e72600473c9019a7e72600573ca017e72600573cb019c958f7e72610473cc019a7e72610573cd017e72610573ce019c958f7e72620473cf019a7e72620573d0017e72620573d1019c958f7e72630473d2019a7e72630573d3017e72630573d4019c958f7e72640473d5019a7e72640573d6017e72640573d7019c958f7e72650473d8019a7e72650573d9017e72650573da01d6678c725d02d6689a725a8c726702d6699a72688c726701d66aededed8c725d0193958f7e725e0473db019a7e725e0573dc017e725e0573dd0190726673de01907269724d86028602726a726995ed726a937e725705723bed927266957204b2720173df010073e00193b4722772687269e4c6a7040e8c725502d6548c725301eded8c7254018c725302939a8c72540273e101724d73e20173e30173e40173e50173e60173e70173e80173e90173ea01";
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
   *   Note: uses a separate tiny miner-fee UTXO? No: if relayBox has >= fee + minBox, wait — BitcoinHeaderRelay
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
