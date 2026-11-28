/**
 * Ergo Standalone Cash-to-BTC Secured Onramp SDK (`rsBTC` / `USE` / `SigUSD` Collateral Fallback, Zero Oracle).
 *
 * Zero external dependencies — runs natively in browsers (with Nautilus EIP-12) and Node.js.
 * Verified bit-for-bit against official Scala `sigma-state 6.0.3` (`treeVersion = 3`) in CI!
 *
 * Features:
 *   - Compiled Sigma v6 templates for `CashToBtcOnrampLock` (3,104 B) & `CashToBtcOnrampOffer` (1,396 B)
 *   - On-chain verified Mainnet token presets (`rsBTC` Rosen Bridge dec=8, `USE` DexyUSD dec=3, `SigUSD` SigmaUSD V2 dec=2)
 *   - Pure-JS Bitcoin Address <-> scriptPubKey codec:
 *       * Bech32  (BIP-173): `bc1q...` / `tb1q...` (P2WPKH 22 B, P2WSH 34 B)
 *       * Bech32m (BIP-350): `bc1p...` / `tb1p...` (Taproot P2TR 34 B)
 *       * Base58Check:       `1...` (P2PKH 25 B), `3...` (P2SH 23 B), Testnet `m`/`n`/`2`
 *   - Complete on-chain box decoders (`parseOfferBox`, `parseLockBox`) & Buyer Pre-Cash Verifier
 *   - All 9 real-world transaction builders (Mode 1 Direct Cash Lock, Mode 2 P2P Offer/Take/Confirm/Unwind,
 *     SPV BTC Delivery Unlock 0 B proof, Zero-ERG Buyer Self-Funded Fallback Claim 0 B proof, Coop Release)
 *
 * MIT License — Copyright (c) 2026 A. Shannon
 */
(function (root) {
  "use strict";

  const SENTINEL_NFT_HEX = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
  const SENTINEL_LOCK_HASH_HEX = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
  const MINER_FEE_TREE = "1005040004000e36100204a00b08cd0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ea02d192a39a8cc7a701730073011001020402d19683030193a38cc7b2a57300000193c2b2a57301007473027303830108cdeeac93b1a57304";
  const INF_GROUP_ELEM_CONST = "07" + "00".repeat(33);
  const DEFAULT_MAX_CLAIM_FEE = 2_000_000n;
  const DEFAULT_MINER_FEE = 1_100_000n;
  const MIN_BOX_NANO = 1_000_000n;
  const MAX_BTC_SATS = 2_100_000_000_000_000n;
  const ONRAMP_LOCK_TEMPLATE_HASH = "b59cf85fb2a738cd39693e307c12bb3444d44c865311404364794aef7fde48cf";
  const ONRAMP_OFFER_TEMPLATE_HASH = "0f642728da5afbf63d958db39313931b941e2ad7fffb9a71fe4098ad7f389e3e";

  const ONRAMP_LOCK_TEMPLATE_HEX = "1b9d18d70104000500040205000404050004060500070000000000000000000000000000000000000000000000000000000000000000000400042c048601040805000502050005000440044004020400040204040e691005040004000e36100204a00b08cd0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ea02d192a39a8cc7a701730073011001020402d19683030193a38cc7b2a57300000193c2b2a57301007473027303830108cdeeac93b1a573040500058092f4010580897a04000402040404060408040a040c040e04100412041404160418041a041c041e0430050004100420044005040502044004020440050404000400040004000e20aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa04000502040604140480010440040004580430040004100400050205020502043004300420043004c001040402000200040004020404040004800404800404000480040440048001040404540480010402042004080201040a044a0200044a045202ff01000440040204400500040a040804000480040400040204200101040a044a01000448040004800404fa030101040204fa03044e044c0400048004040004800404800404fa030406010004000400040801000400040204000480040402042005000101040201000412010001000410040004800404fa030101040204fa03041604140400048004040004800404800404fa030406010004000400040e0402040404060408040a040c04000580040400058004058004040005800405808008040005800405808080100400058004058080808020040005800405808080808040040005800405808080808080800104000580040500058080baa08bfcba070408010001000100010001000100010001000100d82ad601830002d602e5c6a7040e7201d603830005d604e5c6a705117203d605b272047300017301d606b272047302017303d607b272047304017305d608b272047306017307d6097308d60ae5c6a707077209d60be5c6a7080e7201d60ce5c6a7090e7201d60dedededededededededededed93c5b2a4730900c5a792b17202730a90b17202730b93b17204730c917205730d927206730e927207730f917208731094e5c6a706077209720994720a720993b1720b731193b1720c731292b1a57313d60eb2a5731400d60f93db6308720edb6308a7d610b2a5731501720ed611ec92c1720ec1a7ededededed93b1a5731693c27210731791c17210731890c17210731992c1720e99c1a7c1721092c1720e731ad612ededed720d720f721193cbc2720e720bd613831004731b731c731d731e731f7320732173227323732473257326732773287329732ad614e3000ed6157201d616e572147215d617cc7216d618cc7217d619e3030ed61a7201d61be57219721ad61cb1721bd61d92721c732bd61e721bd61fd803d61f7a732cd620b3721f721fd621b37220721f7221d62095721d721e721fd621b47220732d732ed6227c7221d623860272187222d624e3010ed6257201d626e572247225d627b17226d6289d7227732fd629d901294c4d0ed806d62b8c722902d62c8f722b7228d62d8c722901d62ed80dd62e8c722d02d62f9e722e7330d63093722f7331d6319c722b7332d6329a722b7333d6339c72327334d634b4722672317233d6358c722d01d636d803d636b372347235d637cc7236d638cc72377238d637d803d637b372357234d638cc7237d639cc72387239d63895723072367237d6399d722e7335d63a860272387239723ad62f722dd63095722c722e722f7230d62ab0721372237229eb02d1ecedededed720d927ea3057208720f721193cbc2720e720c95eded72128f7ea305720891b1db6501fe7336d802d62bb2db6501fe733700d62cdb6308722b95ededed91b1722c7338938cb2722c73390001733a938cb2722c733b0002733ce6c6722b0864d80cd62de5c6722b05117203d62e7214d62f7215d6307216d6317224d6327225d6337226d634e5e3020e7201d6357219d636721ad637721bd638e4c6722b086495ededededed93b1722d733d92b17230733e94b17230733f939eb172337340734192b17234734291b172377343d80cd639721cd63a721dd63b721ed63c721fd63d7220d63e7221d63f7222d6407cb4723d73447345d641b2722d734600d642ededed92723f734792724072079272417240929a997241724073487206d643957242dc640a7238027a9a7240734995917239734ab47237734b72397201dc640a72380272017201d6447cb4723d734c734d95eded7242e6724393b1e47243734ed806d645b17234d64695927245734f723483020273507351d6477eb2724673520004d6487eb2724673530004d6499a73549a9c958f724773559a7247735672477357958f724873589a724873597248d64ab4e47243735a735b959072497245d805d64bb47234735c7249d64cb1724bd64db4723472497245d64e7227d64f72289595edededed92724c735d94724c735e93b1724d724e92724f735f90724f7360eded93b2724b7361007362afb4724b73637364d90150029372507365afb4724b73667367d901500293725073687369d806d6507213d6517217d6527218d6537223d6547229d655722a95eded93b07250cccc724bd901564c0ed802d6588c725602d6598c725601958f7258724fccccb37259b4724d9c7258736a9c9a7258736b736c7259724a938c725501724a938c725502736dd804d656b17230d65795927256736ed801d6577eb27230736f0004958f725773709a7257737172577372d65895ed92725773739072577374b07250860273757376d901584c3d04d802d65a8c725801d65b8c725a0295ecef8c725a01928c7258027257725ad801d65c9a725b73779591725c725686027378725bd806d65d9a725b7379d65e7eb27230725d0004d65f958f725e737a9a725e737b725ed660958f725f737c8602737d8602725f737e95ed93725f737f909a725b7380017256d803d6607eb27230725c0004d6617eb272309a725b7381010004d6629a958f72607382019a726073830172609c958f72617384019a7261738501726173860186029272627387018602726273880186027389018602738a01738b01d6618c726002d6629a9a9a725d8c7261028c726101738c018602ed8c726001907262725672628602738d01738e01d6598c72580295ed8c725801909a7259738f017256d802d65a7eb2723072590004d65b958f725a7390019a725a739101725a95ededed92725b73920190725b7393019272447394018f72447e725b05d802d65cb07250860286027395019a7259739601739701d9015c4c493d04d804d65e8c725c01d65f8c725e01d6608c725c02d6618c725f0295ecef8c725f01927260725b725ed801d6629a7261739801959172627256860286027399017261739a01d811d6639a7261739b01d6647eb2723072630004d665958f7264739c019a7264739d017264d666958f7265739e018602739f018602726573a00195ed93726573a101909a726173a2017256d803d6667eb2723072620004d6677eb272309a726173a3010004d6689a958f726673a4019a726673a50172669c958f726773a6019a726773a701726773a801860292726873a9018602726873aa01860273ab01860273ac0173ad01d667b272309a726173ae0100d668b27230726100d669b272309a726173af0100d66ab272309a726173b00100d66bb272309a726173b10100d66cb272309a726173b20100d66db272309a726173b30100d66eb272309a726173b40100d66f9a9a9a9a9a9a958f7e72680473b5019a7e72680573b6017e7268059c958f7e72690473b7019a7e72690573b8017e72690573b9019c958f7e726a0473ba019a7e726a0573bb017e726a0573bc019c958f7e726b0473bd019a7e726b0573be017e726b0573bf019c958f7e726c0473c0019a7e726c0573c1017e726c0573c2019c958f7e726d0473c3019a7e726d0573c4017e726d0573c5019c958f7e726e0473c6019a7e726e0573c7017e726e0573c801d6708c726602d6719a72638c727002d6729a72718c727001d673ededed8c72660193958f7e72670473c9019a7e72670573ca017e72670573cb0190726f73cc019072727256860286027273727295ed7273937e7260057244ed92726f720593b472307271727272028c725e02d65d8c725c01eded8c725d018c725c02939a8c725d0273cd01725673ce0173cf0173d00173d10173d20173d30173d40173d50173d601ea02d17212cd720a";
  const ONRAMP_OFFER_TEMPLATE_HEX = "1bf10a51040205000404050004080501040c0500070000000000000000000000000000000000000000000000000000000000000000000400040e0500050205000580897a050005e0210440040204000501040a050004000406050004020500040a0500050204040e691005040004000e36100204a00b08cd0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ea02d192a39a8cc7a701730073011001020402d19683030193a38cc7b2a57300000193c2b2a57301007473027303830108cdeeac93b1a5730404400500040404060500058092f4010580897a04040500058092f4010580897a0100050005020440042c0486010e20bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb0580897a053c04060500050001010404050005e0210400040004000501040004000e20aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa04000502040605000406050105020100042c0486010440050204060501d821d601830005d602e5c6a705117201d603b272027300017301d604b272027302017303d605b272027304017305d606b272027306017307d6077308d608e5c6a706077207d609830002d60ae5c6a7080e7209d60bededededededededed93c5b2a4730900c5a793b17202730a917203730b927204730cec937205730d927205730e917206730f9072067310947208720793b1720a731192b1a57312d60cb272027313017314d60db272027315017316d60ee5c6a707077207d60fe5c6a7090e7209d610e5c6a7040e7209d611b2a5731700d612e5c67211040e7209d613e5c6721106077207d614e5c6721107077207d615e5c67211080e7209d616e5c67211090e7209d617e5c6721105117201d618b272177318017319d619b2a5731a017211d61a93720c731bd61bb27217731c01731dd61c93720c731ed61db2a5731f017211d61e7320d61fc1a7d62099721f7205d621edededed720b721c94720e720793b1720f732195ed721c9172057322d802d621b1a5d622c17211ededededed927221732393cbc27211720a93db63087211db6308a7ec9272227220ededededed937221732493c2721d721e91c1721d732590c1721d7326927222997220c1721d927222732793cbc27219720f92c17219720595721cd801d621c17211eded93cbc27211720a93db63087211db6308a7ec927221721fededededed93b1a5732893c27219721e91c17219732990c17219732a92722199721fc17219927221732b732ceb02eb02eb02ea02d1eced720b93720c732dededededededededededededededededededed720b93720c732e8f7ea305720d94720e720793b1720f732f92b17210733090b17210733193cbc27211733293db63087211db6308a792c1721199c1a7720592c17211733393721272109372137208937214720e937215720a937216720f9272189a7ea30572069072189a9a7ea3057206733493721783040572037204b27202733501733672189593720573377338eded92b1a5733993cbc27219720f92c172197205cd7208ea02d1edededededededededededededededed720b721a91720d733a90720d733b95ed721a91b1db6501fe733cd804d622b2db6501fe733d00d623db63087222d624e5c6722205117201d625b27224733e01733fededededed91b172237340938cb27223734100017342938cb2722373430002734493b172247345927225734692b2721773470173489a72257349734a93c27211c2a793db63087211db6308a793c172119ac1a7720592b17212734b90b17212734c93721372089472147207937215720a93b17216734d91721b7ea30590721b9a7ea305720d937217830705734e72037204b27217734f0173507205721b7206cd7214d1ed7221927ea305720dea02d17221cd720e";

  // On-chain verified Ergo Mainnet collateral token presets (never guess; verify against Explorer/Node)
  const MAINNET_COLLATERAL_TOKENS = {
    rsBTC: {
      symbol: "rsBTC",
      name: "Rosen Bridge Wrapped BTC",
      tokenId: "7a51950e5f548549ec1aa63ffdc38279505b11e7e803d01bcf8347e0123c88b0",
      decimals: 8,
      recommendedCoveragePct: 100,
      note: "1:1 BTC exposure via Rosen Bridge — zero price oracle required."
    },
    USE: {
      symbol: "USE",
      name: "USE (DexyUSD Unfreezable Stablecoin)",
      tokenId: "a55b8735ed1a99e46c2c89f8994aacdf4b1109bdcf682f1e5b34479c6e392669",
      decimals: 3,
      recommendedCoveragePct: 115,
      note: "Unfreezable USD stablecoin — 110–130% over-collateralization recommended to remove BTC-upside default incentive."
    },
    SigUSD: {
      symbol: "SigUSD",
      name: "SigUSD (SigmaUSD V2 Stablecoin)",
      tokenId: "03faf2cb329f2e90d6d23b58d91bbb6c046aa143261cc21f52fbe2824bfcbf04",
      decimals: 2,
      recommendedCoveragePct: 115,
      note: "Decentralized AgeUSD/SigmaUSD V2 USD stablecoin — 110–130% over-collateralization recommended; subject to SigmaUSD reserve-ratio and peg dynamics."
    }
  };

  function getAvl() {
    if (typeof module !== "undefined" && module.exports) return require("./ergo-avl-prover.js");
    return root.ErgoAvlProver;
  }

  function getSpv() {
    if (typeof module !== "undefined" && module.exports) return require("./ergo-btc-spv-sdk.js");
    return root.ErgoBtcSpvSdk;
  }

  function getKit() {
    if (typeof module !== "undefined" && module.exports) return null;
    return root.ErgoTestnetKit;
  }

  function fromHex(h) {
    const clean = String(h || "").trim().toLowerCase().replace(/^0x/, "");
    if (clean.length % 2 !== 0 || (clean.length > 0 && !/^[0-9a-f]+$/.test(clean))) {
      throw new Error("Invalid hex string");
    }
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

  // --- Exact ErgoTree Patching for CashToBtcOnrampLock & CashToBtcOnrampOffer ---
  function onrampLockErgoTreeHex(relayNftHex) {
    const clean = String(relayNftHex || "").trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(clean)) throw new Error("relayNftHex must be 64 lowercase hex chars");
    return ONRAMP_LOCK_TEMPLATE_HEX.replace(SENTINEL_NFT_HEX, clean);
  }

  function onrampOfferErgoTreeHex(relayNftHex) {
    const clean = String(relayNftHex || "").trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(clean)) throw new Error("relayNftHex must be 64 lowercase hex chars");
    const avl = getAvl();
    const lockHex = onrampLockErgoTreeHex(clean);
    const lockHashHex = toHex(avl.blake2b256(fromHex(lockHex)));
    return ONRAMP_OFFER_TEMPLATE_HEX
      .replace(SENTINEL_NFT_HEX, clean)
      .replace(SENTINEL_LOCK_HASH_HEX, lockHashHex);
  }

  // --- Sigma Constant Encoders & Decoders (exact Sigma v6 ValueSerializer) ---
  function putVlq(v) {
    let x = BigInt(v);
    if (x < 0n) throw new Error("Negative VLQ value");
    const o = [];
    while (true) {
      if ((x & ~0x7fn) === 0n) { o.push(Number(x)); break; }
      o.push(Number((x & 0x7fn) | 0x80n));
      x >>= 7n;
    }
    return new Uint8Array(o);
  }

  function getVlq(bytes, off) {
    let res = 0n, shift = 0n, pos = off;
    while (pos < bytes.length) {
      const b = BigInt(bytes[pos++]);
      res |= (b & 0x7fn) << shift;
      if ((b & 0x80n) === 0n) return { value: res, next: pos };
      shift += 7n;
    }
    throw new Error("Truncated VLQ");
  }

  function zz64Enc(n) { const x = BigInt.asIntN(64, BigInt(n)); return BigInt.asUintN(64, (x << 1n) ^ (x >> 63n)); }
  function zz64Dec(u) { return BigInt.asIntN(64, (u >> 1n) ^ -(u & 1n)); }

  function encodeByteArrayConst(u8) { return toHex(concatBytes(new Uint8Array([0x0e]), putVlq(u8.length), u8)); }
  function encodeLongArrayConst(arr) { return toHex(concatBytes(new Uint8Array([0x11]), putVlq(arr.length), ...arr.map(v => putVlq(zz64Enc(v))))); }
  function encodeGroupElementConst(pk33Hex) {
    const clean = String(pk33Hex || "").trim().toLowerCase();
    if (!/^[0-9a-f]{66}$/.test(clean)) throw new Error("GroupElement must be 33 bytes (66 hex chars)");
    return "07" + clean;
  }

  function decodeByteArrayConst(hex) {
    const b = fromHex(hex);
    if (b.length < 2 || b[0] !== 0x0e) throw new Error("Not a Coll[Byte] Sigma constant");
    const { value: len, next } = getVlq(b, 1);
    return b.slice(next, next + Number(len));
  }

  function decodeLongArrayConst(hex) {
    const b = fromHex(hex);
    if (b.length < 2 || b[0] !== 0x11) throw new Error("Not a Coll[Long] Sigma constant");
    let { value: len, next } = getVlq(b, 1);
    const out = [];
    for (let i = 0; i < Number(len); i++) {
      const v = getVlq(b, next);
      out.push(zz64Dec(v.value));
      next = v.next;
    }
    return out;
  }

  function decodeGroupElementConst(hex) {
    const clean = String(hex || "").trim().toLowerCase();
    if (!clean.startsWith("07") || clean.length !== 68) throw new Error("Not a GroupElement Sigma constant");
    return clean.slice(2);
  }

  function decodeAvlTreeDigestHex(r8Hex) {
    const clean = String(r8Hex || "").trim().toLowerCase();
    if (!clean.startsWith("64") || clean.length < 70) throw new Error("Not an SAvlTree Sigma constant (0x64 + 33B digest)");
    return clean.slice(2, 68);
  }

  function assertRealRelayNft(relayNftHex) {
    const clean = String(relayNftHex || "").trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(clean)) throw new Error("relayNftHex must be 64 lowercase hex chars");
    if (clean === SENTINEL_NFT_HEX) throw new Error("Placeholder sentinel relayNftId (aa..aa) is forbidden for live orders or verification");
    return clean;
  }

  /**
   * Lossless JSON parser for Ergo Node / Explorer API responses: quotes large integers (>= 15 digits)
   * on `value` / `amount` fields so 64-bit token amounts > 2^53 - 1 never lose precision in JS.
   */
  function parseLosslessApiJson(rawText) {
    const safe = String(rawText || "").replace(/"(value|amount)"\s*:\s*(\d{15,})/g, '"$1":"$2"');
    return JSON.parse(safe);
  }

  /**
   * Lossless Ergo Node /transactions JSON serializer: emits raw unquoted integer digits directly from
   * BigInt/decimal-string `value` and `assets[].amount` fields (zero JS Number 2^53 truncation!).
   */
  function serializeSignedNodeTxJson(txObj) {
    const fmtInt = (v) => {
      const s = typeof v === "bigint" ? v.toString() : String(v).trim();
      if (!/^\d+$/.test(s)) throw new Error("Non-integer amount in tx serialization: " + s);
      return s;
    };
    const inputsJson = txObj.inputs.map(inp => JSON.stringify({
      boxId: inp.boxId,
      spendingProof: inp.spendingProof
    })).join(",");
    const dataInsJson = (txObj.dataInputs || []).map(d => JSON.stringify({ boxId: d.boxId })).join(",");
    const outsJson = txObj.outputs.map(o => {
      const assetsJson = (o.assets || []).map(a =>
        `{"tokenId":${JSON.stringify(a.tokenId)},"amount":${fmtInt(a.amount)}}`
      ).join(",");
      return `{"value":${fmtInt(o.value)},"ergoTree":${JSON.stringify(o.ergoTree)},"creationHeight":${Number(o.creationHeight)},"assets":[${assetsJson}],"additionalRegisters":${JSON.stringify(o.additionalRegisters || {})}}`;
    }).join(",");
    return `{"inputs":[${inputsJson}],"dataInputs":[${dataInsJson}],"outputs":[${outsJson}]}`;
  }

  /**
   * Reconstruct the exact live BitcoinHeaderRelay AVL+ tree from ordered headers [anchorHeight .. tipHeight],
   * VERIFY its root digest matches the live on-chain relay box R8 bit-for-bit, and generate an exact
   * lookup proof for `targetBtcHeight` (fail-closed if digest mismatches!).
   */
  async function buildVerifiedRelayLookupProof(params) {
    const avlMod = getAvl();
    const spv = getSpv();
    const { anchorHeight, headersAscHex, targetBtcHeight, liveRelayR8Hex } = params;
    if (!headersAscHex || !headersAscHex.length) throw new Error("Empty relay header history");
    const liveDigest = decodeAvlTreeDigestHex(liveRelayR8Hex);
    const be64 = (v) => {
      let x = BigInt(v);
      const out = new Uint8Array(8);
      for (let i = 7; i >= 0; i--) { out[i] = Number(x & 0xffn); x >>= 8n; }
      return out;
    };
    const bigInt32 = (v) => {
      let x = BigInt(v);
      const out = new Uint8Array(32);
      for (let i = 31; i >= 0; i--) { out[i] = Number(x & 0xffn); x >>= 8n; }
      return out;
    };
    const avl = new avlMod.BatchAVLProver(8, 96, avlMod.blake2b256);
    const encVal = (hdr, w) => concatBytes(hdr.hashInternal, hdr.merkleRootInternal, bigInt32(w));

    let cumWork = 0n;
    for (let i = 0; i < headersAscHex.length; i++) {
      const hdr = await spv.parseHeader(fromHex(headersAscHex[i]));
      const tgt = spv.decodeNBits(hdr.nBits);
      if (!tgt) throw new Error("Invalid nBits in relay history at offset " + i);
      const w = spv.headerWork(tgt);
      cumWork = i === 0 && params.anchorCumWork !== undefined ? BigInt(params.anchorCumWork) : (cumWork + w);
      avl.insert(be64(anchorHeight + i + 1), encVal(hdr, cumWork));
      if (i === 0) avl.generateProof();
    }
    if (headersAscHex.length > 1) avl.generateProof();
    const reconstructedDigest = toHex(avl.digest());
    if (reconstructedDigest !== liveDigest) {
      throw new Error(`Live Relay R8 AVL digest mismatch! Reconstructed ${reconstructedDigest.slice(0, 16)}... != on-chain ${liveDigest.slice(0, 16)}... (relay has a different anchor or reorg history)`);
    }
    avl.lookup(be64(targetBtcHeight + 1));
    const lookupProof = avl.generateProof();
    return { lookupProof, lookupProofHex: toHex(lookupProof), digestHex: reconstructedDigest };
  }

  function isInfinityGroupElement(pk33Hex) {
    return String(pk33Hex || "").trim().toLowerCase() === "00".repeat(33);
  }

  function extractP2pkPubKeyHex(ergoTreeHex) {
    const clean = String(ergoTreeHex || "").trim().toLowerCase();
    const m = clean.match(/^(?:0[0-3]|0[89ab]23)08cd(0[23][0-9a-f]{64})$/);
    if (m) return m[1];
    throw new Error("Expected standard P2PK ErgoTree (0008cd or size-prefixed 0b2308cd + 33-byte compressed secp256k1 pubkey)");
  }

  // --- Pure-JS SHA-256 (sync, RFC 6234 — for Base58Check Bitcoin addresses without async WebCrypto!) ---
  const SHA256_K = new Uint32Array([
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
  ]);

  function sha256Sync(msg) {
    const len = msg.length;
    const bitLen = BigInt(len) * 8n;
    const padLen = ((len + 9 + 63) & ~63);
    const buf = new Uint8Array(padLen);
    buf.set(msg);
    buf[len] = 0x80;
    for (let i = 0; i < 8; i++) buf[padLen - 1 - i] = Number((bitLen >> BigInt(i * 8)) & 0xffn);
    const h = new Uint32Array([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]);
    const w = new Uint32Array(64);
    const rotr = (x, n) => (x >>> n) | (x << (32 - n));
    for (let off = 0; off < padLen; off += 64) {
      for (let i = 0; i < 16; i++) {
        w[i] = ((buf[off + i*4] << 24) | (buf[off + i*4 + 1] << 16) | (buf[off + i*4 + 2] << 8) | buf[off + i*4 + 3]) >>> 0;
      }
      for (let i = 16; i < 64; i++) {
        const s0 = (rotr(w[i-15], 7) ^ rotr(w[i-15], 18) ^ (w[i-15] >>> 3)) >>> 0;
        const s1 = (rotr(w[i-2], 17) ^ rotr(w[i-2], 19) ^ (w[i-2] >>> 10)) >>> 0;
        w[i] = (w[i-16] + s0 + w[i-7] + s1) >>> 0;
      }
      let [a, b, c, d, e, f, g, hh] = h;
      for (let i = 0; i < 64; i++) {
        const S1 = (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) >>> 0;
        const ch = ((e & f) ^ (~e & g)) >>> 0;
        const t1 = (hh + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
        const S0 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) >>> 0;
        const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
        const t2 = (S0 + maj) >>> 0;
        hh = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      h[0] = (h[0] + a) >>> 0; h[1] = (h[1] + b) >>> 0; h[2] = (h[2] + c) >>> 0; h[3] = (h[3] + d) >>> 0;
      h[4] = (h[4] + e) >>> 0; h[5] = (h[5] + f) >>> 0; h[6] = (h[6] + g) >>> 0; h[7] = (h[7] + hh) >>> 0;
    }
    const out = new Uint8Array(32);
    for (let i = 0; i < 8; i++) {
      out[i*4] = (h[i] >>> 24) & 0xff; out[i*4 + 1] = (h[i] >>> 16) & 0xff;
      out[i*4 + 2] = (h[i] >>> 8) & 0xff; out[i*4 + 3] = h[i] & 0xff;
    }
    return out;
  }

  // --- Pure-JS Bitcoin Address Decoder: Bech32 (BIP-173), Bech32m (BIP-350), Base58Check ---
  const BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
  const BECH32_CONST = 1;
  const BECH32M_CONST = 0x2bc830a3;
  const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

  function bech32Polymod(values) {
    const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let chk = 1;
    for (const v of values) {
      const top = chk >>> 25;
      chk = ((chk & 0x1ffffff) << 5) ^ v;
      for (let i = 0; i < 5; i++) if ((top >>> i) & 1) chk ^= GEN[i];
    }
    return chk >>> 0;
  }

  function bech32HrpExpand(hrp) {
    const out = [];
    for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) >>> 5);
    out.push(0);
    for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) & 31);
    return out;
  }

  function convertBits(data, fromBits, toBits, pad) {
    let acc = 0, bits = 0;
    const ret = [];
    const maxv = (1 << toBits) - 1;
    for (const value of data) {
      if (value < 0 || (value >>> fromBits) !== 0) throw new Error("Invalid bit group");
      acc = (acc << fromBits) | value;
      bits += fromBits;
      while (bits >= toBits) {
        bits -= toBits;
        ret.push((acc >>> bits) & maxv);
      }
    }
    if (pad) {
      if (bits > 0) ret.push((acc << (toBits - bits)) & maxv);
    } else if (bits >= fromBits || ((acc << (toBits - bits)) & maxv) !== 0) {
      throw new Error("Invalid Bech32 padding bits");
    }
    return ret;
  }

  function decodeBase58Check(addr) {
    let num = 0n;
    for (const ch of addr) {
      const idx = BASE58_ALPHABET.indexOf(ch);
      if (idx < 0) throw new Error("Invalid Base58 character: " + ch);
      num = num * 58n + BigInt(idx);
    }
    const bytes = [];
    while (num > 0n) { bytes.push(Number(num & 0xffn)); num >>= 8n; }
    bytes.reverse();
    let leadingZeros = 0;
    for (const ch of addr) { if (ch === "1") leadingZeros++; else break; }
    const full = new Uint8Array(leadingZeros + bytes.length);
    full.set(bytes, leadingZeros);
    if (full.length < 5) throw new Error("Base58Check payload too short");
    const payload = full.slice(0, full.length - 4);
    const chk = full.slice(full.length - 4);
    const h = sha256Sync(sha256Sync(payload));
    for (let i = 0; i < 4; i++) {
      if (chk[i] !== h[i]) throw new Error("Base58Check checksum mismatch");
    }
    return payload;
  }

  /**
   * Decode ANY standard Bitcoin address (`bc1q...`, `bc1p...`, `1...`, `3...`) into exact consensus
   * `scriptPubKey` bytes (`22..67 B`). Rejects Bitcoin testnet/regtest addresses unless `opts.allowTestnetBtc` is true.
   */
  function decodeBitcoinAddressToScriptPubKey(input, opts = {}) {
    const raw = String(input || "").trim();
    if (!raw) throw new Error("Bitcoin address is required");
    if (/^(0x)?[0-9a-fA-F]{44,134}$/.test(raw)) {
      const hex = raw.replace(/^0x/i, "").toLowerCase();
      if (hex.length % 2 !== 0) throw new Error("Raw scriptPubKey hex must have even length");
      const byteLen = hex.length / 2;
      if (byteLen < 22 || byteLen > 67) throw new Error("Raw scriptPubKey must be 22..67 bytes");
      return { address: raw, network: "raw", type: "RAW_SCRIPT_PUBKEY", scriptPubKeyHex: hex, bytes: byteLen };
    }
    const lower = raw.toLowerCase();
    if (lower.startsWith("bc1") || lower.startsWith("tb1") || lower.startsWith("bcrt1")) {
      if (raw !== lower && raw !== raw.toUpperCase()) throw new Error("Mixed case Bech32/Bech32m address");
      const sep = lower.lastIndexOf("1");
      if (sep < 1 || sep + 7 > lower.length || lower.length > 90) throw new Error("Malformed Bech32 length");
      const hrp = lower.slice(0, sep);
      const net = hrp === "bc" ? "mainnet" : (hrp === "tb" ? "testnet" : "regtest");
      if (net !== "mainnet" && !opts.allowTestnetBtc) {
        throw new Error(`Bitcoin ${net} address rejected: SPV settlement verifies Bitcoin Mainnet only (use bc1q/bc1p/1.../3...)`);
      }
      const dataPart = lower.slice(sep + 1);
      const vals = [];
      for (const ch of dataPart) {
        const v = BECH32_CHARSET.indexOf(ch);
        if (v < 0) throw new Error("Invalid Bech32 character: " + ch);
        vals.push(v);
      }
      const pm = bech32Polymod(bech32HrpExpand(hrp).concat(vals));
      const witVer = vals[0];
      if (witVer > 16) throw new Error("Invalid SegWit witness version: " + witVer);
      if (witVer === 0 && pm !== BECH32_CONST) throw new Error("Invalid Bech32 (BIP-173) checksum for SegWit v0");
      if (witVer > 0 && pm !== BECH32M_CONST) throw new Error("Invalid Bech32m (BIP-350) checksum for SegWit v" + witVer);
      const prog = new Uint8Array(convertBits(vals.slice(1, vals.length - 6), 5, 8, false));
      if (prog.length < 2 || prog.length > 40) throw new Error("Invalid witness program length: " + prog.length);
      if (witVer === 0 && prog.length !== 20 && prog.length !== 32) {
        throw new Error("SegWit v0 witness program must be 20 (P2WPKH) or 32 (P2WSH) bytes");
      }
      if (witVer === 1 && prog.length !== 32) {
        throw new Error("Taproot (SegWit v1) witness program must be 32 bytes");
      }
      const verOp = witVer === 0 ? 0x00 : (0x50 + witVer);
      const spk = concatBytes(new Uint8Array([verOp, prog.length]), prog);
      const type = witVer === 0 ? (prog.length === 20 ? "P2WPKH (SegWit v0)" : "P2WSH (SegWit v0)") : (witVer === 1 ? "P2TR (Taproot v1)" : `SegWit v${witVer}`);
      return { address: raw, network: net, type, scriptPubKeyHex: toHex(spk), bytes: spk.length };
    }

    // Base58Check (P2PKH / P2SH)
    const payload = decodeBase58Check(raw);
    if (payload.length !== 21) throw new Error("Unsupported Base58Check payload length: " + payload.length);
    const ver = payload[0];
    const hash20 = payload.slice(1);
    if (ver === 0x00 || ver === 0x6f) {
      const net = ver === 0x00 ? "mainnet" : "testnet";
      if (net !== "mainnet" && !opts.allowTestnetBtc) {
        throw new Error("Bitcoin testnet P2PKH address rejected: SPV settlement verifies Bitcoin Mainnet only");
      }
      const spk = concatBytes(new Uint8Array([0x76, 0xa9, 0x14]), hash20, new Uint8Array([0x88, 0xac]));
      return { address: raw, network: net, type: "P2PKH (Legacy)", scriptPubKeyHex: toHex(spk), bytes: spk.length };
    }
    if (ver === 0x05 || ver === 0xc4) {
      const net = ver === 0x05 ? "mainnet" : "testnet";
      if (net !== "mainnet" && !opts.allowTestnetBtc) {
        throw new Error("Bitcoin testnet P2SH address rejected: SPV settlement verifies Bitcoin Mainnet only");
      }
      const spk = concatBytes(new Uint8Array([0xa9, 0x14]), hash20, new Uint8Array([0x87]));
      return { address: raw, network: net, type: "P2SH", scriptPubKeyHex: toHex(spk), bytes: spk.length };
    }
    throw new Error("Unsupported Bitcoin Base58Check version byte: 0x" + ver.toString(16));
  }

  // --- Pure-JS Ergo Address Codec (Zero External Dependencies — Works Offline From Disk!) ---
  function base58Encode(bytes) {
    let num = 0n;
    for (let i = 0; i < bytes.length; i++) num = (num << 8n) + BigInt(bytes[i]);
    let out = "";
    while (num > 0n) { out = BASE58_ALPHABET[Number(num % 58n)] + out; num /= 58n; }
    for (let i = 0; i < bytes.length && bytes[i] === 0; i++) out = "1" + out;
    return out;
  }

  function base58DecodeRaw(str) {
    let num = 0n;
    for (const ch of str) {
      const idx = BASE58_ALPHABET.indexOf(ch);
      if (idx < 0) throw new Error("Invalid Base58 character: " + ch);
      num = num * 58n + BigInt(idx);
    }
    const bytes = [];
    while (num > 0n) { bytes.push(Number(num & 0xffn)); num >>= 8n; }
    bytes.reverse();
    let lz = 0;
    for (const ch of str) { if (ch === "1") lz++; else break; }
    const full = new Uint8Array(lz + bytes.length);
    full.set(bytes, lz);
    return full;
  }

  function encodeErgoAddress(prefixByte, contentBytes) {
    const avl = getAvl();
    const body = concatBytes(new Uint8Array([prefixByte & 0xff]), contentBytes);
    const cs = avl.blake2b256(body).slice(0, 4);
    return base58Encode(concatBytes(body, cs));
  }

  function encodeErgoP2S(ergoTreeHex, network = "testnet") {
    return encodeErgoAddress((network === "mainnet" ? 0x00 : 0x10) + 0x03, fromHex(ergoTreeHex));
  }

  function encodeErgoP2PK(pubKeyHex33, network = "testnet") {
    const pk = fromHex(pubKeyHex33);
    if (pk.length !== 33) throw new Error("Compressed secp256k1 pubKey must be 33 bytes");
    return encodeErgoAddress((network === "mainnet" ? 0x00 : 0x10) + 0x01, pk);
  }

  function decodeErgoAddress(address) {
    const avl = getAvl();
    const raw = base58DecodeRaw(String(address || "").trim());
    if (raw.length < 6) throw new Error("Ergo address too short");
    const body = raw.slice(0, raw.length - 4);
    const cs = raw.slice(raw.length - 4);
    const exp = avl.blake2b256(body).slice(0, 4);
    for (let i = 0; i < 4; i++) if (cs[i] !== exp[i]) throw new Error("Invalid Ergo address Blake2b-256 checksum");
    const head = body[0];
    const netNibble = head & 0xf0;
    if (netNibble !== 0x00 && netNibble !== 0x10) throw new Error("Unsupported Ergo network prefix: 0x" + head.toString(16));
    const network = netNibble === 0x00 ? "mainnet" : "testnet";
    const typeByte = head & 0x0f;
    const content = body.slice(1);
    if (typeByte === 0x01) {
      if (content.length !== 33) throw new Error("Invalid P2PK pubkey length");
      if (content[0] !== 0x02 && content[0] !== 0x03) throw new Error("Invalid compressed secp256k1 pubkey prefix (expected 0x02 or 0x03)");
      const pubKeyHex = toHex(content);
      const ergoTreeHex = "0008cd" + pubKeyHex;
      const payHashHex = toHex(avl.blake2b256(fromHex(ergoTreeHex)));
      return { address, network, type: "P2PK", pubKeyHex, ergoTreeHex, payHashHex };
    }
    if (typeByte === 0x03) {
      const ergoTreeHex = toHex(content);
      const payHashHex = toHex(avl.blake2b256(content));
      return { address, network, type: "P2S", pubKeyHex: null, ergoTreeHex, payHashHex };
    }
    throw new Error("Unsupported Ergo address type byte: 0x" + typeByte.toString(16));
  }

  function classifyScriptPubKey(spkHex) {
    const h = String(spkHex || "").trim().toLowerCase();
    if (h.startsWith("0014") && h.length === 44) return "P2WPKH (22 B)";
    if (h.startsWith("5120") && h.length === 68) return "P2TR Taproot (34 B)";
    if (h.startsWith("0020") && h.length === 68) return "P2WSH (34 B)";
    if (h.startsWith("76a914") && h.endsWith("88ac") && h.length === 50) return "P2PKH (25 B)";
    if (h.startsWith("a914") && h.endsWith("87") && h.length === 46) return "P2SH (23 B)";
    if (h.startsWith("41") && h.endsWith("ac") && h.length === 134) return "P2PK Uncompressed (67 B)";
    return `Custom (${h.length / 2} B)`;
  }

  // --- On-Chain Box Parsers & Mandatory Buyer Pre-Cash Verifier ---
  function getRegHex(box, key) {
    const r = box.additionalRegisters && box.additionalRegisters[key];
    if (!r) return null;
    return typeof r === "string" ? r : r.serializedValue;
  }

  function parseOfferBox(box) {
    const terms = decodeLongArrayConst(getRegHex(box, "R5"));
    if (terms.length !== 7) throw new Error("Offer R5 must have 7 Longs");
    return {
      boxId: box.boxId,
      valueNano: BigInt(box.value),
      tokens: (box.assets || []).map(a => ({ tokenId: a.tokenId, amount: BigInt(a.amount) })),
      expectedBtcSpkHex: toHex(decodeByteArrayConst(getRegHex(box, "R4"))),
      state: Number(terms[0]),
      minSats: terms[1],
      minConfs: Number(terms[2]),
      minBtcHeight: Number(terms[3]),
      buyerBondNano: terms[4],
      cashWinOrDeadline: Number(terms[5]),
      btcWindowBlocks: Number(terms[6]),
      sellerPkHex: decodeGroupElementConst(getRegHex(box, "R6")),
      buyerPkHex: decodeGroupElementConst(getRegHex(box, "R7")),
      sellerPropHashHex: toHex(decodeByteArrayConst(getRegHex(box, "R8"))),
      buyerPropHashHex: toHex(decodeByteArrayConst(getRegHex(box, "R9")))
    };
  }

  function parseLockBox(box) {
    const terms = decodeLongArrayConst(getRegHex(box, "R5"));
    if (terms.length !== 4) throw new Error("Lock R5 must have 4 Longs");
    return {
      boxId: box.boxId,
      valueNano: BigInt(box.value),
      tokens: (box.assets || []).map(a => ({ tokenId: a.tokenId, amount: BigInt(a.amount) })),
      expectedBtcSpkHex: toHex(decodeByteArrayConst(getRegHex(box, "R4"))),
      minSats: terms[0],
      minConfs: Number(terms[1]),
      minBtcHeight: Number(terms[2]),
      btcDeadline: Number(terms[3]),
      sellerPkHex: decodeGroupElementConst(getRegHex(box, "R6")),
      buyerPkHex: decodeGroupElementConst(getRegHex(box, "R7")),
      sellerPropHashHex: toHex(decodeByteArrayConst(getRegHex(box, "R8"))),
      buyerPropHashHex: toHex(decodeByteArrayConst(getRegHex(box, "R9")))
    };
  }

  /**
   * Mandatory Fail-Closed Buyer Pre-Cash Verification Checklist for any `CashToBtcOnrampLock` box!
   * Verifies ALL consensus & operational invariants BEFORE a buyer hands over fiat cash:
   *   1. Non-sentinel Relay NFT & exact compiled CashToBtcOnrampLock ErgoTree
   *   2. Box is CONFIRMED (`inclusionHeight > 0`) AND currently UNSPENT (`spentTransactionId == null`)
   *   3. Non-infinity keys AND BOTH `R7 (buyerPk)` AND `R9 (buyerPropHash)` match Buyer's exact P2PK wallet!
   *      (Blocks rogue-R7 `2c CoopInstantRelease` theft!)
   *   4. `R4` matches Buyer's exact Bitcoin destination + warns/fails on duplicate active BTC destination
   *   5. `minSats`, `minConfs`, exact collateral token & amount, `minBtcHeight >= currentBtcTip`
   *   6. `btcDeadline` within `[minSafeMargin, maxRemainingBlocks]` (blocks both too-short & years-away locks!)
   *   7. Zero-ERG Buyer self-funded claim ERG buffer (`>= 0.0021 ERG`)
   */
  function verifyLockBoxForBuyer(box, expected) {
    const checks = [];
    const add = (ok, label, detail) => checks.push({ ok: Boolean(ok), label, detail });
    try {
      const relayNft = assertRealRelayNft(expected.relayNftHex);
      const expectedTree = onrampLockErgoTreeHex(relayNft);
      add(String(box.ergoTree || "").toLowerCase() === expectedTree, "Exact Compiled CashToBtcOnrampLock ErgoTree", "Bound to live relayNftId " + relayNft.slice(0, 12) + "...");

      // Must be confirmed AND currently unspent!
      const isUnspent = box.spentTransactionId == null && box.isUnspent !== false;
      const isConfirmed = Number(box.inclusionHeight || 0) > 0;
      add(isUnspent, "Box Is Currently Unspent (UTXO Active)", isUnspent ? "No spending transaction found" : ("ALREADY SPENT in tx " + String(box.spentTransactionId).slice(0, 14) + "..."));
      add(isConfirmed, "Box Is Confirmed On-Chain", isConfirmed ? ("Confirmed at Ergo block #" + Number(box.inclusionHeight)) : "UNCONFIRMED (mempool only — wait for confirmation before paying cash!)");

      const parsed = parseLockBox(box);
      add(!isInfinityGroupElement(parsed.sellerPkHex) && !isInfinityGroupElement(parsed.buyerPkHex), "Non-Infinity Seller & Buyer Keys", "Blocks zero-secret proveDlog bypass");

      // Require Buyer P2PK ErgoTree and bind BOTH R9 (payout hash) AND R7 (2c coop release key)!
      if (!expected.buyerErgoTreeHex) {
        add(false, "Buyer Ergo P2PK Wallet Required", "Provide your exact Ergo P2PK address before verifying!");
      } else {
        const avl = getAvl();
        const expHash = toHex(avl.blake2b256(fromHex(expected.buyerErgoTreeHex)));
        const expBuyerPk = extractP2pkPubKeyHex(expected.buyerErgoTreeHex);
        add(parsed.buyerPropHashHex === expHash, "Buyer Payout Hash (R9) Matches Your Wallet", expHash.slice(0, 16) + "...");
        add(parsed.buyerPkHex === expBuyerPk, "Coop Release Key (R7) Matches Your Wallet (Anti-2c Theft!)", parsed.buyerPkHex === expBuyerPk ? ("R7 == " + expBuyerPk.slice(0, 16) + "...") : ("MISMATCH! R7=" + parsed.buyerPkHex.slice(0, 16) + "... (Seller could steal collateral via 2c!)"));
      }

      // Require Buyer's Bitcoin destination
      if (!expected.expectedBtcAddress) {
        add(false, "Buyer Bitcoin Destination Required", "Provide your fresh unused Bitcoin Mainnet address!");
      } else {
        const dec = decodeBitcoinAddressToScriptPubKey(expected.expectedBtcAddress, { allowTestnetBtc: Boolean(expected.allowTestnetBtc) });
        add(parsed.expectedBtcSpkHex === dec.scriptPubKeyHex, "BTC Destination (R4) Matches Your Address", dec.type + " (" + dec.scriptPubKeyHex.slice(0, 16) + "...)");
        if (Array.isArray(expected.activeLockSpks)) {
          const dup = expected.activeLockSpks.find(x => x.boxId !== box.boxId && x.spkHex === parsed.expectedBtcSpkHex);
          add(!dup, "Unique Unused BTC Destination Across Active Locks", dup ? ("CONFLICT! Another active lock " + dup.boxId.slice(0, 12) + "... shares this exact BTC scriptPubKey!") : "No concurrent lock on this relay shares this BTC destination");
        }
      }

      // Require expected promised BTC amount
      if (expected.minSats === undefined || expected.minSats === null || BigInt(expected.minSats) <= 0n) {
        add(false, "Expected Promised BTC Amount Required", "Specify expected satoshis");
      } else {
        add(parsed.minSats >= BigInt(expected.minSats), "Promised BTC Amount (minSats)", `${parsed.minSats} sats (${(Number(parsed.minSats)/1e8).toFixed(8)} BTC, minConfs=${parsed.minConfs})`);
      }

      if (expected.collateralTokenId) {
        const tok = parsed.tokens.find(t => t.tokenId.toLowerCase() === expected.collateralTokenId.toLowerCase());
        const minReq = expected.minCollateralRaw !== undefined ? BigInt(expected.minCollateralRaw) : 1n;
        const okTok = Boolean(tok && tok.amount >= minReq);
        add(okTok, "Exact Collateral Token ID & Raw Amount", tok ? `${tok.amount} raw units of ${tok.tokenId.slice(0, 12)}... (need >= ${minReq})` : "MISSING REQUIRED COLLATERAL TOKEN!");
      } else {
        add(parsed.tokens.length > 0 || parsed.valueNano >= BigInt(expected.minErgCollateralNano || 10_000_000n), "Collateral Asset Present", parsed.tokens.length ? `${parsed.tokens[0].amount} raw of ${parsed.tokens[0].tokenId.slice(0, 12)}...` : `${(Number(parsed.valueNano)/1e9).toFixed(4)} ERG`);
      }

      if (expected.currentBtcTipHeight === undefined || expected.currentBtcTipHeight === null) {
        add(false, "Live Relay BTC Tip Required", "Sync the live BitcoinHeaderRelay before paying cash");
      } else {
        add(parsed.minBtcHeight >= Number(expected.currentBtcTipHeight) + 1, "Anti-Replay BTC Height Floor (minBtcHeight > Relay Tip)", `minBtcHeight=${parsed.minBtcHeight} vs relayTip=${expected.currentBtcTipHeight}`);
      }

      if (expected.currentErgoHeight === undefined || expected.currentErgoHeight === null || Number(expected.currentErgoHeight) <= 0) {
        add(false, "Live Ergo Height Required", "Sync Ergo height before verifying deadline bounds");
      } else {
        const rem = parsed.btcDeadline - Number(expected.currentErgoHeight);
        const minSafeMargin = Math.max(24, parsed.minConfs * 6 + 12);
        const maxAllowedRem = Number(expected.maxRemainingBlocks || 288);
        add(rem >= minSafeMargin && rem <= maxAllowedRem, `Ergo Settlement Window Within [${minSafeMargin} .. ${maxAllowedRem}] Blocks`, `${rem} Ergo blocks remaining (deadline #${parsed.btcDeadline}; minSafe=${minSafeMargin} for ${parsed.minConfs} BTC confs, maxAllowed=${maxAllowedRem})`);
      }

      add(parsed.valueNano >= MIN_BOX_NANO + DEFAULT_MINER_FEE, "Zero-ERG Buyer Self-Funded Claim Buffer", `${(Number(parsed.valueNano)/1e9).toFixed(4)} ERG (>= 0.0021 ERG)`);
      return { ok: checks.every(c => c.ok), parsed, checks };
    } catch (e) {
      add(false, "Box Structure / Register Parse", e.message);
      return { ok: false, parsed: null, checks };
    }
  }

  // --- UTXO Token + ERG Selection Helper (supports exact-funding zero-change AND preserves unrelated tokens!) ---
  function selectUtxosForCollateral(utxos, requiredBaseNano, requiredTokenId, requiredTokenAmt) {
    const selected = [];
    let ergSum = 0n;
    const tokSums = new Map();
    const needTok = requiredTokenId ? BigInt(requiredTokenAmt || 0) : 0n;
    const normTid = requiredTokenId ? requiredTokenId.toLowerCase() : null;

    const sorted = [...utxos].sort((a, b) => {
      const aHas = normTid && (a.assets || []).some(t => t.tokenId.toLowerCase() === normTid) ? 1 : 0;
      const bHas = normTid && (b.assets || []).some(t => t.tokenId.toLowerCase() === normTid) ? 1 : 0;
      if (aHas !== bHas) return bHas - aHas;
      return BigInt(b.value) > BigInt(a.value) ? 1 : -1;
    });

    function computeChangeTokens() {
      const ch = [];
      for (const [tid, amt] of tokSums.entries()) {
        const rem = tid === normTid ? amt - needTok : amt;
        if (rem > 0n) ch.push({ tokenId: tid, amount: rem.toString() });
      }
      return ch;
    }

    for (const u of sorted) {
      selected.push(u);
      ergSum += BigInt(u.value);
      for (const a of (u.assets || [])) {
        const tid = a.tokenId.toLowerCase();
        tokSums.set(tid, (tokSums.get(tid) || 0n) + BigInt(a.amount));
      }
      const haveTok = normTid ? (tokSums.get(normTid) || 0n) : 0n;
      if (haveTok < needTok) continue;
      const chToks = computeChangeTokens();
      const leftover = ergSum - requiredBaseNano;
      if ((leftover === 0n && chToks.length === 0) || leftover >= MIN_BOX_NANO) break;
    }

    const haveTok = normTid ? (tokSums.get(normTid) || 0n) : 0n;
    const changeTokens = computeChangeTokens();
    const changeErg = ergSum - requiredBaseNano;
    if (needTok > 0n && haveTok < needTok) throw new Error(`Insufficient collateral token ${normTid.slice(0,12)}...: need ${needTok}, have ${haveTok}`);
    if (changeErg < 0n || ((changeErg > 0n || changeTokens.length > 0) && changeErg < MIN_BOX_NANO)) {
      throw new Error(`Insufficient ERG: need ${requiredBaseNano} (+ 1,000,000 change min if non-exact), have ${ergSum}`);
    }
    return { selected, ergSum, changeErg, changeTokens };
  }

  function normBox(box, ext) {
    const kit = getKit();
    if (kit && kit.normalizeBoxForEip12) return kit.normalizeBoxForEip12(box, ext || {});
    return {
      boxId: box.boxId,
      transactionId: box.transactionId,
      index: box.index,
      ergoTree: box.ergoTree,
      creationHeight: box.creationHeight,
      value: String(box.value),
      assets: (box.assets || []).map(a => ({ tokenId: a.tokenId, amount: String(a.amount) })),
      additionalRegisters: box.additionalRegisters || {},
      extension: ext || {}
    };
  }

  // --- ALL 9 REAL-WORLD TRANSACTION BUILDERS (HARDENED & BOUNDS-VALIDATED) ---

  /** 1. Mode 2 Remote P2P: Post OPEN_OFFER (state = 0) locking rsBTC / USE collateral. */
  function buildPostOfferEip12(params) {
    const avl = getAvl();
    const relayNft = assertRealRelayNft(params.relayNftHex);
    const fee = BigInt(params.feeNano !== undefined ? params.feeNano : DEFAULT_MINER_FEE);
    const baseErg = BigInt(params.sellerBaseErgNano !== undefined ? params.sellerBaseErgNano : 10_000_000n);
    const minSats = BigInt(params.minSats);
    const minConfs = BigInt(params.minConfs !== undefined ? params.minConfs : 3);
    const buyerBondNano = params.buyerBondNano !== undefined && params.buyerBondNano !== null ? BigInt(params.buyerBondNano) : 50_000_000n;
    const cashWindowBlocks = BigInt(params.cashWindowBlocks !== undefined ? params.cashWindowBlocks : 36);
    const btcWindowBlocks = BigInt(params.btcWindowBlocks !== undefined ? params.btcWindowBlocks : 72);

    if (baseErg < MIN_BOX_NANO + DEFAULT_MAX_CLAIM_FEE) throw new Error("sellerBaseErgNano must be >= 3,000,000 nanoERG (covers self-funded unwind/claim + minBox)");
    if (minSats <= 0n || minSats > MAX_BTC_SATS) throw new Error("minSats out of valid Bitcoin range (1 .. 2.1e15)");
    if (minConfs < 1n || minConfs > 12n) throw new Error("minConfs must be within [1, 12]");
    if (buyerBondNano !== 0n && buyerBondNano < MIN_BOX_NANO) throw new Error("buyerBondNano must be 0 or >= 1,000,000 nanoERG");
    if (cashWindowBlocks < 2n || cashWindowBlocks > 2160n) throw new Error("cashWindowBlocks must be within [2, 2160] Ergo blocks");
    if (btcWindowBlocks < 1n || btcWindowBlocks > 2160n) throw new Error("btcWindowBlocks must be within [1, 2160] Ergo blocks");
    if (params.collateralTokenId && BigInt(params.collateralRawAmount || 0) <= 0n) throw new Error("collateralRawAmount must be > 0 when tokenId is specified");

    const { selected, changeErg, changeTokens } = selectUtxosForCollateral(
      params.utxos, baseErg + fee, params.collateralTokenId, params.collateralRawAmount
    );
    const sellerPkHex = params.sellerPkHex || extractP2pkPubKeyHex(params.sellerErgoTreeHex);
    if (isInfinityGroupElement(sellerPkHex)) throw new Error("sellerPk cannot be point at infinity");
    const sellerPropHash = avl.blake2b256(fromHex(params.sellerErgoTreeHex));
    const offerTree = onrampOfferErgoTreeHex(relayNft);
    const assets = params.collateralTokenId
      ? [{ tokenId: params.collateralTokenId.toLowerCase(), amount: BigInt(params.collateralRawAmount).toString() }]
      : [];
    const outputs = [
      {
        value: baseErg.toString(),
        ergoTree: offerTree,
        creationHeight: Number(params.creationHeight),
        assets,
        additionalRegisters: {
          R4: encodeByteArrayConst(new Uint8Array(0)),
          R5: encodeLongArrayConst([0n, minSats, minConfs, 0n, buyerBondNano, cashWindowBlocks, btcWindowBlocks]),
          R6: encodeGroupElementConst(sellerPkHex),
          R7: INF_GROUP_ELEM_CONST,
          R8: encodeByteArrayConst(sellerPropHash),
          R9: encodeByteArrayConst(new Uint8Array(0))
        }
      }
    ];
    if (changeErg > 0n || changeTokens.length > 0) {
      outputs.push({
        value: changeErg.toString(),
        ergoTree: params.sellerErgoTreeHex,
        creationHeight: Number(params.creationHeight),
        assets: changeTokens,
        additionalRegisters: {}
      });
    }
    outputs.push({ value: fee.toString(), ergoTree: MINER_FEE_TREE, creationHeight: Number(params.creationHeight), assets: [], additionalRegisters: {} });
    return { inputs: selected.map(u => normBox(u)), dataInputs: [], outputs };
  }

  /** 2. Mode 1 Direct Cash Desk: Lock collateral directly into CashToBtcOnrampLock (state = CASH_LOCKED). */
  function buildDirectCashLockEip12(params) {
    const avl = getAvl();
    const relayNft = assertRealRelayNft(params.relayNftHex);
    const fee = BigInt(params.feeNano !== undefined ? params.feeNano : DEFAULT_MINER_FEE);
    const baseErg = BigInt(params.sellerBaseErgNano !== undefined ? params.sellerBaseErgNano : 10_000_000n);
    const minSats = BigInt(params.minSats);
    const minConfs = BigInt(params.minConfs !== undefined ? params.minConfs : 3);
    const minBtcHeight = BigInt(params.minBtcHeight);
    const btcDeadline = BigInt(params.btcDeadline);
    const ch = BigInt(params.creationHeight);

    if (baseErg < MIN_BOX_NANO + DEFAULT_MAX_CLAIM_FEE) throw new Error("sellerBaseErgNano must be >= 3,000,000 nanoERG (covers 0-ERG buyer claim + minBox)");
    if (minSats <= 0n || minSats > MAX_BTC_SATS) throw new Error("minSats out of valid Bitcoin range (1 .. 2.1e15)");
    if (minConfs < 1n || minConfs > 12n) throw new Error("minConfs must be within [1, 12]");
    if (minBtcHeight < 0n) throw new Error("minBtcHeight must be >= 0");
    if (btcDeadline <= ch || btcDeadline > ch + 2160n) throw new Error("btcDeadline must be within (creationHeight, creationHeight + 2160]");
    if (params.collateralTokenId && BigInt(params.collateralRawAmount || 0) <= 0n) throw new Error("collateralRawAmount must be > 0 when tokenId is specified");

    const { selected, changeErg, changeTokens } = selectUtxosForCollateral(
      params.utxos, baseErg + fee, params.collateralTokenId, params.collateralRawAmount
    );
    const btcDec = decodeBitcoinAddressToScriptPubKey(params.buyerBtcAddress, { allowTestnetBtc: Boolean(params.allowTestnetBtc) });
    const sellerPkHex = params.sellerPkHex || extractP2pkPubKeyHex(params.sellerErgoTreeHex);
    const buyerPkHex = params.buyerPkHex || extractP2pkPubKeyHex(params.buyerErgoTreeHex);
    if (isInfinityGroupElement(sellerPkHex) || isInfinityGroupElement(buyerPkHex)) throw new Error("Seller/Buyer keys cannot be point at infinity");
    const sellerPropHash = avl.blake2b256(fromHex(params.sellerErgoTreeHex));
    const buyerPropHash = avl.blake2b256(fromHex(params.buyerErgoTreeHex));
    const lockTree = onrampLockErgoTreeHex(relayNft);
    const assets = params.collateralTokenId
      ? [{ tokenId: params.collateralTokenId.toLowerCase(), amount: BigInt(params.collateralRawAmount).toString() }]
      : [];
    const outputs = [
      {
        value: baseErg.toString(),
        ergoTree: lockTree,
        creationHeight: Number(params.creationHeight),
        assets,
        additionalRegisters: {
          R4: encodeByteArrayConst(fromHex(btcDec.scriptPubKeyHex)),
          R5: encodeLongArrayConst([minSats, minConfs, minBtcHeight, btcDeadline]),
          R6: encodeGroupElementConst(sellerPkHex),
          R7: encodeGroupElementConst(buyerPkHex),
          R8: encodeByteArrayConst(sellerPropHash),
          R9: encodeByteArrayConst(buyerPropHash)
        }
      }
    ];
    if (changeErg > 0n || changeTokens.length > 0) {
      outputs.push({
        value: changeErg.toString(),
        ergoTree: params.sellerErgoTreeHex,
        creationHeight: Number(params.creationHeight),
        assets: changeTokens,
        additionalRegisters: {}
      });
    }
    outputs.push({ value: fee.toString(), ergoTree: MINER_FEE_TREE, creationHeight: Number(params.creationHeight), assets: [], additionalRegisters: {} });
    return { inputs: selected.map(u => normBox(u)), dataInputs: [], outputs };
  }

  /** 3. Branch 0a: Seller cancels untaken OPEN_OFFER (state = 0). */
  function buildSellerCancelOfferEip12(offerBox, sellerErgoTreeHex, creationHeight, feeNano) {
    const fee = BigInt(feeNano !== undefined ? feeNano : DEFAULT_MINER_FEE);
    const val = BigInt(offerBox.value);
    if (val < fee + MIN_BOX_NANO) throw new Error("Offer box ERG below minBox + fee (add sponsor input)");
    return {
      inputs: [normBox(offerBox)],
      dataInputs: [],
      outputs: [
        {
          value: (val - fee).toString(),
          ergoTree: sellerErgoTreeHex,
          creationHeight: Number(creationHeight),
          assets: (offerBox.assets || []).map(a => ({ tokenId: a.tokenId, amount: String(a.amount) })),
          additionalRegisters: {}
        },
        { value: fee.toString(), ergoTree: MINER_FEE_TREE, creationHeight: Number(creationHeight), assets: [], additionalRegisters: {} }
      ]
    };
  }

  /** 4. Branch 0b: Buyer takes OPEN_OFFER (state 0 -> 1), verifies exact canonical Offer ErgoTree, deposits exact +buyerBondNano & pins minBtcHeight >= relayTip + 1! */
  function buildBuyerTakeOfferEip12(params) {
    const avl = getAvl();
    const relayNft = assertRealRelayNft(params.relayNftHex);
    const expectedOfferTree = onrampOfferErgoTreeHex(relayNft);
    if (String(params.offerBox.ergoTree || "").toLowerCase() !== expectedOfferTree) {
      throw new Error("Counterfeit/mismatched Offer ErgoTree! Refusing to lock buyer bond into unverified script.");
    }
    if (params.offerBox.spentTransactionId != null) {
      throw new Error("Offer box is already spent in tx " + params.offerBox.spentTransactionId);
    }
    const offer = parseOfferBox(params.offerBox);
    if (offer.state !== 0) throw new Error("Offer box is not in state 0 (OPEN_OFFER)");
    const fee = BigInt(params.feeNano !== undefined ? params.feeNano : DEFAULT_MINER_FEE);
    const { selected, changeErg, changeTokens } = selectUtxosForCollateral(
      params.buyerUtxos, offer.buyerBondNano + fee, null, 0n
    );
    const btcDec = decodeBitcoinAddressToScriptPubKey(params.buyerBtcAddress, { allowTestnetBtc: Boolean(params.allowTestnetBtc) });
    const buyerPkHex = params.buyerPkHex || extractP2pkPubKeyHex(params.buyerErgoTreeHex);
    if (isInfinityGroupElement(buyerPkHex)) throw new Error("buyerPk cannot be point at infinity");
    const buyerPropHash = avl.blake2b256(fromHex(params.buyerErgoTreeHex));
    const relayMeta = decodeLongArrayConst(getRegHex(params.relayDataBox, "R5"));
    const relayTipH = relayMeta[0];
    const minBtcHeight = params.minBtcHeight !== undefined ? BigInt(params.minBtcHeight) : (relayTipH + 1n);
    if (minBtcHeight < relayTipH + 1n) throw new Error(`minBtcHeight (${minBtcHeight}) must be >= relayTip + 1 (${relayTipH + 1n})`);
    const cashDeadline = BigInt(params.creationHeight) + BigInt(offer.cashWinOrDeadline);

    const outputs = [
      {
        value: (offer.valueNano + offer.buyerBondNano).toString(),
        ergoTree: expectedOfferTree,
        creationHeight: Number(params.creationHeight),
        assets: (params.offerBox.assets || []).map(a => ({ tokenId: a.tokenId, amount: String(a.amount) })),
        additionalRegisters: {
          R4: encodeByteArrayConst(fromHex(btcDec.scriptPubKeyHex)),
          R5: encodeLongArrayConst([
            1n, offer.minSats, BigInt(offer.minConfs), minBtcHeight,
            offer.buyerBondNano, cashDeadline, BigInt(offer.btcWindowBlocks)
          ]),
          R6: encodeGroupElementConst(offer.sellerPkHex),
          R7: encodeGroupElementConst(buyerPkHex),
          R8: encodeByteArrayConst(fromHex(offer.sellerPropHashHex)),
          R9: encodeByteArrayConst(buyerPropHash)
        }
      }
    ];
    if (changeErg > 0n || changeTokens.length > 0) {
      outputs.push({
        value: changeErg.toString(),
        ergoTree: params.buyerErgoTreeHex,
        creationHeight: Number(params.creationHeight),
        assets: changeTokens,
        additionalRegisters: {}
      });
    }
    outputs.push({ value: fee.toString(), ergoTree: MINER_FEE_TREE, creationHeight: Number(params.creationHeight), assets: [], additionalRegisters: {} });
    return {
      inputs: [normBox(params.offerBox), ...selected.map(u => normBox(u))],
      dataInputs: [normBox(params.relayDataBox)],
      outputs
    };
  }

  /** 5. Branch 1a: Seller confirms cash received -> transitions to CashToBtcOnrampLock + refunds 100% buyerBondNano! */
  function buildSellerConfirmCashEip12(params) {
    const relayNft = assertRealRelayNft(params.relayNftHex);
    const pending = parseOfferBox(params.pendingBox);
    if (pending.state !== 1) throw new Error("Box is not in state 1 (PENDING_CASH)");
    if (params.creationHeight >= pending.cashWinOrDeadline) {
      throw new Error(`Cash confirmation window expired: height ${params.creationHeight} >= cashDeadline ${pending.cashWinOrDeadline}`);
    }
    const fee = BigInt(params.feeNano !== undefined ? params.feeNano : DEFAULT_MINER_FEE);
    const { selected, changeErg, changeTokens } = selectUtxosForCollateral(params.sellerFeeUtxos, fee, null, 0n);
    const lockTree = onrampLockErgoTreeHex(relayNft);
    const sellerBase = pending.valueNano - pending.buyerBondNano;
    const btcDeadline = BigInt(params.creationHeight) + BigInt(pending.btcWindowBlocks) + 10n;

    const outputs = [
      {
        value: sellerBase.toString(),
        ergoTree: lockTree,
        creationHeight: Number(params.creationHeight),
        assets: (params.pendingBox.assets || []).map(a => ({ tokenId: a.tokenId, amount: String(a.amount) })),
        additionalRegisters: {
          R4: encodeByteArrayConst(fromHex(pending.expectedBtcSpkHex)),
          R5: encodeLongArrayConst([pending.minSats, BigInt(pending.minConfs), BigInt(pending.minBtcHeight), btcDeadline]),
          R6: encodeGroupElementConst(pending.sellerPkHex),
          R7: encodeGroupElementConst(pending.buyerPkHex),
          R8: encodeByteArrayConst(fromHex(pending.sellerPropHashHex)),
          R9: encodeByteArrayConst(fromHex(pending.buyerPropHashHex))
        }
      }
    ];
    if (pending.buyerBondNano > 0n) {
      if (!params.buyerErgoTreeHex) throw new Error("buyerErgoTreeHex is required to refund buyerBondNano");
      outputs.push({
        value: pending.buyerBondNano.toString(),
        ergoTree: params.buyerErgoTreeHex,
        creationHeight: Number(params.creationHeight),
        assets: [],
        additionalRegisters: {}
      });
    }
    if (changeErg > 0n || changeTokens.length > 0) {
      outputs.push({
        value: changeErg.toString(),
        ergoTree: params.sellerErgoTreeHex,
        creationHeight: Number(params.creationHeight),
        assets: changeTokens,
        additionalRegisters: {}
      });
    }
    outputs.push({ value: fee.toString(), ergoTree: MINER_FEE_TREE, creationHeight: Number(params.creationHeight), assets: [], additionalRegisters: {} });
    return {
      inputs: [normBox(params.pendingBox), ...selected.map(u => normBox(u))],
      dataInputs: [],
      outputs
    };
  }

  /**
   * 6. Branch 1b: Permissionless No-Cash Timeout (HEIGHT >= cashDeadline, 0 B proof!) OR early Buyer Cancel.
   *    Self-funded strictly from Seller's base ERG to canonical MinerFee; 100% of buyerBondNano refunded to Buyer!
   */
  function buildNoCashUnwindTx(params) {
    const pending = parseOfferBox(params.pendingBox);
    if (pending.state !== 1) throw new Error("Box is not in state 1 (PENDING_CASH)");
    const fee = BigInt(params.feeNano !== undefined ? params.feeNano : DEFAULT_MINER_FEE);
    if (fee <= 0n || fee > DEFAULT_MAX_CLAIM_FEE) throw new Error("Fee must be within (0, 2000000] nanoERG");
    const sellerBase = pending.valueNano - pending.buyerBondNano;
    if (sellerBase - fee < MIN_BOX_NANO) throw new Error("Seller base ERG too small for self-funded unwind");

    const outputs = [
      {
        value: (sellerBase - fee).toString(),
        ergoTree: params.sellerErgoTreeHex,
        creationHeight: Number(params.creationHeight),
        assets: (params.pendingBox.assets || []).map(a => ({ tokenId: a.tokenId, amount: String(a.amount) })),
        additionalRegisters: {}
      }
    ];
    if (pending.buyerBondNano > 0n) {
      if (!params.buyerErgoTreeHex) throw new Error("buyerErgoTreeHex is required to refund buyerBondNano");
      outputs.push({
        value: pending.buyerBondNano.toString(),
        ergoTree: params.buyerErgoTreeHex,
        creationHeight: Number(params.creationHeight),
        assets: [],
        additionalRegisters: {}
      });
    }
    outputs.push({ value: fee.toString(), ergoTree: MINER_FEE_TREE, creationHeight: Number(params.creationHeight), assets: [], additionalRegisters: {} });

    const signedNodeTx = {
      inputs: [{ boxId: params.pendingBox.boxId, spendingProof: { proofBytes: "", extension: {} } }],
      dataInputs: [],
      outputs
    };
    return {
      eip12: { inputs: [normBox(params.pendingBox)], dataInputs: [], outputs },
      signedNodeTx,
      signedNodeTxJson: serializeSignedNodeTxJson(signedNodeTx)
    };
  }

  /**
   * 7. Branch 2a: SPV Native BTC Delivery Unlock (`HEIGHT < btcDeadline`, `0 B` Schnorr proof!).
   *    Returns 100% of Seller's rsBTC / USE collateral automatically via `CONTEXT.dataInputs(0)`.
   *    Supports BOTH self-funded 1-input mode (zero external wallet needed!) AND sponsor-funded mode.
   */
  function buildSpvUnlockTx(params) {
    const fee = BigInt(params.feeNano !== undefined ? params.feeNano : DEFAULT_MINER_FEE);
    const val = BigInt(params.lockBox.value);
    const assets = (params.lockBox.assets || []).map(a => ({ tokenId: a.tokenId, amount: String(a.amount) }));
    const ext = params.proofBundle.claimExtension;

    if (params.sponsorFeeUtxo) {
      const fVal = BigInt(params.sponsorFeeUtxo.value);
      if (fVal < fee + MIN_BOX_NANO) throw new Error("Sponsor fee UTXO needs >= 0.0021 ERG");
      const outputs = [
        { value: val.toString(), ergoTree: params.sellerErgoTreeHex, creationHeight: Number(params.creationHeight), assets, additionalRegisters: {} },
        {
          value: (fVal - fee).toString(),
          ergoTree: params.sponsorErgoTreeHex || params.sponsorFeeUtxo.ergoTree,
          creationHeight: Number(params.creationHeight),
          assets: (params.sponsorFeeUtxo.assets || []).map(a => ({ tokenId: a.tokenId, amount: String(a.amount) })),
          additionalRegisters: {}
        },
        { value: fee.toString(), ergoTree: MINER_FEE_TREE, creationHeight: Number(params.creationHeight), assets: [], additionalRegisters: {} }
      ];
      return {
        mode: "sponsor-funded",
        eip12: {
          inputs: [normBox(params.lockBox, ext), normBox(params.sponsorFeeUtxo)],
          dataInputs: [normBox(params.relayDataBox)],
          outputs
        }
      };
    }

    if (fee <= 0n || fee > DEFAULT_MAX_CLAIM_FEE) throw new Error("Self-funded fee must be within (0, 2000000] nanoERG");
    if (val - fee < MIN_BOX_NANO) throw new Error("Lock box ERG too small for self-funded SPV unlock");
    const outputs = [
      { value: (val - fee).toString(), ergoTree: params.sellerErgoTreeHex, creationHeight: Number(params.creationHeight), assets, additionalRegisters: {} },
      { value: fee.toString(), ergoTree: MINER_FEE_TREE, creationHeight: Number(params.creationHeight), assets: [], additionalRegisters: {} }
    ];
    const signedNodeTx = {
      inputs: [{ boxId: params.lockBox.boxId, spendingProof: { proofBytes: "", extension: ext } }],
      dataInputs: [{ boxId: params.relayDataBox.boxId }],
      outputs
    };
    return {
      mode: "self-funded-0B",
      eip12: { inputs: [normBox(params.lockBox, ext)], dataInputs: [normBox(params.relayDataBox)], outputs },
      signedNodeTx,
      signedNodeTxJson: serializeSignedNodeTxJson(signedNodeTx)
    };
  }

  /**
   * 8. Branch 2b: Non-Delivery Fallback Claim (`HEIGHT >= btcDeadline`, `0 B` Schnorr proof, ZERO oracle!).
   *    Works 100% self-funded for a `0.000 ERG` Buyer wallet via canonical MinerFee deduction (<= 0.002 ERG),
   *    delivering 100% of `rsBTC` or `USE` collateral directly to Buyer!
   */
  function buildNonDeliveryClaimTx(params) {
    const fee = BigInt(params.feeNano !== undefined ? params.feeNano : DEFAULT_MINER_FEE);
    const val = BigInt(params.lockBox.value);
    const assets = (params.lockBox.assets || []).map(a => ({ tokenId: a.tokenId, amount: String(a.amount) }));

    if (params.sponsorFeeUtxo) {
      const fVal = BigInt(params.sponsorFeeUtxo.value);
      if (fVal < fee + MIN_BOX_NANO) throw new Error("Sponsor fee UTXO needs >= 0.0021 ERG");
      const outputs = [
        { value: val.toString(), ergoTree: params.buyerErgoTreeHex, creationHeight: Number(params.creationHeight), assets, additionalRegisters: {} },
        {
          value: (fVal - fee).toString(),
          ergoTree: params.sponsorErgoTreeHex || params.sponsorFeeUtxo.ergoTree,
          creationHeight: Number(params.creationHeight),
          assets: (params.sponsorFeeUtxo.assets || []).map(a => ({ tokenId: a.tokenId, amount: String(a.amount) })),
          additionalRegisters: {}
        },
        { value: fee.toString(), ergoTree: MINER_FEE_TREE, creationHeight: Number(params.creationHeight), assets: [], additionalRegisters: {} }
      ];
      return {
        mode: "sponsor-funded",
        eip12: { inputs: [normBox(params.lockBox), normBox(params.sponsorFeeUtxo)], dataInputs: [], outputs }
      };
    }

    if (fee <= 0n || fee > DEFAULT_MAX_CLAIM_FEE) throw new Error("Self-funded fee must be within (0, 2000000] nanoERG");
    if (val - fee < MIN_BOX_NANO) throw new Error("Lock box ERG too small for self-funded non-delivery claim");
    const outputs = [
      { value: (val - fee).toString(), ergoTree: params.buyerErgoTreeHex, creationHeight: Number(params.creationHeight), assets, additionalRegisters: {} },
      { value: fee.toString(), ergoTree: MINER_FEE_TREE, creationHeight: Number(params.creationHeight), assets: [], additionalRegisters: {} }
    ];
    const signedNodeTx = {
      inputs: [{ boxId: params.lockBox.boxId, spendingProof: { proofBytes: "", extension: {} } }],
      dataInputs: [],
      outputs
    };
    return {
      mode: "zero-erg-buyer-self-funded-0B",
      eip12: { inputs: [normBox(params.lockBox)], dataInputs: [], outputs },
      signedNodeTx,
      signedNodeTxJson: serializeSignedNodeTxJson(signedNodeTx)
    };
  }

  /** 9. Branch 2c: Bonus Cooperative Instant Release (Buyer signs proveDlog(buyerPk) to release collateral early). */
  function buildCoopInstantReleaseEip12(params) {
    const fee = BigInt(params.feeNano !== undefined ? params.feeNano : DEFAULT_MINER_FEE);
    const val = BigInt(params.lockBox.value);
    if (fee <= 0n || fee > DEFAULT_MAX_CLAIM_FEE) throw new Error("Fee must be within (0, 2000000] nanoERG");
    if (val - fee < MIN_BOX_NANO) throw new Error("Lock box ERG too small for self-funded coop release");
    const assets = (params.lockBox.assets || []).map(a => ({ tokenId: a.tokenId, amount: String(a.amount) }));
    return {
      inputs: [normBox(params.lockBox)],
      dataInputs: [],
      outputs: [
        { value: (val - fee).toString(), ergoTree: params.sellerErgoTreeHex, creationHeight: Number(params.creationHeight), assets, additionalRegisters: {} },
        { value: fee.toString(), ergoTree: MINER_FEE_TREE, creationHeight: Number(params.creationHeight), assets: [], additionalRegisters: {} }
      ]
    };
  }

  const api = {
    SENTINEL_NFT_HEX,
    SENTINEL_LOCK_HASH_HEX,
    ONRAMP_LOCK_TEMPLATE_HEX,
    ONRAMP_OFFER_TEMPLATE_HEX,
    ONRAMP_LOCK_TEMPLATE_HASH,
    ONRAMP_OFFER_TEMPLATE_HASH,
    MINER_FEE_TREE,
    INF_GROUP_ELEM_CONST,
    MAINNET_COLLATERAL_TOKENS,
    onrampLockErgoTreeHex,
    onrampOfferErgoTreeHex,
    assertRealRelayNft,
    encodeByteArrayConst,
    encodeLongArrayConst,
    encodeGroupElementConst,
    decodeByteArrayConst,
    decodeLongArrayConst,
    decodeGroupElementConst,
    decodeAvlTreeDigestHex,
    parseLosslessApiJson,
    serializeSignedNodeTxJson,
    buildVerifiedRelayLookupProof,
    isInfinityGroupElement,
    extractP2pkPubKeyHex,
    decodeBitcoinAddressToScriptPubKey,
    classifyScriptPubKey,
    encodeErgoP2S,
    encodeErgoP2PK,
    decodeErgoAddress,
    parseOfferBox,
    parseLockBox,
    verifyLockBoxForBuyer,
    buildPostOfferEip12,
    buildDirectCashLockEip12,
    buildSellerCancelOfferEip12,
    buildBuyerTakeOfferEip12,
    buildSellerConfirmCashEip12,
    buildNoCashUnwindTx,
    buildSpvUnlockTx,
    buildNonDeliveryClaimTx,
    buildCoopInstantReleaseEip12
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  } else {
    root.ErgoBtcOnrampSdk = api;
  }
})(typeof globalThis !== "undefined" ? globalThis : window);
