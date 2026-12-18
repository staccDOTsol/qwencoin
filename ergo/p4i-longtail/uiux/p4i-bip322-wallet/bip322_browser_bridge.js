/*
 * P4I BIP-322 / Taproot (bc1p / bc1q) Zero-CDN Browser Wallet Bridge
 *
 * Unified browser adapter for:
 *   - UniSat      (window.unisat)
 *   - OKX         (window.okxwallet.bitcoin)
 *   - Xverse      (window.XverseProviders.BitcoinProvider / window.BitcoinProvider)
 *   - Leather     (window.LeatherProvider)
 *   - Ephemeral   (BIP-340 weight-verified session via backend or explicit offline demo)
 *
 * Security & Candor:
 *   - Zero external CDNs or third-party scripts.
 *   - Uses strictly safe text-only DOM APIs (createElement / textContent).
 *   - Client-side BIP-322 tagged message hashing and Bech32/Bech32m checks are
 *     UX pre-checks only; authoritative verification runs strictly in
 *     model-qwencoin-circuits.safetensors weights on the verifier/backend.
 *   - Distinguishes recorded browser extension signatures from verified BIP-340
 *     and BIP-322 simple Taproot key-path witnesses.
 */
(function (root, factory) {
  "use strict";
  var api = factory();
  if (typeof module === "object" && module && typeof module.exports === "object") {
    module.exports = api;
  }
  if (root && typeof root === "object") {
    root.P4IBip322WalletBridge = api;
  }
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  var BIP322_TAG = "BIP0322-signed-message";
  var VALID_WALLET_TYPES = Object.freeze(["unisat", "okx", "xverse", "leather", "ephemeral"]);
  var VALID_ROLES = Object.freeze(["buyer", "provider"]);

  var VERIFICATION_SCOPE_NOTICES = Object.freeze({
    bip340_verified_in_weights:
      "Direct BIP-340 Schnorr signature and Taproot bc1p address verified in safetensors weights. Proves key possession for this challenge only; does not prove real-world identity.",
    bip322_p2tr_witness_verified_in_weights:
      "BIP-322 simple Taproot key-path witness verified against to_spend and TapSighash in safetensors weights (key-path only; does not execute arbitrary Bitcoin Script).",
    bip322_wallet_sig_recorded:
      "Browser wallet BIP-322 or message signature recorded for session binding only. Address checksum and BIP-322 message hash are verified in weights; full Bitcoin Script or P2WPKH ECDSA witness execution is NOT claimed.",
    ephemeral_client_demo_unverified:
      "Offline browser demo session only (no backend weight verification performed). Connect a verifier backend for in-weights BIP-340 verification."
  });

  /* ----------------------------------------------------------------------- */
  /* Compact Pure-JS FIPS 180-4 SHA-256 (UX Pre-Check Helper, Zero CDN)      */
  /* ----------------------------------------------------------------------- */

  var SHA256_K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ]);

  function utf8ToBytes(str) {
    if (str instanceof Uint8Array) {
      return str;
    }
    var s = String(str === undefined || str === null ? "" : str);
    if (typeof TextEncoder !== "undefined") {
      return new TextEncoder().encode(s);
    }
    var out = [];
    for (var i = 0; i < s.length; i++) {
      var code = s.charCodeAt(i);
      if (code < 0x80) {
        out.push(code);
      } else if (code < 0x800) {
        out.push(0xc0 | (code >> 6), 0x80 | (code & 0x3f));
      } else if (code >= 0xd800 && code <= 0xdbff && i + 1 < s.length) {
        var next = s.charCodeAt(++i);
        var cp = 0x10000 + (((code - 0xd800) << 10) | (next - 0xdc00));
        out.push(
          0xf0 | (cp >> 18),
          0x80 | ((cp >> 12) & 0x3f),
          0x80 | ((cp >> 6) & 0x3f),
          0x80 | (cp & 0x3f)
        );
      } else {
        out.push(0xe0 | (code >> 12), 0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f));
      }
    }
    return new Uint8Array(out);
  }

  function bytesToHex(bytes) {
    var hex = "";
    for (var i = 0; i < bytes.length; i++) {
      var h = bytes[i].toString(16);
      hex += h.length === 1 ? "0" + h : h;
    }
    return hex;
  }

  function concatBytes(parts) {
    var total = 0;
    for (var i = 0; i < parts.length; i++) {
      total += parts[i].length;
    }
    var out = new Uint8Array(total);
    var offset = 0;
    for (var j = 0; j < parts.length; j++) {
      out.set(parts[j], offset);
      offset += parts[j].length;
    }
    return out;
  }

  function sha256Bytes(input) {
    var data = utf8ToBytes(input);
    var len = data.length;
    var bitLenHi = Math.floor(len / 0x20000000);
    var bitLenLo = (len << 3) >>> 0;
    var paddedLen = Math.ceil((len + 9) / 64) * 64;
    var buf = new Uint8Array(paddedLen);
    buf.set(data, 0);
    buf[len] = 0x80;
    var view = new DataView(buf.buffer);
    view.setUint32(paddedLen - 8, bitLenHi, false);
    view.setUint32(paddedLen - 4, bitLenLo, false);

    var h0 = 0x6a09e667;
    var h1 = 0xbb67ae85;
    var h2 = 0x3c6ef372;
    var h3 = 0xa54ff53a;
    var h4 = 0x510e527f;
    var h5 = 0x9b05688c;
    var h6 = 0x1f83d9ab;
    var h7 = 0x5be0cd19;
    var w = new Uint32Array(64);

    for (var off = 0; off < paddedLen; off += 64) {
      for (var t = 0; t < 16; t++) {
        w[t] = view.getUint32(off + t * 4, false);
      }
      for (var t2 = 16; t2 < 64; t2++) {
        var x = w[t2 - 15];
        var s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
        var y = w[t2 - 2];
        var s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
        w[t2] = (w[t2 - 16] + s0 + w[t2 - 7] + s1) >>> 0;
      }

      var a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (var r = 0; r < 64; r++) {
        var S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        var ch = (e & f) ^ (~e & g);
        var temp1 = (h + S1 + ch + SHA256_K[r] + w[r]) >>> 0;
        var S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        var maj = (a & b) ^ (a & c) ^ (b & c);
        var temp2 = (S0 + maj) >>> 0;

        h = g;
        g = f;
        f = e;
        e = (d + temp1) >>> 0;
        d = c;
        c = b;
        b = a;
        a = (temp1 + temp2) >>> 0;
      }

      h0 = (h0 + a) >>> 0;
      h1 = (h1 + b) >>> 0;
      h2 = (h2 + c) >>> 0;
      h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0;
      h5 = (h5 + f) >>> 0;
      h6 = (h6 + g) >>> 0;
      h7 = (h7 + h) >>> 0;
    }

    var out = new Uint8Array(32);
    var ov = new DataView(out.buffer);
    ov.setUint32(0, h0, false);
    ov.setUint32(4, h1, false);
    ov.setUint32(8, h2, false);
    ov.setUint32(12, h3, false);
    ov.setUint32(16, h4, false);
    ov.setUint32(20, h5, false);
    ov.setUint32(24, h6, false);
    ov.setUint32(28, h7, false);
    return out;
  }

  function taggedHashBytes(tag, message) {
    var tagHash = sha256Bytes(tag);
    var msgBytes = utf8ToBytes(message);
    return sha256Bytes(concatBytes([tagHash, tagHash, msgBytes]));
  }

  function bip322TaggedMessageHashHex(message) {
    return bytesToHex(taggedHashBytes(BIP322_TAG, message));
  }

  /* ----------------------------------------------------------------------- */
  /* Bech32 (bc1q) & Bech32m (bc1p) Client UX Format Pre-Check               */
  /* ----------------------------------------------------------------------- */

  var BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
  var BECH32_GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  var BECH32_CONST = 1;
  var BECH32M_CONST = 0x2bc830a3;
  var ALLOWED_HRPS = { bc: "mainnet", tb: "testnet", bcrt: "regtest" };

  function bech32Polymod(values) {
    var chk = 1;
    for (var i = 0; i < values.length; i++) {
      var top = chk >>> 25;
      chk = ((chk & 0x1ffffff) << 5) ^ values[i];
      for (var j = 0; j < 5; j++) {
        if ((top >>> j) & 1) {
          chk ^= BECH32_GEN[j];
        }
      }
    }
    return chk >>> 0;
  }

  function validateBech32AddressFormat(address) {
    var addr = String(address || "").trim();
    if (!addr || addr.length > 90) {
      return { valid: false, error: "invalid_length", bech32_client_precheck: true };
    }
    if (addr.toLowerCase() !== addr && addr.toUpperCase() !== addr) {
      return { valid: false, error: "mixed_case", bech32_client_precheck: true };
    }
    var low = addr.toLowerCase();
    var pos = low.lastIndexOf("1");
    if (pos < 1 || pos + 7 > low.length) {
      return { valid: false, error: "missing_separator", bech32_client_precheck: true };
    }
    var hrp = low.slice(0, pos);
    if (!Object.prototype.hasOwnProperty.call(ALLOWED_HRPS, hrp)) {
      return { valid: false, error: "unsupported_hrp", hrp: hrp, bech32_client_precheck: true };
    }
    var dataPart = low.slice(pos + 1);
    var vals = [];
    for (var i = 0; i < dataPart.length; i++) {
      var idx = BECH32_CHARSET.indexOf(dataPart.charAt(i));
      if (idx < 0) {
        return { valid: false, error: "invalid_char", hrp: hrp, bech32_client_precheck: true };
      }
      vals.push(idx);
    }
    var expanded = [];
    for (var h1 = 0; h1 < hrp.length; h1++) {
      expanded.push(hrp.charCodeAt(h1) >> 5);
    }
    expanded.push(0);
    for (var h2 = 0; h2 < hrp.length; h2++) {
      expanded.push(hrp.charCodeAt(h2) & 31);
    }
    for (var v = 0; v < vals.length; v++) {
      expanded.push(vals[v]);
    }
    var chk = bech32Polymod(expanded);
    var spec = "";
    if (chk === BECH32_CONST) {
      spec = "bech32";
    } else if (chk === BECH32M_CONST) {
      spec = "bech32m";
    } else {
      return { valid: false, error: "checksum_mismatch", hrp: hrp, bech32_client_precheck: true };
    }

    var witver = vals[0];
    if ((witver === 0 && spec !== "bech32") || (witver > 0 && spec !== "bech32m")) {
      return { valid: false, error: "witness_version_spec_mismatch", hrp: hrp, bech32_client_precheck: true };
    }
    if (witver !== 0 && witver !== 1) {
      return { valid: false, error: "unsupported_witness_version", hrp: hrp, bech32_client_precheck: true };
    }

    var acc = 0;
    var bits = 0;
    var prog = [];
    for (var p = 1; p < vals.length - 6; p++) {
      acc = (acc << 5) | vals[p];
      bits += 5;
      while (bits >= 8) {
        bits -= 8;
        prog.push((acc >> bits) & 0xff);
      }
    }
    if (bits >= 5 || ((acc << (8 - bits)) & 0xff) !== 0) {
      return { valid: false, error: "invalid_witness_padding", hrp: hrp, bech32_client_precheck: true };
    }

    var scriptType = "";
    if (witver === 1 && prog.length === 32) {
      scriptType = "p2tr";
    } else if (witver === 0 && prog.length === 20) {
      scriptType = "p2wpkh";
    } else if (witver === 0 && prog.length === 32) {
      scriptType = "p2wsh";
    } else {
      return { valid: false, error: "invalid_program_length", hrp: hrp, bech32_client_precheck: true };
    }

    return {
      valid: true,
      address: low,
      hrp: hrp,
      network: ALLOWED_HRPS[hrp],
      spec: spec,
      witness_version: witver,
      script_type: scriptType,
      program_hex: bytesToHex(new Uint8Array(prog)),
      bech32_client_precheck: true
    };
  }

  /* ----------------------------------------------------------------------- */
  /* Unified Browser Wallet Detection & Provider Adapters                    */
  /* ----------------------------------------------------------------------- */

  function getEnv(customEnv) {
    if (customEnv && typeof customEnv === "object") {
      return customEnv;
    }
    if (typeof window !== "undefined") {
      return window;
    }
    return {};
  }

  function detectProviders(customEnv) {
    var env = getEnv(customEnv);
    return {
      unisat: Boolean(env.unisat && typeof env.unisat.requestAccounts === "function"),
      okx: Boolean(env.okxwallet && env.okxwallet.bitcoin),
      xverse: Boolean(
        (env.XverseProviders && env.XverseProviders.BitcoinProvider) || env.BitcoinProvider
      ),
      leather: Boolean(env.LeatherProvider && typeof env.LeatherProvider.request === "function"),
      ephemeral: true
    };
  }

  function randomHex16(env) {
    var buf = new Uint8Array(16);
    if (env && env.crypto && typeof env.crypto.getRandomValues === "function") {
      env.crypto.getRandomValues(buf);
    } else if (typeof crypto !== "undefined" && crypto && typeof crypto.getRandomValues === "function") {
      crypto.getRandomValues(buf);
    } else {
      var fallback = sha256Bytes("p4i-nonce|" + String(Date.now()) + "|" + String(Math.random()));
      buf.set(fallback.subarray(0, 16));
    }
    return bytesToHex(buf);
  }

  function pickPreferredAccount(accounts, preferredType) {
    if (!Array.isArray(accounts) || accounts.length === 0) {
      return null;
    }
    var wantP2wpkh = preferredType === "bc1q";
    for (var i = 0; i < accounts.length; i++) {
      var item = accounts[i];
      var addr = String((item && item.address) || "").toLowerCase();
      var typ = String((item && (item.type || item.purpose)) || "").toLowerCase();
      if (wantP2wpkh) {
        if (addr.indexOf("bc1q") === 0 || addr.indexOf("tb1q") === 0 || typ === "p2wpkh" || typ === "payment") {
          return item;
        }
      } else {
        if (addr.indexOf("bc1p") === 0 || addr.indexOf("tb1p") === 0 || typ === "p2tr" || typ === "ordinals") {
          return item;
        }
      }
    }
    return accounts[0];
  }

  async function postJson(apiBase, path, body, fetchImpl) {
    var fn = fetchImpl || (typeof fetch === "function" ? fetch : null);
    if (!fn) {
      throw new Error("No fetch implementation available for backend wallet verification.");
    }
    var base = String(apiBase || "").replace(/\/+$/, "");
    var resp = await fn(base + path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body)
    });
    var text = await resp.text();
    var data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch (_err) {
      data = { raw: text };
    }
    if (!resp.ok) {
      throw new Error(String(data.message || data.error || ("HTTP " + String(resp.status))));
    }
    return data;
  }

  function makeOfflineChallenge(walletType, role, address, env) {
    var nonce = randomHex16(env);
    var cid = "local-" + nonce.slice(0, 16);
    var addr = address || "ephemeral";
    var message = "p4i/v2/auth|" + cid + "|" + walletType + "|" + role + "|" + addr + "|" + nonce;
    return {
      challenge_id: cid,
      address: address,
      wallet_type: walletType,
      role: role,
      message: message,
      bip322_message_hash: bip322TaggedMessageHashHex(message),
      offline_only: true
    };
  }

  async function requestBackendOrOfflineChallenge(opts, address) {
    if (opts.apiBase) {
      return await postJson(
        opts.apiBase,
        "/v1/wallet/challenge",
        {
          wallet_type: opts.walletType,
          role: opts.role,
          address: address,
          generate_ephemeral: opts.walletType === "ephemeral" && !address
        },
        opts.fetchImpl
      );
    }
    return makeOfflineChallenge(opts.walletType, opts.role, address, opts.env);
  }

  async function connectAndSign(options) {
    var opts = options || {};
    var walletType = String(opts.walletType || "ephemeral").trim().toLowerCase();
    var role = String(opts.role || "buyer").trim().toLowerCase();
    var preferredAddressType = String(opts.preferredAddressType || "bc1p").trim().toLowerCase();
    var env = getEnv(opts.env);

    if (VALID_WALLET_TYPES.indexOf(walletType) < 0) {
      throw new Error("Unsupported walletType: " + walletType);
    }
    if (VALID_ROLES.indexOf(role) < 0) {
      throw new Error("Unsupported role: " + role);
    }

    var det = detectProviders(env);
    if (!det[walletType]) {
      throw new Error("Wallet provider not detected in browser: " + walletType);
    }

    var address = "";
    var pubkeyHex = "";
    var signature = "";
    var sigScheme = "bip322-simple";
    var challenge = null;

    if (walletType === "ephemeral") {
      if (opts.apiBase) {
        challenge = await requestBackendOrOfflineChallenge(
          { walletType: "ephemeral", role: role, apiBase: opts.apiBase, fetchImpl: opts.fetchImpl, env: env },
          ""
        );
        address = String(challenge.address || (challenge.ephemeral && challenge.ephemeral.address) || "");
        pubkeyHex = String(challenge.pubkey_hex || (challenge.ephemeral && challenge.ephemeral.pubkey_hex) || "");
        signature = String(challenge.signature || (challenge.ephemeral && challenge.ephemeral.signature) || "");
        sigScheme = "bip340";
      } else {
        challenge = makeOfflineChallenge("ephemeral", role, "", env);
        pubkeyHex = bytesToHex(sha256Bytes("ephemeral-demo-pub|" + challenge.message));
        signature = bytesToHex(sha256Bytes("ephemeral-demo-sig|" + challenge.message));
        sigScheme = "ephemeral-demo";
        return {
          session_id: challenge.challenge_id,
          challenge_id: challenge.challenge_id,
          wallet_type: "ephemeral",
          role: role,
          address: "",
          pubkey_hex: pubkeyHex,
          signature: signature,
          sig_scheme: sigScheme,
          bip322_message_hash: challenge.bip322_message_hash,
          address_verified_in_weights: false,
          signature_verified_in_weights: false,
          full_witness_verified_in_weights: false,
          signature_scope: "ephemeral_client_demo_unverified",
          honesty_note: VERIFICATION_SCOPE_NOTICES.ephemeral_client_demo_unverified
        };
      }
    } else if (walletType === "unisat") {
      var unisat = env.unisat;
      var uAccounts = await unisat.requestAccounts();
      address = String((Array.isArray(uAccounts) && uAccounts[0]) || "");
      if (!address) {
        throw new Error("UniSat returned no Bitcoin address.");
      }
      if (typeof unisat.getPublicKey === "function") {
        try {
          pubkeyHex = String((await unisat.getPublicKey()) || "");
        } catch (_ePub) {
          pubkeyHex = "";
        }
      }
      challenge = await requestBackendOrOfflineChallenge(
        { walletType: "unisat", role: role, apiBase: opts.apiBase, fetchImpl: opts.fetchImpl, env: env },
        address
      );
      try {
        signature = String(await unisat.signMessage(String(challenge.message), "bip322-simple"));
        sigScheme = "bip322-simple";
      } catch (_eUni) {
        signature = String(await unisat.signMessage(String(challenge.message)));
        sigScheme = "bip322-recorded";
      }
    } else if (walletType === "okx") {
      var okxBtc = env.okxwallet.bitcoin;
      var conn = typeof okxBtc.connect === "function" ? await okxBtc.connect() : null;
      if (conn && conn.address) {
        address = String(conn.address);
        pubkeyHex = String(conn.publicKey || "");
      } else if (typeof okxBtc.requestAccounts === "function") {
        var oAccounts = await okxBtc.requestAccounts();
        address = String((Array.isArray(oAccounts) && oAccounts[0]) || "");
      }
      if (!address) {
        throw new Error("OKX Bitcoin Wallet returned no address.");
      }
      challenge = await requestBackendOrOfflineChallenge(
        { walletType: "okx", role: role, apiBase: opts.apiBase, fetchImpl: opts.fetchImpl, env: env },
        address
      );
      try {
        signature = String(await okxBtc.signMessage(String(challenge.message), "bip322-simple"));
        sigScheme = "bip322-simple";
      } catch (_eOkx) {
        signature = String(await okxBtc.signMessage(String(challenge.message)));
        sigScheme = "ecdsa";
      }
    } else if (walletType === "xverse") {
      var xp = (env.XverseProviders && env.XverseProviders.BitcoinProvider) || env.BitcoinProvider;
      var xResp = await xp.request("getAccounts", { purposes: ["ordinals", "payment"] });
      var xList = (xResp && (xResp.result || xResp.addresses)) || [];
      var xPicked = pickPreferredAccount(xList, preferredAddressType);
      address = xPicked ? String(xPicked.address || "") : "";
      pubkeyHex = xPicked ? String(xPicked.publicKey || "") : "";
      if (!address) {
        throw new Error("Xverse returned no Bitcoin address.");
      }
      challenge = await requestBackendOrOfflineChallenge(
        { walletType: "xverse", role: role, apiBase: opts.apiBase, fetchImpl: opts.fetchImpl, env: env },
        address
      );
      var xSig = await xp.request("signMessage", {
        address: address,
        message: String(challenge.message),
        protocol: "BIP322"
      });
      signature = String(
        (xSig && (xSig.signature || (xSig.result && xSig.result.signature))) || xSig || ""
      );
      sigScheme = "bip322-simple";
    } else if (walletType === "leather") {
      var lp = env.LeatherProvider;
      var lResp = await lp.request("getAddresses");
      var lAddrs = (lResp && lResp.result && lResp.result.addresses) || [];
      var lPicked = pickPreferredAccount(lAddrs, preferredAddressType);
      address = lPicked ? String(lPicked.address || "") : "";
      pubkeyHex = lPicked ? String(lPicked.publicKey || "") : "";
      if (!address) {
        throw new Error("Leather returned no Bitcoin address.");
      }
      challenge = await requestBackendOrOfflineChallenge(
        { walletType: "leather", role: role, apiBase: opts.apiBase, fetchImpl: opts.fetchImpl, env: env },
        address
      );
      var addrPre = validateBech32AddressFormat(address);
      var payType = addrPre.valid && addrPre.script_type === "p2tr" ? "p2tr" : "p2wpkh";
      var lSig = await lp.request("signMessage", {
        message: String(challenge.message),
        paymentType: payType
      });
      signature = String((lSig && lSig.result && lSig.result.signature) || "");
      sigScheme = payType === "p2tr" ? "bip322-simple" : "bip322-recorded";
    }

    var precheck = validateBech32AddressFormat(address);
    var computedMsgHash = bip322TaggedMessageHashHex(challenge.message);

    // If backend verified BIP-322 message hash, confirm exact match
    if (challenge.bip322_message_hash && challenge.bip322_message_hash !== computedMsgHash) {
      throw new Error("BIP-322 tagged message hash mismatch between client and challenge.");
    }

    // For non-Taproot (bc1q) extension sigs, label honestly as recorded unless backend says otherwise
    var submitScheme = sigScheme;
    if (walletType !== "ephemeral" && precheck.valid && precheck.script_type !== "p2tr" && submitScheme === "bip322-simple") {
      submitScheme = "bip322-recorded";
    }

    if (opts.apiBase && !challenge.offline_only) {
      var sessResp = await postJson(
        opts.apiBase,
        "/v1/wallet/session",
        {
          challenge_id: challenge.challenge_id,
          address: address,
          wallet_type: walletType,
          role: role,
          signature: signature,
          pubkey_hex: pubkeyHex,
          sig_scheme: submitScheme
        },
        opts.fetchImpl
      );
      return sessResp.session || sessResp;
    }

    return {
      session_id: challenge.challenge_id,
      challenge_id: challenge.challenge_id,
      wallet_type: walletType,
      role: role,
      address: address,
      pubkey_hex: pubkeyHex,
      signature: signature,
      sig_scheme: submitScheme,
      address_spec: precheck.valid ? precheck.spec : "unknown",
      script_type: precheck.valid ? precheck.script_type : "unknown",
      bip322_message_hash: computedMsgHash,
      address_verified_in_weights: false,
      bech32_client_precheck: precheck.valid,
      signature_verified_in_weights: false,
      full_witness_verified_in_weights: false,
      signature_scope: "bip322_wallet_sig_recorded",
      honesty_note: VERIFICATION_SCOPE_NOTICES.bip322_wallet_sig_recorded
    };
  }

  async function sendUnisatBitcoin(options) {
    var opts = options || {};
    var env = getEnv(opts.env);
    if (!env.unisat || typeof env.unisat.sendBitcoin !== "function") {
      throw new Error("UniSat sendBitcoin API is not available.");
    }
    var toAddress = String(opts.toAddress || "").trim();
    var check = validateBech32AddressFormat(toAddress);
    if (!check.valid) {
      throw new Error("Invalid recipient bc1p/bc1q address: " + String(check.error || "invalid"));
    }
    var sats = opts.satoshis;
    if (typeof sats !== "number" || !Number.isInteger(sats) || sats <= 0 || !Number.isSafeInteger(sats)) {
      throw new Error("satoshis must be a positive safe integer.");
    }
    var txOptions = {};
    if (opts.feeRate !== undefined && opts.feeRate !== null) {
      if (typeof opts.feeRate !== "number" || !Number.isInteger(opts.feeRate) || opts.feeRate <= 0) {
        throw new Error("feeRate must be a positive integer.");
      }
      txOptions.feeRate = opts.feeRate;
    }
    var txid = await env.unisat.sendBitcoin(check.address, sats, txOptions);
    return {
      txid: String(txid || ""),
      to_address: check.address,
      script_type: check.script_type,
      satoshis: sats
    };
  }

  /* ----------------------------------------------------------------------- */
  /* Safe Text-Only DOM Session Card Renderer (Zero Unsafe HTML Sinks)       */
  /* ----------------------------------------------------------------------- */

  function renderSessionStatus(containerEl, session, docObj) {
    var doc = docObj || (typeof document !== "undefined" ? document : null);
    if (!containerEl || !doc) {
      return null;
    }
    while (containerEl.firstChild) {
      containerEl.removeChild(containerEl.firstChild);
    }

    var card = doc.createElement("section");
    card.setAttribute("class", "p4i-wallet-status");
    card.setAttribute("aria-label", "Bitcoin wallet session status");

    var title = doc.createElement("div");
    title.setAttribute("class", "p4i-wallet-title");
    if (!session) {
      title.textContent = "No Bitcoin wallet connected (walletless x402-qwork ready)";
      card.appendChild(title);
      containerEl.appendChild(card);
      return card;
    }

    title.textContent =
      String(session.wallet_type || "wallet").toUpperCase() +
      " (" +
      String(session.role || "buyer") +
      ")";
    card.appendChild(title);

    var rows = [
      ["Address", String(session.address || "(offline demo)")],
      ["Script Type", String(session.script_type || "unknown")],
      ["Verification Scope", String(session.signature_scope || "bip322_wallet_sig_recorded")],
      [
        "Weight-Circuit Sig Check",
        session.full_witness_verified_in_weights
          ? "BIP-322 P2TR Witness Verified"
          : session.signature_verified_in_weights
            ? "BIP-340 Verified"
            : "Recorded Only (No Full Script Witness)"
      ],
      ["BIP-322 Msg Hash", String(session.bip322_message_hash || "")],
      ["Candor Notice", String(session.honesty_note || VERIFICATION_SCOPE_NOTICES.bip322_wallet_sig_recorded)]
    ];

    var list = doc.createElement("dl");
    list.setAttribute("class", "p4i-wallet-kv");
    for (var i = 0; i < rows.length; i++) {
      var dt = doc.createElement("dt");
      dt.textContent = rows[i][0];
      var dd = doc.createElement("dd");
      dd.textContent = rows[i][1];
      list.appendChild(dt);
      list.appendChild(dd);
    }
    card.appendChild(list);
    containerEl.appendChild(card);
    return card;
  }

  return Object.freeze({
    BIP322_TAG: BIP322_TAG,
    VALID_WALLET_TYPES: VALID_WALLET_TYPES,
    VALID_ROLES: VALID_ROLES,
    VERIFICATION_SCOPE_NOTICES: VERIFICATION_SCOPE_NOTICES,
    sha256Bytes: sha256Bytes,
    bytesToHex: bytesToHex,
    bip322TaggedMessageHashHex: bip322TaggedMessageHashHex,
    validateBech32AddressFormat: validateBech32AddressFormat,
    detectProviders: detectProviders,
    connectAndSign: connectAndSign,
    sendUnisatBitcoin: sendUnisatBitcoin,
    renderSessionStatus: renderSessionStatus
  });
});
