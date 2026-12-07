/*
 * User-Site cryptography that runs inside the bidder's browser.
 * Identical algorithms to etender_core/crypto.py:
 *   - SHA-256 (FIPS 180-4), written from first principles
 *   - Paillier encryption  c = (1 + m n) r^n mod n^2
 *   - Lamport one-time signature built only from SHA-256 (quantum-resistant)
 *   - Merkle-tree verification of the cloud's / authority's SHA-256 signatures
 * The bid amount never leaves this page in plaintext.
 */
(function (global) {
  "use strict";

  // ------------------------------------------------------------------ SHA-256
  const K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]);
  const W = new Uint32Array(64);

  function sha256(bytes) {
    const len = bytes.length;
    const padLen = ((len + 9 + 63) >> 6) << 6;
    const buf = new Uint8Array(padLen);
    buf.set(bytes);
    buf[len] = 0x80;
    const bitLen = len * 8;
    buf[padLen - 4] = (bitLen >>> 24) & 0xff; buf[padLen - 3] = (bitLen >>> 16) & 0xff;
    buf[padLen - 2] = (bitLen >>> 8) & 0xff;  buf[padLen - 1] = bitLen & 0xff;
    buf[padLen - 5] = Math.floor(len / 0x20000000) & 0xff;
    let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a,
        h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
    for (let off = 0; off < padLen; off += 64) {
      for (let i = 0; i < 16; i++) {
        const j = off + i * 4;
        W[i] = (buf[j] << 24) | (buf[j + 1] << 16) | (buf[j + 2] << 8) | buf[j + 3];
      }
      for (let i = 16; i < 64; i++) {
        const a = W[i - 15], b = W[i - 2];
        const s0 = ((a >>> 7) | (a << 25)) ^ ((a >>> 18) | (a << 14)) ^ (a >>> 3);
        const s1 = ((b >>> 17) | (b << 15)) ^ ((b >>> 19) | (b << 13)) ^ (b >>> 10);
        W[i] = (W[i - 16] + s0 + W[i - 7] + s1) | 0;
      }
      let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (let i = 0; i < 64; i++) {
        const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        const ch = (e & f) ^ (~e & g);
        const t1 = (h + S1 + ch + K[i] + W[i]) | 0;
        const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) | 0;
        h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0;
      h4 = (h4 + e) | 0; h5 = (h5 + f) | 0; h6 = (h6 + g) | 0; h7 = (h7 + h) | 0;
    }
    const out = new Uint8Array(32);
    [h0, h1, h2, h3, h4, h5, h6, h7].forEach((v, i) => {
      out[i * 4] = v >>> 24; out[i * 4 + 1] = (v >>> 16) & 0xff;
      out[i * 4 + 2] = (v >>> 8) & 0xff; out[i * 4 + 3] = v & 0xff;
    });
    return out;
  }

  const enc = new TextEncoder();
  const utf8 = (s) => enc.encode(s);
  function toHex(b) { let s = ""; for (let i = 0; i < b.length; i++) s += b[i].toString(16).padStart(2, "0"); return s; }
  function fromHex(h) {
    if (h.length % 2) h = "0" + h;
    const out = new Uint8Array(h.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
    return out;
  }
  function concat(arrs) {
    let n = 0; arrs.forEach((a) => (n += a.length));
    const out = new Uint8Array(n); let o = 0;
    arrs.forEach((a) => { out.set(a, o); o += a.length; });
    return out;
  }
  const sha256Hex = (s) => toHex(sha256(typeof s === "string" ? utf8(s) : s));
  function randomBytes(n) { const b = new Uint8Array(n); crypto.getRandomValues(b); return b; }

  // ---------------------------------------------------------- identity rules
  const normalise = (t) => String(t).trim().split(/\s+/).filter(Boolean).join(" ").toUpperCase();
  const normaliseCode = (c) => String(c).toUpperCase().replace(/[^A-Z0-9]/g, "");
  const bidderId = (name, company, tid) => sha256Hex(`${normalise(name)}|${normalise(company)}|${tid}`);
  const codeHash = (tid, bid, code) => sha256Hex(`${tid}:${bid}:${normaliseCode(code)}`);
  // canonical JSON with sorted keys - identical to Python json.dumps(sort_keys=True)
  const bidMessage = (tid, bid, cipherHex) =>
    `{"bidder_id":"${bid}","cipher":"${cipherHex}","tender_id":"${tid}"}`;
  const bidHash = (tid, bid, cipherHex) => sha256Hex(bidMessage(tid, bid, cipherHex));

  // ------------------------------------------------------------- big numbers
  function modPow(base, exp, mod) {
    let result = 1n; base %= mod;
    while (exp > 0n) {
      if (exp & 1n) result = (result * base) % mod;
      exp >>= 1n;
      if (exp) base = (base * base) % mod;
    }
    return result;
  }
  function gcd(a, b) { while (b) { [a, b] = [b, a % b]; } return a; }
  function randomBelow(n) {
    const bytes = Math.ceil(n.toString(16).length / 2) + 8;
    return BigInt("0x" + toHex(randomBytes(bytes))) % n;
  }

  // ---------------------------------------------------------------- Paillier
  function paillierEncrypt(nHex, m) {
    const n = BigInt("0x" + nHex), n2 = n * n;
    m = BigInt(m);
    if (m < 0n || m > n / 3n) throw new Error("amount out of range");
    let r;
    do { r = randomBelow(n - 1n) + 1n; } while (gcd(r, n) !== 1n);
    const gm = (1n + m * n) % n2;                       // g^m = 1 + m n  (mod n^2)
    return ((gm * modPow(r, n, n2)) % n2).toString(16);
  }

  // --------------------------------------------- SHA-256 Lamport signatures
  function bits(digest) {
    const out = new Array(256);
    for (let i = 0; i < 256; i++) out[i] = (digest[i >> 3] >> (7 - (i & 7))) & 1;
    return out;
  }
  function lamportSk(seed, i, b) { return sha256(concat([seed, new Uint8Array([i >> 8, i & 255, b])])); }
  function lamportCommitment(seed) {
    const parts = [];
    for (let i = 0; i < 256; i++) { parts.push(sha256(lamportSk(seed, i, 0))); parts.push(sha256(lamportSk(seed, i, 1))); }
    return sha256(concat(parts));
  }
  function lamportSign(seed, digest) {
    const reveal = [], other = [];
    bits(digest).forEach((bit, i) => {
      reveal.push(lamportSk(seed, i, bit));
      other.push(sha256(lamportSk(seed, i, 1 - bit)));
    });
    return { r: toHex(concat(reveal)), o: toHex(concat(other)) };
  }
  function lamportCommitFromSig(digest, sig) {
    const r = fromHex(sig.r), o = fromHex(sig.o);
    if (r.length !== 8192 || o.length !== 8192) return null;
    const parts = [];
    bits(digest).forEach((bit, i) => {
      const rev = sha256(r.subarray(i * 32, i * 32 + 32)), giv = o.subarray(i * 32, i * 32 + 32);
      if (bit === 0) parts.push(rev, giv); else parts.push(giv, rev);
    });
    return sha256(concat(parts));
  }
  function bidderSeed(name, company, tid, code, deviceRandomHex) {
    return sha256(utf8(`ETENDER-SIGN|${normalise(name)}|${normalise(company)}|${tid}|${normaliseCode(code)}|${deviceRandomHex}`));
  }

  // ---------------------------------------- Merkle verification (cloud/authority)
  // canonical JSON identical to Python json.dumps(sort_keys=True, separators=(",",":"))
  function canonical(v) {
    if (v === null) return "null";
    if (Array.isArray(v)) return "[" + v.map(canonical).join(",") + "]";
    if (typeof v === "object") {
      return "{" + Object.keys(v).sort().map((k) => pyStr(k) + ":" + canonical(v[k])).join(",") + "}";
    }
    if (typeof v === "string") return pyStr(v);
    if (typeof v === "number") return pyNum(v);
    if (typeof v === "boolean") return v ? "true" : "false";
    throw new Error("unsupported type");
  }
  function pyStr(s) {
    let out = '"';
    for (const ch of s) {
      const c = ch.codePointAt(0);
      if (ch === '"') out += '\\"';
      else if (ch === "\\") out += "\\\\";
      else if (ch === "\n") out += "\\n";
      else if (ch === "\r") out += "\\r";
      else if (ch === "\t") out += "\\t";
      else if (ch === "\b") out += "\\b";
      else if (ch === "\f") out += "\\f";
      else if (c < 0x20) out += "\\u" + c.toString(16).padStart(4, "0");
      else if (c > 0x7f) {
        if (c > 0xffff) {
          const v = c - 0x10000;
          out += "\\u" + (0xd800 + (v >> 10)).toString(16).padStart(4, "0") +
                 "\\u" + (0xdc00 + (v & 0x3ff)).toString(16).padStart(4, "0");
        } else out += "\\u" + c.toString(16).padStart(4, "0");
      } else out += ch;
    }
    return out + '"';
  }
  function pyNum(n) {
    if (Number.isInteger(n) && Math.abs(n) < 1e16) return String(n);   // python int (or float shown as x.0?)
    let s = String(n);
    if (s.includes("e")) {                               // python style exponent: 1e+16 -> 1e+16
      const [m, e] = s.split("e");
      const exp = parseInt(e, 10);
      s = m + "e" + (exp < 0 ? "-" : "+") + String(Math.abs(exp)).padStart(2, "0");
    }
    return s;
  }
  function merkleVerify(rootHex, message, sig, height, canon) {
    try {
      if (!sig || !Array.isArray(sig.path) || sig.path.length !== height) return false;
      const digest = sha256(utf8(canon || canonical(message)));
      let node = lamportCommitFromSig(digest, sig);
      if (!node) return false;
      let k = sig.i;
      for (const sibHex of sig.path) {
        const sib = fromHex(sibHex);
        node = k % 2 === 0 ? sha256(concat([new Uint8Array([1]), node, sib]))
                           : sha256(concat([new Uint8Array([1]), sib, node]));
        k >>= 1;
      }
      return toHex(node) === rootHex;
    } catch (e) { return false; }
  }

  // ------------------------------------------------- complete bid preparation
  function prepareBid(tender, name, company, code, amount, onStep) {
    const step = onStep || (() => {});
    const tid = tender.id;
    const bid = bidderId(name, company, tid);
    step("id", bid);
    const deviceRandom = toHex(randomBytes(32));
    const seed = bidderSeed(name, company, tid, code, deviceRandom);
    const commitment = toHex(lamportCommitment(seed));
    step("key", commitment);
    const cipher = paillierEncrypt(tender.paillier_n, amount);
    step("cipher", cipher);
    const h = bidHash(tid, bid, cipher);
    step("hash", h);
    const signature = lamportSign(seed, fromHex(h));
    step("sign", signature);
    seed.fill(0);
    return { bidder_id: bid, code_hash: codeHash(tid, bid, code), cipher, bid_hash: h,
             pk_commitment: commitment, signature };
  }

  global.ETCrypto = { sha256, sha256Hex, toHex, fromHex, normalise, normaliseCode, bidderId,
    codeHash, bidMessage, bidHash, paillierEncrypt, lamportCommitment, lamportSign,
    lamportCommitFromSig, bidderSeed, canonical, merkleVerify, prepareBid, randomBytes };
})(typeof window !== "undefined" ? window : globalThis);
