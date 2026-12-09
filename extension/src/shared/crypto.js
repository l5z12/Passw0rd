// The extension's half of Passw0rd's browser channel (docs/BROWSER.md), with WebCrypto.
// Mirrors core/crates/passw0rd-browser/src/channel.rs; extension/test/crypto.test.mjs checks
// both against the same vectors.
//
// SPDX-License-Identifier: GPL-3.0-only

const enc = new TextEncoder();
const LABEL = enc.encode("passw0rd-browser-v1");
const subtle = globalThis.crypto.subtle;

export function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

export function toBase64(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(s);
}

export function fromBase64(text) {
  const s = atob(text);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

export function equalBytes(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

const EC = { name: "ECDH", namedCurve: "P-256" };

/** A new key pair; the private key cannot be exported (it is stored as a CryptoKey). */
export function generateKeyPair() {
  return subtle.generateKey(EC, false, ["deriveBits"]);
}

export async function rawPublic(publicKey) {
  return new Uint8Array(await subtle.exportKey("raw", publicKey));
}

function importPublic(raw) {
  if (raw.length !== 65) throw new Error("invalid public key");
  return subtle.importKey("raw", raw, EC, false, []);
}

async function ecdh(privateKey, peerRaw) {
  const peer = await importPublic(peerRaw);
  return new Uint8Array(await subtle.deriveBits({ name: "ECDH", public: peer }, privateKey, 256));
}

async function sha256(bytes) {
  return new Uint8Array(await subtle.digest("SHA-256", bytes));
}

/**
 * Session keys from the handshake: our static and ephemeral pairs, the desktop's public keys.
 * Returns the raw key bytes too (for the test vectors only).
 */
export async function deriveKeys(staticPair, ephemeralPair, desktopStatic, desktopEphemeral) {
  const ee = await ecdh(ephemeralPair.privateKey, desktopEphemeral);
  const eD = await ecdh(ephemeralPair.privateKey, desktopStatic);
  const Ed = await ecdh(staticPair.privateKey, desktopEphemeral);
  const E = await rawPublic(staticPair.publicKey);
  const e = await rawPublic(ephemeralPair.publicKey);
  const salt = await sha256(concat(LABEL, E, e, desktopStatic, desktopEphemeral));
  const ikm = await subtle.importKey("raw", concat(ee, eD, Ed), "HKDF", false, ["deriveBits"]);
  const okm = new Uint8Array(
    await subtle.deriveBits(
      { name: "HKDF", hash: "SHA-256", salt, info: concat(LABEL, enc.encode(" keys")) },
      ikm,
      512,
    ),
  );
  const aes = (bytes) => subtle.importKey("raw", bytes, "AES-GCM", false, ["encrypt", "decrypt"]);
  return {
    send: await aes(okm.slice(0, 32)),
    receive: await aes(okm.slice(32)),
    raw: okm,
  };
}

const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/** The code both sides show while pairing ("7K2Q-9XWD-M4RT-HP3B"). */
export async function pairingCode(desktopStatic, extensionStatic) {
  const hash = await sha256(concat(LABEL, enc.encode(" pairing"), desktopStatic, extensionStatic));
  let bits = 0n;
  for (const b of hash.subarray(0, 10)) bits = (bits << 8n) | BigInt(b);
  let out = "";
  for (let i = 0; i < 16; i++) {
    if (i > 0 && i % 4 === 0) out += "-";
    out += CROCKFORD[Number((bits >> BigInt(75 - 5 * i)) & 31n)];
  }
  return out;
}

function nonce(n) {
  const iv = new Uint8Array(12);
  new DataView(iv.buffer).setBigUint64(4, BigInt(n));
  return iv;
}

/** One open session: numbered AES-256-GCM messages each way. */
export class Channel {
  constructor(keys) {
    this.keys = keys;
    this.sent = 0;
    this.received = 0;
  }

  async seal(text) {
    const n = this.sent++;
    const c = await subtle.encrypt(
      { name: "AES-GCM", iv: nonce(n), additionalData: LABEL },
      this.keys.send,
      enc.encode(text),
    );
    return { n, c: new Uint8Array(c) };
  }

  async open(n, ciphertext) {
    if (n !== this.received) throw new Error("message out of order");
    const plain = await subtle.decrypt(
      { name: "AES-GCM", iv: nonce(n), additionalData: LABEL },
      this.keys.receive,
      ciphertext,
    );
    this.received++;
    return new TextDecoder().decode(plain);
  }
}
