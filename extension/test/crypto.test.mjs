// The extension's crypto against the Rust core's vectors (node --test extension/test).
// SPDX-License-Identifier: GPL-3.0-only

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { Channel, deriveKeys, pairingCode, fromBase64, toBase64 } from "../src/shared/crypto.js";

const v = JSON.parse(readFileSync(new URL("./vectors.json", import.meta.url), "utf8"));
const bytes = (hex) => Uint8Array.from(hex.match(/../g).map((h) => parseInt(h, 16)));
const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const b64url = (b) => Buffer.from(b).toString("base64url");

async function importPair({ d, public: pub }) {
  const p = bytes(pub);
  const jwk = { kty: "EC", crv: "P-256", x: b64url(p.subarray(1, 33)), y: b64url(p.subarray(33)) };
  const privateKey = await crypto.subtle.importKey("jwk", { ...jwk, d: b64url(bytes(d)) }, { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
  const publicKey = await crypto.subtle.importKey("jwk", jwk, { name: "ECDH", namedCurve: "P-256" }, true, []);
  return { privateKey, publicKey };
}

test("handshake keys, pairing code and messages match the core", async () => {
  const staticPair = await importPair(v.extensionStatic);
  const ephemeral = await importPair(v.extensionEphemeral);
  const keys = await deriveKeys(staticPair, ephemeral, bytes(v.desktopStatic.public), bytes(v.desktopEphemeral.public));
  assert.equal(hex(keys.raw), v.keys);
  assert.equal(await pairingCode(bytes(v.desktopStatic.public), bytes(v.extensionStatic.public)), v.pairingCode);

  const channel = new Channel(keys);
  const sealed = await channel.seal(v.request);
  assert.equal(sealed.n, 0);
  assert.equal(hex(sealed.c), v.requestCiphertext);
  assert.equal(await channel.open(0, bytes(v.answerCiphertext)), v.answer);
  // Out of order, replayed or altered answers are refused.
  await assert.rejects(channel.open(0, bytes(v.answerCiphertext)));
  const tampered = bytes(v.answerCiphertext);
  tampered[0] ^= 1;
  await assert.rejects(channel.open(1, tampered));
});

test("base64 round trip", () => {
  const data = Uint8Array.from({ length: 70000 }, (_, i) => i % 251);
  assert.deepEqual(fromBase64(toBase64(data)), data);
  assert.equal(toBase64(Uint8Array.of(0xfb, 0xff)), "+/8=");
});
