// Driven by core/crates/passw0rd-browser/tests/extension_e2e.rs: the extension's real
// Connection code, with a stand-in for chrome.runtime.connectNative that starts the real
// passw0rd-nmhost.exe exactly as a browser does (32-bit little-endian length + JSON on stdio).
// SPDX-License-Identifier: GPL-3.0-only

import assert from "node:assert/strict";
import { spawn } from "node:child_process";

import { Connection } from "../src/shared/connection.js";
import { generateKeyPair } from "../src/shared/crypto.js";

const hostPath = process.env.PASSW0RD_TEST_NMHOST;

const api = {
  runtime: {
    lastError: undefined,
    connectNative() {
      const child = spawn(hostPath, ["chrome-extension://e2e-test/"], { stdio: ["pipe", "pipe", "inherit"] });
      const onMessage = [];
      const onDisconnect = [];
      let buf = Buffer.alloc(0);
      child.stdout.on("data", (d) => {
        buf = Buffer.concat([buf, d]);
        while (buf.length >= 4) {
          const n = buf.readUInt32LE(0);
          if (buf.length < 4 + n) break;
          const msg = JSON.parse(buf.subarray(4, 4 + n).toString("utf8"));
          buf = buf.subarray(4 + n);
          for (const l of onMessage) l(msg);
        }
      });
      child.on("exit", () => onDisconnect.forEach((l) => l()));
      return {
        postMessage(m) {
          const body = Buffer.from(JSON.stringify(m));
          const head = Buffer.alloc(4);
          head.writeUInt32LE(body.length);
          child.stdin.write(Buffer.concat([head, body]));
        },
        disconnect() {
          child.stdin.end();
        },
        onMessage: { addListener: (l) => onMessage.push(l) },
        onDisconnect: { addListener: (l) => onDisconnect.push(l) },
      };
    },
  },
};

function memoryStore() {
  let pair = null;
  let desktop = null;
  return {
    async staticKeyPair() {
      pair ??= await generateKeyPair();
      return pair;
    },
    async clientId() {
      return "e2e-client-0001";
    },
    async desktopKey() {
      return desktop;
    },
    async setDesktopKey(raw) {
      desktop = raw;
    },
    async reset() {
      pair = null;
      desktop = null;
    },
  };
}

const store = memoryStore();

// First connection: not paired, nothing but pairing works.
let conn = new Connection({ api, store });
await conn.open();
assert.equal(conn.paired, false);
console.log(`CODE=${conn.code}`);
await assert.rejects(conn.call("status"), (e) => e.code === "not_paired");
assert.deepEqual(await conn.call("pair"), { paired: true });
assert.equal((await conn.call("echo", { x: "hello" })).echo, "hello");
// Concurrent calls still reach the desktop in order.
const many = await Promise.all([1, 2, 3, 4, 5].map((x) => conn.call("echo", { x })));
assert.deepEqual(many.map((r) => r.echo), [1, 2, 3, 4, 5]);
conn.close();

// The next connection is paired and the desktop key is pinned.
conn = new Connection({ api, store });
await conn.open();
assert.equal(conn.paired, true);
assert.equal((await conn.call("echo", { x: 7 })).echo, 7);
conn.close();

// A different desktop key is refused.
const other = await generateKeyPair();
await store.setDesktopKey(new Uint8Array(await crypto.subtle.exportKey("raw", other.publicKey)));
conn = new Connection({ api, store });
await assert.rejects(conn.open(), (e) => e.code === "desktop_changed");

console.log("E2E OK");
process.exit(0);
