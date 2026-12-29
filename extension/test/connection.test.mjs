// Regression tests for native-host reconnects, dead ports, timeouts, MV3 UI port restarts and
// desktop state transitions (node --test extension/test).
// SPDX-License-Identifier: GPL-3.0-only

import assert from "node:assert/strict";
import { test } from "node:test";

import { Desktop } from "../src/background/desktop.js";
import { createClient } from "../src/shared/client.js";
import { Connection, ConnectionError } from "../src/shared/connection.js";
import { Channel, concat, fromBase64, generateKeyPair, rawPublic, toBase64 } from "../src/shared/crypto.js";

const enc = new TextEncoder();
const LABEL = enc.encode("passw0rd-browser-v1");

async function desktopDeriveKeys(desktopStatic, desktopEph, extStatic, extEph) {
  const ec = { name: "ECDH", namedCurve: "P-256" };
  const imp = (raw) => crypto.subtle.importKey("raw", raw, ec, false, []);
  const ecdh = async (priv, pub) => new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: await imp(pub) }, priv, 256));
  const ee = await ecdh(desktopEph.privateKey, extEph);
  const eD = await ecdh(desktopStatic.privateKey, extEph);
  const Ed = await ecdh(desktopEph.privateKey, extStatic);
  const D = await rawPublic(desktopStatic.publicKey);
  const d = await rawPublic(desktopEph.publicKey);
  const salt = new Uint8Array(await crypto.subtle.digest("SHA-256", concat(LABEL, extStatic, extEph, D, d)));
  const ikm = await crypto.subtle.importKey("raw", concat(ee, eD, Ed), "HKDF", false, ["deriveBits"]);
  const okm = new Uint8Array(
    await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info: concat(LABEL, enc.encode(" keys")) }, ikm, 512),
  );
  const aes = (b) => crypto.subtle.importKey("raw", b, "AES-GCM", false, ["encrypt", "decrypt"]);
  return { send: await aes(okm.slice(32)), receive: await aes(okm.slice(0, 32)) };
}

function memoryStore() {
  let pair = null;
  let desktop = null;
  return {
    async staticKeyPair() {
      pair ??= await generateKeyPair();
      return pair;
    },
    async clientId() {
      return "test-client-0001";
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

/** A fake native-messaging port backed by a real encrypted desktop session. */
function makeDesktopApi(onPort) {
  const desktopStaticPromise = generateKeyPair();
  let connections = 0;
  const api = {
    runtime: {
      lastError: undefined,
      connectNative() {
        const index = ++connections;
        const onMessage = [];
        const onDisconnect = [];
        let channel = null;
        let disconnected = false;
        const emit = (msg) => {
          for (const l of onMessage) l(msg);
        };
        const disconnect = (reason) => {
          if (disconnected) return;
          disconnected = true;
          api.runtime.lastError = reason ? { message: reason } : undefined;
          for (const l of onDisconnect) l();
          api.runtime.lastError = undefined;
        };
        const defaultHandler = async (frame) => {
          if (frame.t === "hello") {
            const ds = await desktopStaticPromise;
            const de = await generateKeyPair();
            const keys = await desktopDeriveKeys(ds, de, fromBase64(frame.static), fromBase64(frame.eph));
            channel = new Channel(keys);
            emit({
              t: "hello",
              v: 1,
              static: toBase64(await rawPublic(ds.publicKey)),
              eph: toBase64(await rawPublic(de.publicKey)),
              paired: true,
            });
            return;
          }
          const req = JSON.parse(await channel.open(frame.n, fromBase64(frame.c)));
          const answer = { id: req.id, ok: true, result: { op: req.op, conn: index } };
          const { n, c } = await channel.seal(JSON.stringify(answer));
          emit({ t: "msg", n, c: toBase64(c) });
        };
        const hooks = onPort({ index, emit, disconnect, defaultHandler }) ?? {};
        return {
          postMessage(frame) {
            if (hooks.postMessage) return hooks.postMessage(frame, defaultHandler);
            void defaultHandler(frame);
          },
          disconnect() {
            disconnected = true;
          },
          onMessage: { addListener: (l) => onMessage.push(l) },
          onDisconnect: { addListener: (l) => onDisconnect.push(l) },
        };
      },
    },
  };
  return { api, connections: () => connections };
}

test("Connection recovers when a cached port throws on postMessage (even for fill)", async () => {
  let callsOnFirst = 0;
  const { api, connections } = makeDesktopApi(({ index }) => ({
    postMessage(frame, next) {
      if (index === 1 && frame.t === "msg" && ++callsOnFirst === 2) {
        throw new Error("Attempting to use a disconnected port object");
      }
      void next(frame);
    },
  }));
  const conn = new Connection({ api, store: memoryStore() });
  assert.deepEqual(await conn.call("status"), { op: "status", conn: 1 });
  assert.deepEqual(await conn.call("fill"), { op: "fill", conn: 2 });
  assert.equal(connections(), 2);
  conn.close();
});

test("Connection recovers idempotent ops on a dead pipe, but never replays non-idempotent ops post-send", async () => {
  let callsOnFirst = 0;
  let callsOnSecond = 0;
  const { api, connections } = makeDesktopApi(({ index, emit }) => ({
    postMessage(frame, next) {
      if (index === 1 && frame.t === "msg" && ++callsOnFirst === 2) {
        queueMicrotask(() => emit({ t: "error", error: "not_running", message: "Pipe closed." }));
        return;
      }
      if (index === 2 && frame.t === "msg" && ++callsOnSecond === 2) {
        queueMicrotask(() => emit({ t: "error", error: "not_running", message: "Pipe closed." }));
        return;
      }
      void next(frame);
    },
  }));
  const conn = new Connection({ api, store: memoryStore() });
  assert.deepEqual(await conn.call("status"), { op: "status", conn: 1 });
  // Idempotent op ("match") retries on connection 2 and succeeds.
  assert.deepEqual(await conn.call("match"), { op: "match", conn: 2 });
  assert.equal(connections(), 2);
  // Non-idempotent op ("fill") sent over connection 2 must NOT auto-replay on a 3rd connection.
  await assert.rejects(conn.call("fill"), (e) => e instanceof ConnectionError && e.code === "not_running");
  assert.equal(connections(), 2);
  conn.close();
});

test("Connection retries idempotent ops on async port.onDisconnect, but never replays fill", async () => {
  let callsOnFirst = 0;
  let callsOnSecond = 0;
  const { api, connections } = makeDesktopApi(({ index, disconnect }) => ({
    postMessage(frame, next) {
      if (index === 1 && frame.t === "msg" && ++callsOnFirst === 2) {
        queueMicrotask(() => disconnect("Native host has exited."));
        return;
      }
      if (index === 2 && frame.t === "msg" && ++callsOnSecond === 2) {
        queueMicrotask(() => disconnect("Native host has exited."));
        return;
      }
      void next(frame);
    },
  }));
  const conn = new Connection({ api, store: memoryStore() });
  assert.deepEqual(await conn.call("status"), { op: "status", conn: 1 });
  assert.deepEqual(await conn.call("match"), { op: "match", conn: 2 });
  assert.equal(connections(), 2);
  await assert.rejects(conn.call("fill"), (e) => e instanceof ConnectionError && e.code === "not_running");
  assert.equal(connections(), 2);
  conn.close();
});

test("Connection still decrypts a reply if the port disconnects right after sending it", async () => {
  const { api } = makeDesktopApi(({ disconnect }) => ({
    async postMessage(frame, next) {
      await next(frame);
      if (frame.t === "msg") disconnect("Native host has exited.");
    },
  }));
  const conn = new Connection({ api, store: memoryStore() });
  assert.deepEqual(await conn.call("status"), { op: "status", conn: 1 });
  conn.close();
});

test("Connection preserves not_installed when the native host disconnects immediately", async () => {
  const { api } = makeDesktopApi(({ disconnect }) => ({
    postMessage() {
      queueMicrotask(() => disconnect("Specified native messaging host not found."));
    },
  }));
  const conn = new Connection({ api, store: memoryStore() });
  await assert.rejects(conn.open(), (e) => e instanceof ConnectionError && e.code === "not_installed");
});

test("Connection times out a hung native host without retrying the timeout or wedging later calls", async () => {
  let msgsOnFirst = 0;
  const { api, connections } = makeDesktopApi(({ index }) => ({
    postMessage(frame, next) {
      if (index === 1 && frame.t === "msg" && ++msgsOnFirst === 2) return; // Hang on reused connection.
      void next(frame);
    },
  }));
  const conn = new Connection({ api, store: memoryStore(), timeoutMs: 250 });
  assert.deepEqual(await conn.call("status"), { op: "status", conn: 1 });
  // Timed-out call on a reused connection must NOT silently auto-retry into connection 2.
  await assert.rejects(conn.call("status"), (e) => e instanceof ConnectionError && e.code === "not_running");
  assert.equal(connections(), 1);
  // Subsequent call recovers cleanly on connection 2.
  assert.deepEqual(await conn.call("status"), { op: "status", conn: 2 });
  assert.equal(connections(), 2);
  conn.close();
});

test("Connection.close() stops in-flight and queued calls from spawning zombie native hosts", async () => {
  const { api, connections } = makeDesktopApi(({ index }) => ({
    postMessage(frame, next) {
      if (index === 1 && frame.t === "msg") return; // Stay in-flight until close().
      void next(frame);
    },
  }));
  const conn = new Connection({ api, store: memoryStore() });
  await conn.open();
  assert.equal(connections(), 1);
  const inFlight = conn.call("status");
  const queued = conn.call("match");
  conn.close();
  await assert.rejects(inFlight, (e) => e instanceof ConnectionError && e.code === "not_running");
  await assert.rejects(queued, (e) => e instanceof ConnectionError && e.code === "not_running");
  assert.equal(connections(), 1);
});

test("createClient retries unsent or safe ops on port restart, but never replays sensitive ops mid-flight", async () => {
  let connects = 0;
  let searchDrops = 0;
  let fillSentCount = 0;
  const api = {
    runtime: {
      lastError: undefined,
      connect() {
        const n = ++connects;
        const onMessage = [];
        const onDisconnect = [];
        return {
          postMessage(m) {
            // Port 1 succeeds on state, then throws synchronously on fill (unsent -> safe to retry).
            if (n === 1 && m.op === "fill") {
              throw new Error("Attempting to use a disconnected port object");
            }
            // Port 2 succeeds on unsent-retried fill, then disconnects mid-flight on search (safe op -> retry).
            if (n === 2 && m.op === "search" && searchDrops++ === 0) {
              queueMicrotask(() => onDisconnect.forEach((l) => l()));
              return;
            }
            // Port 3 succeeds on search, then disconnects mid-flight on fill (already sent -> MUST NOT retry).
            if (n === 3 && m.op === "fill") {
              fillSentCount++;
              queueMicrotask(() => onDisconnect.forEach((l) => l()));
              return;
            }
            queueMicrotask(() => onMessage.forEach((l) => l({ id: m.id, ok: true, result: { op: m.op, port: n } })));
          },
          onMessage: { addListener: (l) => onMessage.push(l) },
          onDisconnect: { addListener: (l) => onDisconnect.push(l) },
        };
      },
    },
  };
  const client = createClient({ onState() {}, api, retryDelayMs: 5 });
  assert.deepEqual(await client.request("state"), { op: "state", port: 1 });
  assert.deepEqual(await client.request("fill", { tabId: 1 }), { op: "fill", port: 2 });
  assert.deepEqual(await client.request("search", { tabId: 1, query: "x" }), { op: "search", port: 3 });
  await assert.rejects(client.request("fill", { tabId: 1 }), (e) => e.code === "restart");
  assert.equal(fillSentCount, 1);
  assert.equal(connects, 3);
});

test("createClient({ reconnect: true }) deduplicates reconnect timers under repeated disconnects", async () => {
  let connects = 0;
  const api = {
    runtime: {
      lastError: undefined,
      connect() {
        connects++;
        const onDisconnect = [];
        return {
          postMessage() {
            queueMicrotask(() => onDisconnect.forEach((l) => l()));
          },
          onMessage: { addListener() {} },
          onDisconnect: { addListener: (l) => onDisconnect.push(l) },
        };
      },
    },
  };
  const client = createClient({ onState() {}, reconnect: true, api, retryDelayMs: 5, reconnectDelayMs: 40 });
  try {
    await assert.rejects(client.request("state"), (e) => e.code === "restart");
    // Over ~160 ms (3-4 reconnect ticks of 40 ms), connects should grow linearly (~2 per tick),
    // never exponentially (2^n would already exceed dozens of connects).
    await new Promise((r) => setTimeout(r, 170));
    assert.ok(connects <= 14, `expected bounded linear reconnects, got ${connects}`);
  } finally {
    client.close();
  }
});

test("Desktop superseded refresh awaits the newer forced refresh, and bad_message transitions to error", async () => {
  let calls = 0;
  let releaseFirst;
  const fakeConn = () => ({
    code: "7K2Q-9XWD-M4RT-HP3B",
    call(op) {
      if (op !== "status") return Promise.resolve({});
      calls++;
      if (calls === 1) {
        return new Promise((resolve) => {
          releaseFirst = () => resolve({ unlocked: false, vaults: [] });
        });
      }
      if (calls === 2) {
        return Promise.resolve({ unlocked: true, vaults: [{ id: "v1", name: "Main", unlocked: true }] });
      }
      return Promise.reject(new ConnectionError("bad_message", "Corrupt answer."));
    },
    close() {},
  });

  const d = new Desktop({ connect: fakeConn, store: memoryStore(), statusTtl: 10_000, errorTtl: 500, idleMs: 5_000 });
  try {
    // First refresh starts from phase "unknown", then a forced refresh supersedes it.
    const r1 = d.refresh();
    const r2 = d.refresh({ force: true });
    releaseFirst();
    const [s1, s2] = await Promise.all([r1, r2]);
    assert.equal(s2.phase, "unlocked");
    assert.equal(s1.phase, "unlocked");

    // Non-CONNECTION_ERRORS ConnectionError ("bad_message") must move state to "error" with errorTtl.
    const errState = await d.refresh({ force: true });
    assert.equal(errState.phase, "error");
    assert.equal(errState.error?.code, "bad_message");
    const callsBefore = calls;
    const cachedErr = await d.refresh();
    assert.equal(cachedErr.phase, "error");
    assert.equal(calls, callsBefore);
  } finally {
    d.quick.close();
    d.fills.close();
  }
});

test("Desktop retries errors quickly, guards pairing/reset against stale refreshes, routes copy off quick lane, and clears lane timers", async () => {
  let statusCalls = 0;
  let pairCalls = 0;
  let closed = 0;
  let nextPairResult = "denied";
  let holdStatus = false;
  let releasePair;
  let releaseCopy;
  let quickOrder = [];

  const fakeConn = () => {
    const waiters = [];
    return {
      code: "7K2Q-9XWD-M4RT-HP3B",
      call(op) {
        if (op === "status") {
          statusCalls++;
          if (statusCalls === 1) return Promise.reject(new ConnectionError("not_running", "Offline"));
          if (holdStatus) {
            return new Promise((resolve, reject) => waiters.push({ resolve, reject }));
          }
          return Promise.resolve({ unlocked: true, vaults: [{ id: "v1", name: "Main", unlocked: true }] });
        }
        if (op === "pair") {
          pairCalls++;
          return new Promise((resolve, reject) => {
            releasePair = () => {
              if (nextPairResult === "paired") resolve({ paired: true });
              else reject(new ConnectionError("denied", "Pairing was not approved in Passw0rd."));
            };
          });
        }
        if (op === "fail-not-paired") {
          return Promise.reject(new ConnectionError("not_paired", "Not paired"));
        }
        if (op === "copy") {
          return new Promise((resolve) => {
            releaseCopy = () => resolve({ clearsAfter: 30 });
          });
        }
        if (op === "ping") {
          quickOrder.push("ping");
          return Promise.resolve({});
        }
        if (op === "slow") {
          return new Promise((r) => setTimeout(() => r({ ok: true }), 120));
        }
        return Promise.resolve({});
      },
      close() {
        closed++;
        for (const w of waiters.splice(0)) w.reject(new ConnectionError("not_running", "Passw0rd closed the connection."));
      },
    };
  };

  const d = new Desktop({ connect: fakeConn, store: memoryStore(), statusTtl: 10_000, errorTtl: 80, idleMs: 500 });
  try {
    const first = await d.refresh();
    assert.equal(first.phase, "error");
    // Within errorTtl, avoids hammering the native host.
    const cached = await d.refresh();
    assert.equal(cached.phase, "error");
    assert.equal(statusCalls, 1);
    // Once errorTtl passes, retries without waiting the full 10 s statusTtl.
    await new Promise((r) => setTimeout(r, 110));
    const recovered = await d.refresh();
    assert.equal(recovered.phase, "unlocked");
    assert.equal(statusCalls, 2);

    // Concurrent failed calls during pairing must NOT clobber phase "pairing", and concurrent
    // pair() calls coalesce. When pairing succeeds while a prior refresh was held open on quick,
    // quick.close() rejecting that prior refresh must NOT hijack or clobber the post-pair refresh.
    holdStatus = true;
    const staleRefresh = d.refresh({ force: true });
    const pair1 = d.pair();
    const pair2 = d.pair();
    assert.equal(d.state.phase, "pairing");
    await assert.rejects(d.call("fail-not-paired"), (e) => e.code === "not_paired");
    assert.equal(d.state.phase, "pairing");
    nextPairResult = "paired";
    holdStatus = false;
    releasePair();
    assert.deepEqual(await Promise.all([pair1, pair2]), [true, true]);
    await staleRefresh;
    assert.equal(pairCalls, 1);
    assert.equal(d.state.phase, "unlocked");

    // Denied pairing preserves the pairing code and marks declined.
    nextPairResult = "denied";
    d.set({ phase: "unpaired", code: "7K2Q-9XWD-M4RT-HP3B", vaults: [], error: null });
    const denied = d.pair();
    releasePair();
    assert.equal(await denied, false);
    assert.equal(d.state.phase, "unpaired");
    assert.equal(d.state.declined, true);
    assert.equal(d.state.code, "7K2Q-9XWD-M4RT-HP3B");

    // Copy runs on the fills lane and must not block quick-lane ops while waiting on approval.
    const copyPromise = d.call("copy");
    quickOrder = [];
    await d.call("ping");
    assert.deepEqual(quickOrder, ["ping"]);
    assert.ok(d.fills.conn);
    assert.notEqual(d.fills.conn, d.quick.conn);
    releaseCopy();
    assert.deepEqual(await copyPromise, { clearsAfter: 30 });

    // Overlapping calls on a lane must not leave a stale early idle timer armed.
    d.quick.close();
    d.fills.close();
    const closedBefore = closed;
    const p1 = d.call("ping");
    const p2 = d.call("slow");
    await p1;
    await p2;
    // Still well before idleMs (500 ms) after p2 finished: connection must stay open.
    await new Promise((r) => setTimeout(r, 60));
    assert.equal(closed, closedBefore);
    // After idleMs from the last call, the lane closes once.
    await new Promise((r) => setTimeout(r, 520));
    assert.equal(closed, closedBefore + 1);

    // reset() invalidates any in-flight refresh, clears keys before broadcasting "unknown", and
    // fetches fresh post-reset state.
    d.set({ phase: "unlocked", vaults: [{ id: "v1", name: "Main", unlocked: true }], error: null });
    holdStatus = true;
    const inFlightBeforeReset = d.refresh({ force: true });
    const phases = [];
    d.onState((s) => phases.push(s.phase));
    holdStatus = false;
    const afterReset = await d.reset();
    await inFlightBeforeReset;
    assert.deepEqual(phases, ["unknown", "unlocked"]);
    assert.equal(afterReset.phase, "unlocked");
  } finally {
    d.quick.close();
    d.fills.close();
  }
});
