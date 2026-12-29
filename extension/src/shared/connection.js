// A connection to Passw0rd through the native-messaging host: handshake, pairing state and
// encrypted calls. Replies come back in order (the host answers one message at a time).
// SPDX-License-Identifier: GPL-3.0-only

import { Channel, deriveKeys, equalBytes, fromBase64, generateKeyPair, pairingCode, rawPublic, toBase64 } from "./crypto.js";
import * as defaultStore from "./store.js";

export const HOST = "passw0rd.desktop";
const VERSION = 1;
const DEFAULT_TIMEOUT_MS = 20_000;
const INTERACTIVE_TIMEOUT_MS = 300_000;
const INTERACTIVE_OPS = new Set(["pair", "fill", "copy"]);
/** Read-only requests that are safe to replay on a new session if a cached pipe died mid-flight. */
const IDEMPOTENT_OPS = new Set(["status", "match", "search", "generate", "ping"]);

export class ConnectionError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

function browserName() {
  const ua = navigator.userAgent;
  if (/Edg\//.test(ua)) return "Microsoft Edge";
  if (/Firefox\//.test(ua)) return "Firefox";
  if (/OPR\//.test(ua)) return "Opera";
  if (/Brave/.test(ua)) return "Brave";
  return "Chrome";
}

export class Connection {
  /** `options` replaces the browser API, key storage, or timeouts (tests run this under Node). */
  constructor(options = {}) {
    this.api = options.api ?? globalThis.browser ?? globalThis.chrome;
    this.store = options.store ?? defaultStore;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.interactiveTimeoutMs = options.interactiveTimeoutMs ?? INTERACTIVE_TIMEOUT_MS;
    this.port = null;
    this.waiting = [];
    this.channel = null;
    this.disconnectError = null;
    this.closed = false;
    this.paired = false;
    this.code = "";
    this.nextId = 1;
    this.queue = Promise.resolve();
  }

  /** Raw frame exchange: one message out, the next message back. */
  exchange(frame, timeoutMs = this.timeoutMs) {
    return new Promise((resolve, reject) => {
      if (!this.port) {
        const err = this.disconnectError ?? new ConnectionError("not_running", "Not connected to Passw0rd.");
        err.unsent = true;
        return reject(err);
      }
      const entry = {
        timer: 0,
        resolve: (msg) => {
          clearTimeout(entry.timer);
          resolve(msg);
        },
        reject: (err) => {
          clearTimeout(entry.timer);
          reject(err);
        },
      };
      if (timeoutMs > 0) {
        entry.timer = setTimeout(() => {
          const at = this.waiting.indexOf(entry);
          if (at >= 0) this.waiting.splice(at, 1);
          const err = Object.assign(new ConnectionError("not_running", "Passw0rd didn't answer in time."), { timedOut: true });
          this.dropPort(err.code, err.message);
          reject(err);
        }, timeoutMs);
      }
      this.waiting.push(entry);
      try {
        this.port.postMessage(frame);
      } catch {
        const at = this.waiting.indexOf(entry);
        if (at >= 0) this.waiting.splice(at, 1);
        clearTimeout(entry.timer);
        const err = Object.assign(
          this.disconnectError ?? new ConnectionError("not_running", "Passw0rd closed the connection."),
          { unsent: true },
        );
        this.dropPort(err.code, err.message);
        reject(err);
      }
    });
  }

  /** Closes the current native port without disposing this Connection for future reconnects. */
  dropPort(code = "not_running", message = "Passw0rd closed the connection.") {
    const port = this.port;
    this.port = null;
    this.channel = null;
    for (const w of this.waiting.splice(0)) w.reject(new ConnectionError(code, message));
    try {
      port?.disconnect();
    } catch {
      // Already gone.
    }
  }

  /** Permanently closes this Connection: in-flight and queued calls will not reopen it. */
  close(code = "not_running", message = "Passw0rd closed the connection.") {
    this.closed = true;
    this.dropPort(code, message);
  }

  async open() {
    if (this.closed) throw new ConnectionError("not_running", "Passw0rd closed the connection.");
    // Load static key, ephemeral key and client id before starting the native host so an immediate
    // disconnect (e.g. unregistered host) can't beat the first exchange.
    const [staticPair, ephemeral, client] = await Promise.all([
      this.store.staticKeyPair(),
      generateKeyPair(),
      this.store.clientId(),
    ]);
    const [ourStatic, ourEph] = await Promise.all([
      rawPublic(staticPair.publicKey),
      rawPublic(ephemeral.publicKey),
    ]);
    if (this.closed) throw new ConnectionError("not_running", "Passw0rd closed the connection.");

    this.dropPort();
    this.disconnectError = null;
    const port = this.api.runtime.connectNative(HOST);
    this.port = port;
    port.onMessage.addListener((msg) => {
      if (this.port === port) this.waiting.shift()?.resolve(msg);
    });
    port.onDisconnect.addListener(() => {
      const reason = this.api.runtime.lastError?.message ?? port.error?.message;
      if (this.port === port) {
        // The browser couldn't start the host (not registered), or the host went away
        // (Passw0rd quit or turned browser integration off).
        if (reason && /not found|not registered|forbidden|no such native/i.test(reason)) {
          this.disconnectError = new ConnectionError("not_installed", "Turn on browser integration in Passw0rd's settings.");
        } else {
          this.disconnectError = new ConnectionError("not_running", "Passw0rd closed the connection.");
        }
        this.dropPort(this.disconnectError.code, this.disconnectError.message);
      }
    });

    try {
      const hello = await this.exchange({
        t: "hello",
        v: VERSION,
        client,
        name: browserName(),
        static: toBase64(ourStatic),
        eph: toBase64(ourEph),
      });
      if (hello?.t === "error") {
        this.dropPort(hello.error, hello.message);
        throw new ConnectionError(hello.error, hello.message);
      }
      if (hello?.t !== "hello" || typeof hello.static !== "string" || typeof hello.eph !== "string") {
        this.dropPort("bad_message", "Passw0rd sent an unexpected handshake.");
        throw new ConnectionError("bad_message", "Passw0rd sent an unexpected handshake.");
      }
      let desktopStatic;
      let desktopEph;
      try {
        desktopStatic = fromBase64(hello.static);
        desktopEph = fromBase64(hello.eph);
      } catch {
        this.dropPort("bad_message", "Passw0rd sent an invalid handshake key.");
        throw new ConnectionError("bad_message", "Passw0rd sent an invalid handshake key.");
      }
      const pinned = await this.store.desktopKey();
      if (pinned && !equalBytes(pinned, desktopStatic)) {
        this.dropPort();
        throw new ConnectionError(
          "desktop_changed",
          "Passw0rd's key changed since this browser was paired. If you reinstalled Passw0rd or reset its data, pair again; otherwise something may be posing as Passw0rd.",
        );
      }
      let keys;
      try {
        keys = await deriveKeys(staticPair, ephemeral, desktopStatic, desktopEph);
      } catch {
        this.dropPort("bad_message", "Passw0rd sent an invalid handshake key.");
        throw new ConnectionError("bad_message", "Passw0rd sent an invalid handshake key.");
      }
      const code = await pairingCode(desktopStatic, ourStatic);
      if (this.closed || this.port !== port) {
        throw this.disconnectError ?? new ConnectionError("not_running", "Passw0rd closed the connection.");
      }
      this.channel = new Channel(keys);
      this.desktopStatic = desktopStatic;
      this.paired = hello.paired === true;
      this.code = code;
      if (this.paired && !pinned) await this.store.setDesktopKey(desktopStatic);
    } catch (e) {
      if (this.port === port) this.dropPort();
      throw e;
    }
  }

  /**
   * An encrypted request; resolves with its result or throws ConnectionError. Calls run one at a
   * time: message numbers must reach Passw0rd in order.
   */
  call(op, args = {}) {
    const run = this.queue.then(() => this.callNow(op, args, true));
    this.queue = run.catch(() => {});
    return run;
  }

  async callNow(op, args, allowRetry) {
    if (this.closed) throw new ConnectionError("not_running", "Passw0rd closed the connection.");
    const reused = !!this.channel;
    if (!reused) await this.open();
    const channel = this.channel;
    if (!channel) {
      if (reused && allowRetry && !this.closed) return this.callNow(op, args, false);
      throw this.disconnectError ?? new ConnectionError("not_running", "Passw0rd closed the connection.");
    }
    const id = this.nextId++;
    const timeoutMs = INTERACTIVE_OPS.has(op) ? this.interactiveTimeoutMs : this.timeoutMs;
    const { n, c } = await channel.seal(JSON.stringify({ ...args, id, op }));
    let reply;
    try {
      reply = await this.exchange({ t: "msg", n, c: toBase64(c) }, timeoutMs);
    } catch (e) {
      const canRetry =
        reused &&
        allowRetry &&
        !this.closed &&
        e instanceof ConnectionError &&
        e.code === "not_running" &&
        !e.timedOut &&
        (e.unsent || IDEMPOTENT_OPS.has(op));
      if (canRetry) {
        this.dropPort();
        return this.callNow(op, args, false);
      }
      throw e;
    }
    if (reply?.t !== "msg") {
      this.dropPort(reply?.error, reply?.message);
      if (reused && allowRetry && !this.closed && reply?.error === "not_running" && IDEMPOTENT_OPS.has(op)) {
        return this.callNow(op, args, false);
      }
      throw new ConnectionError(reply?.error ?? "bad_message", reply?.message ?? "Passw0rd sent an unexpected answer.");
    }
    let answer;
    try {
      answer = JSON.parse(await channel.open(reply.n, fromBase64(reply.c)));
    } catch {
      this.dropPort("bad_message", "Passw0rd's answer could not be verified.");
      throw new ConnectionError("bad_message", "Passw0rd's answer could not be verified.");
    }
    if (answer.id !== id) {
      this.dropPort("bad_message", "Answers arrived out of order.");
      throw new ConnectionError("bad_message", "Answers arrived out of order.");
    }
    if (!answer.ok) throw new ConnectionError(answer.error, answer.message);
    if (op === "pair" && answer.result?.paired) {
      this.paired = true;
      await this.store.setDesktopKey(this.desktopStatic);
    }
    return answer.result;
  }
}
