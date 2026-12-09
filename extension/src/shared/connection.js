// A connection to Passw0rd through the native-messaging host: handshake, pairing state and
// encrypted calls. Replies come back in order (the host answers one message at a time).
// SPDX-License-Identifier: GPL-3.0-only

import { Channel, deriveKeys, equalBytes, fromBase64, generateKeyPair, pairingCode, rawPublic, toBase64 } from "./crypto.js";
import * as defaultStore from "./store.js";

export const HOST = "passw0rd.desktop";
const VERSION = 1;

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
  /** `options` replaces the browser API and key storage (tests run this under Node). */
  constructor(options = {}) {
    this.api = options.api ?? globalThis.browser ?? globalThis.chrome;
    this.store = options.store ?? defaultStore;
    this.port = null;
    this.waiting = [];
    this.channel = null;
    this.paired = false;
    this.code = "";
    this.nextId = 1;
    this.queue = Promise.resolve();
  }

  /** Raw frame exchange: one message out, the next message back. */
  exchange(frame) {
    return new Promise((resolve, reject) => {
      if (!this.port) return reject(new ConnectionError("not_running", "Not connected to Passw0rd."));
      this.waiting.push({ resolve, reject });
      this.port.postMessage(frame);
    });
  }

  close(code = "not_running", message = "Passw0rd closed the connection.") {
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

  async open() {
    const port = this.api.runtime.connectNative(HOST);
    this.port = port;
    port.onMessage.addListener((msg) => this.waiting.shift()?.resolve(msg));
    port.onDisconnect.addListener(() => {
      const reason = this.api.runtime.lastError?.message ?? port.error?.message;
      if (this.port === port) {
        // The browser couldn't start the host (not registered), or the host went away
        // (Passw0rd quit or turned browser integration off).
        if (reason && /not found|not registered|forbidden|no such native/i.test(reason)) {
          this.close("not_installed", "Turn on browser integration in Passw0rd's settings.");
        } else {
          this.close("not_running", "Passw0rd closed the connection.");
        }
      }
    });

    const staticPair = await this.store.staticKeyPair();
    const ephemeral = await generateKeyPair();
    const ourStatic = await rawPublic(staticPair.publicKey);
    const hello = await this.exchange({
      t: "hello",
      v: VERSION,
      client: await this.store.clientId(),
      name: browserName(),
      static: toBase64(ourStatic),
      eph: toBase64(await rawPublic(ephemeral.publicKey)),
    });
    if (hello.t === "error") {
      this.close();
      throw new ConnectionError(hello.error, hello.message);
    }
    const desktopStatic = fromBase64(hello.static);
    const pinned = await this.store.desktopKey();
    if (pinned && !equalBytes(pinned, desktopStatic)) {
      this.close();
      throw new ConnectionError(
        "desktop_changed",
        "Passw0rd's key changed since this browser was paired. If you reinstalled Passw0rd or reset its data, pair again; otherwise something may be posing as Passw0rd.",
      );
    }
    this.channel = new Channel(await deriveKeys(staticPair, ephemeral, desktopStatic, fromBase64(hello.eph)));
    this.desktopStatic = desktopStatic;
    this.paired = hello.paired === true;
    this.code = await pairingCode(desktopStatic, ourStatic);
    if (this.paired && !pinned) await this.store.setDesktopKey(desktopStatic);
  }

  /**
   * An encrypted request; resolves with its result or throws ConnectionError. Calls run one at a
   * time: message numbers must reach Passw0rd in order.
   */
  call(op, args = {}) {
    const run = this.queue.then(() => this.callNow(op, args));
    this.queue = run.catch(() => {});
    return run;
  }

  async callNow(op, args) {
    if (!this.channel) await this.open();
    const id = this.nextId++;
    const { n, c } = await this.channel.seal(JSON.stringify({ ...args, id, op }));
    const reply = await this.exchange({ t: "msg", n, c: toBase64(c) });
    if (reply.t !== "msg") {
      this.close(reply.error, reply.message);
      throw new ConnectionError(reply.error ?? "bad_message", reply.message ?? "Passw0rd sent an unexpected answer.");
    }
    let answer;
    try {
      answer = JSON.parse(await this.channel.open(reply.n, fromBase64(reply.c)));
    } catch {
      this.close("bad_message", "Passw0rd's answer could not be verified.");
      throw new ConnectionError("bad_message", "Passw0rd's answer could not be verified.");
    }
    if (answer.id !== id) throw new ConnectionError("bad_message", "Answers arrived out of order.");
    if (!answer.ok) throw new ConnectionError(answer.error, answer.message);
    if (op === "pair" && answer.result?.paired) {
      this.paired = true;
      await this.store.setDesktopKey(this.desktopStatic);
    }
    return answer.result;
  }
}
