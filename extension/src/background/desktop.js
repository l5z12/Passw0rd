// The extension's connection to Passw0rd, shared by the popup, the side panel, the options page,
// the in-page suggestions, the right-click menu, the toolbar button and the shortcuts.
//
// Two connections ("lanes"): quick requests, and fills. A fill past the fill limit waits for the
// user's OK in Passw0rd (up to two minutes), and the desktop answers one message at a time per
// connection, so fills don't hold up the toolbar count or the suggestions meanwhile. Each lane
// closes after a few idle minutes; the next request opens it again.
// SPDX-License-Identifier: GPL-3.0-only

import { Connection, ConnectionError } from "../shared/connection.js";
import { CONNECTION_ERRORS } from "../shared/messages.js";
import * as store from "../shared/store.js";

const api = globalThis.browser ?? globalThis.chrome;

const IDLE_MS = 3 * 60_000;
const STATUS_TTL = 10_000;
const ERROR_TTL = 1_500;
const MATCH_TTL = 5_000;
const UNLOCK_POLL_MS = 1_500;
const UNLOCK_WATCH_MS = 3 * 60_000;

class Lane {
  constructor(connect, idleMs = IDLE_MS) {
    this.connect = connect;
    this.idleMs = idleMs;
    this.conn = null;
    this.busy = 0;
    this.timer = 0;
  }

  async call(op, args) {
    this.conn ??= this.connect();
    const conn = this.conn;
    this.busy++;
    clearTimeout(this.timer);
    this.timer = 0;
    try {
      return await conn.call(op, args);
    } finally {
      this.busy--;
      if (this.busy === 0 && this.conn) {
        clearTimeout(this.timer);
        this.timer = setTimeout(() => {
          this.timer = 0;
          if (this.busy === 0) this.close();
        }, this.idleMs);
      }
    }
  }

  get code() {
    return this.conn?.code ?? "";
  }

  close() {
    clearTimeout(this.timer);
    this.timer = 0;
    this.conn?.close();
    this.conn = null;
  }
}

/**
 * phase: "unknown" (not asked yet) | "error" (no connection; `error` says why) | "unpaired"
 * (`code` is the pairing code) | "pairing" (waiting for the user in Passw0rd) | "locked" |
 * "unlocked".
 */
function initial() {
  return { phase: "unknown", error: null, code: "", vaults: [], declined: false, checkedAt: 0 };
}

export class Desktop {
  constructor(options = {}) {
    this.connect = options.connect ?? (() => new Connection());
    this.store = options.store ?? store;
    this.statusTtl = options.statusTtl ?? STATUS_TTL;
    this.errorTtl = options.errorTtl ?? ERROR_TTL;
    this.idleMs = options.idleMs ?? IDLE_MS;
    this.quick = new Lane(this.connect, this.idleMs);
    this.fills = new Lane(this.connect, this.idleMs);
    this.state = initial();
    this.listeners = new Set();
    this.matches = new Map();
    this.refreshing = null;
    this.refreshEpoch = 0;
    this.pairing = null;
    this.pairConn = null;
    this.unlockWatch = null;
    this.unlockWatchEpoch = 0;
  }

  onState(listener) {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  set(patch) {
    const before = this.state;
    this.state = { ...before, ...patch, checkedAt: Date.now() };
    const changed =
      before.phase !== this.state.phase ||
      before.code !== this.state.code ||
      before.declined !== this.state.declined ||
      before.error?.code !== this.state.error?.code ||
      JSON.stringify(before.vaults) !== JSON.stringify(this.state.vaults);
    if (changed) {
      this.matches.clear();
      for (const l of this.listeners) {
        try {
          l(this.state, before);
        } catch {
          // A listener's failure is its own.
        }
      }
    }
  }

  invalidateRefresh() {
    this.refreshEpoch++;
    this.refreshing = null;
  }

  /** Errors that say something about the connection update the state; all are rethrown. */
  failed(e, code = "", { fromPairing = false } = {}) {
    if (!(e instanceof ConnectionError)) return e;
    if (this.state.phase === "pairing" && !fromPairing) return e;
    if (e.code === "not_paired") {
      this.fills.close();
      this.set({ phase: "unpaired", code: code || this.quick.code || this.state.code, vaults: [], error: null });
    } else if (CONNECTION_ERRORS.has(e.code)) {
      this.set({ phase: "error", error: { code: e.code, message: e.message }, vaults: [] });
    }
    return e;
  }

  async call(op, args = {}) {
    // Both fill and copy can pause on Passw0rd's fill-limit prompt (up to 2 min).
    const lane = op === "fill" || op === "copy" ? this.fills : this.quick;
    try {
      return await lane.call(op, args);
    } catch (e) {
      throw this.failed(e, lane.code);
    }
  }

  /** The current state, asking Passw0rd when it is older than a few seconds (or `force`). */
  refresh({ force = false, fromPairing = false } = {}) {
    if (this.state.phase === "pairing" && !fromPairing) return Promise.resolve(this.state);
    const ttl = this.state.phase === "error" ? this.errorTtl : this.statusTtl;
    if (!force && this.state.phase !== "unknown" && Date.now() - this.state.checkedAt < ttl) {
      return Promise.resolve(this.state);
    }
    if (force) this.invalidateRefresh();
    if (!this.refreshing) {
      const epoch = this.refreshEpoch;
      const superseded = (task) => {
        if (this.state.phase !== "pairing" && this.refreshing && this.refreshing !== task) return this.refreshing;
        return this.state;
      };
      const task = (async () => {
        try {
          const status = await this.quick.call("status");
          if (this.refreshEpoch !== epoch || (this.state.phase === "pairing" && !fromPairing)) return superseded(task);
          if (status.accent) await rememberAccent(status.accent);
          if (this.refreshEpoch !== epoch || (this.state.phase === "pairing" && !fromPairing)) return superseded(task);
          this.set({
            phase: status.unlocked ? "unlocked" : "locked",
            vaults: status.vaults ?? [],
            error: null,
            declined: false,
          });
        } catch (e) {
          if (this.refreshEpoch !== epoch || (this.state.phase === "pairing" && !fromPairing)) return superseded(task);
          this.failed(e, this.quick.code, { fromPairing });
          if (e instanceof ConnectionError) {
            if (e.code !== "not_paired" && !CONNECTION_ERRORS.has(e.code)) {
              this.set({ phase: "error", error: { code: e.code, message: e.message }, vaults: [] });
            }
          } else {
            this.set({ phase: "error", error: { code: "not_running", message: String(e) }, vaults: [] });
          }
        } finally {
          if (this.refreshing === task) this.refreshing = null;
        }
        return this.state;
      })();
      this.refreshing = task;
    }
    return this.refreshing;
  }

  /**
   * A request that brings Passw0rd's window up ("Open Passw0rd", unlocking, pairing), over a
   * connection started for it. Windows lets a window come to the front only with the
   * foreground program's say-so; the browser has just started this connection's host while the
   * user clicked, so the host can pass it on to Passw0rd. A long-lived host may have lost it.
   */
  async callFresh(op, args = {}) {
    const conn = this.connect();
    try {
      return await conn.call(op, args);
    } catch (e) {
      throw this.failed(e, conn.code);
    } finally {
      conn.close();
    }
  }

  /** Logins for a page, cached briefly: a page load asks for the count, menu and suggestions. */
  match(url) {
    const hit = this.matches.get(url);
    if (hit && Date.now() - hit.at < MATCH_TTL) return hit.promise;
    const promise = this.call("match", { url }).then((r) => {
      if (r.locked && this.state.phase === "unlocked") {
        this.invalidateRefresh();
        this.set({ phase: "locked", vaults: this.state.vaults.map((v) => ({ ...v, unlocked: false })) });
      } else if (!r.locked && this.state.phase === "locked") {
        this.refresh({ force: true });
      }
      return { logins: r.logins ?? [], locked: !!r.locked };
    });
    this.matches.set(url, { at: Date.now(), promise });
    promise.catch(() => {
      if (this.matches.get(url)?.promise === promise) this.matches.delete(url);
    });
    if (this.matches.size > 64) this.matches.delete(this.matches.keys().next().value);
    return promise;
  }

  /** Forgets cached matches (after a fill, or when the user asks again). */
  forgetMatches() {
    this.matches.clear();
  }

  pair() {
    this.pairing ??= (async () => {
      const code = this.state.code || this.quick.code;
      this.invalidateRefresh();
      this.set({ phase: "pairing", code, declined: false });
      const conn = this.connect();
      this.pairConn = conn;
      try {
        const r = await conn.call("pair");
        if (this.pairConn !== conn) return false;
        const finalCode = conn.code || code;
        // The other sessions started unpaired: start them again.
        this.invalidateRefresh();
        this.quick.close();
        this.fills.close();
        if (!r?.paired) {
          this.set({ phase: "unpaired", code: finalCode, vaults: [], declined: true });
          return false;
        }
        // Transition straight from "pairing" to the post-pair status without an intermediate
        // "unknown" broadcast that would trigger duplicate refreshes from listeners.
        await this.refresh({ force: true, fromPairing: true });
        return true;
      } catch (e) {
        if (this.pairConn !== conn) return false;
        const finalCode = conn.code || code;
        this.invalidateRefresh();
        if (e instanceof ConnectionError && e.code === "denied") {
          this.set({ phase: "unpaired", code: finalCode, vaults: [], declined: true });
          return false;
        }
        this.failed(e, finalCode, { fromPairing: true });
        if (this.state.phase === "pairing") this.set({ phase: "unpaired", code: finalCode, vaults: [] });
        throw e;
      } finally {
        if (this.pairConn === conn) this.pairConn = null;
        conn.close();
        this.pairing = null;
      }
    })();
    return this.pairing;
  }

  /** Drops this browser's key and the pinned desktop key: the next connection pairs again. */
  async reset() {
    this.unlockWatchEpoch++;
    clearTimeout(this.unlockWatch);
    this.unlockWatch = null;
    const activePair = this.pairConn;
    this.pairConn = null;
    activePair?.close();
    this.invalidateRefresh();
    this.quick.close();
    this.fills.close();
    await this.store.reset();
    this.invalidateRefresh();
    this.set(initial());
    return this.refresh({ force: true });
  }

  /** Asks again every second and a half until a vault is unlocked (for a few minutes at most). */
  watchUnlock() {
    if (this.unlockWatch) return;
    const epoch = ++this.unlockWatchEpoch;
    const until = Date.now() + UNLOCK_WATCH_MS;
    const tick = async () => {
      this.unlockWatch = null;
      const s = await this.refresh({ force: true });
      if (this.unlockWatchEpoch === epoch && s.phase === "locked" && Date.now() < until) {
        this.unlockWatch = setTimeout(tick, UNLOCK_POLL_MS);
      }
    };
    this.unlockWatch = setTimeout(tick, UNLOCK_POLL_MS);
  }
}

async function rememberAccent(accent) {
  try {
    if (!api?.storage?.local) return;
    const { accent: old } = await api.storage.local.get("accent");
    if (JSON.stringify(old) !== JSON.stringify(accent)) await api.storage.local.set({ accent });
  } catch {
    // Only colours.
  }
}

export const desktop = new Desktop();
