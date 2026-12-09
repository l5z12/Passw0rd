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
const MATCH_TTL = 5_000;
const UNLOCK_POLL_MS = 1_500;
const UNLOCK_WATCH_MS = 3 * 60_000;

class Lane {
  constructor() {
    this.conn = null;
    this.busy = 0;
    this.timer = 0;
  }

  async call(op, args) {
    this.conn ??= new Connection();
    const conn = this.conn;
    this.busy++;
    clearTimeout(this.timer);
    try {
      return await conn.call(op, args);
    } finally {
      this.busy--;
      this.timer = setTimeout(() => this.busy === 0 && this.close(), IDLE_MS);
    }
  }

  get code() {
    return this.conn?.code ?? "";
  }

  close() {
    clearTimeout(this.timer);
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

class Desktop {
  constructor() {
    this.quick = new Lane();
    this.fills = new Lane();
    this.state = initial();
    this.listeners = new Set();
    this.matches = new Map();
    this.refreshing = null;
    this.unlockWatch = null;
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

  /** Errors that say something about the connection update the state; all are rethrown. */
  failed(e) {
    if (!(e instanceof ConnectionError)) return e;
    if (e.code === "not_paired") {
      this.fills.close();
      this.set({ phase: "unpaired", code: this.quick.code, error: null });
    } else if (CONNECTION_ERRORS.has(e.code)) {
      this.set({ phase: "error", error: { code: e.code, message: e.message }, vaults: [] });
    }
    return e;
  }

  async call(op, args = {}) {
    const lane = op === "fill" ? this.fills : this.quick;
    try {
      return await lane.call(op, args);
    } catch (e) {
      throw this.failed(e);
    }
  }

  /** The current state, asking Passw0rd when it is older than a few seconds (or `force`). */
  refresh({ force = false } = {}) {
    if (this.state.phase === "pairing") return Promise.resolve(this.state);
    if (!force && this.state.phase !== "unknown" && Date.now() - this.state.checkedAt < STATUS_TTL) {
      return Promise.resolve(this.state);
    }
    this.refreshing ??= (async () => {
      try {
        const status = await this.quick.call("status");
        if (status.accent) await rememberAccent(status.accent);
        this.set({
          phase: status.unlocked ? "unlocked" : "locked",
          vaults: status.vaults ?? [],
          error: null,
          declined: false,
        });
      } catch (e) {
        this.failed(e);
        if (!(e instanceof ConnectionError)) this.set({ phase: "error", error: { code: "not_running", message: String(e) } });
      } finally {
        this.refreshing = null;
      }
      return this.state;
    })();
    return this.refreshing;
  }

  /**
   * A request that brings Passw0rd's window up ("Open Passw0rd", unlocking, pairing), over a
   * connection started for it. Windows lets a window come to the front only with the
   * foreground program's say-so; the browser has just started this connection's host while the
   * user clicked, so the host can pass it on to Passw0rd. A long-lived host may have lost it.
   */
  async callFresh(op, args = {}) {
    const conn = new Connection();
    try {
      return await conn.call(op, args);
    } catch (e) {
      throw this.failed(e);
    } finally {
      conn.close();
    }
  }

  /** Logins for a page, cached briefly: a page load asks for the count, menu and suggestions. */
  match(url) {
    const hit = this.matches.get(url);
    if (hit && Date.now() - hit.at < MATCH_TTL) return hit.promise;
    const promise = this.call("match", { url }).then((r) => {
      if (r.locked && this.state.phase === "unlocked") this.set({ phase: "locked" });
      else if (!r.locked && this.state.phase === "locked") this.refresh({ force: true });
      return { logins: r.logins ?? [], locked: !!r.locked };
    });
    this.matches.set(url, { at: Date.now(), promise });
    promise.catch(() => this.matches.delete(url));
    if (this.matches.size > 64) this.matches.delete(this.matches.keys().next().value);
    return promise;
  }

  /** Forgets cached matches (after a fill, or when the user asks again). */
  forgetMatches() {
    this.matches.clear();
  }

  async pair() {
    this.set({ phase: "pairing", declined: false });
    try {
      const r = await this.callFresh("pair");
      // The other sessions started unpaired: start them again.
      this.quick.close();
      this.fills.close();
      if (!r?.paired) {
        this.set({ phase: "unpaired", code: this.quick.code, declined: true });
        return false;
      }
      this.set({ phase: "unknown" });
      await this.refresh({ force: true });
      return true;
    } catch (e) {
      if (this.state.phase === "pairing") this.set({ phase: "unpaired", code: this.quick.code });
      throw e;
    }
  }

  /** Drops this browser's key and the pinned desktop key: the next connection pairs again. */
  async reset() {
    this.quick.close();
    this.fills.close();
    await store.reset();
    this.state = initial();
    this.set({ phase: "unknown" });
    return this.refresh({ force: true });
  }

  /** Asks again every second and a half until a vault is unlocked (for a few minutes at most). */
  watchUnlock() {
    if (this.unlockWatch) return;
    const until = Date.now() + UNLOCK_WATCH_MS;
    const tick = async () => {
      const s = await this.refresh({ force: true });
      if (s.phase === "locked" && Date.now() < until) this.unlockWatch = setTimeout(tick, UNLOCK_POLL_MS);
      else this.unlockWatch = null;
    };
    this.unlockWatch = setTimeout(tick, UNLOCK_POLL_MS);
  }
}

async function rememberAccent(accent) {
  try {
    const { accent: old } = await api.storage.local.get("accent");
    if (JSON.stringify(old) !== JSON.stringify(accent)) await api.storage.local.set({ accent });
  } catch {
    // Only colours.
  }
}

export const desktop = new Desktop();
