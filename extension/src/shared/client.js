// The popup's, side panel's and options page's line to the background (background/ui.js):
// requests with answers, and the connection state pushed whenever it changes.
// SPDX-License-Identifier: GPL-3.0-only

import { api as defaultApi } from "./api.js";

const SAFE_RETRY_OPS = new Set(["state", "refresh", "match", "search", "generate", "show", "view", "lock"]);

export function createClient({ onState, reconnect = false, api = defaultApi, retryDelayMs = 60 }) {
  let port = null;
  let nextId = 1;
  const waiting = new Map();

  function dropPort(target) {
    if (target && port !== target) return;
    port = null;
    const pending = [...waiting.values()];
    waiting.clear();
    for (const w of pending) w.reject(Object.assign(new Error("The extension restarted."), { code: "restart" }));
  }

  function connect() {
    const p = api.runtime.connect({ name: "passw0rd-ui" });
    port = p;
    p.onMessage.addListener((m) => {
      if (port !== p) return;
      if (m?.t === "state") return onState(m.state);
      const w = waiting.get(m?.id);
      if (!w) return;
      waiting.delete(m.id);
      if (m.ok) w.resolve(m.result);
      else w.reject(Object.assign(new Error(m.error?.message ?? ""), { code: m.error?.code ?? "" }));
    });
    p.onDisconnect.addListener(() => {
      void api.runtime.lastError;
      if (port !== p) return;
      dropPort(p);
      // The background sleeps when idle (or Chrome drops long-lived ports after 5 min); a page
      // that stays open reconnects and asks again.
      if (reconnect) setTimeout(() => request("state").then(onState, () => {}), 500);
    });
    return p;
  }

  function sendOnce(op, args) {
    const p = port ?? connect();
    const id = nextId++;
    return new Promise((resolve, reject) => {
      waiting.set(id, { resolve, reject });
      try {
        p.postMessage({ ...args, id, op });
      } catch {
        waiting.delete(id);
        dropPort(p);
        reject(Object.assign(new Error("The extension restarted."), { code: "restart", unsent: true }));
      }
    });
  }

  async function request(op, args = {}) {
    try {
      return await sendOnce(op, args);
    } catch (e) {
      // Retry once transparently when sending failed before leaving the page (stale port), or when
      // the MV3 worker restarted mid-flight during a safe idempotent request.
      if (e?.code === "restart" && (e.unsent || SAFE_RETRY_OPS.has(op))) {
        if (!e.unsent && retryDelayMs > 0) await new Promise((r) => setTimeout(r, retryDelayMs));
        return sendOnce(op, args);
      }
      throw e;
    }
  }

  return { request };
}
