// The popup's, side panel's and options page's line to the background (background/ui.js):
// requests with answers, and the connection state pushed whenever it changes.
// SPDX-License-Identifier: GPL-3.0-only

import { api } from "./api.js";

export function createClient({ onState, reconnect = false }) {
  let port = null;
  let nextId = 1;
  const waiting = new Map();

  function connect() {
    port = api.runtime.connect({ name: "passw0rd-ui" });
    port.onMessage.addListener((m) => {
      if (m?.t === "state") return onState(m.state);
      const w = waiting.get(m?.id);
      if (!w) return;
      waiting.delete(m.id);
      if (m.ok) w.resolve(m.result);
      else w.reject(Object.assign(new Error(m.error?.message ?? ""), { code: m.error?.code ?? "" }));
    });
    port.onDisconnect.addListener(() => {
      port = null;
      for (const w of waiting.values()) w.reject(Object.assign(new Error("The extension restarted."), { code: "restart" }));
      waiting.clear();
      // The background sleeps when idle; a page that stays open asks again.
      if (reconnect) setTimeout(() => request("state").then(onState, () => {}), 500);
    });
  }

  function request(op, args = {}) {
    if (!port) connect();
    const id = nextId++;
    return new Promise((resolve, reject) => {
      waiting.set(id, { resolve, reject });
      port.postMessage({ id, op, ...args });
    });
  }

  return { request };
}
