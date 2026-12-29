// The popup, the side panel and the options page talk to Passw0rd through the background
// (port "passw0rd-ui"), so they share its connection and pairing state. Only the extension's own
// top-level pages may connect.
// SPDX-License-Identifier: GPL-3.0-only

import { api } from "../shared/api.js";
import { ConnectionError } from "../shared/connection.js";
import { desktop } from "./desktop.js";
import { fillLogin, fillNewPassword } from "./frames.js";

const PAGES = new Set(["/popup/popup.html", "/popup/panel.html", "/options/options.html"]);
const ports = new Set();

function isOwnPage(sender) {
  try {
    const base = api.runtime.getURL("");
    return sender.id === api.runtime.id && sender.url.startsWith(base) && PAGES.has(new URL(sender.url).pathname);
  } catch {
    return false;
  }
}

const view = (s) => ({ phase: s.phase, error: s.error, code: s.code, vaults: s.vaults, declined: s.declined });

async function tabOf(tabId) {
  const tab = await api.tabs.get(Number(tabId));
  if (!tab) throw new ConnectionError("unsupported_page", "That tab is gone.");
  return tab;
}

async function handle(msg) {
  switch (msg.op) {
    case "state":
      return view(await desktop.refresh({ force: desktop.state.phase === "error" }));
    case "refresh":
      return view(await desktop.refresh({ force: true }));
    case "pair":
      return { paired: await desktop.pair() };
    case "reset":
      return view(await desktop.reset());
    case "show":
      await desktop.callFresh("show");
      desktop.watchUnlock();
      return {};
    case "match": {
      const tab = await tabOf(msg.tabId);
      return { ...(await desktop.match(tab.url)), url: tab.url };
    }
    case "search": {
      const tab = await tabOf(msg.tabId);
      return desktop.call("search", { query: String(msg.query ?? "").slice(0, 200), url: tab.url ?? "" });
    }
    case "fill": {
      const tab = await tabOf(msg.tabId);
      const filled = await fillLogin(tab, { vault: String(msg.vault), id: String(msg.item) }, { picked: msg.picked === true });
      return { filled };
    }
    case "view":
      await desktop.callFresh("view", { vault: String(msg.vault), item: String(msg.item) });
      return {};
    case "new-login": {
      const tab = await tabOf(msg.tabId);
      await desktop.callFresh("new_login", { url: tab.url ?? "" });
      return {};
    }
    case "copy":
      return desktop.call("copy", { vault: String(msg.vault), item: String(msg.item), field: String(msg.field) });
    case "lock": {
      const r = await desktop.call("lock");
      await desktop.refresh({ force: true });
      return r;
    }
    case "generate":
      return desktop.call("generate");
    case "fill-generated": {
      const tab = await tabOf(msg.tabId);
      return { filled: await fillNewPassword(tab, String(msg.password ?? "")) };
    }
    default:
      throw new ConnectionError("unknown_op", "Unknown request.");
  }
}

function post(port, message) {
  try {
    port.postMessage(message);
  } catch {
    ports.delete(port);
  }
}

export function onUiPort(port) {
  if (!isOwnPage(port.sender ?? {})) return port.disconnect();
  ports.add(port);
  port.onDisconnect.addListener(() => ports.delete(port));
  port.onMessage.addListener(async (msg) => {
    try {
      const result = await handle(msg ?? {});
      post(port, { id: msg.id, ok: true, result });
    } catch (e) {
      post(port, { id: msg?.id, ok: false, error: { code: e.code ?? "", message: e.message ?? String(e) } });
    }
  });
}

export function broadcast(state) {
  for (const p of ports) {
    post(p, { t: "state", state: view(state) });
  }
}
