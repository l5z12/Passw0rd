// The suggestions under login fields. The content script draws only an empty frame; the list is
// an extension page (menu/menu.html) inside it, so the page can't read the names, usernames or
// a suggested password. The background sits between the two:
//
//   content script ──field/open──▶ background ◀──port── menu page
//
// * A menu gets a random token when the content script opens it. The menu page presents the
//   token on its port; the background answers only a port from its own extension page in the
//   same tab, and only once.
// * The frame's address comes from the browser (the message's sender), never from the page.
// * Before a fill the content script confirms the menu is really on screen: in the top layer,
//   fully opaque, not covered by the page, and not moved in the last half second (Chromium's own
//   autofill menu ignores clicks that early too).
// SPDX-License-Identifier: GPL-3.0-only

import { api, hostOf, originOf, webUrl } from "../shared/api.js";
import { ConnectionError } from "../shared/connection.js";
import * as settings from "../shared/settings.js";
import { desktop } from "./desktop.js";
import { fillLogin, fillNewPassword, rememberFocus, sendToFrame } from "./frames.js";

const MENU_PATH = "/menu/menu.html";
/** token → { tabId, frameId, url, topUrl, kind, mode, port, generated, at } */
const menus = new Map();

function token() {
  const b = crypto.getRandomValues(new Uint8Array(18));
  return btoa(String.fromCharCode(...b)).replace(/[+/=]/g, (c) => ({ "+": "-", "/": "_", "=": "" })[c]);
}

function relevant(logins, kind) {
  if (kind === "totp") return logins.filter((l) => l.totp);
  return logins;
}

/** What the content script needs to decide whether to open the menu on focus. */
async function fieldInfo(sender, kind) {
  const prefs = await settings.load();
  const info = { menu: prefs.inlineMenu, phase: "error", count: 0, generator: false };
  if (!webUrl(sender.url)) return info;
  // The shortcuts and the popup fill the field the user selected last, suggestions or not.
  rememberFocus(sender.tab.id, sender.frameId ?? 0, sender.url, kind);
  if (prefs.inlineMenu === "off") return info;
  const state = await desktop.refresh();
  info.phase = state.phase;
  info.generator = state.phase === "locked" || state.phase === "unlocked";
  if (state.phase === "unlocked" && kind !== "new-password") {
    try {
      const r = await desktop.match(sender.url);
      if (r.locked) info.phase = "locked";
      else info.count = relevant(r.logins, kind).length;
    } catch {
      info.phase = desktop.state.phase;
      info.generator = info.phase === "locked" || info.phase === "unlocked";
    }
  }
  return info;
}

function openMenu(sender, { kind, mode, theme }) {
  if (!webUrl(sender.url) || !sender.tab) return { token: null };
  // One menu per frame.
  for (const [t, m] of menus) if (m.tabId === sender.tab.id && m.frameId === (sender.frameId ?? 0)) drop(t);
  const t = token();
  menus.set(t, {
    tabId: sender.tab.id,
    frameId: sender.frameId ?? 0,
    url: sender.url,
    topUrl: sender.tab.url,
    kind: mode === "generator" ? "new-password" : kind,
    theme: theme === "dark" ? "dark" : "light",
    port: null,
    generated: "",
    seq: 0,
    at: Date.now(),
  });
  return { token: t };
}

function drop(t) {
  const m = menus.get(t);
  if (!m) return;
  const port = m.port;
  m.port = null;
  menus.delete(t);
  try {
    port?.disconnect();
  } catch {
    // Gone already.
  }
}

/** Messages from content scripts (runtime.sendMessage). Returns undefined for others. */
export function fromContent(msg, sender) {
  if (!sender.tab || sender.id !== api.runtime.id) return undefined;
  switch (msg?.t) {
    case "field":
      return fieldInfo(sender, String(msg.kind));
    case "open":
      return Promise.resolve(openMenu(sender, msg));
    case "closed": {
      const m = menus.get(msg.token);
      if (m && m.tabId === sender.tab.id && m.frameId === (sender.frameId ?? 0)) drop(msg.token);
      return Promise.resolve({});
    }
    case "select":
    case "activate":
    case "filter": {
      const m = menus.get(msg.token);
      if (!m || m.tabId !== sender.tab.id || m.frameId !== (sender.frameId ?? 0)) return Promise.resolve({});
      m.port && post(m.port, { t: msg.t, index: msg.index, text: typeof msg.text === "string" ? msg.text.slice(0, 256) : "" });
      return Promise.resolve({});
    }
    default:
      return undefined;
  }
}

function toContent(m, token, message) {
  return sendToFrame(m.tabId, m.frameId, { t: "menu", token, ...message }).catch(() => null);
}

async function initMessage(m) {
  const state = await desktop.refresh();
  const frameOrigin = originOf(m.url);
  const out = {
    t: "init",
    kind: m.kind,
    theme: m.theme,
    phase: state.phase,
    host: hostOf(m.url),
    // A form from another site inside this page (a sign-in frame): say whose it is.
    foreign: frameOrigin !== originOf(m.topUrl) ? hostOf(m.url) : "",
    topHost: hostOf(m.topUrl),
    vaults: state.vaults.filter((v) => v.unlocked).length,
    logins: [],
    generated: "",
    error: state.phase === "error" ? { code: state.error?.code, message: state.error?.message } : null,
  };
  if (m.kind === "new-password" && (state.phase === "unlocked" || state.phase === "locked")) {
    try {
      m.generated ||= (await desktop.call("generate")).password;
      out.generated = m.generated;
    } catch (e) {
      out.error = { code: e.code, message: e.message };
    }
  } else if (state.phase === "unlocked") {
    try {
      const r = await desktop.match(m.url);
      if (r.locked) {
        out.phase = "locked";
        out.vaults = 0;
      } else {
        out.logins = relevant(r.logins, m.kind).map((l) => ({
          vault: l.vault,
          id: l.id,
          name: l.name,
          username: l.username,
          uri: l.uri || "",
          vaultName: l.vaultName,
          totp: !!l.totp,
          reprompt: !!l.reprompt,
        }));
      }
    } catch (e) {
      out.error = { code: e.code, message: e.message };
    }
  }
  return out;
}

async function sendInit(port, m) {
  const seq = ++m.seq;
  const msg = await initMessage(m);
  if (m.port === port && m.seq === seq) post(port, msg);
}

/** The content script confirms the menu is visible and settled before anything is filled. */
async function onScreen(m, token) {
  const r = await toContent(m, token, { op: "check" });
  return r ?? { ok: false, reason: "gone" };
}

/** The menu may have closed meanwhile (its port is then disconnected). */
function post(port, message) {
  try {
    port.postMessage(message);
  } catch {
    // Closed.
  }
}

async function fromMenu(port, m, token, msg) {
  const tab = { id: m.tabId, url: m.topUrl };
  const fail = (e) => post(port, { t: "error", code: e.code ?? "", message: e.message ?? String(e) });
  switch (msg?.t) {
    case "size":
      toContent(m, token, { op: "size", height: Math.max(0, Math.min(Number(msg.height) || 0, 600)) });
      break;
    case "rows":
      toContent(m, token, { op: "rows", n: Math.max(0, Math.min(Number(msg.n) || 0, 100)), index: Number(msg.index ?? -1) });
      break;
    case "close":
      toContent(m, token, { op: "close", refocus: !!msg.refocus, text: typeof msg.text === "string" ? msg.text.slice(0, 2) : "" });
      break;
    case "fill":
    case "use-generated": {
      const check = await onScreen(m, token);
      if (!check.ok) {
        post(port, check.reason === "early" ? { t: "ignored" } : { t: "error", code: "not_visible" });
        break;
      }
      post(port, { t: "busy" });
      try {
        const target = { frameId: m.frameId, url: m.url, anchor: "menu" };
        const n =
          msg.t === "fill"
            ? await fillLogin(tab, { vault: String(msg.vault), id: String(msg.item) }, { target })
            : m.generated
              ? await fillNewPassword(tab, m.generated, { target })
              : 0;
        if (n === 0) throw new ConnectionError(msg.t === "fill" ? "no_fields" : "no_password_field", "");
        drop(token);
      } catch (e) {
        fail(e);
      }
      break;
    }
    case "regenerate":
      try {
        m.generated = (await desktop.call("generate")).password;
        post(port, { t: "generated", password: m.generated });
      } catch (e) {
        fail(e);
      }
      break;
    case "unlock":
      try {
        await desktop.callFresh("show");
        desktop.watchUnlock();
        post(port, { t: "waiting" });
      } catch (e) {
        fail(e);
      }
      break;
    case "manage":
    case "view":
    case "new-login":
      try {
        if (msg.t === "view") await desktop.callFresh("view", { vault: String(msg.vault), item: String(msg.item) });
        else if (msg.t === "new-login") await desktop.callFresh("new_login", { url: m.url });
        else await desktop.callFresh("show");
        toContent(m, token, { op: "close", refocus: false });
      } catch (e) {
        fail(e);
      }
      break;
    default:
      break;
  }
}

function isMenuPage(sender) {
  try {
    const u = new URL(sender.url);
    return sender.id === api.runtime.id && /^(chrome|moz)-extension:$/.test(u.protocol) && u.pathname === MENU_PATH;
  } catch {
    return false;
  }
}

/** A menu page connecting (runtime.onConnect, port name "passw0rd-menu"). */
export function onMenuPort(port) {
  const sender = port.sender ?? {};
  if (!isMenuPage(sender) || !sender.tab) return port.disconnect();
  let token = null;
  port.onMessage.addListener(async (msg) => {
    if (token === null) {
      const m = msg?.t === "hello" ? menus.get(msg.token) : null;
      if (!m || m.port || m.tabId !== sender.tab.id) {
        // Not a menu this extension opened (or opened before the background restarted).
        api.tabs.sendMessage(sender.tab.id, { t: "menu", token: String(msg?.token ?? ""), op: "stale" }).catch(() => {});
        return port.disconnect();
      }
      token = msg.token;
      m.port = port;
      await sendInit(port, m);
      return;
    }
    const m = menus.get(token);
    if (m && m.port === port) await fromMenu(port, m, token, msg);
  });
  port.onDisconnect.addListener(() => {
    const m = token && menus.get(token);
    if (m && m.port === port) menus.delete(token);
  });
}

/** Passw0rd was unlocked, locked, paired…: open menus show the new state. */
export async function stateChanged() {
  const open = [...menus.values()].filter((m) => m.port);
  await Promise.all(open.map((m) => sendInit(m.port, m)));
}

export function forgetTab(tabId) {
  for (const [t, m] of menus) if (m.tabId === tabId) drop(t);
}
