// Passw0rd in the page's right-click menu (drawn by the browser): the logins for the page (fill
// them, copy their username, password or code, view them in Passw0rd), a strong password for the
// field, a new login for the site, and opening Passw0rd. Chromium has no "menu is opening" event,
// so the menu is rebuilt when the active tab changes; Firefox rebuilds it as it opens, for the
// frame that was clicked.
// SPDX-License-Identifier: GPL-3.0-only

import { api, hostOf, isFirefox, webUrl } from "../shared/api.js";
import { TEXT, TITLE, copiedText } from "../shared/messages.js";
import * as settings from "../shared/settings.js";
import { desktop } from "./desktop.js";
import { fillLogin, openPopup, sendToFrame } from "./frames.js";
import { notify, notifyError } from "./notify.js";

const menus = api.menus ?? api.contextMenus;
const ROOT = "passw0rd";
const PATTERNS = ["http://*/*", "https://*/*"];
const CONTEXTS = ["page", "frame", "editable", "selection", "link", "image"];
const MAX_LOGINS = 6;

// Firefox makes "&x" an access key; "&&" is a literal ampersand.
const label = (text) => (isFirefox ? text.replaceAll("&", "&&") : text);

function create(props) {
  return new Promise((resolve) => {
    menus.create({ documentUrlPatterns: PATTERNS, contexts: CONTEXTS, ...props }, () => {
      void api.runtime.lastError;
      resolve();
    });
  });
}

async function build(url) {
  if (!(await settings.load()).contextMenu) {
    await menus.removeAll();
    return;
  }
  let state = await desktop.refresh();
  let logins = [];
  if (state.phase === "unlocked" && webUrl(url)) {
    try {
      const r = await desktop.match(url);
      if (r.locked) state = desktop.state;
      else logins = r.logins;
    } catch {
      // Refresh/error handlers may have moved desktop.state to "error" or "unpaired".
      state = desktop.state;
    }
  }
  // Remove and recreate only after IPC finishes so the menu is never left empty mid-request.
  await menus.removeAll();
  await create({ id: ROOT, title: "Passw0rd" });
  const sub = (props) => create({ parentId: ROOT, ...props });
  switch (state.phase) {
    case "error":
      await sub({ id: "status", title: TITLE[state.error?.code] ?? "Passw0rd isn't running", enabled: false });
      return;
    case "unpaired":
    case "pairing":
    case "unknown":
      await sub({ id: "pair", title: "Pair with Passw0rd…" });
      return;
    case "locked":
      await sub({ id: "show", title: "Unlock Passw0rd" });
      await sub({ id: "sep", type: "separator" });
      await sub({ id: "generate", title: "Suggest a strong password", contexts: ["editable"] });
      return;
    default:
      break;
  }
  const usable = logins.filter((l) => !l.reprompt);
  const title = (l) => label(l.username ? `${l.name} (${l.username})` : l.name);
  for (const l of usable.slice(0, MAX_LOGINS)) {
    await sub({ id: `fill|${l.vault}|${l.id}`, title: title(l) });
  }
  if (usable.length > MAX_LOGINS) await sub({ id: "more", title: "More logins…" });
  if (usable.length === 0) {
    await sub({ id: "none", title: label(webUrl(url) ? `No logins for ${hostOf(url)}` : "No logins for this page"), enabled: false });
  }
  // One submenu per action, listing the page's logins (as Bitwarden's does).
  const shown = logins.slice(0, MAX_LOGINS);
  const group = async (id, name, list) => {
    if (list.length === 0) return;
    await sub({ id, title: name });
    for (const l of list) await create({ parentId: id, id: `${id}|${l.vault}|${l.id}`, title: title(l) });
  };
  if (shown.length) {
    await sub({ id: "sep-copy", type: "separator" });
    await group("copy-username", "Copy username", shown.filter((l) => l.username));
    await group("copy-password", "Copy password", shown.filter((l) => !l.reprompt));
    await group("copy-totp", "Copy verification code", shown.filter((l) => l.totp && !l.reprompt));
    await group("view", "View in Passw0rd", shown);
  }
  await sub({ id: "sep", type: "separator" });
  await sub({ id: "generate", title: "Suggest a strong password", contexts: ["editable"] });
  if (webUrl(url)) await sub({ id: "new-login", title: label(`New login for ${hostOf(url)}…`) });
  await sub({ id: "show", title: "Open Passw0rd" });
}

let running = null;
let pendingUrl = undefined;
let hasPending = false;
export function rebuild(url) {
  pendingUrl = url;
  hasPending = true;
  if (!running) {
    running = (async () => {
      try {
        while (hasPending) {
          const next = pendingUrl;
          hasPending = false;
          await build(next).catch(() => {});
        }
      } finally {
        running = null;
      }
    })();
  }
  return running;
}

let timer = 0;
/** Chromium: the menu follows the active tab of the focused window. */
export function scheduleForActive() {
  if (isFirefox) return;
  clearTimeout(timer);
  timer = setTimeout(async () => {
    const [tab] = await api.tabs.query({ active: true, lastFocusedWindow: true }).catch(() => []);
    rebuild(tab?.url);
  }, 300);
}

async function clicked(info, tab) {
  const id = String(info.menuItemId);
  const frameId = info.frameId ?? 0;
  const url = info.frameUrl || info.pageUrl || tab?.url;
  try {
    if (id.startsWith("fill|")) {
      if (tab?.id == null || tab.id < 0) return;
      const [, vault, item] = id.split("|");
      const n = await fillLogin(tab, { vault, id: item }, { target: { frameId, url, anchor: "context" } });
      if (n === 0) notify(TEXT.no_fields);
    } else if (/^copy-(username|password|totp)\|/.test(id)) {
      const [action, vault, item] = id.split("|");
      const field = action.slice(5);
      const r = await desktop.call("copy", { vault, item, field });
      notify(copiedText(field, r?.clearsAfter ?? 0));
    } else if (id.startsWith("view|")) {
      const [, vault, item] = id.split("|");
      await desktop.callFresh("view", { vault, item });
    } else if (id === "new-login") {
      await desktop.callFresh("new_login", { url });
    } else if (id === "generate") {
      if (tab?.id == null || tab.id < 0) return;
      const r = await sendToFrame(tab.id, frameId, { t: "open-menu", anchor: "context", mode: "generator" });
      if (!r?.opened) notify(TEXT.no_password_field);
    } else if (id === "show") {
      await desktop.callFresh("show");
      desktop.watchUnlock();
    } else if (id === "pair" || id === "more") {
      if (!(await openPopup())) api.runtime.openOptionsPage();
    }
  } catch (e) {
    notifyError(e);
  }
}

export function init() {
  menus.onClicked.addListener(clicked);
  if (isFirefox && menus.onShown) {
    menus.onShown.addListener(async (info) => {
      await rebuild(info.frameUrl || info.pageUrl);
      menus.refresh?.();
    });
  }
}
