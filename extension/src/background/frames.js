// Which frame of a tab to fill, and talking to the content script there. Frame addresses come
// from the browser (webNavigation, the sender of a message, the right-click info), never from
// the page, so a page can't claim to be another site.
// SPDX-License-Identifier: GPL-3.0-only

import { api, originOf, webUrl } from "../shared/api.js";
import { ConnectionError } from "../shared/connection.js";
import { desktop } from "./desktop.js";

export const CONTENT_SCRIPTS = ["content/classify.js", "content/autofill.js"];

/** The login field the user last selected in each tab: { frameId, url, kind, at }. */
const focused = new Map();
const epochs = new Map();
const FOCUS_TTL = 10 * 60_000;
const focusKey = (tabId) => `focus:${tabId}`;

function bumpEpoch(tabId) {
  const next = (epochs.get(tabId) ?? 0) + 1;
  epochs.set(tabId, next);
  return next;
}

export function rememberFocus(tabId, frameId, url, kind) {
  bumpEpoch(tabId);
  const entry = { frameId, url, kind, at: Date.now() };
  focused.set(tabId, entry);
  api.storage?.session?.set({ [focusKey(tabId)]: entry }).catch?.(() => {});
}

export function forget(tabId) {
  bumpEpoch(tabId);
  focused.delete(tabId);
  api.storage?.session?.remove(focusKey(tabId)).catch?.(() => {});
}

async function lastFocus(tabId) {
  const hit = focused.get(tabId);
  if (hit) return hit;
  const epoch = epochs.get(tabId) ?? 0;
  try {
    const key = focusKey(tabId);
    const saved = (await api.storage?.session?.get(key))?.[key];
    // Discard if focus changed or the tab navigated/closed while storage.session was read.
    if ((epochs.get(tabId) ?? 0) !== epoch) return focused.get(tabId) ?? null;
    if (saved && typeof saved.frameId === "number" && typeof saved.url === "string" && typeof saved.at === "number") {
      focused.set(tabId, saved);
      return saved;
    }
    return null;
  } catch {
    return null;
  }
}

export async function inject(tabId, frameIds) {
  const target = frameIds ? { tabId, frameIds } : { tabId, allFrames: true };
  await api.scripting.executeScript({ target, files: CONTENT_SCRIPTS }).catch(() => {});
}

/** Content scripts for the tabs that were open before the extension was installed or updated. */
export async function injectEverywhere() {
  const tabs = await api.tabs.query({ url: ["http://*/*", "https://*/*"] }).catch(() => []);
  await Promise.all(tabs.map((t) => inject(t.id)));
}

/** A message to the content script of one frame, injecting it first if the page predates it. */
export async function sendToFrame(tabId, frameId, message) {
  try {
    return await api.tabs.sendMessage(tabId, message, { frameId });
  } catch {
    await inject(tabId, [frameId]);
    return api.tabs.sendMessage(tabId, message, { frameId });
  }
}

/**
 * The frame to fill in a tab: the login field the user selected last (any origin when
 * `focusAnyOrigin`, else only the page's), or else the first frame of the page's origin that has
 * login fields, top frame first.
 */
export async function resolveTarget(tab, { focusAnyOrigin = false } = {}) {
  if (!webUrl(tab?.url)) return null;
  const top = originOf(tab.url);
  const frames = (await api.webNavigation.getAllFrames({ tabId: tab.id }).catch(() => null)) ?? [{ frameId: 0, url: tab.url }];
  const f = await lastFocus(tab.id);
  if (f && Date.now() - f.at < FOCUS_TTL) {
    const frame = frames.find((x) => x.frameId === f.frameId);
    if (
      frame &&
      webUrl(frame.url) &&
      originOf(frame.url) === originOf(f.url) &&
      (focusAnyOrigin || originOf(frame.url) === top)
    ) {
      return { frameId: frame.frameId, url: frame.url, kind: f.kind };
    }
  }
  const candidates = frames
    .filter((x) => webUrl(x.url) && originOf(x.url) === top)
    .sort((a, b) => (a.frameId === 0 ? -1 : b.frameId === 0 ? 1 : 0))
    .slice(0, 12);
  for (const frame of candidates) {
    const probe = await sendToFrame(tab.id, frame.frameId, { t: "probe" }).catch(() => null);
    if (probe?.fields > 0) return { frameId: frame.frameId, url: frame.url, kind: probe.focused ?? null };
  }
  return { frameId: 0, url: tab.url, kind: null };
}

/**
 * Fills a login into a frame (resolved when `target` is missing). Passw0rd checks the login
 * matches the frame's address, unless `picked` (the user chose it from search and confirmed).
 * Returns the number of fields filled.
 */
export async function fillLogin(tab, login, { picked = false, target = null, anchor = "auto" } = {}) {
  target ??= await resolveTarget(tab);
  if (!target) throw new ConnectionError("unsupported_page", "Passw0rd fills only web pages.");
  const creds = await desktop.call("fill", { vault: login.vault, item: login.id, url: target.url, picked });
  desktop.forgetMatches();
  const r = await sendToFrame(tab.id, target.frameId, { t: "fill", mode: "login", creds, anchor: target.anchor ?? anchor });
  return r?.filled ?? 0;
}

/** Fills a new password into the frame's new-password field and its confirmation. */
export async function fillNewPassword(tab, password, { target = null, anchor = "auto" } = {}) {
  target ??= await resolveTarget(tab);
  if (!target) throw new ConnectionError("unsupported_page", "Passw0rd fills only web pages.");
  const r = await sendToFrame(tab.id, target.frameId, { t: "fill", mode: "new-password", creds: { password }, anchor: target.anchor ?? anchor });
  return r?.filled ?? 0;
}

export async function openPopup() {
  try {
    await api.action.openPopup();
    return true;
  } catch {
    return false;
  }
}
