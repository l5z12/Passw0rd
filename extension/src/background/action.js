// The toolbar button: grey while Passw0rd is locked, unpaired or not running (like the app's
// tray icon), and the number of logins for the page on its badge.
// SPDX-License-Identifier: GPL-3.0-only

import { api, hostOf, webUrl } from "../shared/api.js";
import { TITLE } from "../shared/messages.js";
import * as settings from "../shared/settings.js";
import { desktop } from "./desktop.js";

const ICONS = { 16: "/icons/icon-24.png", 32: "/icons/icon-48.png" };
let grey = null;
let greyLoading = null;
let look = "";

function greyIcons() {
  if (grey) return Promise.resolve(grey);
  greyLoading ??= (async () => {
    const out = {};
    for (const [size, path] of Object.entries(ICONS)) {
      const n = Number(size);
      const blob = await (await fetch(api.runtime.getURL(path.slice(1)))).blob();
      const bitmap = await createImageBitmap(blob);
      try {
        const canvas = new OffscreenCanvas(n, n);
        const g = canvas.getContext("2d");
        g.drawImage(bitmap, 0, 0, n, n);
        const img = g.getImageData(0, 0, n, n);
        const d = img.data;
        for (let i = 0; i < d.length; i += 4) {
          const y = Math.round(0.299 * d[i] + 0.587 * d[i + 1] + 0.114 * d[i + 2]);
          d[i] = d[i + 1] = d[i + 2] = y;
          d[i + 3] = Math.round(d[i + 3] * 0.6);
        }
        out[n] = img;
      } finally {
        bitmap.close?.();
      }
    }
    grey = out;
    return grey;
  })().finally(() => {
    greyLoading = null;
  });
  return greyLoading;
}

async function setLook(active) {
  const want = active ? "active" : "grey";
  if (look === want) return;
  look = want;
  try {
    if (active) {
      await api.action.setIcon({ path: ICONS });
    } else {
      const imageData = await greyIcons();
      if (look !== want) return;
      await api.action.setIcon({ imageData });
    }
  } catch {
    if (look === want) look = "";
  }
}

function titleFor(state) {
  switch (state.phase) {
    case "locked":
      return "Passw0rd is locked";
    case "unpaired":
    case "pairing":
      return "Passw0rd: pair this browser";
    case "error":
      return TITLE[state.error?.code] ?? "Passw0rd isn't running";
    default:
      return "Passw0rd";
  }
}

/** The badge and title for one tab. */
export async function updateTab(tab) {
  if (tab?.id == null || tab.id < 0) return;
  const state = await desktop.refresh();
  await setLook(state.phase === "unlocked");
  let text = "";
  let title = titleFor(state);
  const { badge } = await settings.load();
  if (state.phase === "unlocked" && webUrl(tab.url)) {
    try {
      const { logins } = await desktop.match(tab.url);
      const n = logins.length;
      if (n > 0) {
        if (badge) text = n > 99 ? "99+" : String(n);
        title = `Passw0rd: ${n} ${n === 1 ? "login" : "logins"} for ${hostOf(tab.url)}`;
      }
    } catch {
      // The state says why (and the icon shows it).
    }
  }
  await api.action.setBadgeText({ tabId: tab.id, text }).catch(() => {});
  await api.action.setTitle({ tabId: tab.id, title }).catch(() => {});
}

/** Every window's active tab. */
export async function updateAll() {
  const tabs = await api.tabs.query({ active: true }).catch(() => []);
  await Promise.all(tabs.map(updateTab));
}

const pending = new Map();
/** Coalesces the bursts of tab events a page load causes. */
export function scheduleTab(tab) {
  clearTimeout(pending.get(tab.id));
  pending.set(
    tab.id,
    setTimeout(() => {
      pending.delete(tab.id);
      updateTab(tab);
    }, 250),
  );
}

export async function init() {
  const { accent } = await api.storage.local.get("accent").catch(() => ({}));
  await api.action.setBadgeBackgroundColor({ color: accent?.dark?.[0] ?? "#005fb8" }).catch(() => {});
  await api.action.setBadgeTextColor?.({ color: "#ffffff" })?.catch(() => {});
}
