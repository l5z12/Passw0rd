// The extension's own settings (Options page). Kept in storage.local, which content scripts can
// read too: nothing here is secret, and the background checks every request anyway.
// SPDX-License-Identifier: GPL-3.0-only

import { api } from "./api.js";

export const DEFAULTS = Object.freeze({
  /** Suggestions under login fields: "focus" (when a field is selected), "click" or "off". */
  inlineMenu: "focus",
  /** The number of logins for the page on the toolbar button. */
  badge: true,
  /** Passw0rd in the page's right-click menu. */
  contextMenu: true,
  /** The one-time tip about turning off the browser's own password saving. */
  privacyTipDismissed: false,
});

export async function load() {
  const { settings } = await api.storage.local.get("settings");
  return { ...DEFAULTS, ...(settings ?? {}) };
}

export async function save(patch) {
  const next = { ...(await load()), ...patch };
  await api.storage.local.set({ settings: next });
  return next;
}

export function onChange(listener) {
  api.storage.onChanged.addListener((changes, area) => {
    if (area === "local" && changes.settings) listener({ ...DEFAULTS, ...(changes.settings.newValue ?? {}) });
  });
}
