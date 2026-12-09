// Keyboard shortcuts.
// * Fill login (Ctrl+Shift+L): fills at once when exactly one login matches the selected field's
//   page; with several, shows the suggestions under the field (pick with the arrow keys and
//   Enter); otherwise opens the popup.
// * Suggest a password (Ctrl+Shift+9): the strong-password suggestion under the selected field.
// SPDX-License-Identifier: GPL-3.0-only

import { api, webUrl } from "../shared/api.js";
import { TEXT } from "../shared/messages.js";
import { desktop } from "./desktop.js";
import { fillLogin, openPopup, resolveTarget, sendToFrame } from "./frames.js";
import { notify, notifyError } from "./notify.js";

async function suggestions(tab, target, mode) {
  const r = await sendToFrame(tab.id, target.frameId, { t: "open-menu", anchor: "focused", mode }).catch(() => null);
  return !!r?.opened;
}

async function fillShortcut(tab) {
  if (!webUrl(tab?.url)) return openPopup();
  const state = await desktop.refresh();
  if (state.phase !== "unlocked" && state.phase !== "locked") return openPopup();
  const target = await resolveTarget(tab, { focusAnyOrigin: true });
  if (!target) return openPopup();
  if (state.phase === "locked") {
    // The suggestions say Passw0rd is locked and offer to unlock it.
    if (!(await suggestions(tab, target))) await openPopup();
    return;
  }
  const { logins } = await desktop.match(target.url);
  const usable = logins.filter((l) => !l.reprompt);
  if (usable.length === 1) {
    const n = await fillLogin(tab, usable[0], { target: { ...target, anchor: "focused" } });
    if (n === 0) notify(TEXT.no_fields);
    return;
  }
  if (!(await suggestions(tab, target))) await openPopup();
}

async function passwordShortcut(tab) {
  if (!webUrl(tab?.url)) return openPopup();
  const target = await resolveTarget(tab, { focusAnyOrigin: true });
  if (!target || !(await suggestions(tab, target, "generator"))) await openPopup();
}

export function init() {
  api.commands.onCommand.addListener(async (command, tab) => {
    const target = tab ?? (await api.tabs.query({ active: true, lastFocusedWindow: true }))[0];
    try {
      if (command === "fill-login") await fillShortcut(target);
      else if (command === "generate-password") await passwordShortcut(target);
    } catch (e) {
      notifyError(e);
    }
  });
}
