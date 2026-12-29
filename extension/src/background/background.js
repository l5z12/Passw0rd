// The extension's background (a service worker in Chromium, an event page in Firefox): one
// connection to Passw0rd for everything, the toolbar button, the right-click menu, shortcuts and
// the in-page suggestions. Listeners are registered at once, as the browser requires.
// SPDX-License-Identifier: GPL-3.0-only

import { api, isFirefox } from "../shared/api.js";
import * as settings from "../shared/settings.js";
import * as action from "./action.js";
import * as commands from "./commands.js";
import { desktop } from "./desktop.js";
import { forget, injectEverywhere } from "./frames.js";
import * as inline from "./inline.js";
import * as menus from "./menus.js";
import * as ui from "./ui.js";

commands.init();
menus.init();
action.init();

api.runtime.onInstalled.addListener(({ reason }) => {
  // Chromium doesn't run content scripts in tabs that were open before; Firefox does.
  if (!isFirefox) injectEverywhere();
  if (reason === "install") api.runtime.openOptionsPage();
  menus.scheduleForActive();
});

api.runtime.onStartup.addListener(() => {
  menus.scheduleForActive();
  action.updateAll();
});

api.runtime.onConnect.addListener((port) => {
  if (port.name === "passw0rd-ui") ui.onUiPort(port);
  else if (port.name === "passw0rd-menu") inline.onMenuPort(port);
  else port.disconnect();
});

api.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  const reply = inline.fromContent(msg, sender);
  if (!reply) return false;
  const respond = (value) => {
    try {
      sendResponse(value);
    } catch {
      // The tab or frame closed before the reply finished.
    }
  };
  reply.then(respond, () => respond(null));
  return true;
});

desktop.onState((state, before) => {
  ui.broadcast(state);
  inline.stateChanged();
  action.updateAll();
  if (state.phase !== before.phase) menus.scheduleForActive();
});

settings.onChange(() => {
  action.updateAll();
  menus.scheduleForActive();
});

api.tabs.onActivated.addListener(async ({ tabId }) => {
  const tab = await api.tabs.get(tabId).catch(() => null);
  if (tab) action.scheduleTab(tab);
  menus.scheduleForActive();
});

api.tabs.onUpdated.addListener((tabId, change, tab) => {
  if (change.url) {
    forget(tabId);
    inline.forgetTab(tabId);
  }
  if (!tab.active || !(change.url || change.status === "complete")) return;
  action.scheduleTab(tab);
  menus.scheduleForActive();
});

api.tabs.onRemoved.addListener((tabId) => {
  forget(tabId);
  inline.forgetTab(tabId);
});

api.windows?.onFocusChanged.addListener((windowId) => {
  if (windowId === api.windows.WINDOW_ID_NONE) return;
  menus.scheduleForActive();
  // Passw0rd may have been locked or unlocked meanwhile.
  desktop.refresh({ force: true }).then(() => action.updateAll());
});
