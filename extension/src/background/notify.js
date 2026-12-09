// Messages from the background (shortcuts, the right-click menu). The browser shows them as
// Windows notifications.
// SPDX-License-Identifier: GPL-3.0-only

import { api } from "../shared/api.js";
import { textOf } from "../shared/messages.js";

export function notify(message, title = "Passw0rd") {
  api.notifications
    ?.create({ type: "basic", iconUrl: api.runtime.getURL("icons/icon-256.png"), title, message, priority: 0 })
    ?.catch?.(() => {});
}

export function notifyError(e) {
  notify(textOf(e));
}
