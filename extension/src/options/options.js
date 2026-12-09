// The options page (opened once after installing, and from the popup's gear button).
// SPDX-License-Identifier: GPL-3.0-only

import { api, browserName, isFirefox } from "../shared/api.js";
import { createClient } from "../shared/client.js";
import { TITLE, textOf } from "../shared/messages.js";
import * as settings from "../shared/settings.js";
import { useAccent } from "../shared/theme.js";
import { button, el, progressRing } from "../shared/ui.js";

useAccent();
const $ = (id) => document.getElementById(id);
const BROWSER = browserName();
const ORIGINS = ["http://*/*", "https://*/*"];

const { request } = createClient({ onState: (s) => renderConnection(s), reconnect: true });

// ---------- Connection ----------

function dot(kind) {
  return el("span", { class: `status-dot ${kind}`, "aria-hidden": "true" });
}

async function forget() {
  const ok = confirm(
    `Forget the pairing with Passw0rd? ${BROWSER} then needs to pair again before it can fill logins. Passw0rd keeps listing it until you remove it in Passw0rd's Settings › Browser integration.`,
  );
  if (ok) renderConnection(await request("reset").catch(() => ({ phase: "unknown" })));
}

function renderConnection(s) {
  const title = $("connection-title");
  const detail = $("connection-detail");
  const actions = $("connection-actions");
  actions.replaceChildren();
  $("pair-card").hidden = true;
  const unlocked = (s.vaults ?? []).filter((v) => v.unlocked).length;
  switch (s.phase) {
    case "unlocked":
      title.replaceChildren(dot("ok"), "Connected to Passw0rd");
      detail.textContent = `${unlocked} ${unlocked === 1 ? "vault" : "vaults"} unlocked.`;
      actions.append(button("Forget pairing", { onclick: forget }));
      break;
    case "locked":
      title.replaceChildren(dot("warn"), "Connected, Passw0rd is locked");
      detail.textContent = "Unlock a vault in Passw0rd to fill logins.";
      actions.append(
        button("Unlock in Passw0rd", { accent: true, onclick: () => request("show").catch(() => {}) }),
        button("Forget pairing", { onclick: forget }),
      );
      break;
    case "unpaired":
      title.replaceChildren(dot("warn"), "Not paired");
      detail.textContent = s.declined ? "Passw0rd didn't pair. Try again when you're ready." : `Pair ${BROWSER} with Passw0rd to fill logins.`;
      $("pair-code").textContent = s.code;
      $("pair-card").hidden = !s.code;
      actions.append(button("Pair", { accent: true, onclick: () => request("pair").catch(() => {}) }));
      break;
    case "pairing":
      title.replaceChildren(dot("warn"), "Waiting for you in Passw0rd");
      detail.textContent = "Approve the pairing in Passw0rd's window if it shows this code.";
      $("pair-code").textContent = s.code;
      $("pair-card").hidden = !s.code;
      actions.append(progressRing({ small: true, label: "Waiting for Passw0rd" }));
      break;
    case "error":
      title.replaceChildren(dot("bad"), TITLE[s.error?.code] ?? "Passw0rd isn't available");
      detail.textContent = textOf(s.error);
      if (s.error?.code === "desktop_changed") actions.append(button("Pair again", { accent: true, onclick: () => request("reset").then(renderConnection, () => {}) }));
      actions.append(button("Try again", { onclick: () => request("refresh").then(renderConnection, () => {}) }));
      break;
    default:
      title.textContent = "Checking Passw0rd…";
      detail.textContent = "";
  }
}

// ---------- Toggles and choices ----------

function bindToggle(input, read, write) {
  const label = input.closest(".toggle")?.querySelector(".state");
  const paint = () => label && (label.textContent = input.checked ? "On" : "Off");
  input.checked = read();
  paint();
  input.addEventListener("change", () => {
    paint();
    write(input.checked);
  });
  return paint;
}

async function bindSettings() {
  const prefs = await settings.load();
  const menu = $("inline-menu");
  menu.value = prefs.inlineMenu;
  menu.addEventListener("change", () => settings.save({ inlineMenu: menu.value }));
  bindToggle($("badge"), () => prefs.badge, (v) => settings.save({ badge: v }));
  bindToggle($("context-menu"), () => prefs.contextMenu, (v) => settings.save({ contextMenu: v }));
}

// ---------- The browser's own password saving ----------

const saving = () => api.privacy?.services?.passwordSavingEnabled;
let paintPrivacy = () => {};

async function renderPrivacy() {
  const input = $("privacy");
  const detail = $("privacy-detail");
  const base = `Turns off ${BROWSER}'s own offer to save passwords, so it doesn't compete with Passw0rd. Turning this off gives the setting back to ${BROWSER}.`;
  detail.textContent = base;
  input.disabled = false;
  let granted = false;
  try {
    granted = await api.permissions.contains({ permissions: ["privacy"] });
  } catch {
    // Treated as not granted.
  }
  if (!granted || !saving()) {
    input.checked = false;
    return paintPrivacy();
  }
  const d = await saving().get({});
  input.checked = d.levelOfControl === "controlled_by_this_extension" && d.value === false;
  if (d.levelOfControl === "not_controllable") {
    input.disabled = true;
    detail.textContent = `Your organization sets whether ${BROWSER} saves passwords.`;
  } else if (d.levelOfControl === "controlled_by_other_extensions") {
    input.disabled = true;
    detail.textContent = `Another extension controls whether ${BROWSER} saves passwords.`;
  }
  paintPrivacy();
}

function bindPrivacy() {
  const input = $("privacy");
  paintPrivacy = bindToggle(input, () => false, () => {});
  // "click", not "change": the permission prompt must come straight from the user's click.
  input.addEventListener("click", () => {
    if (input.checked) {
      api.permissions
        .request({ permissions: ["privacy"] })
        .then(async (ok) => {
          if (ok) await saving()?.set({ value: false });
        })
        .catch(() => {})
        .finally(renderPrivacy);
    } else {
      Promise.resolve(saving()?.clear({}))
        .catch(() => {})
        .finally(renderPrivacy);
    }
  });
  renderPrivacy();
}

// ---------- Shortcuts ----------

const COMMAND_NAMES = {
  _execute_action: "Open Passw0rd",
  _execute_browser_action: "Open Passw0rd",
  _execute_sidebar_action: "Open the Passw0rd sidebar",
};

async function renderShortcuts() {
  const box = $("shortcuts");
  const commands = await api.commands.getAll().catch(() => []);
  box.replaceChildren(
    ...commands.map((c) =>
      el(
        "span",
        { class: "shortcut" },
        c.shortcut ? el("kbd", { text: c.shortcut }) : el("span", { class: "tertiary", text: "Not set" }),
        el("span", { text: COMMAND_NAMES[c.name] ?? c.description ?? c.name }),
      ),
    ),
  );
  $("change-shortcuts").addEventListener("click", () => {
    if (!isFirefox) return api.tabs.create({ url: "chrome://extensions/shortcuts" });
    if (api.commands.openShortcutSettings) return api.commands.openShortcutSettings();
    alert("In Firefox: Add-ons and themes › the gear button › Manage Extension Shortcuts.");
  });
}

// ---------- Site access ----------

async function renderSiteAccess() {
  const has = await api.permissions.contains({ origins: ORIGINS }).catch(() => true);
  $("site-access").hidden = has;
}

$("grant-sites").addEventListener("click", () => {
  api.permissions.request({ origins: ORIGINS }).then(renderSiteAccess, () => {});
});

// ---------- Start ----------

$("browser-name").textContent = BROWSER;
$("version").textContent = `Version ${api.runtime.getManifest().version}`;
bindSettings();
bindPrivacy();
renderShortcuts();
renderSiteAccess();
request("state").then(renderConnection, () => {});
