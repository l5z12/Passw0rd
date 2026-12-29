// The toolbar popup and the side panel: pairing, the unlock prompt, the logins for the page,
// search and the password generator. Everything goes through the background's connection.
// SPDX-License-Identifier: GPL-3.0-only

import { api, hostOf, webUrl } from "../shared/api.js";
import { G, glyph } from "../shared/glyphs.js";
import { CONNECTION_ERRORS, TEXT, TITLE, copiedText, textOf } from "../shared/messages.js";
import { createClient } from "../shared/client.js";
import * as settings from "../shared/settings.js";
import { useAccent } from "../shared/theme.js";
import { button, el, iconButton, infobar, progressRing, setPasswordText, showMenu, siteIcon } from "../shared/ui.js";

const surface = document.body.dataset.surface === "panel" ? "panel" : "popup";
const $ = (id) => document.getElementById(id);
useAccent();

const { request } = createClient({ onState: (s) => onState(s), reconnect: surface === "panel" });

// ---------- State ----------

let tab = null;
let state = null;
let current = "loading";
let query = "";

const SECTIONS = ["loading", "problem", "pairing", "locked", "vault"];
function show(id) {
  for (const s of SECTIONS) $(s).hidden = s !== id;
  current = id;
  $("lock-all").hidden = id !== "vault";
}

const unlockedVaults = () => (state?.vaults ?? []).filter((v) => v.unlocked).length;

function onState(s) {
  const before = state;
  state = s;
  switch (s.phase) {
    case "unknown":
      show("loading");
      break;
    case "error":
      showProblem(s.error);
      break;
    case "unpaired":
    case "pairing":
      showPairing(s);
      break;
    case "locked":
      showLocked(before?.phase === "locked" && !$("unlock-wait").hidden);
      break;
    case "unlocked":
      if (current !== "vault" || before?.phase !== "unlocked" || JSON.stringify(before?.vaults) !== JSON.stringify(s.vaults)) loadVault();
      break;
    default:
      break;
  }
}

function fail(e) {
  if (CONNECTION_ERRORS.has(e?.code)) return showProblem(e);
  if (e?.code === "not_paired" || e?.code === "restart") return request("state").then(onState, () => {});
  flash(textOf(e), e?.code === "fill_limit" || e?.code === "insecure_page" ? "caution" : "critical");
}

// ---------- Problem, pairing, locked ----------

function showProblem(e) {
  const actions = [button("Try again", { onclick: () => request("refresh").then(onState, fail) })];
  if (e?.code === "desktop_changed") actions.unshift(button("Pair again", { accent: true, onclick: () => request("reset").then(onState, fail) }));
  if (e?.code === "not_installed" || e?.code === "not_running") actions.push(button("How to set up", { subtle: true, onclick: () => api.runtime.openOptionsPage() }));
  const severe = e?.code === "untrusted" || e?.code === "desktop_changed";
  $("problem").replaceChildren(
    infobar({ severity: severe ? "critical" : "caution", title: TITLE[e?.code] ?? "Passw0rd isn't available", message: textOf(e), actions }),
  );
  show("problem");
}

function showPairing(s) {
  $("code").textContent = s.code || "—";
  const pairing = s.phase === "pairing";
  $("pair-actions").hidden = pairing;
  $("pair-wait").hidden = !pairing;
  $("pair-declined").hidden = !s.declined || pairing;
  show("pairing");
}

$("pair").addEventListener("click", async () => {
  try {
    await request("pair");
  } catch (e) {
    fail(e);
  }
});

function showLocked(waitingForUnlock) {
  $("unlock-wait").hidden = !waitingForUnlock;
  $("unlock").hidden = waitingForUnlock;
  show("locked");
}

$("unlock").addEventListener("click", async () => {
  try {
    await request("show");
    showLocked(true);
  } catch (e) {
    fail(e);
  }
});

// ---------- Vault ----------

function flash(message, severity = "info") {
  const box = $("flash");
  box.replaceChildren(infobar({ severity, message }));
  box.hidden = false;
  clearTimeout(flash.timer);
  if (severity === "success" || severity === "info") flash.timer = setTimeout(() => (box.hidden = true), 5000);
}

function header(text) {
  $("list-header").textContent = text;
  $("list-header").hidden = !text;
}

function empty(text, { offerNew = false } = {}) {
  $("empty").textContent = text;
  $("empty-box").hidden = !text;
  const host = hostOf(tab?.url);
  $("empty-new").hidden = !(offerNew && host);
  $("empty-new-text").textContent = `Add a login for ${host}`;
}

// ---------- Per-login actions ----------

async function copyField(l, field) {
  try {
    const r = await request("copy", { vault: l.vault, item: l.id, field });
    flash(copiedText(field, r?.clearsAfter ?? 0), "success");
  } catch (e) {
    fail(e);
  }
}

async function viewInPassw0rd(l) {
  try {
    await request("view", { vault: l.vault, item: l.id });
    if (surface === "popup") window.close();
  } catch (e) {
    fail(e);
  }
}

async function newLogin() {
  if (tab?.id == null || tab.id < 0) return;
  try {
    await request("new-login", { tabId: tab.id });
    if (surface === "popup") window.close();
  } catch (e) {
    fail(e);
  }
}

function openWebsite(l) {
  api.tabs.create({ url: l.uri });
  if (surface === "popup") window.close();
}

/** The login's actions, as a menu flyout under `at` (the More button, or the pointer). */
function loginMenu(l, url, li, row, at) {
  showMenu(at, [
    { label: "Fill", glyph: G.paste, accel: "Enter", disabled: l.reprompt, onClick: () => activate(l, url, li, row) },
    "-",
    { label: "Copy username", glyph: G.contact, disabled: !l.username, onClick: () => copyField(l, "username") },
    { label: "Copy password", glyph: G.key, accel: "Ctrl+C", disabled: l.reprompt, onClick: () => copyField(l, "password") },
    l.totp ? { label: "Copy verification code", glyph: G.clock, disabled: l.reprompt, onClick: () => copyField(l, "totp") } : null,
    "-",
    l.uri ? { label: `Open ${hostOf(l.uri)}`, glyph: G.globe, onClick: () => openWebsite(l) } : null,
    { label: "View in Passw0rd", glyph: G.openWindow, accel: "Ctrl+O", onClick: () => viewInPassw0rd(l) },
  ]);
}

async function copyText(text, done) {
  try {
    await navigator.clipboard.writeText(text);
    flash(done, "success");
  } catch {
    flash("The browser didn't allow copying.", "caution");
  }
}

function loginRow(l, url) {
  const li = el("li", { role: "presentation" });
  const trail = el("span", { class: "trail" });
  if (l.totp) trail.append(el("span", { class: "glyph mark", title: "Has a verification code", text: glyph(G.clock) }));
  if (l.reprompt) trail.append(el("span", { class: "glyph mark", title: TEXT.reprompt, text: glyph(G.lock) }));
  if (unlockedVaults() > 1) trail.append(el("span", { class: "tag", text: l.vaultName }));
  const actions = el(
    "span",
    { class: "row-actions" },
    l.reprompt
      ? null
      : iconButton(G.copy, "Copy password (Ctrl+C)", (e) => {
          e.stopPropagation();
          copyField(l, "password");
        }, { small: true }),
    iconButton(G.more, "More (Shift+F10)", (e) => {
      e.stopPropagation();
      loginMenu(l, url, li, row, e.currentTarget);
    }, { small: true }),
  );
  const texts = el(
    "span",
    { class: "texts" },
    el("span", { class: "name", text: l.name }),
    el("span", { class: "user", text: l.username || "No username" }),
    l.matches === false ? el("span", { class: "other", text: "Saved for another site" }) : null,
  );
  const row = el(
    "div",
    { class: "list-item login", role: "option", tabindex: "-1", "aria-disabled": l.reprompt ? "true" : null, title: l.reprompt ? TEXT.reprompt : null },
    siteIcon(l.name, l.uri),
    texts,
    actions,
    trail,
  );
  row.addEventListener("click", () => activate(l, url, li, row));
  // Right-click, Shift+F10 and the menu key: the login's actions.
  row.addEventListener("contextmenu", (e) => {
    e.preventDefault();
    const byKeyboard = e.button !== 2 || (e.clientX === 0 && e.clientY === 0);
    loginMenu(l, url, li, row, byKeyboard ? row : { x: e.clientX, y: e.clientY });
  });
  row.addEventListener("keydown", (e) => {
    if (!(e.ctrlKey || e.metaKey) || e.altKey || e.shiftKey) return;
    const key = e.key.toLowerCase();
    if (key === "c" && !l.reprompt) copyField(l, "password");
    else if (key === "o") viewInPassw0rd(l);
    else return;
    e.preventDefault();
    e.stopPropagation();
  });
  row.addEventListener("focus", () => row.classList.add("selected"));
  row.addEventListener("blur", () => row.classList.remove("selected"));
  li.append(row);
  return li;
}

function list(logins, url) {
  $("logins").replaceChildren(...logins.map((l) => loginRow(l, url)));
}

function activate(l, url, li, row) {
  if (l.reprompt) return flash(TEXT.reprompt, "caution");
  if (!webUrl(url)) return flash(TEXT.unsupported_page, "caution");
  if (l.matches === false) {
    // A login for another site fills only after a second, deliberate choice.
    li.querySelector(".confirm")?.remove();
    const confirm = el(
      "div",
      { class: "confirm" },
      el("span", { class: "caption", text: `Fill it into ${hostOf(url)}?` }),
      button("Fill", { accent: true, onclick: () => fill(l, true, row) }),
      button("Cancel", { onclick: () => confirm.remove() }),
    );
    li.append(confirm);
    confirm.querySelector(".btn.accent").focus();
    return;
  }
  fill(l, false, row);
}

async function fill(l, picked, row) {
  if (tab?.id == null || tab.id < 0) return flash(TEXT.unsupported_page, "caution");
  const trail = row.querySelector(".trail");
  const before = [...trail.childNodes];
  trail.replaceChildren(progressRing({ small: true, label: "Filling" }));
  try {
    const { filled } = await request("fill", { tabId: tab.id, vault: l.vault, item: l.id, picked });
    if (filled === 0) return flash(TEXT.no_fields, "caution");
    if (surface === "popup") return window.close();
    flash(`Filled ${l.name}.`, "success");
  } catch (e) {
    fail(e);
  } finally {
    trail.replaceChildren(...before);
  }
}

async function loadVault() {
  show("vault");
  const url = webUrl(tab?.url) ? tab.url : null;
  $("site").textContent = url ? hostOf(url) : "";
  if (query) return search();
  $("new-login").hidden = !url;
  if (url) {
    const label = `New login for ${hostOf(url)}`;
    $("new-login").title = label;
    $("new-login").setAttribute("aria-label", label);
  }
  if (!url) {
    header("");
    list([], null);
    empty("Passw0rd fills only web pages. Search to find a login.");
    return;
  }
  try {
    const r = await request("match", { tabId: tab.id });
    if (r.locked) return;
    header(`For ${hostOf(url)}`);
    list(r.logins, url);
    empty(r.logins.length ? "" : `No logins saved for ${hostOf(url)}. Search to find one, or add one.`, { offerNew: true });
  } catch (e) {
    fail(e);
  }
  privacyTip();
}

async function search() {
  if (tab?.id == null || tab.id < 0) return;
  const url = webUrl(tab?.url) ? tab.url : null;
  try {
    const { logins } = await request("search", { tabId: tab.id, query });
    header(`Results for “${query}”`);
    list(logins, url);
    empty(logins.length ? "" : "Nothing found.");
  } catch (e) {
    fail(e);
  }
}

let searchTimer = 0;
$("search").addEventListener("input", () => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(() => {
    query = $("search").value.trim();
    loadVault();
  }, 180);
});

// Keyboard: Down from the search box into the list, Enter fills, typing goes back to search.
const rows = () => [...$("logins").querySelectorAll(".login")];
$("search").addEventListener("keydown", (e) => {
  if (e.key === "ArrowDown") {
    e.preventDefault();
    rows()[0]?.focus();
  } else if (e.key === "Enter") {
    const first = rows()[0];
    if (first) {
      e.preventDefault();
      first.click();
    }
  } else if (e.key === "Escape" && $("search").value) {
    e.preventDefault();
    $("search").value = "";
    query = "";
    loadVault();
  }
});
$("logins").addEventListener("keydown", (e) => {
  const all = rows();
  const at = all.indexOf(document.activeElement);
  if (e.key === "ArrowDown" || e.key === "ArrowUp") {
    e.preventDefault();
    if (e.key === "ArrowUp" && at <= 0) return $("search").focus();
    all[Math.min(all.length - 1, at + (e.key === "ArrowDown" ? 1 : -1))]?.focus();
  } else if ((e.key === "Enter" || e.key === " ") && at >= 0) {
    e.preventDefault();
    all[at].click();
  } else if (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) {
    $("search").focus();
  }
});

// ---------- Generator ----------

let generated = "";
async function generate() {
  try {
    ({ password: generated } = await request("generate"));
    setPasswordText($("generated"), generated);
  } catch (e) {
    fail(e);
  }
}

$("generator").addEventListener("toggle", () => {
  if ($("generator").open && !generated) generate();
});
$("generated-new").addEventListener("click", generate);
$("generated-copy").addEventListener("click", () => generated && copyText(generated, "Password copied. Save it in Passw0rd once you've signed up."));
$("generated-fill").addEventListener("click", async () => {
  if (!generated || tab?.id == null || tab.id < 0) return;
  try {
    const { filled } = await request("fill-generated", { tabId: tab.id, password: generated });
    if (filled === 0) return flash(TEXT.no_password_field, "caution");
    if (surface === "popup") return window.close();
    flash("Password filled. Save it in Passw0rd once you've signed up.", "success");
  } catch (e) {
    fail(e);
  }
});

// ---------- Tip: the browser's own password saving ----------

async function privacyTip() {
  const box = $("tip");
  try {
    const prefs = await settings.load();
    if (prefs.privacyTipDismissed) return (box.hidden = true);
    if (await api.permissions.contains({ permissions: ["privacy"] })) return (box.hidden = true);
  } catch {
    return;
  }
  box.replaceChildren(
    infobar({
      message: "Your browser may also offer to save passwords. Turn that off to use only Passw0rd.",
      actions: [
        button("Turn off", { onclick: () => api.runtime.openOptionsPage() }),
        button("Not now", { subtle: true, onclick: () => settings.save({ privacyTipDismissed: true }).then(() => (box.hidden = true)) }),
      ],
    }),
  );
  box.hidden = false;
}

$("new-login").addEventListener("click", newLogin);
$("empty-new").addEventListener("click", newLogin);

// ---------- Title bar ----------

$("lock-all").addEventListener("click", async () => {
  try {
    await request("lock");
  } catch (e) {
    fail(e);
  }
});

$("open-settings").addEventListener("click", () => {
  api.runtime.openOptionsPage();
  if (surface === "popup") window.close();
});

$("open-app").addEventListener("click", async () => {
  try {
    await request("show");
    if (surface === "popup") window.close();
  } catch (e) {
    fail(e);
  }
});

$("open-panel").addEventListener("click", () => {
  if (api.sidePanel?.open && (tab?.windowId == null || tab.windowId < 0)) return;
  // Must run in the click itself: browsers open panels only for a user gesture.
  const opened = api.sidePanel?.open ? api.sidePanel.open({ windowId: tab.windowId }) : api.sidebarAction?.open?.();
  Promise.resolve(opened).then(() => window.close(), () => {});
});

// ---------- Start ----------

async function retarget() {
  [tab] = await api.tabs.query({ active: true, currentWindow: true });
  $("site").textContent = hostOf(tab?.url);
  if (state?.phase === "unlocked") loadVault();
}

async function start() {
  [tab] = await api.tabs.query({ active: true, currentWindow: true });
  $("site").textContent = hostOf(tab?.url);
  if (surface === "popup" && (api.sidePanel?.open || api.sidebarAction?.open)) $("open-panel").hidden = false;
  if (surface === "panel") {
    const win = await api.windows.getCurrent();
    api.tabs.onActivated.addListener(({ windowId }) => windowId === win.id && retarget());
    api.tabs.onUpdated.addListener((id, change) => id === tab?.id && (change.url || change.status === "complete") && retarget());
  }
  try {
    onState(await request("state"));
  } catch (e) {
    fail(e);
  }
  if (current === "vault") $("search").focus();
}

start();
