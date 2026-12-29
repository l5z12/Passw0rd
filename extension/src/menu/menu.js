// The suggestions list shown under a login field (an extension page inside the page's frame;
// see background/inline.js). Arrow keys and Enter typed in the field arrive through the
// background; the mouse works here directly.
// SPDX-License-Identifier: GPL-3.0-only

import { api } from "../shared/api.js";
import { G, glyph } from "../shared/glyphs.js";
import { TEXT, TITLE, textOf } from "../shared/messages.js";
import { useAccent } from "../shared/theme.js";
import { el, iconButton, progressRing, setPasswordText, siteIcon } from "../shared/ui.js";

const params = new URLSearchParams(location.hash.slice(1));
const token = params.get("token") ?? "";
document.documentElement.dataset.theme = params.get("theme") === "dark" ? "dark" : "light";
useAccent();

const $ = (id) => document.getElementById(id);
let data = null;
/** Selectable rows, in order: { node, activate }. */
let rows = [];
let selected = Number(params.get("select") ?? -1);
let filter = "";
let activeRow = null;

let port = null;
let reconnected = false;
const post = (m) => {
  try {
    port?.postMessage(m);
  } catch {
    // The menu is closing.
  }
};

function onPortMessage(m) {
  switch (m?.t) {
    case "init":
      data = m;
      activeRow = null;
      $("menu").classList.remove("busy");
      render();
      break;
    case "select":
      selected = Math.max(-1, Math.min(Number(m.index), rows.length - 1));
      paint();
      break;
    case "activate":
      rows[Number(m.index)]?.activate();
      break;
    case "filter":
      filter = String(m.text ?? "");
      if (data) render();
      break;
    case "generated":
      data.generated = m.password;
      render();
      break;
    case "waiting":
      render({ waiting: true });
      break;
    case "busy":
      break;
    case "ignored":
      busyOff();
      break;
    case "error":
      busyOff();
      notice(textOf(m), { error: true });
      report();
      break;
    default:
      break;
  }
}

function connectPort() {
  const p = api.runtime.connect({ name: "passw0rd-menu" });
  port = p;
  p.onMessage.addListener(onPortMessage);
  p.onDisconnect.addListener(() => {
    void api.runtime.lastError;
    if (port !== p) return;
    port = null;
    // If the MV3 service worker restarted while this menu was open, reconnect once so the
    // background can tell the content script the menu is stale instead of leaving a dead frame.
    if (!reconnected) {
      reconnected = true;
      setTimeout(() => {
        try {
          connectPort();
        } catch {
          // Extension context gone.
        }
      }, 60);
    }
  });
  post({ t: "hello", token });
}

function glyphBox(code, accent = false) {
  return el("span", { class: accent ? "row-icon glyph accent" : "row-icon glyph", "aria-hidden": "true", text: glyph(code) });
}

function text(line1, line2, { password = false } = {}) {
  const second = el("span", { class: "line2" });
  if (password) setPasswordText(second, line2);
  else second.textContent = line2;
  return el("span", { class: "row-text" }, el("span", { class: "line1", text: line1 }), line2 ? second : null);
}

function selectable(node, activate) {
  const index = rows.length;
  node.id = `opt-${index}`;
  node.setAttribute("role", "option");
  node.addEventListener("click", (e) => {
    if (e.isTrusted) activate();
  });
  node.addEventListener("pointerenter", () => {
    selected = index;
    paint();
    post({ t: "rows", n: rows.length, index });
  });
  rows.push({ node, activate });
  return node;
}

function inert(code, line1, line2) {
  return el("div", { class: "list-item row inert", role: "presentation" }, glyphBox(code), text(line1, line2));
}

function busyOn(node) {
  activeRow = node;
  $("menu").classList.add("busy");
  const trail = node.querySelector(".trail") ?? node.appendChild(el("span", { class: "trail" }));
  trail.replaceChildren(progressRing({ small: true, label: "Filling" }));
}

function busyOff() {
  $("menu").classList.remove("busy");
  if (activeRow) render();
  activeRow = null;
}

function notice(message, { error = false } = {}) {
  const n = $("notice");
  n.hidden = !message;
  n.textContent = message;
  n.classList.toggle("error", error);
}

function loginRow(l) {
  const d = data;
  const totp = d.kind === "totp";
  const line1 = totp ? l.name : l.username || l.name;
  const line2 = totp ? (l.username ? `${l.username} · verification code` : "Verification code") : l.username ? l.name : "No username";
  const trail = el("span", { class: "trail" });
  if (l.reprompt) trail.append(el("span", { class: "glyph", "aria-hidden": "true", text: glyph(G.lock) }));
  if (d.vaults > 1) trail.append(el("span", { class: "tag", text: l.vaultName }));
  trail.append(
    iconButton(G.openWindow, "View in Passw0rd", (e) => {
      e.stopPropagation();
      if (e.isTrusted) post({ t: "view", vault: l.vault, item: l.id });
    }, { small: true }),
  );
  trail.lastChild.classList.add("row-view");
  const node = el(
    "div",
    { class: "list-item row", "aria-disabled": l.reprompt ? "true" : null, title: l.reprompt ? TEXT.reprompt : null },
    siteIcon(l.name, l.uri),
    text(line1, line2),
    trail,
  );
  return selectable(node, () => {
    if (l.reprompt) return notice(TEXT.reprompt, { error: true }), report();
    busyOn(node);
    post({ t: "fill", vault: l.vault, item: l.id });
  });
}

function generatorRow() {
  const node = el(
    "div",
    { class: "list-item row" },
    glyphBox(G.key, true),
    text("Use a strong password", data.generated, { password: true }),
    el(
      "span",
      { class: "trail" },
      iconButton(G.copy, "Copy password", copy, { small: true }),
      iconButton(G.refresh, "Suggest another", (e) => {
        e.stopPropagation();
        post({ t: "regenerate" });
      }, { small: true }),
    ),
  );
  return selectable(node, () => {
    busyOn(node);
    post({ t: "use-generated" });
  });
}

async function copy(e) {
  e.stopPropagation();
  const button = e.currentTarget;
  try {
    await navigator.clipboard.writeText(data.generated);
    button.firstChild.textContent = glyph(G.check);
    setTimeout(() => (button.firstChild.textContent = glyph(G.copy)), 1500);
  } catch {
    notice("The browser didn't allow copying here. Use the Passw0rd button in the toolbar.", { error: true });
    report();
  }
}

function lockedRow(waiting) {
  const node = el(
    "div",
    { class: "list-item row" },
    waiting ? el("span", { class: "row-icon" }, progressRing({ small: true, label: "Waiting for Passw0rd" })) : glyphBox(G.lock),
    waiting ? text("Unlock in Passw0rd", "Your logins show here once it's unlocked") : text("Passw0rd is locked", "Unlock it to fill your logins"),
  );
  return selectable(node, () => post({ t: "unlock" }));
}

function render({ waiting = false } = {}) {
  const d = data;
  const list = $("rows");
  rows = [];
  list.replaceChildren();
  notice(d.foreign ? `This sign-in form is from ${d.foreign}, inside ${d.topHost}.` : "");
  const usable = d.phase === "unlocked" || d.phase === "locked";
  if (d.phase === "error") {
    list.append(inert(G.error, TITLE[d.error?.code] ?? "Passw0rd isn't available", textOf(d.error)));
  } else if (!usable) {
    list.append(inert(G.link, "Pair this browser with Passw0rd", "Click the Passw0rd button in the toolbar"));
  } else if (d.kind === "new-password" && d.generated) {
    list.append(generatorRow());
    list.append(el("p", { class: "caption secondary", style: "margin: 2px 10px 4px 44px", text: "Save it in Passw0rd once you've signed up." }));
  } else if (d.phase === "locked") {
    list.append(lockedRow(waiting));
  } else {
    const q = filter.trim().toLowerCase();
    const shown = q ? d.logins.filter((l) => `${l.username} ${l.name}`.toLowerCase().includes(q)) : d.logins;
    if (q && shown.length === 0) {
      post({ t: "close", refocus: false });
      return;
    }
    if (shown.length === 0) {
      const what = d.kind === "totp" ? "verification codes" : "logins";
      const add = el("div", { class: "list-item row" }, glyphBox(G.add), text(`Add a login for ${d.host}`, `No ${what} saved for this site yet`));
      list.append(selectable(add, () => post({ t: "new-login" })));
    }
    for (const l of shown) list.append(loginRow(l));
  }
  if (d.error && d.phase !== "error") notice(textOf(d.error), { error: true });
  const footer = $("footer");
  footer.hidden = !usable;
  if (usable) {
    manage.id = `opt-${rows.length}`;
    manage.setAttribute("role", "option");
    rows.push({ node: manage, activate: () => post({ t: "manage" }) });
  }
  if (selected >= rows.length) selected = rows.length - 1;
  paint();
  report();
}

function paint() {
  rows.forEach((r, i) => {
    r.node.classList.toggle("selected", i === selected);
    r.node.setAttribute("aria-selected", String(i === selected));
  });
  if (selected >= 0) rows[selected]?.node.scrollIntoView({ block: "nearest" });
}

function report() {
  requestAnimationFrame(() => {
    let h = 2;
    for (const c of $("menu").children) if (!c.hidden) h += c.id === "rows" ? c.scrollHeight : c.getBoundingClientRect().height;
    post({ t: "size", height: Math.ceil(h) });
    post({ t: "rows", n: rows.length, index: selected });
  });
}

// "Manage passwords", always the last row.
const manage = $("manage");
manage.addEventListener("click", (e) => e.isTrusted && post({ t: "manage" }));
manage.addEventListener("pointerenter", () => {
  selected = rows.findIndex((r) => r.node === manage);
  paint();
  post({ t: "rows", n: rows.length, index: selected });
});

connectPort();

// When the list itself has the focus (after a click into it).
addEventListener("keydown", (e) => {
  if (e.key === "ArrowDown" || e.key === "ArrowUp") {
    e.preventDefault();
    if (!rows.length) return;
    selected = e.key === "ArrowDown" ? (selected + 1) % rows.length : selected <= 0 ? rows.length - 1 : selected - 1;
    paint();
    post({ t: "rows", n: rows.length, index: selected });
  } else if (e.key === "Enter" && selected >= 0) {
    e.preventDefault();
    rows[selected]?.activate();
  } else if (e.key === "Escape" || e.key === "Tab") {
    e.preventDefault();
    post({ t: "close", refocus: true });
  } else if ([...e.key].length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) {
    // Typing goes back to the field, with the character.
    e.preventDefault();
    post({ t: "close", refocus: true, text: e.key });
  }
});
