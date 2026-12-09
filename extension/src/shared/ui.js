// Small Fluent building blocks shared by the popup, the side panel, the options page and the
// in-page suggestions.
// SPDX-License-Identifier: GPL-3.0-only

import { faviconUrl } from "./api.js";
import { G, icon } from "./glyphs.js";

export function el(tag, props = {}, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") e.className = v;
    else if (k === "text") e.textContent = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (k === "dataset") Object.assign(e.dataset, v);
    else e.setAttribute(k, v === true ? "" : v);
  }
  e.append(...children.flat().filter((c) => c !== null && c !== undefined && c !== false));
  return e;
}

// Fluent persona colours: white text stays readable on each.
const TILES = ["#0063b1", "#8764b8", "#c239b3", "#e3008c", "#ca5010", "#498205", "#038387", "#4f6bed", "#986f0b", "#69797e"];

function hash(text) {
  let h = 0;
  for (const ch of text) h = (h * 31 + ch.codePointAt(0)) | 0;
  return Math.abs(h);
}

/** The site's icon from the browser's favicon cache, or the first letter of the name on a tile. */
export function siteIcon(name, uri) {
  const box = el("span", { class: "site-icon letter", "aria-hidden": "true" });
  const label = (name || "?").trim();
  box.style.setProperty("--tile", TILES[hash(label.toLowerCase()) % TILES.length]);
  box.textContent = [...label][0]?.toUpperCase() ?? "?";
  const src = faviconUrl(uri);
  if (src) {
    const img = new Image(16, 16);
    img.alt = "";
    img.decoding = "async";
    img.onload = () => {
      // Chromium answers with its own globe when it has no icon for the site, as its own
      // password list does.
      if (img.naturalWidth > 0) {
        box.classList.replace("letter", "has-image");
        box.replaceChildren(img);
      }
    };
    img.src = src;
  }
  return box;
}

/** Shows a password with digits and symbols coloured. */
export function setPasswordText(node, password) {
  node.classList.add("password-text");
  node.replaceChildren(
    ...[...password].map((ch) => {
      const s = document.createElement("span");
      s.textContent = ch;
      if (/[0-9]/.test(ch)) s.className = "digit";
      else if (!/[A-Za-z]/.test(ch)) s.className = "symbol";
      return s;
    }),
  );
}

const SVG = "http://www.w3.org/2000/svg";

export function progressRing({ small = false, label = "Working" } = {}) {
  const wrap = el("span", { class: small ? "progress-ring small" : "progress-ring", role: "progressbar", "aria-label": label });
  const svg = document.createElementNS(SVG, "svg");
  svg.setAttribute("viewBox", "0 0 32 32");
  const c = document.createElementNS(SVG, "circle");
  c.setAttribute("cx", "16");
  c.setAttribute("cy", "16");
  c.setAttribute("r", "13.5");
  svg.append(c);
  wrap.append(svg);
  return wrap;
}

const SEVERITY = {
  info: 0xf13f,
  critical: 0xf13d,
  caution: 0xf13c,
  success: 0xf13e,
};

/** A WinUI InfoBar: severity icon, bold title, message and optional buttons. */
export function infobar({ severity = "info", title = "", message = "", actions = [] }) {
  const badge = el("span", { class: "severity", "aria-hidden": "true" }, icon(0xf136, "bg"), icon(SEVERITY[severity], "fg"));
  const body = el(
    "div",
    { class: "body" },
    title ? el("span", { class: "title-line", text: `${title} ` }) : null,
    el("span", { class: "message", text: message }),
    actions.length ? el("div", { class: "actions" }, actions) : null,
  );
  return el("div", { class: `infobar ${severity === "info" ? "" : severity}`.trim(), role: severity === "critical" ? "alert" : "status" }, badge, body);
}

export function button(label, { accent = false, subtle = false, glyph = null, onclick, title } = {}) {
  const cls = ["btn", accent && "accent", subtle && "subtle"].filter(Boolean).join(" ");
  return el("button", { type: "button", class: cls, onclick, title }, glyph ? icon(glyph) : null, el("span", { text: label }));
}

export function iconButton(glyphCode, label, onclick, { small = false } = {}) {
  return el("button", { type: "button", class: small ? "icon-btn small" : "icon-btn", title: label, "aria-label": label, onclick }, icon(glyphCode));
}

let closeOpenMenu = null;

/**
 * A WinUI-style menu flyout under `at` (an element, or a point {x, y} for a right-click) with
 * `entries`: { label, glyph?, accel?, disabled?, onClick } or "-" for a separator (falsy ones are
 * skipped). Arrow keys, Home/End, Enter and Escape work; a click elsewhere closes it.
 */
export function showMenu(at, entries) {
  closeOpenMenu?.();
  const opener = document.activeElement;
  const menu = el("div", { class: "menu-flyout", role: "menu" });
  const items = [];
  for (const e of entries.filter(Boolean)) {
    if (e === "-") {
      if (menu.lastChild && !menu.lastChild.classList.contains("separator")) menu.append(el("div", { class: "separator", role: "separator" }));
      continue;
    }
    const item = el(
      "button",
      { type: "button", class: "menu-flyout-item", role: "menuitem", tabindex: "-1", disabled: e.disabled ? true : null },
      e.glyph ? icon(e.glyph) : el("span", { class: "glyph" }),
      el("span", { class: "label", text: e.label }),
      e.accel ? el("span", { class: "accel", text: e.accel }) : null,
    );
    item.addEventListener("click", () => {
      close({ refocus: false });
      e.onClick();
    });
    items.push(item);
    menu.append(item);
  }
  if (menu.lastChild?.classList.contains("separator")) menu.lastChild.remove();
  document.body.append(menu);

  const r = at instanceof Element ? at.getBoundingClientRect() : { left: at.x, right: at.x, top: at.y, bottom: at.y };
  const w = menu.offsetWidth;
  const h = menu.offsetHeight;
  const left = Math.max(4, Math.min(at instanceof Element ? r.right - w : r.left, innerWidth - w - 4));
  let top = r.bottom + 2;
  if (top + h > innerHeight - 4) top = Math.max(4, Math.min(r.top - h - 2, innerHeight - h - 4));
  menu.style.left = `${left}px`;
  menu.style.top = `${top}px`;

  const enabled = () => items.filter((i) => !i.disabled);
  const move = (by) => {
    const list = enabled();
    if (!list.length) return;
    const at2 = list.indexOf(document.activeElement);
    list[(at2 + by + list.length) % list.length].focus();
  };
  menu.addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown") move(1);
    else if (e.key === "ArrowUp") move(-1);
    else if (e.key === "Home") enabled()[0]?.focus();
    else if (e.key === "End") enabled().at(-1)?.focus();
    else if (e.key === "Escape" || e.key === "Tab") close({ refocus: true });
    else return;
    e.preventDefault();
    e.stopPropagation();
  });
  const outside = (e) => {
    if (!menu.contains(e.target)) close({ refocus: false });
  };
  const onBlur = () => close({ refocus: false });
  setTimeout(() => {
    addEventListener("pointerdown", outside, true);
    addEventListener("blur", onBlur);
  });
  function close({ refocus }) {
    if (!menu.isConnected) return;
    menu.remove();
    removeEventListener("pointerdown", outside, true);
    removeEventListener("blur", onBlur);
    closeOpenMenu = null;
    if (refocus && opener?.isConnected) opener.focus();
  }
  closeOpenMenu = () => close({ refocus: false });
  enabled()[0]?.focus();
  return closeOpenMenu;
}

export { G, icon };
