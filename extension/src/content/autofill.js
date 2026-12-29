// The content script in every http(s) frame: notices login fields, shows Passw0rd's suggestions
// under them, and fills what the background sends.
//
// The suggestions are an extension page in an iframe, inside a closed shadow root in the top
// layer (a popover): the page can't read them, can't draw over them unnoticed, and can't click
// them. This script never sees the list; it only places the frame, passes on the arrow keys and
// Enter the user types in the field, and confirms the frame is really visible before a fill.
// SPDX-License-Identifier: GPL-3.0-only

(() => {
  const api = globalThis.browser ?? globalThis.chrome;
  const C = globalThis.passw0rdClassify;
  // A newer copy of this script (the extension was updated or reloaded) replaces this one.
  globalThis.__passw0rd?.teardown?.();
  if (!C || !api?.runtime?.id) return;

  const life = new AbortController();
  const on = (target, type, fn, opts = {}) => target.addEventListener(type, fn, { ...opts, signal: life.signal });

  /** Clicks this soon after the menu appeared or moved are ignored (as Chromium's own menu does). */
  const EARLY_MS = 500;
  const MAX_SCAN = 4000;
  const TEXTY = new Set(["text", "email", "tel", "number", ""]);

  let prefs = { inlineMenu: "focus" };
  let menu = null;
  /** The field of the last menu: a fill can arrive after it closed (Passw0rd asked first). */
  let lastMenuField = null;
  let opening = null;
  let contextTarget = null;
  let quietUntil = 0;

  function alive() {
    try {
      return !!api.runtime?.id;
    } catch {
      return false;
    }
  }

  async function send(message) {
    if (!alive()) {
      teardown();
      return null;
    }
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        return await api.runtime.sendMessage(message);
      } catch {
        if (!alive()) {
          teardown();
          return null;
        }
        // Retry once if the MV3 service worker was shutting down as the message arrived.
        if (attempt === 0) await new Promise((r) => setTimeout(r, 60));
      }
    }
    return null;
  }

  // ---------- Fields ----------

  const deepTarget = (e) => (e.composedPath?.()[0] ?? e.target);

  function deepActive() {
    let a = document.activeElement;
    while (a?.shadowRoot?.activeElement) a = a.shadowRoot.activeElement;
    return a;
  }

  function visible(el) {
    if (!(el instanceof HTMLInputElement) || !el.isConnected || el.disabled || el.readOnly || el.type === "hidden") return false;
    const r = el.getBoundingClientRect();
    if (r.width < 2 || r.height < 2) return false;
    const s = getComputedStyle(el);
    return s.visibility === "visible" && s.display !== "none" && s.opacity !== "0";
  }

  /** Inputs under `root`, including those in open shadow roots. */
  function inputsIn(root) {
    const out = [];
    let seen = 0;
    const walk = (node) => {
      const w = document.createTreeWalker(node, NodeFilter.SHOW_ELEMENT);
      for (let n = w.currentNode; n && seen < MAX_SCAN; n = w.nextNode()) {
        seen++;
        if (n instanceof HTMLInputElement) out.push(n);
        if (n.shadowRoot) walk(n.shadowRoot);
      }
    };
    walk(root);
    return out;
  }

  /** The field's form, or the nearest part of the page around it with a password field. */
  function scopeOf(el) {
    if (el.form) return el.form;
    let n = el.parentElement;
    for (let i = 0; n && i < 8; i++) {
      if (n.querySelector?.('input[type="password"]')) return n;
      const root = n.getRootNode?.();
      n = n.parentElement ?? (root instanceof ShadowRoot ? root.host : null);
    }
    return document;
  }

  function labelOf(el) {
    let text = "";
    try {
      if (el.labels?.length) text = el.labels[0].textContent ?? "";
      const by = el.getAttribute("aria-labelledby");
      if (!text && by) {
        const root = el.getRootNode();
        text = by
          .split(/\s+/)
          .map((id) => root.getElementById?.(id)?.textContent ?? "")
          .join(" ");
      }
    } catch {
      // No label then.
    }
    return text.replace(/\s+/g, " ").trim().slice(0, 80);
  }

  function describe(el) {
    return {
      type: el.type,
      autocomplete: el.getAttribute("autocomplete") ?? "",
      name: el.name ?? "",
      id: el.id ?? "",
      placeholder: el.placeholder ?? "",
      label: labelOf(el),
      aria: el.getAttribute("aria-label") ?? "",
      maxLength: el.maxLength,
      inputMode: el.inputMode ?? "",
    };
  }

  const precedes = (a, b) => !!(a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING);

  /** Every visible input in `scope` with what it is for. */
  function analyze(scope) {
    const inputs = inputsIn(scope).filter(visible);
    const passwords = inputs.filter((i) => i.type === "password");
    const descs = new Map(inputs.map((i) => [i, describe(i)]));
    const hints = passwords.map((p) => C.passwordHint(descs.get(p)));
    const texts = inputs.filter((i) => TEXTY.has(i.type));
    const before = passwords.length ? texts.filter((t) => precedes(t, passwords[0])) : [];
    const singles = texts.filter((t) => t.maxLength === 1);
    const kinds = new Map();
    for (const i of inputs) {
      const at = passwords.indexOf(i);
      kinds.set(
        i,
        C.kindOf(descs.get(i), {
          passwords: passwords.length,
          passwordIndex: at,
          passwordHints: hints.filter((_, k) => k !== at),
          texts: texts.length,
          beforePassword: before.includes(i),
          lastBeforePassword: i === before[before.length - 1],
          singleCharGroup: singles.length >= 4 && singles.includes(i),
        }),
      );
    }
    return { inputs, passwords, kinds };
  }

  function kindOfElement(el) {
    if (!visible(el)) return null;
    return analyze(scopeOf(el)).kinds.get(el) ?? null;
  }

  function firstField(wanted) {
    const all = inputsIn(document).filter(visible);
    if (wanted === "password") return all.find((i) => i.type === "password") ?? null;
    const pw = all.find((i) => i.type === "password");
    if (pw) return pw;
    for (const i of all.slice(0, 40)) if (kindOfElement(i)) return i;
    return null;
  }

  // ---------- Filling ----------

  const valueSetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;

  function flash(el) {
    try {
      el.animate(
        [{ boxShadow: "0 0 0 2px rgba(0, 120, 212, 0.6)" }, { boxShadow: "0 0 0 2px rgba(0, 120, 212, 0)" }],
        { duration: 900, easing: "ease-out" },
      );
    } catch {
      // Only a hint.
    }
  }

  /** Sets a field the way typing does, so frameworks (React, Angular, Vue) see the value. */
  function setValue(el, value) {
    el.focus({ preventScroll: true });
    valueSetter.call(el, value);
    el.dispatchEvent(new InputEvent("input", { bubbles: true, composed: true, inputType: "insertReplacementText", data: value }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
    flash(el);
  }

  function fillCode(field, code, inputs) {
    if (field.maxLength === 1) {
      // One box per digit.
      const group = inputs.filter((i) => i.maxLength === 1 && TEXTY.has(i.type));
      const at = Math.max(0, group.indexOf(field));
      const cells = group.slice(at, at + code.length);
      if (cells.length === code.length) {
        [...code].forEach((ch, k) => setValue(cells[k], ch));
        return cells.length;
      }
    }
    setValue(field, code);
    return 1;
  }

  function fillLogin(anchor, { username, password, totp }) {
    const start = visible(anchor) ? anchor : firstField();
    if (!start) return 0;
    const { inputs, passwords, kinds } = analyze(scopeOf(start));
    const kind = kinds.get(start);
    if (kind === "totp") return totp ? fillCode(start, totp, inputs) : 0;
    let filled = 0;
    let pw = null;
    if (password && passwords.length) {
      pw = start.type === "password" && kind !== "new-password" ? start : passwords.find((p) => kinds.get(p) === "password");
      if (!pw && passwords.length === 1) pw = passwords[0];
      if (pw) {
        setValue(pw, password);
        filled++;
      }
    }
    if (username) {
      let user = kind === "username" ? start : null;
      if (!user) {
        const users = inputs.filter((i) => kinds.get(i) === "username");
        user = (pw ? users.filter((u) => precedes(u, pw)).pop() : null) ?? users[0] ?? null;
      }
      if (user) {
        setValue(user, username);
        filled++;
      }
    }
    if (!filled && totp && !passwords.length) {
      const code = inputs.find((i) => kinds.get(i) === "totp");
      if (code) filled += fillCode(code, totp, inputs);
    }
    if (filled) start.focus({ preventScroll: true });
    return filled;
  }

  /** A new password into the new-password field (from `anchor` on) and its confirmation. */
  function fillNewPassword(anchor, password) {
    const start = visible(anchor) ? anchor : firstField("password");
    if (!start || !password) return 0;
    const { passwords, kinds } = analyze(scopeOf(start));
    let targets = passwords.filter((p) => kinds.get(p) === "new-password");
    if (start.type === "password") targets = [start, ...targets.filter((t) => t !== start && precedes(start, t))];
    else if (!targets.length) targets = passwords.slice(-1);
    targets = targets.slice(0, 2);
    for (const t of targets) setValue(t, password);
    if (targets.length) start.focus({ preventScroll: true });
    return targets.length;
  }

  function fill({ mode, creds, anchor }) {
    const field = anchor === "menu" ? (menu?.field ?? lastMenuField) : anchor === "context" ? contextTarget : deepActive();
    if (anchor === "menu" && !field) return { filled: 0 };
    quietUntil = performance.now() + 800;
    const filled = mode === "new-password" ? fillNewPassword(field, creds?.password ?? "") : fillLogin(field, creds ?? {});
    quietUntil = performance.now() + 500;
    closeMenu();
    return { filled };
  }

  // ---------- The suggestions frame ----------

  function important(el, props) {
    for (const [k, v] of props) el.style.setProperty(k, v, "important");
  }

  const HOST = [
    ["all", "initial"],
    ["position", "fixed"],
    ["display", "block"],
    ["margin", "0"],
    ["padding", "0"],
    ["border", "0"],
    ["inset", "auto"],
    ["z-index", "2147483647"],
    ["overflow", "hidden"],
    ["border-radius", "8px"],
    ["background", "transparent"],
    ["opacity", "1"],
    ["visibility", "visible"],
    ["pointer-events", "auto"],
    ["color-scheme", "normal"],
    ["min-width", "0"],
    ["min-height", "0"],
    ["max-width", "none"],
    ["max-height", "none"],
  ];

  function estimate(kind, count) {
    if (kind === "new-password") return 118;
    return Math.min(10 + Math.max(1, count) * 48 + 46, 320);
  }

  /**
   * `above`: above the field when it fits (the browser's own list goes below). `takeFocus`: on a
   * field the browser lists passkeys for, the list takes the focus once loaded; the browser's own
   * list shows only while the field has the focus, so it closes and the two never overlap (there
   * is often no room above, as on GitHub's sign-in page).
   */
  async function openMenu(field, kind, { mode = null, select = -1, count = 1, above = false, takeFocus = false } = {}) {
    closeMenu();
    const attempt = { field };
    opening = attempt;
    const theme = matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
    const reply = await send({ t: "open", kind, mode, theme });
    if (opening !== attempt) return false;
    opening = null;
    if (!reply?.token || !field.isConnected) return false;

    const host = document.createElement("passw0rd-menu");
    const shadow = host.attachShadow({ mode: "closed" });
    const frame = document.createElement("iframe");
    const hash = new URLSearchParams({ token: reply.token, theme, select: String(select) });
    frame.src = `${api.runtime.getURL("menu/menu.html")}#${hash}`;
    frame.title = "Passw0rd suggestions";
    frame.tabIndex = -1;
    frame.setAttribute("allow", "clipboard-write");
    frame.setAttribute("scrolling", "no");
    important(frame, [
      ["all", "initial"],
      ["display", "block"],
      ["width", "100%"],
      ["height", "100%"],
      ["border", "0"],
      ["margin", "0"],
      ["padding", "0"],
      ["color-scheme", "normal"],
      ["opacity", "1"],
      ["visibility", "visible"],
    ]);
    shadow.append(frame);
    important(host, HOST);
    important(host, [["box-shadow", theme === "dark" ? "0 8px 16px rgba(0, 0, 0, 0.26)" : "0 8px 16px rgba(0, 0, 0, 0.14)"]]);
    host.setAttribute("popover", "manual");
    document.documentElement.append(host);
    try {
      host.showPopover();
    } catch {
      // Older browsers: z-index only.
    }
    menu = { token: reply.token, host, frame, field, kind, above, takeFocus, height: estimate(kind, count), rows: 0, index: select, placed: "", stableSince: Infinity, timer: 0 };
    if (takeFocus) {
      on(frame, "load", () => {
        if (menu?.frame === frame && deepActive() === field) frame.focus({ preventScroll: true });
      }, { once: true });
    }
    position();
    try {
      const from = menu.placedAbove ? "0 4px" : "0 -4px";
      host.animate([{ opacity: 0, translate: from }, { opacity: 1, translate: "0 0" }], { duration: 160, easing: "cubic-bezier(0, 0, 0, 1)" });
    } catch {
      // Appears at once.
    }
    menu.timer = setInterval(position, 120);
    return true;
  }

  function closeMenu({ refocus = false } = {}) {
    opening = null;
    const m = menu;
    if (!m) return;
    menu = null;
    lastMenuField = m.field;
    clearInterval(m.timer);
    try {
      m.host.hidePopover?.();
    } catch {
      // Not shown as a popover.
    }
    m.host.remove();
    send({ t: "closed", token: m.token });
    if (refocus && m.field.isConnected) {
      quietUntil = performance.now() + 300;
      m.field.focus({ preventScroll: true });
    }
  }

  function position() {
    const m = menu;
    if (!m) return;
    if (!visible(m.field)) return closeMenu();
    const r = m.field.getBoundingClientRect();
    const vw = document.documentElement.clientWidth || innerWidth;
    const vh = document.documentElement.clientHeight || innerHeight;
    if (r.bottom < 0 || r.top > vh || r.right < 0 || r.left > vw) return closeMenu();
    const width = Math.round(Math.min(Math.max(r.width, 300), 400, vw - 16));
    const left = Math.round(Math.max(8, Math.min(r.left, vw - width - 8)));
    const below = vh - r.bottom - 12;
    const above = r.top - 12;
    const fitsAbove = above >= Math.min(m.height, 160);
    const down = m.above ? !fitsAbove : below >= Math.min(m.height, 200) || below >= above;
    m.placedAbove = !down;
    const height = Math.round(Math.max(48, Math.min(m.height, down ? below : above)));
    const top = Math.round(down ? r.bottom + 4 : r.top - 4 - height);
    const placed = `${left},${top},${width},${height}`;
    if (placed === m.placed) return;
    m.placed = placed;
    m.stableSince = performance.now();
    important(m.host, [
      ["left", `${left}px`],
      ["top", `${top}px`],
      ["width", `${width}px`],
      ["height", `${height}px`],
    ]);
  }

  /** Is the menu really what the user sees? Asked before every fill. */
  function check(token) {
    const m = menu;
    if (!m || m.token !== token) return { ok: false, reason: "gone" };
    if (document.visibilityState !== "visible") return { ok: false, reason: "hidden" };
    if (performance.now() - m.stableSince < EARLY_MS) return { ok: false, reason: "early" };
    if (m.host.parentNode !== document.documentElement) return { ok: false, reason: "moved" };
    try {
      if (!m.host.matches(":popover-open")) return { ok: false, reason: "hidden" };
    } catch {
      // No popover support: the style checks below still apply.
    }
    for (const el of [m.host, m.frame]) {
      const s = getComputedStyle(el);
      const mask = s.maskImage || s.webkitMaskImage || "none";
      if (
        s.display === "none" ||
        s.visibility !== "visible" ||
        Number(s.opacity) < 1 ||
        s.filter !== "none" ||
        s.transform !== "none" ||
        (s.translate && s.translate !== "none" && s.translate !== "0px") ||
        s.clipPath !== "none" ||
        mask !== "none" ||
        s.mixBlendMode !== "normal" ||
        s.pointerEvents === "none"
      ) {
        return { ok: false, reason: "styled" };
      }
    }
    const r = m.host.getBoundingClientRect();
    if (r.width < 40 || r.height < 30) return { ok: false, reason: "small" };
    const vw = innerWidth;
    const vh = innerHeight;
    for (const [fx, fy] of [[0.5, 0.5], [0.1, 0.2], [0.9, 0.2], [0.1, 0.8], [0.9, 0.8]]) {
      const x = r.left + r.width * fx;
      const y = r.top + r.height * fy;
      if (x < 0 || y < 0 || x >= vw || y >= vh) continue;
      if (document.elementFromPoint(x, y) !== m.host) return { ok: false, reason: "covered" };
    }
    return { ok: true };
  }

  function menuOp(msg) {
    const m = menu;
    if (msg.op === "stale") {
      if (m && m.token === msg.token) closeMenu();
      return {};
    }
    if (!m || m.token !== msg.token) return { ok: false, reason: "gone" };
    switch (msg.op) {
      case "size":
        m.height = Math.max(40, Number(msg.height) || m.height);
        position();
        return {};
      case "rows":
        m.rows = Number(msg.n) || 0;
        m.index = Math.min(Number(msg.index ?? -1), m.rows - 1);
        return {};
      case "close":
        closeMenu({ refocus: !!msg.refocus });
        // A character typed while the list had the focus belongs in the field.
        if (msg.refocus && typeof msg.text === "string" && [...msg.text].length === 1 && deepActive() === m.field) {
          document.execCommand("insertText", false, msg.text);
        }
        return {};
      case "check":
        return check(msg.token);
      default:
        return {};
    }
  }

  // ---------- When to show it ----------

  const passkeyField = (el) => el instanceof HTMLInputElement && C.browserListsPasskeys(describe(el));

  /** reason: "focus" (only in focus mode, only with something to offer), "click" or "key". */
  async function maybeOpen(el, reason) {
    if (performance.now() < quietUntil) return;
    const kind = kindOfElement(el);
    if (!kind) return;
    const info = await send({ t: "field", kind });
    if (!info) return;
    prefs = { inlineMenu: info.menu };
    if (info.menu === "off") return;
    if (deepActive() !== el || menu?.field === el || opening?.field === el) return;
    const useful =
      kind === "new-password" ? info.generator : info.count > 0 || (reason !== "focus" && info.phase === "locked");
    if (passkeyField(el)) {
      // The browser lists passkeys under this field itself (and owns its arrow keys): offer
      // Passw0rd's list from a button in the field instead of opening over the browser's.
      if (useful || info.phase === "locked") showButton(el, kind, info.count);
      return;
    }
    if (reason === "focus" && info.menu !== "focus") return;
    if (useful) openMenu(el, kind, { count: info.count, select: reason === "key" ? 0 : -1 });
  }

  async function openFromBackground({ anchor, mode }) {
    let field = anchor === "context" ? contextTarget : deepActive();
    if (!visible(field)) field = firstField(mode === "generator" ? "password" : undefined);
    if (!field) return { opened: false };
    const kind = mode === "generator" ? "new-password" : kindOfElement(field);
    if (!kind) return { opened: false };
    if (deepActive() !== field) {
      quietUntil = performance.now() + 400;
      field.focus();
    }
    const passkey = passkeyField(field);
    return { opened: await openMenu(field, kind, { mode, select: 0, above: passkey, takeFocus: passkey }) };
  }

  // ---------- The button in fields where the browser shows its own passkey list ----------

  let button = null;

  function showButton(field, kind, count) {
    if (button?.field === field) return;
    hideButton();
    const host = document.createElement("passw0rd-button");
    const shadow = host.attachShadow({ mode: "closed" });
    const style = document.createElement("style");
    style.textContent = `
      div { all: initial; display: grid; place-items: center; width: 100%; height: 100%; border-radius: 4px; cursor: pointer; }
      div:hover { background: rgba(128, 128, 128, 0.18); }
      div:active { background: rgba(128, 128, 128, 0.28); }
      img { width: 16px; height: 16px; pointer-events: none; }`;
    const face = document.createElement("div");
    face.setAttribute("role", "button");
    face.setAttribute("aria-label", "Passw0rd: logins for this site");
    face.title = "Passw0rd: logins for this site";
    const img = document.createElement("img");
    img.src = api.runtime.getURL("icons/icon-48.png");
    img.alt = "";
    face.append(img);
    shadow.append(style, face);
    // Keep the focus (and the caret) in the field.
    face.addEventListener("mousedown", (e) => {
      e.preventDefault();
      e.stopPropagation();
    });
    face.addEventListener("click", (e) => {
      e.stopPropagation();
      if (!e.isTrusted) return;
      if (menu?.field === field) return closeMenu({ refocus: document.activeElement === menu.host });
      openMenu(field, kind, { count, select: -1, above: true, takeFocus: true });
    });
    important(host, [
      ...HOST,
      ["width", "24px"],
      ["height", "24px"],
      ["border-radius", "4px"],
      ["background", "transparent"],
    ]);
    host.setAttribute("popover", "manual");
    document.documentElement.append(host);
    try {
      host.showPopover();
    } catch {
      // z-index only.
    }
    button = { host, field, timer: setInterval(placeButton, 150) };
    placeButton();
  }

  function placeButton() {
    const b = button;
    if (!b) return;
    if (!visible(b.field) || (deepActive() !== b.field && document.activeElement !== menu?.host)) return hideButton();
    const r = b.field.getBoundingClientRect();
    const size = Math.max(16, Math.min(24, Math.round(r.height - 4)));
    important(b.host, [
      ["left", `${Math.round(r.right - size - 6)}px`],
      ["top", `${Math.round(r.top + (r.height - size) / 2)}px`],
      ["width", `${size}px`],
      ["height", `${size}px`],
    ]);
  }

  function hideButton() {
    const b = button;
    if (!b) return;
    button = null;
    clearInterval(b.timer);
    try {
      b.host.hidePopover?.();
    } catch {
      // Not a popover.
    }
    b.host.remove();
  }

  function probe() {
    const all = inputsIn(document).filter(visible);
    let fields = all.some((i) => i.type === "password") ? 1 : 0;
    if (!fields) for (const i of all.slice(0, 40)) if (kindOfElement(i)) { fields = 1; break; }
    return { fields, focused: kindOfElement(deepActive()) };
  }

  // ---------- Events ----------

  on(document, "focusin", (e) => {
    const el = deepTarget(e);
    // Back in the field from a list that took the focus: the browser's passkey list returns there.
    // (Not during a fill, which focuses the fields it sets.)
    if (menu?.takeFocus && el === menu.field && performance.now() >= quietUntil) return closeMenu();
    if (menu && (el === menu.field || el === menu.host)) return;
    if (menu) closeMenu();
    if (button && el !== button.field) hideButton();
    if (el instanceof HTMLInputElement) maybeOpen(el, "focus");
  }, { capture: true });

  on(document, "focusout", () => {
    if (!menu && !button) return;
    setTimeout(() => {
      // Focus inside the suggestions shows as their host (the shadow root is closed).
      const inMenu = menu && document.activeElement === menu.host;
      if (menu && deepActive() !== menu.field && !inMenu) closeMenu();
      if (button && deepActive() !== button.field && !inMenu) hideButton();
    }, 0);
  }, { capture: true });

  on(window, "blur", () => {
    setTimeout(() => {
      if (menu && document.activeElement !== menu.host) closeMenu();
    }, 0);
  });

  on(document, "click", (e) => {
    if (!e.isTrusted) return;
    const el = deepTarget(e);
    if (el instanceof HTMLInputElement && el === deepActive() && menu?.field !== el && prefs.inlineMenu !== "off") maybeOpen(el, "click");
  }, { capture: true });

  on(document, "keydown", (e) => {
    if (!e.isTrusted) return;
    const el = deepTarget(e);
    const m = menu;
    if (m && el === m.field) {
      switch (e.key) {
        case "ArrowDown":
        case "ArrowUp":
          if (m.rows > 0) {
            m.index = e.key === "ArrowDown" ? (m.index + 1) % m.rows : m.index <= 0 ? m.rows - 1 : m.index - 1;
            send({ t: "select", token: m.token, index: m.index });
          }
          e.preventDefault();
          e.stopPropagation();
          return;
        case "Enter":
          if (m.rows > 0 && m.index >= 0) {
            e.preventDefault();
            e.stopPropagation();
            send({ t: "activate", token: m.token, index: m.index });
          }
          return;
        case "Escape":
          e.preventDefault();
          e.stopPropagation();
          closeMenu();
          return;
        case "Tab":
          closeMenu();
          return;
        default:
          return;
      }
    }
    if (!m && e.key === "ArrowDown" && !e.ctrlKey && !e.metaKey && !e.shiftKey && el instanceof HTMLInputElement && el === deepActive() && prefs.inlineMenu !== "off") {
      maybeOpen(el, "key");
    }
  }, { capture: true });

  on(document, "input", (e) => {
    const m = menu;
    if (!m || !e.isTrusted || deepTarget(e) !== m.field || m.kind !== "username") return;
    send({ t: "filter", token: m.token, text: m.field.value });
  }, { capture: true });

  on(document, "contextmenu", (e) => {
    contextTarget = deepTarget(e);
  }, { capture: true });

  on(window, "scroll", () => menu && requestAnimationFrame(position), { capture: true, passive: true });
  on(window, "resize", () => menu && requestAnimationFrame(position), { passive: true });
  on(document, "visibilitychange", () => {
    if (!document.hidden) return;
    closeMenu();
    hideButton();
  });
  on(window, "pagehide", () => {
    closeMenu();
    hideButton();
  });

  function onMessage(msg, sender, sendResponse) {
    if (sender?.id !== api.runtime.id) return false;
    switch (msg?.t) {
      case "probe":
        sendResponse(probe());
        return false;
      case "fill":
        sendResponse(fill(msg));
        return false;
      case "menu":
        sendResponse(menuOp(msg));
        return false;
      case "open-menu":
        openFromBackground(msg).then(sendResponse, () => sendResponse({ opened: false }));
        return true;
      default:
        return false;
    }
  }
  api.runtime.onMessage.addListener(onMessage);

  function teardown() {
    life.abort();
    closeMenu();
    hideButton();
    try {
      api.runtime.onMessage.removeListener(onMessage);
    } catch {
      // The old extension context is gone.
    }
    if (globalThis.__passw0rd === self) delete globalThis.__passw0rd;
  }
  const self = { teardown };
  globalThis.__passw0rd = self;

  // A field that already has the focus (autofocus) when the page finishes loading.
  const active = deepActive();
  if (active instanceof HTMLInputElement) maybeOpen(active, "focus");
})();
