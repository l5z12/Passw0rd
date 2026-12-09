// Segoe Fluent Icons code points (the icon font Windows 11 and the Passw0rd app use). Kept as
// numbers and turned into text at run time, so no invisible private-use characters sit in the
// source.
// SPDX-License-Identifier: GPL-3.0-only

export const G = {
  search: 0xe721,
  settings: 0xe713,
  copy: 0xe8c8,
  refresh: 0xe72c,
  lock: 0xe72e,
  unlock: 0xe785,
  contact: 0xe77b,
  globe: 0xe774,
  key: 0xe8d7,
  openWindow: 0xe8a7,
  openPane: 0xe8a0,
  info: 0xe946,
  warning: 0xe7ba,
  error: 0xea39,
  check: 0xe73e,
  chevronDown: 0xe70d,
  chevronRight: 0xe76c,
  cancel: 0xe711,
  clock: 0xe823,
  shield: 0xea18,
  link: 0xe71b,
  list: 0xe8fd,
  tag: 0xe8ec,
  more: 0xe712,
  keyboard: 0xe765,
  library: 0xe8f1,
  extension: 0xea86,
  passwordKey: 0xe8d7,
  paste: 0xe77f,
  add: 0xe710,
};

export const glyph = (code) => String.fromCharCode(code);

/** A `<span class="glyph">` showing the icon (hidden from screen readers). */
export function icon(code, className = "") {
  const s = document.createElement("span");
  s.className = className ? `glyph ${className}` : "glyph";
  s.setAttribute("aria-hidden", "true");
  s.textContent = glyph(code);
  return s;
}
