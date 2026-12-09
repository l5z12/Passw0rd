// Uses the Windows accent colour that Passw0rd reports (status → accent) on the extension's
// pages, the way WinUI picks it: a darker shade on light backgrounds, a lighter one on dark.
// SPDX-License-Identifier: GPL-3.0-only

import { api } from "./api.js";

const HEX = /^#[0-9a-f]{6}$/i;

function apply(root, palette) {
  if (!palette || !HEX.test(palette.base ?? "")) return;
  const [l1, l2, l3] = palette.light ?? [];
  const [d1, d2] = palette.dark ?? [];
  const set = (name, value) => HEX.test(value ?? "") && root.style.setProperty(name, value);
  // AccentFillColorDefault / AccentTextFillColorPrimary in WinUI's light and dark themes.
  set("--accent-on-light", d1);
  set("--accent-text-on-light", d2);
  set("--accent-on-dark", l2);
  set("--accent-text-on-dark", l3);
  set("--accent-base", palette.base);
  set("--accent-light1", l1);
}

/** Applies the stored accent now and whenever Passw0rd reports another one. */
export async function useAccent(root = document.documentElement) {
  // Transitions start after the first frames, so controls appear in their saved state at once.
  setTimeout(() => root.classList.add("ready"), 300);
  try {
    const { accent } = await api.storage.local.get("accent");
    apply(root, accent);
  } catch {
    // Fluent's default blue stays.
  }
  api.storage.onChanged.addListener((changes, area) => {
    if (area === "local" && changes.accent) apply(root, changes.accent.newValue);
  });
}
