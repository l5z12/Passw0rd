// The browser's extension API and small helpers shared by every page of the extension.
// SPDX-License-Identifier: GPL-3.0-only

export const api = globalThis.browser ?? globalThis.chrome;

/** Firefox: sidebar instead of side panel, `menus.onShown`, no `_favicon`. */
export const isFirefox = Boolean(api?.runtime?.getURL?.("")?.startsWith("moz-extension:"));

/** The URL if it is a web page Passw0rd can fill (http or https), else null. */
export function webUrl(url) {
  try {
    const u = new URL(url ?? "");
    return u.protocol === "https:" || u.protocol === "http:" ? u : null;
  } catch {
    return null;
  }
}

export function hostOf(url) {
  return webUrl(url)?.host ?? "";
}

export function originOf(url) {
  return webUrl(url)?.origin ?? "";
}

export function browserName() {
  const ua = navigator.userAgent;
  if (/Edg\//.test(ua)) return "Microsoft Edge";
  if (/Firefox\//.test(ua)) return "Firefox";
  if (/OPR\//.test(ua)) return "Opera";
  if (navigator.brave || /Brave/.test(ua)) return "Brave";
  return "Chrome";
}

/** A site icon from the browser's own favicon cache (Chromium); no network request. */
export function faviconUrl(pageUrl, size = 32) {
  if (isFirefox || !webUrl(pageUrl)) return "";
  const u = new URL(api.runtime.getURL("/_favicon/"));
  u.searchParams.set("pageUrl", pageUrl);
  u.searchParams.set("size", String(size));
  return u.href;
}
