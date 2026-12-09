// What Passw0rd's answers mean for the person using the extension (error codes from
// docs/BROWSER.md and the extension's own).
// SPDX-License-Identifier: GPL-3.0-only

export const TEXT = {
  not_running:
    "Passw0rd isn't running, or browser integration is off. Start Passw0rd and turn on Settings › Browser integration.",
  not_installed: "Passw0rd isn't set up for this browser yet. In Passw0rd, turn on Settings › Browser integration.",
  untrusted:
    "The Passw0rd connection is served by another program. Passw0rd's data is safe; check this computer for unwanted software.",
  version: "Update Passw0rd or this extension; their versions don't match.",
  desktop_changed:
    "Passw0rd's key changed since this browser was paired. If you reinstalled Passw0rd or reset its data, pair again. Otherwise something may be posing as Passw0rd.",
  not_paired: "This browser isn't paired with Passw0rd.",
  unsupported_page: "Passw0rd fills only web pages (http and https).",
  not_matching: "This login isn't saved for this site.",
  reprompt: "This login asks for the master password. Fill or copy it from Passw0rd.",
  hidden: "An organization hides this login's password.",
  insecure_page:
    "This login is saved for https://, but this page uses plain http://, where anyone on the network could read it. Open the site's https:// address instead.",
  fill_limit: "Passw0rd didn't allow more fills right now. Many different logins in a short time need your OK in Passw0rd.",
  not_found: "That login isn't in an unlocked vault any more.",
  no_fields: "No login fields found on this page.",
  no_password_field: "No password field found on this page.",
  not_visible: "Passw0rd's suggestions weren't fully visible, so nothing was filled. Try again.",
  locked: "Passw0rd is locked.",
};

export const TITLE = {
  not_running: "Passw0rd isn't running",
  not_installed: "Set up Passw0rd for this browser",
  untrusted: "Connection refused",
  version: "Versions don't match",
  desktop_changed: "Passw0rd's key changed",
};

export function textOf(error) {
  if (!error) return "";
  return TEXT[error.code] ?? error.message ?? String(error);
}

/** Errors about the connection itself (shown instead of the vault), not about one request. */
export const CONNECTION_ERRORS = new Set(["not_running", "not_installed", "untrusted", "version", "desktop_changed"]);

/** "Password copied. Passw0rd clears it from the clipboard in 30 s." */
export function copiedText(field, clearsAfter) {
  const what = { username: "Username", password: "Password", totp: "Verification code" }[field] ?? "Copied";
  return clearsAfter > 0 ? `${what} copied. Passw0rd clears it from the clipboard in ${clearsAfter} s.` : `${what} copied.`;
}
