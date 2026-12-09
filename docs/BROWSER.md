# Browser extension

Passw0rd includes a Chromium (Chrome, Edge, Brave) and Firefox extension that fills logins directly from the desktop app's unlocked vaults without storing vault data in the browser.

## Setup

1. Turn on **Settings › Browser integration** in Passw0rd.
2. Build the extension (`pwsh -File build/extension.ps1`) and load:
   - **Chromium:** `extension/dist/chromium` as an unpacked extension (`chrome://extensions` / `edge://extensions`, Developer Mode on).
   - **Firefox:** `extension/dist/firefox/manifest.json` as a temporary add-on (`about:debugging`).
3. Click **Pair** in the extension, verify the 80-bit pairing code matches Passw0rd, and approve (plus Windows Hello when enabled).

## Features

- **In-page suggestions** under login, password-generation, and 2FA fields (with an in-field button on passkey-autofill fields so browser passkey lists aren't overlapped).
- **Toolbar popup, side panel/sidebar, right-click menu, and shortcuts** (`Ctrl+Shift+L` to fill, `Ctrl+Shift+9` to generate).
- **Optional browser-saving toggle** on the Options page to turn off the browser's built-in password saving prompt.

## Security model

- **End-to-end encrypted channel:** Extension and desktop perform a mutually authenticated P-256 handshake (static + ephemeral keys) and communicate over AES-256-GCM with per-message counters. Pairing codes are 80-bit hashes of both static keys, and pairings are signed by Windows Hello when available.
- **Strict fill & copy rules:** Refuses non-`http(s)` pages, non-matching sites (unless explicitly picked and confirmed), `https://` logins on plain `http://` pages, master-password-reprompt items, organization-hidden passwords, and bursts past the fill limit (5 distinct logins / 10 min or 20 / day without approval). Passwords copied from the extension go straight to the Windows clipboard from the desktop app.
- **Page isolation:** In-page suggestions render in an isolated extension frame that pages cannot read or click, using browser-verified frame origins, visibility/delay anti-clickjacking checks, and non-extractable keys stored out of page reach.
