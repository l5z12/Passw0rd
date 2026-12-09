// The real content scripts in a real browser engine: headless Edge (or Chrome) opens
// content-page.html, which plays the background's part, and the RESULTS it prints are checked
// here. Headless, so no window opens. Run with: node extension/test/content-browser.mjs
// SPDX-License-Identifier: GPL-3.0-only

import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { extname, join, normalize, sep } from "node:path";
import { fileURLToPath } from "node:url";

const here = fileURLToPath(new URL(".", import.meta.url));
const src = normalize(join(here, "..", "src"));
const browsers = [
  process.env.PASSW0RD_TEST_BROWSER,
  "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
  "C:/Program Files/Microsoft/Edge/Application/msedge.exe",
  "C:/Program Files/Google/Chrome/Application/chrome.exe",
].filter(Boolean);
const browser = browsers.find((b) => existsSync(b));
if (!browser) {
  console.log("No Edge or Chrome found: skipped");
  process.exit(0);
}

const server = createServer(async (req, res) => {
  const path = new URL(req.url, "http://x").pathname;
  try {
    const file = path === "/" ? join(here, "content-page.html") : normalize(join(src, decodeURIComponent(path)));
    if (path !== "/" && !file.startsWith(src + sep)) throw new Error("outside");
    const body = await readFile(file);
    res.writeHead(200, { "content-type": extname(file) === ".js" ? "text/javascript" : "text/html" });
    res.end(body);
  } catch {
    res.writeHead(404);
    res.end();
  }
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const { port } = server.address();
const profile = mkdtempSync(join(tmpdir(), "passw0rd-content-"));

const dom = await new Promise((resolve, reject) => {
  execFile(
    browser,
    ["--headless=new", "--disable-gpu", "--no-first-run", `--user-data-dir=${profile}`, "--virtual-time-budget=12000", "--window-size=1000,900", "--dump-dom", `http://127.0.0.1:${port}/`],
    { timeout: 90_000, maxBuffer: 8 << 20 },
    (err, stdout) => (err && !stdout ? reject(err) : resolve(stdout)),
  );
});
server.close();
rmSync(profile, { recursive: true, force: true });

const line = dom.match(/RESULTS (\{.*\})/);
assert.ok(line, `no results: ${dom.match(/ERROR [^<]*/)?.[0] ?? "the page didn't finish"}`);
const r = JSON.parse(line[1].replaceAll("&quot;", '"').replaceAll("&amp;", "&"));

assert.deepEqual(r.fieldMsg, { t: "field", kind: "username" });
assert.equal(r.hostExists && r.popoverOpen && r.shadowHidden, true, "the suggestions frame is a closed, open popover");
assert.deepEqual(r.probe, { fields: 1, focused: "username" });
assert.deepEqual(r.checkEarly, { ok: false, reason: "early" });
assert.deepEqual(r.checkLater, { ok: true });
assert.deepEqual(r.checkCovered, { ok: false, reason: "covered" });
assert.deepEqual(r.checkStyled, { ok: false, reason: "styled" });
assert.deepEqual(r.fill, { filled: 2 });
assert.deepEqual(r.values, { u: "octocat", p: "hunter2" });
assert.equal(r.reactSaw, "", "the value is set past the page's own setter, as typing does");
assert.equal(r.inputEvents, 1);
assert.equal(r.menuClosed && r.closedMsg, true);
assert.equal(r.signupKind, "new-password");
assert.deepEqual(r.signup, ["N3w!pass", "N3w!pass", ""]);
assert.equal(r.otpKind, "totp");
assert.equal(r.otp, "123456");
assert.equal(r.firstStepKind, "username");
assert.equal(r.searchAsked, false);
assert.equal(r.untrustedKeyIgnored, true);
assert.equal(r.passkeyButton, true, "a Passw0rd button in a field the browser lists passkeys for");
assert.equal(r.passkeyNoAutoOpen, true, "no list of its own over the browser's");
assert.equal(r.passkeyFakeClickIgnored, true);
assert.deepEqual(r.passkeyShortcut, { opened: true });
assert.equal(r.passkeyMenuAbove, true, "the list opens above the field");
assert.equal(r.passkeyMenuFocused, true, "the list takes the focus, so the browser's own list closes");
assert.equal(r.passkeyTypedIntoField, true, "a key typed in the list goes to the field");
assert.equal(r.passkeyClosedOnReturn, true, "back in the field, the list closes");
assert.equal(r.passkeyButtonGone, true);
console.log("CONTENT SCRIPT OK");
