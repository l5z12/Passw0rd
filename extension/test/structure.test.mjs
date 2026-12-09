// Every file the manifests and pages refer to exists, imports resolve, the two manifests agree,
// and no source file holds raw icon-font characters (node --test extension/test).
// SPDX-License-Identifier: GPL-3.0-only

import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const src = join(root, "src");
// Made by build/extension.ps1.
const BUILT = new Set(["popup/panel.html", "icons/icon-24.png", "icons/icon-48.png", "icons/icon-256.png", "LICENSE"]);

const manifest = (name) => JSON.parse(readFileSync(join(root, "manifests", `${name}.json`), "utf8"));

function files(dir) {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? files(join(dir, e.name)) : [join(dir, e.name)]));
}

function referenced(m) {
  const out = [
    m.background.service_worker ?? m.background.scripts[0],
    m.action.default_popup,
    m.options_ui.page,
    m.side_panel?.default_path,
    m.sidebar_action?.default_panel,
    ...m.content_scripts.flatMap((c) => c.js),
    ...m.web_accessible_resources.flatMap((w) => w.resources),
    ...Object.values(m.icons),
    ...Object.values(m.action.default_icon),
  ];
  return out.filter(Boolean);
}

for (const name of ["chromium", "firefox"]) {
  test(`${name} manifest: every file exists`, () => {
    for (const path of referenced(manifest(name))) {
      assert.ok(BUILT.has(path) || existsSync(join(src, path)), `${name}: ${path}`);
    }
  });
}

test("the manifests agree on everything but browser specifics", () => {
  const c = manifest("chromium");
  const f = manifest("firefox");
  for (const key of ["name", "version", "description", "host_permissions", "optional_permissions", "content_scripts", "options_ui", "icons"]) {
    assert.deepEqual(f[key], c[key], key);
  }
  assert.equal(c.action.default_popup, f.action.default_popup);
  assert.deepEqual(c.web_accessible_resources[0].resources, f.web_accessible_resources[0].resources);
  for (const cmd of ["fill-login", "generate-password"]) assert.deepEqual(f.commands[cmd], c.commands[cmd]);
});

test("pages and modules refer only to files that exist", () => {
  for (const file of files(src)) {
    const text = readFileSync(file, "utf8");
    const rel = relative(src, file).replaceAll("\\", "/");
    const refs = [];
    if (file.endsWith(".js")) for (const m of text.matchAll(/^\s*(?:import|export)\s[^;]*?from\s+"([^"]+)"/gm)) refs.push(m[1]);
    if (file.endsWith(".html")) for (const m of text.matchAll(/(?:src|href)="([^"#:]+)"/g)) refs.push(m[1]);
    for (const ref of refs) {
      const target = relative(src, resolve(dirname(file), ref)).replaceAll("\\", "/");
      assert.ok(BUILT.has(target) || existsSync(join(src, target)), `${rel} → ${ref}`);
    }
  }
});

test("no raw Segoe Fluent Icons characters in the sources", () => {
  for (const file of files(src)) {
    const text = readFileSync(file, "utf8");
    assert.ok(!/[-]/.test(text), `${relative(src, file)} has a private-use character; use a code point or &#x...;`);
  }
});
