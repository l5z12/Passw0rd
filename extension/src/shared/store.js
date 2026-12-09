// What the extension keeps to talk to Passw0rd: its static key pair (private key not
// extractable), a random client id and the paired desktop's public key. All of it lives in the
// extension's own IndexedDB: content scripts share `storage.local` but not this database, so
// code running in a web page's process can't read the key or swap the pinned desktop key.
// SPDX-License-Identifier: GPL-3.0-only

import { generateKeyPair, fromBase64 } from "./crypto.js";

const api = globalThis.browser ?? globalThis.chrome;
const DB = "passw0rd";
const STORE = "keys";

function openDb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function run(mode, fn) {
  const db = await openDb();
  try {
    return await new Promise((resolve, reject) => {
      const t = db.transaction(STORE, mode);
      const req = fn(t.objectStore(STORE));
      t.oncomplete = () => resolve(req?.result);
      t.onerror = () => reject(t.error);
    });
  } finally {
    db.close();
  }
}

const get = (key) => run("readonly", (s) => s.get(key));
const put = (key, value) => run("readwrite", (s) => s.put(value, key));
const remove = (key) => run("readwrite", (s) => s.delete(key));

/** Earlier builds kept the client id and desktop key in storage.local: move them once. */
let migrated = null;
function migrate() {
  migrated ??= (async () => {
    const old = await api.storage.local.get(["clientId", "desktopKey"]);
    if (old.clientId && !(await get("clientId"))) await put("clientId", old.clientId);
    if (old.desktopKey && !(await get("desktopKey"))) await put("desktopKey", fromBase64(old.desktopKey));
    if (old.clientId || old.desktopKey) await api.storage.local.remove(["clientId", "desktopKey"]);
  })().catch(() => {});
  return migrated;
}

/** The extension's static key pair, made on first use. */
export async function staticKeyPair() {
  let pair = await get("static");
  if (!pair) {
    pair = await generateKeyPair();
    await put("static", pair);
  }
  return pair;
}

/** Forgets the key pair and the paired desktop: the next connection pairs again. */
export async function reset() {
  await migrate();
  await remove("static");
  await remove("desktopKey");
}

export async function clientId() {
  await migrate();
  let id = await get("clientId");
  if (!id) {
    id = crypto.randomUUID();
    await put("clientId", id);
  }
  return id;
}

export async function desktopKey() {
  await migrate();
  const raw = await get("desktopKey");
  return raw ? new Uint8Array(raw) : null;
}

export async function setDesktopKey(raw) {
  await put("desktopKey", new Uint8Array(raw));
}
