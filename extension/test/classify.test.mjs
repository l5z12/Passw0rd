// What the content script takes each field for (node --test extension/test).
// SPDX-License-Identifier: GPL-3.0-only

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import vm from "node:vm";

const source = readFileSync(new URL("../src/content/classify.js", import.meta.url), "utf8");
const context = {};
vm.runInNewContext(source, context);
const { kindOf, browserListsPasskeys } = context.passw0rdClassify;

const field = (props) => ({ type: "text", autocomplete: "", name: "", id: "", placeholder: "", label: "", aria: "", maxLength: -1, inputMode: "", ...props });
const ctx = (props = {}) => ({ passwords: 0, passwordIndex: -1, passwordHints: [], texts: 1, beforePassword: false, lastBeforePassword: false, singleCharGroup: false, ...props });

test("a sign-in form: username and current password", () => {
  const form = { passwords: 1, texts: 1 };
  assert.equal(kindOf(field({ name: "login", id: "login_field" }), ctx({ ...form, beforePassword: true, lastBeforePassword: true })), "username");
  assert.equal(kindOf(field({ type: "password", name: "password" }), ctx({ ...form, passwordIndex: 0 })), "password");
  // No hints at all: the text field right before the password field.
  assert.equal(kindOf(field({ name: "f1" }), ctx({ ...form, beforePassword: true, lastBeforePassword: true })), "username");
  // A field after the password (a "remember me" text, a captcha) is not the username.
  assert.equal(kindOf(field({ name: "captcha" }), ctx(form)), null);
});

test("autocomplete attributes win", () => {
  assert.equal(kindOf(field({ autocomplete: "username" }), ctx({ passwords: 1 })), "username");
  assert.equal(kindOf(field({ type: "password", autocomplete: "new-password", name: "password" }), ctx({ passwords: 1, passwordIndex: 0 })), "new-password");
  assert.equal(kindOf(field({ type: "password", autocomplete: "current-password", name: "newpass" }), ctx({ passwords: 2, passwordIndex: 0 })), "password");
  assert.equal(kindOf(field({ autocomplete: "one-time-code", inputMode: "numeric" }), ctx()), "totp");
});

test("sign-up and change-password forms", () => {
  // Password and confirmation: both new.
  const signUp = { passwords: 2, texts: 2 };
  assert.equal(kindOf(field({ type: "password", name: "password" }), ctx({ ...signUp, passwordIndex: 0, passwordHints: ["confirm"] })), "new-password");
  assert.equal(kindOf(field({ type: "password", name: "password_confirmation" }), ctx({ ...signUp, passwordIndex: 1, passwordHints: [""] })), "new-password");
  // Current and new.
  assert.equal(kindOf(field({ type: "password", name: "password" }), ctx({ ...signUp, passwordIndex: 0, passwordHints: ["new"] })), "password");
  assert.equal(kindOf(field({ type: "password", name: "pw" }), ctx({ ...signUp, passwordIndex: 0, passwordHints: [""] })), "new-password");
  assert.equal(kindOf(field({ type: "password", name: "confirm_password" }), ctx({ ...signUp, passwordIndex: 1, passwordHints: [""] })), "new-password");
  // Current, new, confirm.
  const change = { passwords: 3, texts: 0 };
  assert.equal(kindOf(field({ type: "password", name: "p1" }), ctx({ ...change, passwordIndex: 0 })), "password");
  assert.equal(kindOf(field({ type: "password", name: "p2" }), ctx({ ...change, passwordIndex: 1 })), "new-password");
  assert.equal(kindOf(field({ type: "password", name: "old_password" }), ctx({ ...change, passwordIndex: 2 })), "password");
  // Two fields, one says current: the other is the new one.
  assert.equal(kindOf(field({ type: "password", name: "pw2" }), ctx({ passwords: 2, passwordIndex: 1, passwordHints: ["current"] })), "new-password");
});

test("username-first sign-in steps", () => {
  assert.equal(kindOf(field({ type: "email", name: "identifier" }), ctx({ texts: 1 })), "username");
  assert.equal(kindOf(field({ name: "loginfmt", placeholder: "Email, phone, or Skype" }), ctx({ texts: 1 })), "username");
  assert.equal(kindOf(field({ placeholder: "Email address" }), ctx({ texts: 1 })), "username");
  // An address form with an email field among many is not a sign-in.
  assert.equal(kindOf(field({ type: "email", name: "email" }), ctx({ texts: 8 })), null);
});

test("verification codes", () => {
  assert.equal(kindOf(field({ name: "otp", maxLength: 6 }), ctx()), "totp");
  assert.equal(kindOf(field({ id: "app_totp", inputMode: "numeric" }), ctx()), "totp");
  assert.equal(kindOf(field({ label: "Enter the 6-digit code", maxLength: 6 }), ctx()), "totp");
  // One box per digit.
  assert.equal(kindOf(field({ maxLength: 1, inputMode: "numeric" }), ctx({ texts: 6, singleCharGroup: true })), "totp");
  // Codes that aren't sign-in codes.
  assert.equal(kindOf(field({ name: "postal_code", maxLength: 10 }), ctx()), null);
  assert.equal(kindOf(field({ name: "promo_code" }), ctx()), null);
  assert.equal(kindOf(field({ name: "phone_code", type: "tel" }), ctx()), null);
  // A code field next to a password field isn't a 2FA step.
  assert.equal(kindOf(field({ name: "code", maxLength: 6 }), ctx({ passwords: 1 })), null);
});

test("fields that are not for logins", () => {
  assert.equal(kindOf(field({ type: "search", name: "q" }), ctx({ passwords: 1 })), null);
  assert.equal(kindOf(field({ type: "checkbox", name: "remember" }), ctx({ passwords: 1 })), null);
  assert.equal(kindOf(field({ name: "first_name" }), ctx({ texts: 1 })), null);
  assert.equal(kindOf(field({ name: "search", placeholder: "Search" }), ctx({ texts: 1 })), null);
  assert.equal(kindOf(field({ type: "number", name: "quantity" }), ctx()), null);
  assert.equal(kindOf(field({ name: "comment" }), ctx({ texts: 1 })), null);
});

test("fields the browser lists passkeys for", () => {
  assert.equal(browserListsPasskeys(field({ autocomplete: "username webauthn" })), true);
  assert.equal(browserListsPasskeys(field({ autocomplete: "WEBAUTHN" })), true);
  assert.equal(browserListsPasskeys(field({ autocomplete: "username" })), false);
  // Still a username field for filling.
  assert.equal(kindOf(field({ autocomplete: "username webauthn" }), ctx({ texts: 1 })), "username");
});
