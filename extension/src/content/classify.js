// What an input field is for: "username", "password" (the current one), "new-password", "totp"
// or nothing. Content scripts can't be modules, so this is a classic script that leaves one
// global for autofill.js; `kindOf` works on plain descriptions, which extension/test runs under
// Node.
// SPDX-License-Identifier: GPL-3.0-only

// eslint-disable-next-line no-var
var passw0rdClassify = (() => {
  const TEXTY = new Set(["text", "email", "tel", "number", ""]);
  const USER = /user|login|logon|sign.?in|e-?mail|account|identifier|phone|mobile|benutzer|courriel|utilisateur|usuario|correo|nutzer|kennung|anmelde/i;
  const NOT_USER = /search|query|captcha|promo|coupon|voucher|first.?name|last.?name|full.?name|given|family|address|street|city|postal|zip|company|organi[sz]ation|title|subject|message|comment|amount|quantity|card|cvc|cvv|otp|one.?time|code|\bpin\b/i;
  // Hints that name a sign-in field even next to words like "address" ("Email address").
  const SURE_USER = /user|login|logon|e-?mail|identifier|benutzer|courriel|utilisateur|usuario|correo|nutzer|kennung|anmelde/i;
  const NEW = /new|create|choose|register|sign.?up|neu|nouveau|nuevo/i;
  const CONFIRM = /confirm|repeat|retype|re-?enter|again|verify|wiederhol|bestätig|confirmer/i;
  const CURRENT = /current|old|existing|actuel|aktuell|bisherig/i;
  const OTP = /one.?time|otp|totp|2fa|mfa|two.?factor|second.?factor|verification.?code|security.?code|auth(entication|enticator)?.?code|passcode|sms.?code|login.?code|token|\bcode\b/i;
  const NOT_OTP = /postal|zip|promo|coupon|voucher|captcha|country|area|discount|gift|referral|invite|tel(ephone)?|phone|cvc|cvv|card|search|redeem/i;

  const hints = (d) => `${d.name} ${d.id} ${d.placeholder} ${d.label} ${d.aria}`.toLowerCase();
  const tokens = (d) => new Set(String(d.autocomplete || "").toLowerCase().split(/\s+/).filter(Boolean));

  /** "current" | "new" | "confirm" (repeating a new one) | "" from a password field's own hints. */
  function passwordHint(d) {
    const ac = tokens(d);
    if (ac.has("new-password")) return "new";
    if (ac.has("current-password")) return "current";
    const h = hints(d);
    if (CURRENT.test(h)) return "current";
    if (CONFIRM.test(h)) return "confirm";
    if (NEW.test(h)) return "new";
    return "";
  }

  /**
   * `d`: { type, autocomplete, name, id, placeholder, label, aria, maxLength, inputMode }.
   * `ctx`: about the field's form (or the part of the page around it):
   *   passwords — visible password fields; passwordIndex — this one's place among them;
   *   passwordHints — passwordHint() of each; texts — visible text fields;
   *   beforePassword — this text field comes before the first password field;
   *   lastBeforePassword — and it is the last such text field;
   *   singleCharGroup — it is one of four or more one-character fields side by side.
   */
  function kindOf(d, ctx) {
    const type = String(d.type || "text").toLowerCase();
    const ac = tokens(d);
    if (ac.has("one-time-code")) return "totp";
    if (type === "password") {
      const own = passwordHint(d);
      if (own === "new" || own === "confirm") return "new-password";
      if (own === "current") return "password";
      const others = ctx.passwordHints ?? [];
      if (ctx.passwords >= 3) return ctx.passwordIndex === 0 ? "password" : "new-password";
      if (ctx.passwords === 2) {
        // Change form: the other field says new, so this is the current one. Sign-up form:
        // password and confirmation (the other says confirm or current, or nothing says anything).
        if (others.includes("new") && !others.includes("confirm")) return "password";
        return "new-password";
      }
      return "password";
    }
    if (!TEXTY.has(type)) return null;
    const h = hints(d);
    if (ac.has("username") || ac.has("email") || ac.has("webauthn")) return ctx.passwords > 0 || ctx.texts <= 3 ? "username" : null;
    // A verification code: short or numeric, on a step without a password field.
    const short = d.maxLength > 0 && d.maxLength <= 10;
    const numeric = /numeric|decimal/.test(d.inputMode || "") || type === "number" || type === "tel";
    if (!ctx.passwords && OTP.test(h) && !NOT_OTP.test(h) && (short || numeric || ctx.texts <= 2)) return "totp";
    if (!ctx.passwords && d.maxLength === 1 && ctx.singleCharGroup && !NOT_OTP.test(h)) return "totp";
    if (type === "number") return null;
    if (NOT_USER.test(h) && !SURE_USER.test(h)) return null;
    if (type === "email") return ctx.passwords > 0 || ctx.texts <= 3 ? "username" : null;
    if (USER.test(h)) {
      if (ctx.passwords > 0) return ctx.beforePassword ? "username" : null;
      // A username-first sign-in step (Google, Microsoft): a lone field, the password comes next.
      return ctx.texts <= 2 ? "username" : null;
    }
    // The text field right before a form's password field.
    if (ctx.passwords > 0 && ctx.passwords <= 2 && ctx.lastBeforePassword && type !== "tel") return "username";
    return null;
  }

  /**
   * The page asks the browser for passkey autofill on this field (`autocomplete="… webauthn"`):
   * the browser then shows its own list of passkeys under it, Passw0rd's among them (through
   * Windows), so Passw0rd's list keeps out of the way.
   */
  function browserListsPasskeys(d) {
    return tokens(d).has("webauthn");
  }

  return { kindOf, passwordHint, hints, browserListsPasskeys };
})();
