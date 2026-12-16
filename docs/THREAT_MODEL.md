# Threat model

## Security goals

- **Secret isolation:** Vault keys, master passwords, passkey/SSH private keys, attachments, and clipboard copies stay inside the native Rust core rather than the UI layer. Memory holding secrets is locked against paging, excluded from crash dumps, and wiped on lock/free.
- **Process hardening:** Release builds lock down process and thread access rights, enable dynamic-code protection and Microsoft-signed-DLL enforcement, block spawning child processes, disable screen capture, and restrict DLL search paths and filesystem redirections. Hardening opt-outs require administrator rights.

## Adversaries & defenses

1. **Network attacker / MITM:** All server traffic uses TLS 1.2+ against the Windows trust store (`http://` is refused except localhost). Self-hosted servers remember their root CA on first use and block unexpected root changes until confirmed (with Windows Hello when enabled).
2. **Compromised server:** Zero-knowledge encryption; minimum KDF work factors are enforced; account fingerprint phrases are shown; organization policies and hidden-password restrictions are enforced locally.
3. **Same-user malware (non-elevated):**
   - **Offline guessing:** Saved PINs, cached Bitwarden master-password unlock, and optional PC-bound `.pw0vault` files are gated by the PC's TPM so guesses count toward TPM lockout. Without a TPM, PINs are memory-only.
   - **User-presence gates:** When Windows Hello is set up, Hello signs browser pairings and security-setting overrides (tampered non-default settings reset on startup), seals cached Bitwarden sign-in tokens, and confirms sensitive approvals (SSH signing, login requests from other devices, exports, vault transfers and conversions, local vault password/key and recovery-key changes, passkey operations, and rate-limit overrides).
   - **Rate limits & physical idle:** Copy/reveal actions and browser fills are rate-limited across distinct items; the auto-lock idle timer counts physical input only.
   - **Secure desktop & clipboard:** Master passwords and recovery keys can be typed on an isolated desktop; copied secrets opt out of clipboard history/cloud sync and auto-clear automatically.
   - **Passkeys, SSH, & browser:** Windows passkey requests require a valid OS signature; SSH agent requests require per-use approval and verify the target host when supported; browser extensions communicate over a mutually authenticated, end-to-end encrypted channel ([docs/BROWSER.md](BROWSER.md)).
4. **Malicious files & supply chain:** Untrusted imports/vault files are parsed in Rust with strict size/depth bounds; dependencies are pinned, audited, and limited to official registries.
5. **Elevated / kernel attackers:** Out of scope — administrators and kernel code can inspect any user-mode process.

## Residual risks

- **Revealed/edited text:** Secrets you explicitly reveal or edit briefly live in UI text controls (revealed values auto-hide after 30 s and on focus loss).
- **Same-user OS limits:** A process running as your Windows user can still capture a handle if it launches Passw0rd itself, replace unpackaged/dev installs or unpacked extensions, reset opt-in security settings (such as secure-desktop enforcement) to their defaults by editing `settings.json` while Passw0rd is closed, log keys typed outside the secure desktop, read clipboard contents before auto-clear, or trigger per-user Windows Hello prompts (only approve Hello prompts you initiated). Standard Windows UAC on an admin account is not a strict elevation boundary.
- **Browser autofill:** In-page suggestions run on web pages (isolated from vault data), and filled passwords necessarily enter browser memory and page inputs.
- **Metadata:** Optional passkey autofill lists and opt-in website icons expose which sites you have entries for while enabled.
