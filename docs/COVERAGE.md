# Feature coverage

| Area | Supported | Not yet supported / excluded |
|---|---|---|
| **Bitwarden / Vaultwarden** | Cloud (US/EU) & self-hosted; 2FA (TOTP, email, YubiKey OTP, WebAuthn, Duo), SSO, trusted devices, Key Connector, login with device, passkey login, live sync, offline cache, CRUD, folders, attachments, orgs/policies/events, Send, account settings, remembered self-hosted TLS roots | Bitwarden v2/COSE accounts; PKCS#12 client certificates; 2FA management, emergency access, and key rotation (open the web vault) |
| **Native `.pw0vault`** | Authenticated encryption, recovery key, YubiKey & FIDO2 hardware slots, optional TPM PC-binding, atomic saves, rotating backups, rollback detection, merge on save | Live reload on external file changes |
| **KeePass `.kdbx`** | KDBX 4.x read/write & 3.1 read, key files, KeePassXC YubiKey challenge-response, lossless round-trip, passkeys, TOTP, field references & placeholders, entry expiry, recycle bin, KeeAgent SSH keys, merge on save | Entry history/tags/database-properties UI, `.kdbx` file association, CLI, remote databases, KeeShare; **auto-type & plugins excluded** |
| **Windows 11 passkeys** | System passkey provider for save & sign-in across all vaults, Windows Hello verification, autofill suggestions | PRF extension as a provider |
| **Browser extension** | Chromium & Firefox autofill, mutually authenticated encrypted channel, Hello-signed pairing, URI matching & equivalent domains, in-page suggestions, popup, side panel, context menus, shortcuts, fill limit | Save/update prompts on form submit, HTTP Basic Auth, browser store packages (currently unpacked / temporary add-on) |
| **SSH agent** | Windows OpenSSH agent pipe, per-use approval + Windows Hello, host verification & `known_hosts` naming, Ed25519 generation, RSA/ECDSA/Ed25519 signing, KeeAgent passphrase keys (OpenSSH & PEM AES) | RSA/ECDSA generation, Pageant, key lifetimes, FIDO security-key SSH keys, legacy DES PEM |
| **Generator & health** | Password, EFF passphrase, basic username, history; weak/reused/old/insecure-HTTP/expired checks, opt-in HIBP & 2fa.directory, Bitwarden breach report | Username forwarder services, custom wordlists/patterns, offline HIBP |
| **Import & export** | 17+ import formats; Bitwarden JSON (plain & encrypted), CSV, and KDBX export; selective export, cross-vault transfer, and vault conversion (`.pw0vault` ↔ `.kdbx`, Bitwarden personal → local) | Generic CSV mapper, KeePass 1 `.kdb`, OPVault, KeePass XML/HTML export |
| **Hardening** | Native Rust secret/crypto core, memory locking & zeroization, process & thread isolation, dynamic-code & signed-DLL restrictions, no child processes, capture exclusion, secure desktop prompt, TPM PINs, Hello-signed settings, rate limits | VBS enclave (excluded) |

## Verification status

Automated checks cover the Rust core, memory-wiping gate, .NET interop, binary hardening, browser extension, and local Docker e2e / desktop UI suites. Live Bitwarden cloud enterprise flows (Duo, enterprise SSO/TDE/Key Connector), Bitwarden extension passkey interop, and physical YubiKey / cross-platform FIDO2 hardware keys still need live testing.
