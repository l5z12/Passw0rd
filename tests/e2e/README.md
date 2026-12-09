# End-to-end tests against real servers

`docker-compose.yml` runs throwaway Bitwarden-compatible servers on loopback ports:

| Service | URL | Notes |
|---|---|---|
| Vaultwarden | http://localhost:18080 | sign-ups open, mail to mailpit, organization event logs, SSO through `oidc` |
| Bitwarden (lite) | http://localhost:18081 | official server; ~30 s of DB migrations after start; no license, so no organizations, attachments or SSO |
| mailpit | http://localhost:18025 | catches the servers' e-mail (two-step codes) |
| oidc | http://localhost:18090 | mock OpenID Connect provider for Vaultwarden's SSO; its login form takes any user name plus the ID token's claims |

```powershell
docker compose -f tests/e2e/docker-compose.yml up -d
$env:PASSW0RD_E2E_SERVER = "http://localhost:18080"   # or :18081

# Rust: protocol, crypto, sync, CRUD, attachments, organizations, two-step login, live updates,
# Send, login with device, organization policies and events, single sign-on (Vaultwarden), log in
# with a passkey (Bitwarden lite; a software authenticator stands in). Tests a server cannot run
# say "skipped" and pass.
cd core
cargo test -p passw0rd-bitwarden --test server -- --include-ignored
cargo test -p passw0rd-ffi --test bitwarden_flow --test policy_flow --test sso_flow -- --include-ignored

# App: log in, sync, edit, lock, log out, Send, login with device (both ways), policies through the UI
# (needs the unpackaged debug build:
#   dotnet build src/Passw0rd.App -p:Unpackaged=true; with -p:Platform=x64 the exe lands elsewhere)
cd ..
dotnet test tests/Passw0rd.UITests -c Debug -p:Platform=x64
```

The tests create a fresh account per run (fast KDF settings are not used: the servers' defaults
apply). Data lives in the containers only; `docker compose ... down` discards it.

The SSO tests play the browser themselves: they follow Vaultwarden to the mock provider (which
Vaultwarden reaches as `oidc:8080`, the tests as `localhost:18090`), sign in there with the test
account's e-mail as a claim, and bring the code back to Passw0rd's loopback listener
(ports 8065 to 8070). Trusted devices and Key Connector need a licensed Bitwarden server; the
always-run `sso_mock` test covers them against a mock server.

The UI tests use two core test helpers (`core/crates/passw0rd-bitwarden/examples`):
`seed_account` registers an account with one item, and `other_device` plays a second device for
login with device (approves the app's request, or asks the app to approve). Both are for these
local servers only; `other_device` refuses anything but localhost.
