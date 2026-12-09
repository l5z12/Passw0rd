# Passw0rd

A security-first password manager for Windows built with WinUI 3 and Rust.

- **Bitwarden-compatible:** Bitwarden cloud (US/EU), self-hosted Bitwarden, and Vaultwarden.
- **Local vaults:** Native `.pw0vault` format and KeePass `.kdbx` read/write.
- **Windows 11 passkey provider:** Integrates with the Windows WebAuthn plugin API.
- **Browser extension & SSH agent:** Chromium/Firefox autofill extension ([docs/BROWSER.md](docs/BROWSER.md)) and OpenSSH agent support.
- **Hardened:** Cryptography and secret handling live in Rust, with Windows process hardening, capture exclusion, TPM/Windows Hello gates, and an optional secure desktop prompt ([docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)).

> **Pre-release (build from source).** No signed MSIX or browser store packages yet. Bitwarden v2/COSE accounts are not supported yet; see [docs/COVERAGE.md](docs/COVERAGE.md) for full feature support.

## Docs

- [Feature coverage](docs/COVERAGE.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Browser extension](docs/BROWSER.md)
- [`.pw0vault` file format](docs/FORMAT-pw0vault.md)
- [Security policy](SECURITY.md)

## Requirements

Windows 10 2004+ (Windows 11 for passkeys), .NET SDK 10.0.404+, Visual Studio 2022/2026 (C++ workload for NativeAOT), Rust stable 1.99+ (MSVC), and Node.js (for extension tests).

## Build & test

```powershell
# Rust core
cd core
cargo test --workspace --locked
cd ..

# .NET tests
dotnet test tests/Passw0rd.Core.Tests

# Run unpackaged dev build (no Developer Mode required)
dotnet build src/Passw0rd.App -p:Unpackaged=true
.\src\Passw0rd.App\bin\unpackaged\x64\Debug\net10.0-windows10.0.26100.0\win-x64\Passw0rd.exe

# Build MSIX package (requires Developer Mode or a signing cert via build/sign/new-dev-cert.ps1)
dotnet publish src/Passw0rd.App -c Release -p:Platform=x64 -p:GenerateAppxPackageOnBuild=true

# Build & test browser extension (outputs extension/dist/{chromium,firefox})
pwsh -File build/extension.ps1
node --test extension/test/*.test.mjs
```

## License

`GPL-3.0-only` — see [LICENSE](LICENSE). Code adapted from Bitwarden's GPL clients retains Bitwarden's copyright notice and documents changes; Bitwarden's non-GPL `sdk-internal` and `bitwarden_license` code must not be copied.
