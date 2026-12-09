# Contributing

## Naming & pull requests

- **Commits:** Always use [Conventional Commits](https://www.conventionalcommits.org/) (`feat(scope): ...`, `fix: ...`, `chore: ...`, `docs: ...`, `refactor: ...`, `test: ...`). Reserve `feat` and `fix` for user-facing changes (they feed `CHANGELOG.md`); use `ci`, `test`, `chore`, or `docs` for internal, CI, or test fixes.
- **Signed commits:** All commits must have verified signatures (GPG or SSH).
- **Branches:** Use conventional prefixes matching the change (`feat/<name>`, `fix/<name>`, `chore/<name>`, `docs/<name>`).
- **PR titles:** Use Conventional Commits format.
- **PR descriptions:** Keep them brief and plain — what changed, why, and anything a reviewer needs to know.
- **Changesets (optional):** Run `knope document-change` to add a changelog entry under `.changeset/`; otherwise Conventional Commits generate release notes automatically.
- **Docs:** Keep user-facing documentation concise and free of internal implementation details.

## Checks before opening a PR

Run the checks for the areas you changed (see [README.md](README.md) for build prerequisites; extension tests also require Node.js):

```powershell
# Rust
cd core
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cd ..

# .NET
dotnet test tests/Passw0rd.Core.Tests
dotnet build src/Passw0rd.App -p:Unpackaged=true

# Browser extension
pwsh -File build/extension.ps1
node --test extension/test/*.test.mjs
```

## License & provenance

Passw0rd is licensed under `GPL-3.0-only` ([LICENSE](LICENSE)). Do not copy code from Bitwarden's non-GPL `sdk-internal` or `bitwarden_license` packages. Any code adapted from GPL-licensed projects must retain the original copyright notice and note what changed.

## Security

Do not open public issues or pull requests for security vulnerabilities. Report them privately as described in [SECURITY.md](SECURITY.md).
