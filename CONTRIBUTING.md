# Contributing to Enterweb/NetNMS

Thank you for contributing to **NetNMS**! Because NetNMS is a security-critical network monitoring platform, every contribution must adhere to the zero-trust invariants in [`docs/SECURITY_MODEL.md`](docs/SECURITY_MODEL.md).

## Getting Started

1. Fork or branch from `main` using a descriptive branch name (`feat/...`, `fix/...`, `sec/...`, `docs/...`).
2. Copy `.env.example` to `.env` if needed for local development (never commit `.env`, keys, certs, or database files).
3. Ensure **zero warnings** locally before opening a PR:
   ```bash
   dotnet format NetNMS.sln --verify-no-changes
   dotnet build NetNMS.sln -c Release
   dotnet test NetNMS.sln -c Release --no-build
   npm --prefix src/NetNMS.Web ci
   npm --prefix src/NetNMS.Web run lint
   npm --prefix src/NetNMS.Web run typecheck
   npm --prefix src/NetNMS.Web run build
   ```

## Security Rules for Contributors

- **Do NOT bypass `BannedSymbols.txt`** or suppress analyzer warnings without explicit security-team review in `CODEOWNERS`.
- **No shell execution:** Use native OS/protocol APIs (`Ping`, `Socket`, `SocketsHttpHandler`, SNMPv3 library, CIM/WSMan).
- **No string-built SQL:** Always use `SqliteParameter` / parameterized commands.
- **No legacy crypto or protocols:** Do not introduce MD5, SHA-1, DES, 3DES, ECB mode, TLS < 1.3 defaults, or SNMPv1/v2c without the time-boxed BreakGlass waiver gate.
- **No secrets in tests or fixtures:** Use clearly synthetic, generated-at-runtime test keys/passwords.
- **Audit logging:** Every mutating admin/security endpoint must append a structured event to the HMAC-chained audit log.

## Commit & Pull Request Guidelines

- Follow **Conventional Commits** (`feat:`, `fix:`, `security:`, `docs:`, `test:`, `ci:`, `chore:`).
- Keep PRs focused, small, and backed by automated tests covering both happy path and security/negative cases.
- All CI checks (build, format, tests, CodeQL, Semgrep, Gitleaks, dependency scans) must pass before merge.
- Changes touching `src/NetNMS.Security/`, `src/NetNMS.Api/`, `installer/`, `BannedSymbols.txt`, or `.github/workflows/` require `@Enterweb/security` review.

## Code of Conduct

Be respectful, constructive, and assume good intent in reviews. Security issues must be reported privately per [`SECURITY.md`](SECURITY.md).
