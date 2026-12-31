# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `main` (pre-1.0 development) | Yes |
| `1.x` (once released) | Yes |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

Instead, report vulnerabilities privately using **GitHub Private Vulnerability Reporting**:
1. Navigate to the **Security** tab of `enterwebitfirm/NetNMS`.
2. Select **Report a vulnerability**.
3. Provide:
   - Affected component/file and version/commit
   - Clear reproduction steps or proof of concept
   - Expected vs. actual security impact (CVSS vector optional)
   - Any suggested remediation

We acknowledge reports within **48 hours**, provide an initial triage assessment within **5 business days**, and coordinate fix disclosure with the reporter.

## Non-Negotiable Security Invariants

All changes to `Enterweb/NetNMS` must preserve the P0 security invariants documented in [`docs/SECURITY_MODEL.md`](docs/SECURITY_MODEL.md):

1. Zero plaintext credentials in source, config, DB, logs, or API responses.
2. TLS 1.3 default on HTTPS/API/Syslog; mandatory SNMPv3 `authPriv` (SHA-256+ / AES-128+) by default.
3. Zero raw shell execution (`Process.Start`, `cmd.exe`, `powershell.exe`, `wmic.exe`).
4. Parameterized SQL queries only.
5. Default-deny RBAC, MFA/Passkeys, short-lived signed sessions, and strict CSP/CSRF protections.
6. Immutable HMAC-SHA256 chained audit logging.
7. Mandatory secret/PII redaction before any opt-in external LLM egress.

Automated enforcement runs in CI via Roslyn `BannedApiAnalyzers`, CodeQL, Semgrep, Gitleaks, `dotnet list package --vulnerable`, and `npm audit`.
