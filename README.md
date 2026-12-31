# NetNMS

[![CI](https://github.com/enterwebitfirm/NetNMS/actions/workflows/ci.yml/badge.svg)](https://github.com/enterwebitfirm/NetNMS/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

**Enterweb/NetNMS** is a next-generation, Windows-native Network Monitoring System (NMS) with an embedded HTTPS web dashboard, L2/L3 topology discovery, dependency-aware alerting, and privacy-first AIOps root-cause triage — engineered with **zero-trust, defense-in-depth security** as a non-negotiable P0 requirement.

## Key Features
- **Windows-Native Deployment:** Runs as a least-privilege Windows Worker Service (`NT SERVICE\NetNMS`) with an embedded React + TypeScript dashboard served over **TLS 1.3** via Kestrel.
- **Zero-Shell Telemetry Collection:** Native async collectors for ICMP, TCP, HTTP(S) + TLS certificate expiry, **SNMPv3 (`authPriv` mandatory by default)**, WMI/CIM over WinRM HTTPS, RFC 5424/5425 Syslog over TLS, and NetFlow v9 / IPFIX.
- **Dependency-Aware Alerting:** Cycle-free L2/L3 dependency DAG suppresses downstream alert storms during upstream outages, with flapping dampening and maintenance windows.
- **AIOps Root-Cause Triage:** Always-on deterministic DAG + temporal correlator paired with an optional, read-only LLM triage adapter (local Ollama loopback recommended; strict secret/PII redaction proxy before any opt-in cloud egress).
- **Zero-Trust Security (P0):**
  - Envelope encryption at rest (AES-256-GCM + Windows DPAPI / optional TPM 2.0 CNG KEK)
  - Argon2id + WebAuthn/FIDO2 Passkeys + TOTP MFA + short-lived signed sessions + 5-role default-deny RBAC
  - Immutable **HMAC-SHA256 chained audit log** with Windows Event Log checkpoints
  - Parameterized SQL only, SSRF DNS-pinning guard, nonce-based CSP, CSRF/Origin validation, and Roslyn `BannedApiAnalyzers` blocking shell execution and weak crypto

## Repository Documentation
- [`docs/SPEC.md`](docs/SPEC.md) — Market benchmark, MVP vs. v2.0 feature matrix, functional & non-functional requirements, API contract
- [`ARCHITECTURE.md`](ARCHITECTURE.md) / [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — System architecture, solution layout, collectors, storage schema, DAG & AIOps pipelines
- [`docs/SECURITY_MODEL.md`](docs/SECURITY_MODEL.md) — STRIDE threat model, cryptography, RBAC matrix, audit log chain, OSS supply-chain gates
- [`SECURITY.md`](SECURITY.md) — Vulnerability disclosure policy
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — Contribution workflow & security invariants

## Solution Structure

| Project | Responsibility |
| :--- | :--- |
| `src/NetNMS.Core` | Domain models, dependency DAG, alert/suppression state machine, core interfaces |
| `src/NetNMS.Security` | Envelope vault (AES-256-GCM + DPAPI/CNG abstraction), password/MFA, RBAC, HMAC audit chain, SSRF/protocol policies |
| `src/NetNMS.Storage` | `IStorageProvider`, SQLite WAL provider (parameterized queries only), schema migrations |
| `src/NetNMS.Storage.Timescale` | Pluggable PostgreSQL/TimescaleDB storage provider scaffold (v2.0) |
| `src/NetNMS.Collectors` | Zero-shell ICMP, TCP, HTTP(S)/TLS, SNMPv3 (`authPriv`), WMI/CIM (WinRM HTTPS), LLDP/CDP discovery |
| `src/NetNMS.Receivers` | RFC 5424/5425 Syslog TLS & NetFlow v9 / IPFIX passive listeners |
| `src/NetNMS.AIOps` | Deterministic root-cause correlator, secret/PII redaction proxy, opt-in LLM adapter |
| `src/NetNMS.Notifications` | SMTP TLS, HMAC-signed webhook, Teams/Slack dispatchers |
| `src/NetNMS.ProbeContracts` | mTLS remote-probe contracts & enrollment DTOs (v2.0 ready) |
| `src/NetNMS.Api` | ASP.NET Core REST API, SignalR telemetry hub, CSP/CSRF/auth middleware |
| `src/NetNMS.Service` | Windows Worker Service host, Kestrel TLS 1.3 config, embedded SPA |
| `src/NetNMS.Cli` | `netnms-cli` companion tool (audit verify, bootstrap token, backup, cert rotation) |
| `src/NetNMS.Web` | React 19 + TypeScript + Vite embedded web dashboard |
| `installer/NetNMS.Installer` | WiX Toolset v5 signed Windows MSI scaffold |
| `tests/*` | Unit & integration tests (`Core`, `Security`, `Collectors`, `Integration`) |

> **Runtime Note:** The approved spec baseline targeted `.NET 9`; this bootstrapped repository targets **`.NET 10` LTS (`net10.0`)** matching the current LTS SDK (`10.0.115`) for long-term support and security patching.

## Quick Start (Local Development)

### Prerequisites
- .NET 10 SDK (`>= 10.0.100`)
- Node.js 22 LTS & npm 10+

### Build, Test & Lint
```bash
# Restore, build (WarningsAsErrors + BannedApiAnalyzers), and test backend
dotnet build NetNMS.sln --configuration Release
dotnet test NetNMS.sln --configuration Release --no-build

# Build & lint embedded React dashboard
cd src/NetNMS.Web
npm ci
npm run lint
npm run typecheck
npm run build
```

Copy [`.env.example`](.env.example) to `.env` for local overrides (`.env` is gitignored — never commit real secrets).

## Security
If you discover a security vulnerability, **do not open a public issue**. Follow [`SECURITY.md`](SECURITY.md) for coordinated private disclosure.

## License
Licensed under the [Apache License 2.0](LICENSE).
