# Enterweb/NetNMS — System Architecture (`ARCHITECTURE.md`)

**Status:** Draft for Approval  
**Repository:** `Enterweb/NetNMS` (Public)  
**Target Scale (v1.0):** 500 nodes / 10,000 sensors (single Windows MSI, probe-ready mTLS for v2.0)

---

## 1. High-Level Architecture

NetNMS runs as a **single hardened Windows Service** (`NetNMS.Service`) hosting both the asynchronous collection/correlation engine and an embedded ASP.NET Core Kestrel HTTPS server that serves the pre-built React + TypeScript SPA directly from embedded resources.

```mermaid
flowchart TB
    subgraph Browser["Admin / NOC Browser"]
        SPA["React + TypeScript SPA\n(Strict Nonce CSP, SignalR Live Updates)"]
    end

    subgraph WinSvc["Windows Service: NetNMS (NT SERVICE\\NetNMS / gMSA)"]
        subgraph Web["ASP.NET Core Kestrel (TLS 1.3 Only)"]
            MW["Security Pipeline\n(HSTS, CSP, CSRF, Rate Limit, Auth, RBAC)"]
            API["REST API (/api/v1/*)"]
            HUB["SignalR Hub (/hubs/telemetry)"]
            STATIC["Embedded SPA Assets\n(ManifestEmbeddedFileProvider)"]
        end

        subgraph Engine["Monitoring Core"]
            SCHED["Priority Jittered Scheduler\n(System.Threading.Channels)"]
            COLL["Zero-Shell Protocol Collectors\n(ICMP, TCP, HTTP/TLS, SNMPv3, CIM/WinRM)"]
            DISC["Discovery & Topology Crawler\n(LLDP / CDP / ARP / FDB)"]
            ING["Passive Receivers\n(Syslog RFC 5425 TLS, NetFlow v9 / IPFIX)"]
        end

        subgraph Intel["Correlation & Intelligence"]
            DAG["Dependency DAG & Alert Engine\n(Storm Suppression, Flapping, Maintenance)"]
            AI["AIOps Triage Engine\n(Deterministic Correlator + Redaction Proxy)"]
            NOTIF["Notification Dispatcher\n(SMTP TLS, HMAC Webhook, Teams, Slack)"]
        end

        subgraph Sec["Security Subsystem (P0)"]
            VAULT["Secrets Vault\n(DPAPI + CNG/TPM Envelope Crypto)"]
            CA["Internal CA Manager\n(ECDSA P-384, Probe mTLS Ready)"]
            AUDIT["Immutable HMAC-Chained Audit Log"]
        end

        subgraph Storage["Storage Abstraction (IStorageProvider)"]
            SQLITE["SQLite (WAL + SQLCipher)\nParameterized Queries Only"]
            ROLL["Rollup & Retention Worker\n(1m -> 5m -> 1h -> 1d)"]
        end
    end

    subgraph Targets["Monitored Infrastructure"]
        NET["Switches / Routers / Firewalls\n(SNMPv3 authPriv, ICMP, Syslog TLS, NetFlow)"]
        WIN["Windows Servers\n(CIM / WinRM HTTPS 5986)"]
        WEB_T["Web / API Endpoints\n(HTTP/S + TLS Cert)"]
    end

    subgraph Future["v2.0 Distributed Probes & Optional AI"]
        PROBE["Remote Windows Probe\n(Outbound mTLS 1.3, Signed Cert)"]
        LLM["Local Ollama (127.0.0.1)\nor Opt-in Redacted HTTPS LLM"]
    end

    SPA <-->|"TLS 1.3 + __Host- Session Cookie"| MW
    MW --> API
    MW --> HUB
    MW --> STATIC
    API --> VAULT
    API --> AUDIT
    API --> SQLITE
    API --> DAG
    API --> AI
    SCHED --> COLL
    COLL --> VAULT
    COLL --> NET
    COLL --> WIN
    COLL --> WEB_T
    COLL -->|"Batched writes"| SQLITE
    COLL --> DAG
    DISC --> NET
    DISC --> WIN
    DISC --> SQLITE
    ING --> SQLITE
    ING --> DAG
    DAG --> NOTIF
    DAG --> AI
    DAG --> HUB
    AI -.->|"Redacted JSON only"| LLM
    PROBE <-.->|"mTLS 1.3 (v2.0 contract)"| CA
    PROBE -.->|"Batched telemetry"| API
    ROLL --> SQLITE
```

---

## 2. Solution & Repository Layout (`Enterweb/NetNMS`)

```text
Enterweb/NetNMS/
├── docs/
│   ├── SPEC.md
│   ├── ARCHITECTURE.md
│   └── SECURITY_MODEL.md
├── src/
│   ├── NetNMS.Core/              # Domain models, DAG engine, alert state machine, interfaces
│   ├── NetNMS.Security/          # DPAPI/CNG Vault, Argon2id, FIDO2/TOTP, RBAC, HMAC Audit, Internal CA
│   ├── NetNMS.Storage/           # IStorageProvider, SQLite/SQLCipher impl, migrations, rollups
│   ├── NetNMS.Storage.Timescale/ # Pluggable PostgreSQL/TimescaleDB provider (scaffolded, v2.0 ready)
│   ├── NetNMS.Collectors/        # Native zero-shell ICMP, TCP, HTTP/TLS, SNMPv3, CIM/WinRM, LLDP/CDP
│   ├── NetNMS.Receivers/         # RFC 5424/5425 Syslog TLS listener, NetFlow v9 / IPFIX decoder
│   ├── NetNMS.AIOps/             # Deterministic incident correlator, redaction proxy, LLM adapter
│   ├── NetNMS.Notifications/     # SMTP TLS, HMAC webhook, Teams, Slack, SSRF-safe HttpClient
│   ├── NetNMS.ProbeContracts/    # Protobuf/JSON contracts & mTLS enrollment interfaces for v2.0 probes
│   ├── NetNMS.Api/               # Minimal/Controller REST API, SignalR hub, security middleware, CSP
│   ├── NetNMS.Service/           # Windows Worker Service host, Kestrel TLS 1.3, embedded SPA host
│   ├── NetNMS.Cli/               # netnms-cli (bootstrap-token, audit verify, backup, cert rotate)
│   └── NetNMS.Web/               # React 19 + TypeScript + Vite + Tailwind + Cytoscape/ReactFlow SPA
├── installer/
│   └── NetNMS.Installer/         # WiX Toolset v5 MSI project, service ACLs, firewall rules, signing
├── tests/
│   ├── NetNMS.Core.Tests/        # Unit tests (DAG cycle/suppression, alerting, flapping, rollups)
│   ├── NetNMS.Security.Tests/    # Vault crypto, HMAC chain tamper, RBAC matrix, SSRF, BannedAPI
│   ├── NetNMS.Collectors.Tests/  # Protocol mock servers (SNMPv3 simulator, Syslog TLS, NetFlow pcap)
│   └── NetNMS.Integration.Tests/ # End-to-end API + auth + DB + WebSocket tests
├── Directory.Build.props         # Nullable enable, WarningsAsErrors, Roslyn analyzers, BannedSymbols.txt
├── BannedSymbols.txt             # Blocks Process.Start, raw SQL overloads, SHA1/MD5/DES, etc.
├── SECURITY.md                   # Public vulnerability disclosure policy
└── .github/workflows/            # CI, CodeQL, gitleaks, CycloneDX SBOM, MSI build & signing
```

---

## 3. Windows-Native Hosting & Lifecycle

- **Runtime:** `.NET 9` (`win-x64`), framework-dependent or **self-contained single-dir** in the MSI (self-contained recommended so target servers need no separate .NET runtime patch cadence—service upgrades ship patched runtimes cleanly).
- **Service Identity:** Virtual Service Account `NT SERVICE\NetNMS` (default) or domain **gMSA** (optional MSI parameter for Kerberos WinRM monitoring without stored domain passwords).
- **Data Layout (strictly ACL'd):**
  - Binaries: `C:\Program Files\Enterweb\NetNMS\` (`SYSTEM` + `Administrators` Write; `NT SERVICE\NetNMS` Read/Execute)
  - State/DB/Vault/Certs: `C:\ProgramData\Enterweb\NetNMS\` (`SYSTEM` + `Administrators` + `NT SERVICE\NetNMS` only; inherited `Users` ACE removed)
    - `db\netnms.db` (+ `-wal`, `-shm`)
    - `keys\master.kek.dpapi` (DPAPI-protected master key envelope)
    - `certs\` (CNG references; private keys live in Windows CNG/TPM store, **not** raw `.pfx`/`.key` files)
    - `logs\` (structured Serilog JSON logs, size-rotated, redacted)
    - `backups\` (encrypted online SQLite snapshots)
- **Web Server:** Embedded ASP.NET Core **Kestrel** configured programmatically:
  - `SslProtocols.Tls13` enforced (`TLS 1.2` disabled on UI/API listener; optional explicit compatibility flag documented).
  - Certificate loaded from Windows CNG certificate store (`CurrentMachine\My`) managed by `InternalCaManager` or admin-imported trusted cert.
  - React SPA compiled into `wwwroot/` and embedded into `NetNMS.Service` via `ManifestEmbeddedFileProvider`—no loose webroot files modifiable on disk.
- **CLI Companion (`netnms-cli.exe`):** Communicates only over a **mutually authenticated local Named Pipe** (`\\.\pipe\NetNMS.Admin`) restricted by Windows Security Descriptor (SDDL) to `BUILTIN\Administrators` and `SYSTEM`, supporting offline audit verification, bootstrap token display, break-glass recovery, backup/restore, and certificate rotation.

---

## 4. Scheduler & Zero-Shell Collector Pipeline

### 4.1 Scheduling & Backpressure
- Single **Priority Min-Heap Scheduler** feeds bounded `System.Threading.Channels` partitioned by protocol class so slow WMI timeouts can never starve fast ICMP checks:
  - `IcmpChannel` (default concurrency: 64)
  - `TcpHttpChannel` (default concurrency: 48)
  - `SnmpV3Channel` (default concurrency: 64)
  - `WmiCimChannel` (default concurrency: 16 — heavier remote DCOM/WinRM sessions)
- **Interval Jitter:** Each sensor schedules with deterministic FNV-hashed offset `(sensorId % interval)` to avoid thundering-herd CPU/network spikes.
- **Circuit Breaker:** Nodes failing 5 consecutive protocol-level auth/timeout checks back off exponentially (up to 5× interval) and emit a single diagnostic event to avoid account lockouts or switch CPU abuse.
- **Batch DB Writer:** Collectors push `MetricSample` structs into an unbounded-drop-safe bounded ring (`50,000` samples) drained by a single writer task executing **parameterized multi-row transactions every 1s or 500 rows**, preserving SQLite WAL write throughput with minimal lock contention.

### 4.2 Zero-Shell Protocol Implementations

| Protocol | Implementation Strategy | Security Guardrails |
| :--- | :--- | :--- |
| **ICMP** | Native Windows `IcmpSendEcho2` P/Invoke (or `System.Net.NetworkInformation.Ping` async wrapper backed by `iphlpapi.dll`—zero raw sockets or `ping.exe`) | No admin raw-socket requirement; strict IP validation; packet size capped |
| **TCP** | `Socket.ConnectAsync` with `CancellationToken` timeout | Port range `1–65535`; zero shell invocation |
| **HTTP(S)** | Custom `SocketsHttpHandler` with `ConnectCallback` DNS-pinning | **SSRF defense**: resolves host once, checks IP against deny-list (link-local metadata `169.254.169.254`, optional loopback/RFC1918 rules), connects to pinned IP; TLS 1.3 preferred; max response read 1 MB; max 5 redirects re-validated per hop |
| **SNMPv3** | Hardened managed SNMPv3 library (`Lextm.SharpSnmpLib` wrapped in strict `SnmpV3Client` facade, verified for AES-128/192/256 & SHA-256/384/512 support) | `authPriv` mandatory; `noAuthNoPriv` / `authNoPriv` rejected; SNMPv1/v2c blocked unless an active unexpired `BreakGlass` waiver exists in DB; bounded OID walk depth & max varbinds to prevent DoS |
| **WMI / CIM** | `Microsoft.Management.Infrastructure` (`CimSession`) over **WinRM HTTPS (5986)** using WSMan protocol | Zero `powershell.exe` / `wmic.exe`; Kerberos/Negotiate default (gMSA or vault credential); strict WQL allowlist templates (no user-supplied raw WQL injection) |
| **Syslog** | `TcpListener` wrapped in `SslStream` (TLS 1.3, port 6514) + RFC 5424 octet-counted & LF parser | Optional mTLS client cert check; source-IP CIDR allowlist; max message 8 KB; per-IP token-bucket rate limit; regex matchers executed with `RegexOptions.NonBacktracking` + 50ms timeout |
| **NetFlow v9 / IPFIX** | Async `UdpClient` socket with `ReceiveBufferSize` tuning → zero-alloc `Span<byte>` parser | Exporter IP allowlist; per-exporter template cache capped at 64 templates; bounded queue (drop counter exposed as self-metric); zero DB write per raw packet (in-memory 5m aggregator) |

---

## 5. Discovery & Topology Pipeline

```mermaid
flowchart LR
    CIDR["CIDR Job\n(Max /16, Rate Cap)"] --> SWEEP["Async ICMP + TCP\nReachability Sweep"]
    SWEEP --> PROBE["Parallel Fingerprint\n(SNMPv3 authPriv / CIM HTTPS)"]
    PROBE --> L2["Neighbor Crawl\n(LLDP-MIB, CDP, ARP, FDB)"]
    L2 --> GRAPH["Topology Builder\n(Deduplicate MAC/IP/ChassisId)"]
    GRAPH --> INBOX["Discovery Inbox\n(Pending Approval)"]
    INBOX -->|"Approved"| DAG["Seed Dependency DAG\n(Cycle-Checked)"]
```

- Uses **LLDP (`1.0.8802.1.1.2`)**, **Cisco CDP (`1.3.6.1.4.1.9.9.23`)**, **IP-MIB ARP**, and **BRIDGE-MIB / Q-BRIDGE-MIB** forwarding tables to link exact switch ports (`ifIndex`) to downstream hosts/switches.
- **Root-gateway inference:** Traces from the NetNMS host's default gateway outward using BFS shortest path to assign default `parent -> child` relationships in the DAG. Operators can pin/override any edge.

---

## 6. Storage Architecture & Data Model

### 6.1 Dual-Provider Abstraction (`IStorageProvider`)
- **MVP Default:** **SQLite 3 (WAL mode, `synchronous=NORMAL`, `foreign_keys=ON`, `busy_timeout=5000`)** compiled with **SQLCipher AES-256** (key unwrapped at startup from Windows DPAPI/CNG).
- **Future Pluggable Provider (`NetNMS.Storage.Timescale`):** PostgreSQL 16+ with TimescaleDB hypertables for >500-node deployments.
- All repositories use **strictly parameterized SQL** (`SqliteParameter`); Roslyn analyzer forbids interpolated strings passed to command constructors.

### 6.2 Core Entity-Relationship Schema

```mermaid
erDiagram
    NODE ||--o{ INTERFACE : has
    NODE ||--o{ SENSOR : monitors
    NODE ||--o{ NODE_DEPENDENCY : "parent/child"
    NODE }o--o| SECRET_REF : "uses credential"
    SENSOR ||--o{ METRIC_RAW : records
    SENSOR ||--o{ METRIC_ROLLUP : aggregates
    SENSOR ||--o{ ALERT_RULE : evaluates
    ALERT_RULE ||--o{ ALERT_EVENT : fires
    INCIDENT ||--o{ ALERT_EVENT : groups
    INCIDENT ||--o| AI_TRIAGE : analyzes
    USER ||--o{ PASSKEY_CREDENTIAL : owns
    USER ||--o{ SESSION : holds
    USER }o--o{ ROLE : assigned
    AUDIT_EVENT {
        bigint seq PK
        text prev_hmac
        text entry_hmac
        text actor_id
        text action
        text target
        text payload_json
        text created_utc
    }
    SECRET_REF {
        text id PK
        text name
        text kind
        blob wrapped_dek
        blob ciphertext
        blob nonce
        blob auth_tag
        int version
    }
```

### 6.3 Time-Series Sizing Estimate (500 nodes / 10,000 sensors @ 60s)
- **Raw samples/day:** `10,000 × 1,440 = 14.4M rows/day`.
- With compact `(sensor_id INT, ts_epoch INT, val REAL, status INT)` schema + `WITHOUT ROWID` clustered index `(sensor_id, ts_epoch)`: ~24–32 bytes/row → ~400 MB/day raw.
- **7-day raw retention:** ~2.8 GB.
- **Rollups (5m for 30d, 1h for 180d, 1d for 2y):** ~1.2 GB combined.
- **Total expected DB footprint (default retention):** ~4–6 GB (well inside SQLite WAL sweet spot on NVMe/SSD). Daily background `PRAGMA optimize` and incremental auto-vacuum keep fragmentation bounded.

---

## 7. Dependency DAG & Alert Storm Suppression

1. Graph stored in `node_dependencies(parent_id, child_id, source, confidence)`. Adding an edge executes a DFS cycle check inside a `SERIALIZABLE` / `BEGIN IMMEDIATE` transaction.
2. When node/sensor `X` enters `DOWN`:
   - Start a **30-second correlation grace timer** (configurable) before firing external notification for `X` if any ancestor is currently transitioning/polling.
   - Re-evaluate DAG reachability:
     - If any ancestor `A` of `X` is `DOWN`, mark `X`'s alert as **`SUPPRESSED_BY(A)`** and attach it to `A`'s active `Incident`.
     - If `X` itself is the highest failing node in its connected failing subgraph, promote `X` as the **`ROOT_CAUSE`** of a new `Incident` and dispatch notifications.
3. On recovery of `A`, child nodes re-poll immediately (jittered 2–5s) before clearing suppression; any child still `DOWN` after recovery becomes its own root-cause incident.
4. **Flapping Dampening:** State-transition ring tracks last 10 transitions per sensor; ≥ 4 transitions within 10 minutes marks sensor `FLAPPING` and emits a single consolidated alert.

---

## 8. AIOps Root-Cause Triage Pipeline

```mermaid
sequenceDiagram
    participant DAG as DAG Correlator
    participant CTX as Context Assembler
    participant RED as Redaction Proxy
    participant LLM as Local Ollama / Opt-in HTTPS LLM
    participant UI as Incident Dashboard

    DAG->>CTX: Incident Created (root candidate, suppressed children)
    CTX->>CTX: Gather ±5m metric deltas, interface errors, top Syslog summaries, NetFlow spike deltas
    CTX->>RED: Raw Context JSON
    RED->>RED: Strip credentials, tokens, SNMP users, private keys, optional IP pseudonymization
    alt LLM Provider Disabled
        CTX-->>UI: Deterministic RCA Card Only (no egress)
    else Local Ollama or Opt-in Cloud HTTPS
        RED->>LLM: Delimited Untrusted-Data Prompt + Strict JSON Schema
        LLM-->>RED: Structured Triage Response
        RED->>RED: Schema Validate + Length Cap + Reverse-Map IP Aliases
        RED-->>UI: AI Triage Card (badge: Advisory / Read-Only)
    end
```

---

## 9. Remote Probe Contract (v1.0 Ready → v2.0 Expansion)

To avoid refactoring when expanding beyond 500 nodes or across segmented VLANs/remote sites, `NetNMS.ProbeContracts` defines the mTLS boundary in v1.0:
- **Enrollment:** Admin creates a single-use, 15-minute enrollment token; probe submits a CSR (ECDSA P-384 generated in probe's CNG store) over TLS 1.3; Central CA signs a short-lived (30-day) client certificate with auto-renewal.
- **Transport:** Outbound-only HTTPS/gRPC over **mTLS 1.3** (probe initiates connection; zero inbound firewall ports needed at remote sites).
- **Least Privilege:** Probe receives *only* the encrypted sensor job configs and credentials scoped to its site; secrets are re-wrapped for the probe's public key (end-to-end envelope encryption).
- **Revocation:** Immediate probe revocation via CA CRL / deny-list table enforced on every request.

---

## 10. Installer, Upgrades & Observability

- **MSI Packaging (WiX Toolset v5):**
  - Installs self-contained binaries, registers `NetNMS` service (`NT SERVICE\NetNMS`), configures Windows Firewall inbound rules (`TCP 8443`, optional `TCP 6514` Syslog TLS, optional `UDP 2055/4739` NetFlow/IPFIX bound to allowlisted subnet profile), sets restrictive NTFS ACLs, and runs DB migration pre-start.
  - Signed with **Authenticode (EV Code Signing / SHA-256 + RFC 3161 timestamp)**.
- **Upgrades:** MSI major upgrade stops service gracefully, takes pre-upgrade encrypted DB backup, applies idempotent forward schema migrations, restarts service, and verifies `/health/ready`.
- **Self-Observability:**
  - `/health/live` (anonymous, constant `200 OK` / minimal JSON, no version/host leakage).
  - `/health/ready` (loopback or authenticated: DB, Vault, Scheduler heartbeat).
  - Internal metrics dashboard tracks poll queue depth, collector duration P95, NetFlow drop count, DB size/WAL size, and audit chain status.
