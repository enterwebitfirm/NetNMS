# Enterweb/NetNMS — Product Specification (`SPEC.md`)

**Status:** Draft for Approval  
**Repository:** `https://github.com/enterwebitfirm/NetNMS` (Public)  
**Target Platform:** Windows-Native (Windows Server 2019 / 2022 / 2025, Windows 11 x64)  
**Tech Stack:** C# / .NET 9 Windows Worker Service, ASP.NET Core (Kestrel TLS 1.3), React + TypeScript SPA (embedded), SQLite (WAL) default / pluggable TimescaleDB  
**Target Scale (v1.0):** Up to **500 nodes / 10,000 sensors** via a single signed Windows MSI installer (mTLS probe-ready architecture for v2.0 distributed expansion)  
**Security Posture:** Zero-Trust, Defense-in-Depth (**P0 Non-Negotiable**)

---

## 1. Vision & Goals

**NetNMS** is a next-generation, Windows-native Network Monitoring System (NMS) built for SMB and mid-market IT teams who want PRTG/WhatsUp Gold ease of deployment on Windows **without** per-sensor licensing sprawl, Linux VM overhead, legacy insecure defaults (SNMPv1/v2c, plaintext credentials, shell-scripted checks), or noisy alert storms.

### Primary Design Goals
1. **Zero-Trust by Default:** Secure out of the box—TLS 1.3 everywhere, SNMPv3 `authPriv` mandatory by default, DPAPI/CNG-encrypted secrets, MFA/Passkey-enforced RBAC, tamper-evident audit logging, and zero raw shell execution.
2. **Five-Minute Windows Setup:** Single signed `.msi` installer registers a least-privilege Windows Service with an embedded HTTPS React web dashboard—no IIS, no external database, no runtime downloads required.
3. **Signal Over Noise:** Automated L2/L3 topology discovery feeds a dependency-aware DAG to suppress downstream alert storms, augmented by deterministic correlation and optional privacy-safe AIOps root-cause triage.
4. **Honest Scale Path:** Runs comfortably on SQLite (WAL) up to 500 nodes / 10,000 sensors, with clean repository abstractions for pluggable PostgreSQL + TimescaleDB and outbound-only mTLS remote probes in v2.0.

### Non-Goals (v1.0)
- Full SIEM / long-term compliance log archiving (Syslog focuses on operational monitoring & correlation, not multi-year forensic indexing).
- Full network configuration management (NCM) / automated CLI push to switches/routers.
- Autonomous AI remediation (MVP AI triage is strictly read-only and advisory).
- SaaS multi-tenant hosting control plane (v1.0 is single-tenant on-premises).

---

## 2. Market Benchmark & Positioning

| Capability | PRTG | LibreNMS | Zabbix | Checkmk | WhatsUp Gold | Uptime Kuma (v2.x) | **NetNMS (Target)** |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Windows-native server** | Yes | No (Linux/PHP) | No (Linux; Win agent) | No (Linux; Win agent) | Yes | Partial (Node.js) | **Yes (.NET 9 Win Service)** |
| **Auto-discovery** | Subnet ping + SNMP/WMI | CDP/FDP/LLDP/OSPF/BGP/ARP | Nested LLD + rules | SNMP/service discovery | L2/L3 sweep + deps | Manual / none | **CIDR + SNMPv3/WMI + LLDP/CDP/ARP** |
| **ICMP / TCP / HTTP(S)** | Native sensors | Nagios plugins | Built-in + web scenarios | Active checks | Active monitors | 30+ monitor types, TLS expiry | **Native async, zero-shell + TLS expiry** |
| **SNMPv3** | Yes | Yes | Yes | Yes | Yes | Limited v3 UI | **Mandatory `authPriv` default** |
| **WMI / Windows** | WMI + PerfMon | Weak (SNMP) | Win Agent / PerfMon | Win Agent (bakery) | WMI + WinRM | No | **Native CIM / WinRM HTTPS** |
| **Syslog / Traps** | Built-in sensors | Syslog / Graylog ext. | Traps (Syslog 8.x) | Event Console | Log Mgmt add-on | No | **RFC 5424/5425 TLS built-in** |
| **NetFlow / IPFIX** | Flow sensors | NfSen ext. | 8.x roadmap | Add-on / limited | NTA add-on | No | **NetFlow v9 / IPFIX built-in** |
| **Dependency-aware alerting** | Parent/child pause | Groups/deps | Trigger deps + corr. | Parent/child | L2/L3 deps | Tags only | **Auto L2/L3 DAG + manual override** |
| **Topology mapping** | Basic / UVexplorer | LLDP/CDP graphs | Custom (auto 8.x) | NagVis / BI | Dynamic L2/L3 | No | **Live L2/L3 graph + health overlay** |
| **AIOps root-cause triage** | Basic anomaly | No | Anomaly / AI in dev | Forecasting | Baseline + corr. | No | **DAG correlator + redacted LLM triage** |
| **Default zero-trust posture** | Mixed | Mixed | Mixed | Good | Mixed | Basic | **P0: DPAPI, Passkey, mTLS, HMAC audit** |

---

## 3. Prioritized Feature Matrix (MVP v1.0 vs. v2.0)

| Domain | **MVP (v1.0)** | **v2.0** |
| :--- | :--- | :--- |
| **Discovery & Inventory** | CIDR/range async sweep (ICMP + TCP fingerprint); SNMPv3 `authPriv` & WMI/CIM credential profiles; LLDP/CDP/ARP neighbor crawl; asset inventory (vendor, model, OS, serial, firmware, interface list); approval inbox before enrolling discovered nodes | OSPF/BGP/FDP crawl; scheduled drift/rogue-device alerts; Active Directory / Hyper-V / VMware vSphere discovery |
| **ICMP / TCP / HTTP(S)** | Native ICMP echo (RTT min/avg/max, packet loss, jitter); TCP connect latency; HTTP(S) status, latency, keyword & JSONPath match, TLS cert validity/expiry countdown | Multi-step synthetic API/browser journeys; DNS record, SMTP/IMAP, DB query monitors; customizable public status pages |
| **SNMPv3** | Mandatory `authPriv` (SHA-256/384/512 + AES-128/192/256); MIB-II system, interface octets/errors/discards/operStatus, HOST-RESOURCES CPU/RAM/disk; vendor profiles for Cisco, Aruba/HP, Ubiquiti, Fortinet, APC/UPS; documented time-boxed break-glass waiver for legacy v2c | Custom MIB compiler/importer; SNMP Trap/Inform receiver (`authPriv`); expanded vendor templates (Palo Alto, MikroTik, Juniper, Dell iDRAC, HPE iLO) |
| **WMI / Windows** | Agentless native CIM/WinRM over HTTPS (Kerberos/Negotiate or NTLMv2 fallback disallowed by default; configurable); CPU, RAM, disk space/queue, Windows Services state, Critical/Error Event Log queries | Signed lightweight Windows Agent (outbound-only mTLS) for PerfMon counters & firewalled/zero-WinRM hosts |
| **Syslog** | RFC 5424 over TLS (RFC 5425, port 6514) mandatory default; structured field parsing; bounded retention & search; severity/pattern alert rules; optional opt-in UDP 514 listener isolated by source-IP allowlist | High-volume indexing, Windows Event Forwarding (WEF) integration, automatic Syslog-to-incident clustering |
| **NetFlow / IPFIX** | Built-in NetFlow v9 & IPFIX UDP listener (source-IP allowlist + rate limit); top talkers, top applications/ports, interface utilization breakdown, 5-min rollups | sFlow & J-Flow; flow-based anomaly detection (beaconing, sudden exfil spikes); conversation matrix; 95th-percentile billing reports |
| **Dependency-Aware Alerting** | Directed acyclic graph (DAG) of parent/child dependencies (auto-seeded from L2/L3 topology + manual overrides); downstream suppression during upstream outage; flapping dampening; maintenance windows; Alert rules with hysteresis (`for N checks`); channels: SMTP (TLS 1.3/STARTTLS), generic webhook (HMAC-signed), Microsoft Teams, Slack | Multi-stage escalation policies, on-call rotations, bidirectional ITSM integrations (Jira, ServiceNow, PagerDuty) |
| **Topology Mapping** | Interactive L2/L3 graph (force-directed + hierarchical layout); live status colors & link utilization; click-to-inspect interface/sensor drawer; highlight root-cause node vs. suppressed dependents | Saved floorplan/site maps, VLAN/subnet layer filters, hop-by-hop L3 path trace |
| **AI Root-Cause Triage** | Deterministic correlation engine (topology DAG + ±5m temporal window + Syslog/Event burst grouping); **pluggable LLM triage summary** defaulting to local Ollama (`127.0.0.1`) or opt-in cloud API with mandatory secret/PII redaction proxy; outputs probable root cause, impacted blast radius, confidence score, and non-destructive diagnostic checklist | Seasonal ML baseline anomaly detection (STL/EWMA); predictive capacity saturation forecasting; human-approved remediation playbooks |
| **Security & Governance** | DPAPI + optional CNG/TPM secret vault; RBAC (5 roles); WebAuthn/Passkeys + TOTP MFA; short-lived signed sessions; HMAC-chained immutable audit log with integrity verifier; internal CA + mTLS probe interface contract | OIDC/SAML 2.0 SSO (Entra ID, Okta, ADFS); SIEM audit forwarding (CEF/Syslog TLS); distributed remote Windows probes over mTLS |
| **Packaging & Ops** | Single signed MSI installer; interactive first-run hardening wizard (Passkey setup, initial admin, TLS cert/CA choice); automated DB backup/restore (encrypted); CLI diagnostic tool (`netnms-cli`) | High-availability active/passive failover; automated signed auto-updater; multi-site probe management UI |

---

## 4. Functional Requirements (`FR-*`)

### 4.1 Discovery & Asset Inventory
- **FR-01:** Users with `Admin` or `Operator` role can define discovery jobs using bounded CIDR ranges (max `/16` per single job), protocol profiles, and rate limits (packets/sec cap).
- **FR-02:** Discovery MUST classify reachable devices by fingerprinting ICMP, selected TCP ports (22, 80, 161/udp, 443, 3389, 5986), SNMPv3 `sysObjectID`/`sysDescr`, and optional CIM `Win32_OperatingSystem`.
- **FR-03:** Discovery MUST ingest LLDP-MIB, CDP (if present), and ARP/MAC forwarding tables (`ipNetToMedia`, `dot1dTpFdbTable`) to propose L2/L3 neighbor links and parent-child dependencies.
- **FR-04:** Newly discovered hosts enter a **Pending Approval** queue (default) unless auto-enroll policy is explicitly enabled for a trusted subnet.

### 4.2 Monitoring & Telemetry Collection
- **FR-05:** Each node supports configurable sensors with independent polling intervals (minimum 10s for ICMP/TCP, 30s for SNMPv3/HTTP, 60s for WMI/CIM) and timeout/retry budgets.
- **FR-06:** **ICMP Sensor:** Native RTT (`min`, `avg`, `max`), packet loss %, and jitter without spawning `ping.exe`.
- **FR-07:** **TCP Sensor:** Connect latency and banner-less reachability check on validated port `1–65535`.
- **FR-08:** **HTTP(S) Sensor:** Status code assertion, latency breakdown (DNS/TLS/TTFB/total), optional body substring or JSONPath expression, redirect policy (max 5, SSRF-checked per hop), TLS certificate expiration & issuer tracking.
- **FR-09:** **SNMPv3 Sensor:** Supports `authPriv` only by default (`SHA-256`/`SHA-384`/`SHA-512` auth + `AES-128`/`AES-192`/`AES-256` priv), 64-bit `ifHCInOctets`/`ifHCOutOctets` counters with wrap-around protection, error/discard rates, link speed, and oper/admin status.
- **FR-10:** **WMI/CIM Sensor:** Connects via WinRM HTTPS (port 5986) using Kerberos/Negotiate or credential-vaulted accounts; collects CPU, memory, logical disk usage/latency, Windows Services state, and filtered Critical/Error Event Log entries.
- **FR-11:** **Syslog Receiver:** RFC 5424 parser over RFC 5425 TLS (port 6514) supporting client-cert verification (recommended) or pinned server cert + source-IP allowlist; stores severity, facility, hostname, app-name, structured data, and raw message (truncated to 8 KB max).
- **FR-12:** **NetFlow v9 / IPFIX Receiver:** Decodes template and data flowsets from allowlisted exporter IPs; aggregates 5-minute rollups for top source/dest IPs, protocol/port pairs, and bytes/packets per exporter interface.

### 4.3 Dependency DAG & Alerting
- **FR-13:** Operators can maintain a cycle-free dependency DAG (auto-seeded from LLDP/CDP/ARP gateway relationships and editable manually). Cycle insertion MUST be rejected atomically.
- **FR-14:** When a parent node/sensor transitions to `DOWN`, alerts for all transitively dependent child nodes/sensors transitioning to `DOWN`/`UNREACHABLE` within the correlation grace window (default 30s) MUST be marked `SUPPRESSED` (still recorded in DB and visible in UI, but do not fire external notifications).
- **FR-15:** Alert rules support warning/critical thresholds, sustained duration (`for N consecutive polls` or duration), hysteresis recovery thresholds, and flapping detection (suppress & summarize after >M state changes in T minutes).
- **FR-16:** Maintenance windows (one-time or recurring cron) pause notifications for targeted nodes/tags while continuing metric collection and marking samples with a maintenance flag.
- **FR-17:** Notification channels: SMTP (TLS 1.3 / mandatory STARTTLS), signed webhook (HTTPS TLS 1.3 + `X-NetNMS-Signature-256` HMAC), Microsoft Teams, and Slack. All outbound webhook URLs are SSRF-validated unless explicitly allowlisted for internal LAN targets.

### 4.4 Topology Mapping & Web Dashboard
- **FR-18:** Interactive topology view renders nodes, L2/L3 links, link speeds/utilization labels, and real-time status (Healthy, Degraded, Down, Suppressed, Maintenance).
- **FR-19:** Core dashboard views:
  1. **NOC Overview** (health KPIs, active root-cause incidents, top alerts, suppressed count)
  2. **Devices & Sensors** (searchable/filterable inventory, live sparklines, historical charts with 1m/5m/1h/1d granularity)
  3. **Topology Map** (interactive DAG/L2-L3 graph + side drawer)
  4. **Traffic / Flows** (NetFlow/IPFIX top talkers, port/protocol breakdown, interface throughput)
  5. **Syslog & Events** (structured search, severity histogram, alert-rule builder)
  6. **Incidents & AI Triage** (grouped incidents, correlated timeline, AI triage card, acknowledge/resolve/notes)
  7. **Discovery Inbox** (jobs, scan history, pending approval queue)
  8. **Administration** (Secrets Vault metadata, RBAC users/roles, Passkeys/MFA, Break-Glass waivers, Maintenance, Audit Log + Chain Integrity Verifier, Backup/Restore, System Self-Health)
- **FR-20:** Real-time UI updates stream over authenticated WebSocket/SignalR (same origin, session-validated).

### 4.5 AIOps Root-Cause Triage
- **FR-21:** **Deterministic Correlator (always on, zero LLM required):** Groups alerts sharing a DAG subtree, temporal window (default ±5 min), or exporter interface into a single `Incident` object, ranking the lowest common failing upstream node as the candidate root cause.
- **FR-22:** **LLM Triage Adapter (optional, disabled until configured):**
  - Default recommended provider: **Local Ollama** (`http://127.0.0.1:11434` loopback only).
  - External cloud provider (OpenAI-compatible HTTPS TLS 1.3 endpoint) requires explicit `Admin` opt-in, acknowledgement of data egress warning, and mandatory execution of the **Secret & PII Redaction Proxy**.
  - Produces structured JSON validated against a strict schema: `summary`, `probableRootCause`, `confidence` (`low|medium|high`), `supportingEvidence[]`, `blastRadius`, `recommendedChecks[]` (read-only guidance only).
  - Never executes commands, never modifies network/service config, never sends credentials or raw Syslog secrets.

---

## 5. Non-Functional Requirements (`NFR-*`)

| Category | Target (v1.0 @ 500 Nodes / 10,000 Sensors) |
| :--- | :--- |
| **Polling Throughput** | ≥ 10,000 sensors at 60s default interval (~170 checks/sec sustained, burst ≥ 500 checks/sec) |
| **Resource Budget** | Core service idle RAM ≤ 512 MB; peak ≤ 2 GB (excluding flow bursts); CPU < 15% avg on 4 vCPU / 8 GB RAM Windows Server |
| **API Latency** | P95 < 150 ms for dashboard queries; P95 < 250 ms for time-series chart range queries (last 24h) |
| **Real-Time UI Push** | State transition visible in browser ≤ 3 s of poll completion |
| **NetFlow Burst Tolerance** | ≥ 5,000 flows/sec sustained UDP ingestion with bounded ring buffer & drop metrics (no OOM) |
| **Data Retention Defaults** | Raw 1m samples: 7 days; 5m rollups: 30 days; 1h rollups: 180 days; 1d rollups: 2 years; Syslog: 30 days; Audit log: 365 days minimum (configurable; never silently purged before export) |
| **Availability & Recovery** | Graceful shutdown flushes WAL & in-flight metrics; automatic Windows Service recovery (`restart=10s/30s/60s`); daily encrypted online backup (`VACUUM INTO`) with verified checksum |
| **Browser Support** | Latest 2 versions of Edge, Chrome, Firefox (desktop & tablet responsive) |
| **Accessibility** | WCAG 2.1 AA contrast, keyboard navigation, non-color-only status indicators (icon + text badge) |
| **OSS Supply Chain** | Public repo CI enforces build, unit/integration tests, CodeQL, secret scanning, dependency audit, CycloneDX SBOM, and Authenticode-signed MSI |

---

## 6. REST & Real-Time API Contract (High-Level)

All endpoints live under `/api/v1/` over **TLS 1.3 only**, require an authenticated session (except `/api/v1/auth/*` and `/health/live` minimal liveness), validate CSRF/Origin on mutating verbs, and return RFC 7807 `application/problem+json` on errors.

| Area | Representative Endpoints | Min Role |
| :--- | :--- | :--- |
| **Auth & Session** | `POST /auth/login`, `POST /auth/passkey/begin`, `POST /auth/passkey/complete`, `POST /auth/totp/verify`, `POST /auth/logout`, `GET /auth/me` | Public / Auth |
| **Nodes & Sensors** | `GET /nodes`, `GET /nodes/{id}`, `GET /nodes/{id}/metrics`, `POST /nodes`, `PATCH /nodes/{id}`, `DELETE /nodes/{id}` | Viewer (R) / Operator (RW) / Admin (D) |
| **Discovery** | `POST /discovery/jobs`, `GET /discovery/jobs/{id}`, `GET /discovery/pending`, `POST /discovery/pending/{id}/approve` | Operator / Admin |
| **Topology & DAG** | `GET /topology/graph`, `POST /dependencies`, `DELETE /dependencies/{id}` | Viewer (R) / Operator (RW) |
| **Alerts & Incidents** | `GET /incidents`, `GET /incidents/{id}`, `POST /incidents/{id}/ack`, `POST /incidents/{id}/resolve`, `POST /incidents/{id}/triage` | Viewer (R) / Operator (RW) |
| **Traffic & Syslog** | `GET /flows/top-talkers`, `GET /flows/timeseries`, `GET /syslog/search`, `POST /syslog/rules` | Viewer (R) / Operator (RW) |
| **Secrets Vault** | `GET /secrets` (metadata only—never values), `POST /secrets`, `PUT /secrets/{id}/rotate`, `DELETE /secrets/{id}` | Admin (step-up MFA) |
| **Users, RBAC & Waivers** | `GET/POST/PATCH /users`, `POST /waivers/snmp-legacy` | Admin / BreakGlass |
| **Audit & Compliance** | `GET /audit/events`, `POST /audit/verify`, `POST /audit/export` | Auditor / Admin |
| **System & Backup** | `GET /system/health`, `POST /system/backup`, `POST /system/restore` | Admin |
| **Real-Time Stream** | `wss://<host>/hubs/telemetry` (SignalR JSON, authenticated cookie + Origin check) | Viewer+ |

---

## 7. First-Run Experience & Acceptance Criteria (v1.0 Exit Gate)

1. Installing `NetNMS-<ver>-x64.msi` on a clean Windows Server 2022/2025 VM completes in < 60s with zero external dependencies and starts `NetNMS` under `NT SERVICE\NetNMS`.
2. Opening `https://localhost:8443` displays a one-time setup token flow (token read from protected local CLI `netnms-cli bootstrap-token`), forces strong admin password + **Passkey or TOTP enrollment**, initializes the CNG/DPAPI Master KEK, and generates the internal ECDSA P-384 TLS certificate.
3. Discovery scan of a test lab subnet discovers Windows + SNMPv3 `authPriv` switch/router nodes, builds an L2/L3 topology graph, and populates live sensors.
4. Simulated upstream switch failure triggers **1 root-cause incident** while suppressing downstream child node alerts within 30s.
5. Zero plaintext credentials exist in config files, SQLite database file (`strings` check), logs, or API responses.
6. Audit log chain verification passes (`valid: true`); tampering with a single SQLite audit row causes `netnms-cli audit verify` and the UI verifier to report exact sequence failure.
7. Roslyn banned-API analyzer confirms zero calls to `Process.Start`, `cmd.exe`, `powershell.exe`, or unparameterized SQL execution across the solution.

---

## 8. Open Decisions for Approval

1. **Open-Source License:** `Apache-2.0` (recommended for enterprise adoption & explicit patent grant) vs. `MIT` vs. `AGPL-3.0`.
2. **Default HTTPS Listen Port:** `8443` (recommended, avoids clashing with IIS/port 443) vs. `443` configurable during MSI install.
3. **LLM Triage Default:** Disabled by default until user configures local Ollama or opts into an external HTTPS endpoint (recommended).
4. **Database Encryption Layer:** SQLite + DPAPI-wrapped **application-level envelope encryption** for all secret columns + optional full-file **SQLCipher** (recommend enabling SQLCipher AES-256-CBC/HMAC-SHA512 by default with DPAPI/CNG key for defense-in-depth).
