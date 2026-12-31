interface PostureItem {
  label: string;
  value: string;
}

const POSTURE_ITEMS: PostureItem[] = [
  { label: 'Transport Security', value: 'TLS 1.3 Enforced' },
  { label: 'SNMP Policy', value: 'v3 authPriv Only (SHA-256 / AES-128+)' },
  { label: 'Secrets Vault', value: 'AES-256-GCM + DPAPI / CNG' },
  { label: 'Audit Chain', value: 'HMAC-SHA256 Append-Only' },
  { label: 'Web Protection', value: 'Nonce CSP + SameSite=Strict + CSRF' },
  { label: 'AIOps Triage', value: 'Deterministic DAG + Redaction Proxy' }
];

const NAV_SECTIONS = [
  'NOC Overview',
  'Devices & Sensors',
  'Topology Map',
  'Traffic / Flows',
  'Syslog & Events',
  'Incidents & AI Triage',
  'Discovery Inbox',
  'Administration'
];

export function App() {
  return (
    <div className="layout">
      <aside className="sidebar" aria-label="Primary navigation">
        <div className="brand">
          <span className="brand-dot" aria-hidden="true" />
          <span>NetNMS</span>
        </div>
        <nav>
          {NAV_SECTIONS.map((section, idx) => (
            <button
              key={section}
              type="button"
              className={idx === 0 ? 'nav-item active' : 'nav-item'}
            >
              {section}
            </button>
          ))}
        </nav>
      </aside>
      <main className="main">
        <header className="header">
          <div>
            <h1>Zero-Trust NOC Overview</h1>
            <p className="subtitle">Enterweb/NetNMS v0.1 Bootstrap — Ready for Phase 1</p>
          </div>
          <span className="badge">P0 Hardened</span>
        </header>
        <section className="grid" aria-label="Security posture summary">
          {POSTURE_ITEMS.map((item) => (
            <article key={item.label} className="card">
              <h2>{item.label}</h2>
              <p>{item.value}</p>
            </article>
          ))}
        </section>
      </main>
    </div>
  );
}
