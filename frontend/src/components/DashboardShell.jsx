import React from "react";
import {
  Activity, Boxes, Fingerprint, Gauge, History, KeyRound, ShieldCheck
} from "lucide-react";

const navigation = [
  { label: "Overview", icon: Gauge, active: true },
  { label: "Hash analysis", icon: Fingerprint },
  { label: "Audit jobs", icon: Activity },
  { label: "Wordlists", icon: Boxes },
  { label: "Audit history", icon: History }
];

export default function DashboardShell() {
  return (
    <div className="app-shell">
      <aside className="sidebar" aria-label="Main navigation">
        <a className="brand" href="/" aria-label="HashCrypt home">
          <span className="brand-mark">H</span>
          <span className="brand-name">HashCrypt</span>
        </a>
        <div>
          <div className="nav-label">Workspace</div>
          <nav className="nav-list">
            {navigation.map(({ label, icon: Icon, active }) => (
              <a className={`nav-link${active ? " active" : ""}`} href="#overview" key={label} aria-current={active ? "page" : undefined}>
                <Icon aria-hidden="true" />
                <span>{label}</span>
              </a>
            ))}
          </nav>
        </div>
        <div>
          <div className="nav-label">Security</div>
          <nav className="nav-list">
            <a className="nav-link" href="#security"><ShieldCheck aria-hidden="true" /><span>Security & access</span></a>
          </nav>
        </div>
        <div className="sidebar-footer">
          <strong style={{ color: "#dce7ef" }}>Local-first workspace</strong><br />
          Audit data stays in your configured environment.
        </div>
      </aside>

      <main className="main-area" id="overview">
        <header className="topbar">
          <div className="mobile-brand"><span className="brand-mark">H</span>HashCrypt</div>
          <div className="eyebrow">Workspace / Overview</div>
          <div className="status-pill"><span className="status-dot" />Interface preview</div>
        </header>
        <section className="content">
          <div className="page-heading">
            <div>
              <div className="eyebrow" style={{ marginBottom: 9 }}>SECURITY OPERATIONS</div>
              <h1>Overview</h1>
              <p>Your hash auditing workspace at a glance.</p>
            </div>
            <div className="status-pill"><KeyRound size={13} /> Backend connection not configured</div>
          </div>

          <div className="metric-grid" aria-label="Workspace summary">
            <article className="panel metric">
              <div className="metric-label">Active audit jobs</div>
              <div className="metric-value">—</div>
              <div className="metric-note">Connect a v1 backend to load live data</div>
            </article>
            <article className="panel metric">
              <div className="metric-label">Supported formats</div>
              <div className="metric-value">—</div>
              <div className="metric-note">Provided by the configured backend</div>
            </article>
            <article className="panel metric">
              <div className="metric-label">Recent audit events</div>
              <div className="metric-value">—</div>
              <div className="metric-note">No live data is shown in this preview</div>
            </article>
          </div>

          <div className="workspace-grid">
            <section className="panel" aria-labelledby="activity-heading">
              <div className="panel-head"><h2 id="activity-heading">Recent activity</h2><span className="tag">Preview</span></div>
              <div className="panel-body">
                <div className="activity-list">
                  <div className="activity-row">
                    <div><div className="activity-title">Backend adapter foundation</div><div className="activity-meta">Versioned API client · Contract-tested</div></div>
                    <span className="tag success">Ready for integration</span>
                  </div>
                  <div className="activity-row">
                    <div><div className="activity-title">Job lifecycle contract</div><div className="activity-meta">Create · Pause · Resume · Cancel</div></div>
                    <span className="tag success">Available in Rust API</span>
                  </div>
                  <div className="activity-row">
                    <div><div className="activity-title">Cross-engine digest vectors</div><div className="activity-meta">Shared Python and Rust test fixtures</div></div>
                    <span className="tag success">Verified in CI</span>
                  </div>
                </div>
              </div>
            </section>
            <section className="panel" aria-labelledby="next-heading">
              <div className="panel-head"><h2 id="next-heading">Integration status</h2></div>
              <div className="panel-body">
                <div className="quick-card"><h3>Frontend foundation</h3><p>Astro, React and Tailwind are isolated from the existing Flask dashboard.</p></div>
                <div className="quick-card"><h3>Next milestone</h3><p>Connect read-only API views, then add controlled job actions behind backend capability checks.</p></div>
              </div>
            </section>
          </div>
        </section>
      </main>
    </div>
  );
}
