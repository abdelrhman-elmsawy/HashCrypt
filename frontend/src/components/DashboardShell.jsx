import React, { useEffect, useMemo, useState } from "react";
import { Activity, Boxes, Fingerprint, Gauge, History, ShieldCheck, RefreshCw, AlertCircle, CheckCircle2 } from "lucide-react";
const navigation = [{ label: "Overview", icon: Gauge, active: true }, { label: "Hash analysis", icon: Fingerprint }, { label: "Audit jobs", icon: Activity }, { label: "Wordlists", icon: Boxes }, { label: "Audit history", icon: History }];
export default function DashboardShell() {
  const [data, setData] = useState({ loading: true, error: "", backend: "", formats: [], jobs: [], capabilities: null });
  const [refreshing, setRefreshing] = useState(false);
  const apiBaseUrl = typeof document !== "undefined" ? document.body.dataset.apiBaseUrl || "" : "";
  const adapter = useMemo(() => typeof window !== "undefined" && window.HashCryptBackend ? window.HashCryptBackend.createBackendAdapter({ baseUrl: apiBaseUrl }) : null, [apiBaseUrl]);
  const load = async () => {
    if (!adapter) { setData((old) => ({ ...old, loading: false, error: "Backend adapter failed to load." })); return; }
    setRefreshing(true);
    try {
      const results = await Promise.all([adapter.getFormats(), adapter.getJobs()]);
      if (results[0].backend !== results[1].backend) throw new Error("Format catalog and jobs reported different backends.");
      setData({ loading: false, error: "", backend: results[0].backend, formats: results[0].formats, jobs: results[1].jobs, capabilities: results[1].capabilities });
    } catch (error) { setData((old) => ({ ...old, loading: false, error: error instanceof Error ? error.message : "Unable to load backend data." })); }
    finally { setRefreshing(false); }
  };
  useEffect(() => {
    let active = true;
    if (!adapter) { setData((old) => ({ ...old, loading: false, error: "Backend adapter failed to load." })); return () => { active = false; }; }
    Promise.all([adapter.getFormats(), adapter.getJobs()]).then((results) => {
      if (!active) return;
      if (results[0].backend !== results[1].backend) throw new Error("Format catalog and jobs reported different backends.");
      setData({ loading: false, error: "", backend: results[0].backend, formats: results[0].formats, jobs: results[1].jobs, capabilities: results[1].capabilities });
    }).catch((error) => { if (active) setData((old) => ({ ...old, loading: false, error: error instanceof Error ? error.message : "Unable to load backend data." })); });
    return () => { active = false; };
  }, [adapter]);
  const activeJobs = data.jobs.filter((job) => ["queued", "running", "paused"].includes(job.status)).length;
  return <div className="app-shell">
    <aside className="sidebar">
      <a className="brand" href="/" aria-label="HashCrypt home"><span className="brand-mark">H</span><span className="brand-name">HashCrypt</span></a>
      <div><div className="nav-label">Workspace</div><nav className="nav-list" aria-label="Main navigation">{navigation.map((item) => { const Icon = item.icon; return <a className={"nav-link" + (item.active ? " active" : "")} href="#overview" key={item.label} aria-current={item.active ? "page" : undefined}><Icon aria-hidden="true" /><span>{item.label}</span></a>; })}</nav></div>
      <div><div className="nav-label">Security</div><nav className="nav-list"><a className="nav-link" href="#security"><ShieldCheck aria-hidden="true" /><span>Security & access</span></a></nav></div>
      <div className="sidebar-footer"><strong style={{ color: "#dce7ef" }}>Local-first workspace</strong><br />Audit data stays in your configured environment.</div>
    </aside>
    <main className="main-area" id="overview"><header className="topbar"><div className="mobile-brand"><span className="brand-mark">H</span>HashCrypt</div><div className="eyebrow">Workspace / Overview</div><div className={data.error ? "status-pill status-warning" : "status-pill"}><span className="status-dot" />{data.loading ? "Connecting…" : data.error ? "Connection issue" : "Connected · " + data.backend}</div></header>
      <section className="content"><div className="page-heading"><div><div className="eyebrow" style={{ marginBottom: 9 }}>SECURITY OPERATIONS</div><h1>Overview</h1><p>Your hash auditing workspace at a glance.</p></div><button className="refresh-button" type="button" onClick={load} disabled={refreshing || data.loading}><RefreshCw size={14} className={refreshing ? "spin" : ""} /> Refresh data</button></div>
        {data.error && <div className="error-banner" role="alert"><AlertCircle size={17} /><span>{data.error} Check that the selected HashCrypt v1 API is reachable.</span></div>}
        <div className="metric-grid" aria-label="Workspace summary"><article className="panel metric"><div className="metric-label">Active audit jobs</div><div className="metric-value">{data.loading ? "…" : data.error ? "—" : activeJobs}</div><div className="metric-note">Queued, running or paused jobs</div></article><article className="panel metric"><div className="metric-label">Supported formats</div><div className="metric-value">{data.loading ? "…" : data.error ? "—" : data.formats.length}</div><div className="metric-note">Reported by the selected backend</div></article><article className="panel metric"><div className="metric-label">Jobs in history</div><div className="metric-value">{data.loading ? "…" : data.error ? "—" : data.jobs.length}</div><div className="metric-note">Available v1 job snapshots</div></article></div>
        <div className="workspace-grid"><section className="panel" aria-labelledby="activity-heading"><div className="panel-head"><h2 id="activity-heading">Recent audit jobs</h2><span className="tag">{data.loading ? "Loading" : data.error ? "Unavailable" : data.jobs.length + " records"}</span></div><div className="panel-body">
          {data.loading ? <p className="empty-state">Loading job history…</p> : data.error ? <p className="empty-state">Job history is unavailable until the backend connection is restored.</p> : data.jobs.length === 0 ? <p className="empty-state">No audit jobs have been reported by this backend yet.</p> : <div className="activity-list">{data.jobs.slice(0, 5).map((job, index) => <div className="activity-row" key={job.id || job.backend + "-job-" + index}><div><div className="activity-title">{job.algorithm || "Audit job"}{job.id ? " · " + job.id.slice(0, 8) : ""}</div><div className="activity-meta">{job.progress.completed ?? "—"} / {job.progress.total ?? "—"} candidates · {job.attempts ?? "—"} attempts</div></div><span className={job.status === "completed" ? "tag success" : "tag"}>{String(job.status).replaceAll("_", " ")}</span></div>)}</div>}
        </div></section><section className="panel" aria-labelledby="integration-heading"><div className="panel-head"><h2 id="integration-heading">Backend capabilities</h2><span className="tag">{data.backend || "—"}</span></div><div className="panel-body">
          {data.loading ? <p className="empty-state">Reading backend capabilities…</p> : data.error || !data.capabilities ? <p className="empty-state">Capabilities will appear when the API is connected.</p> : <div className="capability-list">{Object.entries(data.capabilities).map(([name, enabled]) => <div className="capability-row" key={name}><span>{name.replaceAll("_", " ")}</span>{enabled ? <CheckCircle2 size={16} className="capability-on" /> : <span className="capability-off">Not supported</span>}</div>)}</div>}
          <div className="quick-card"><h3>Read-only integration</h3><p>This milestone reads the server-authoritative format catalog and job snapshots. No job actions are triggered from this screen.</p></div>
        </div></section></div></section></main></div>;
}