import React, { useEffect, useMemo, useRef, useState } from "react";
import AuditJobs from "./AuditJobs.jsx";
import AuditHistory from "./AuditHistory.jsx";
import Wordlists from "./Wordlists.jsx";
import HashlistImport from "./HashlistImport.jsx";
import MutationWorkspace from "./MutationWorkspace.jsx";
import Analytics from "./Analytics.jsx";
import PythonSession from "./PythonSession.jsx";
import BenchmarkWorkspace from "./Benchmark.jsx";
import { Activity, Boxes, FileUp, Fingerprint, Gauge, History, LayoutDashboard, ScrollText, ShieldCheck, RefreshCw, AlertCircle, CheckCircle2, Sparkles, BarChart3, Sun, Moon } from "lucide-react";
const navigation = [{ label: "Overview", icon: LayoutDashboard, href: "#overview" }, { label: "Hash analysis", icon: Fingerprint, href: "#hash-analysis" }, { label: "Mutation", icon: Sparkles, href: "#mutation" }, { label: "Audit jobs", icon: Activity, href: "#audit-jobs" }, { label: "Wordlists", icon: Boxes, href: "#wordlists" }, { label: "Hashlist import", icon: FileUp, href: "#hashlist-import" }, { label: "Audit history", icon: History, href: "#audit-history" }, { label: "Analytics", icon: BarChart3, href: "#analytics" }, { label: "Benchmark", icon: Gauge, href: "#benchmark" }, { label: "Changelog", icon: ScrollText, href: "/changelog" }];
export default function DashboardShell() {
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [activeHref, setActiveHref] = useState("#overview");
  const [hydrated, setHydrated] = useState(false);
  const [theme, setTheme] = useState("dark");
  const mobileNavTriggerRef = useRef(null);
  const loadRequestRef = useRef(0);
  const [data, setData] = useState({ loading: true, error: "", backend: "", formats: [], jobs: [], capabilities: null });
  const [refreshing, setRefreshing] = useState(false);
  const [wordlist, setWordlist] = useState(null);
  const [wordlistLibraryRevision, setWordlistLibraryRevision] = useState(0);
  const [preferredWordlistId, setPreferredWordlistId] = useState("");
  const [candidateTransfer, setCandidateTransfer] = useState(null);
  const [identifyInput, setIdentifyInput] = useState("");
  const [identifyResult, setIdentifyResult] = useState(null);
  const [identifyError, setIdentifyError] = useState("");
  const [identifyLoading, setIdentifyLoading] = useState(false);
  const [hashAlgorithm, setHashAlgorithm] = useState("");
  const [hashValue, setHashValue] = useState("");
  const [hashSalt, setHashSalt] = useState("");
  const [hashResult, setHashResult] = useState(null);
  const [hashCopied, setHashCopied] = useState(false);
  const [hashError, setHashError] = useState("");
  const [hashLoading, setHashLoading] = useState(false);
  const apiBaseUrl = typeof document !== "undefined" ? document.body.dataset.apiBaseUrl || "" : "";
  const adapter = useMemo(() => typeof window !== "undefined" && window.HashCryptBackend ? window.HashCryptBackend.createBackendAdapter({ baseUrl: apiBaseUrl }) : null, [apiBaseUrl]);
  const closeMobileNav = () => {
    if (mobileNavOpen) mobileNavTriggerRef.current?.focus();
    setMobileNavOpen(false);
  };
  const toggleTheme = () => {
    const next = theme === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    setTheme(next);
    try { window.localStorage.setItem("hashcrypt-theme", next); } catch (_) {}
  };
  const load = async () => {
    if (!adapter) { setData((old) => ({ ...old, loading: false, error: "Backend adapter failed to load." })); return; }
    const requestId = ++loadRequestRef.current;
    setRefreshing(true);
    try {
      const results = await Promise.all([adapter.getFormats(), adapter.getJobs()]);
      if (requestId !== loadRequestRef.current) return;
      if (results[0].backend !== results[1].backend) throw new Error("Format catalog and jobs reported different backends.");
      setData({ loading: false, error: "", backend: results[0].backend, formats: results[0].formats, jobs: results[1].jobs, capabilities: results[1].capabilities });
    } catch (error) {
      if (requestId === loadRequestRef.current) {
        setData((old) => ({ ...old, loading: false, error: error instanceof Error ? error.message : "Unable to load backend data." }));
      }
    }
    finally {
      if (requestId === loadRequestRef.current) setRefreshing(false);
    }
  };
  useEffect(() => {
    const syncActiveNavigation = () => {
      if (window.location.pathname.replace(/\/$/, "") === "/changelog") {
        setActiveHref("/changelog");
        return;
      }
      const hash = window.location.hash;
      if (hash === "#security") {
        setActiveHref("#security");
        return;
      }
      const known = navigation.some((item) => item.href === hash);
      setActiveHref(known ? hash : "#overview");
    };
    syncActiveNavigation();
    window.addEventListener("hashchange", syncActiveNavigation);
    window.addEventListener("popstate", syncActiveNavigation);
    return () => {
      window.removeEventListener("hashchange", syncActiveNavigation);
      window.removeEventListener("popstate", syncActiveNavigation);
    };
  }, []);

  useEffect(() => {
    setHydrated(true);
    const selected = document.documentElement.dataset.theme === "light" ? "light" : "dark";
    document.documentElement.dataset.theme = selected;
    setTheme(selected);
  }, []);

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
  useEffect(() => {
    if (!adapter || !data.backend) return undefined;
    const lockHistoryOnPageHide = (event) => {
      if (event.persisted) return;
      void adapter.lockHistory(data.backend, { keepalive: true }).catch(() => {});
    };
    window.addEventListener("pagehide", lockHistoryOnPageHide);
    return () => window.removeEventListener("pagehide", lockHistoryOnPageHide);
  }, [adapter, data.backend]);
  const activeJobs = data.jobs.filter((job) => ["queued", "running", "paused"].includes(job.status)).length;
  const hashableFormats = data.formats.filter((format) => format.supports_hashing);
  const selectedHashFormat = hashableFormats.find((format) => format.name === hashAlgorithm) || hashableFormats[0];
  const hashRequiresSalt = selectedHashFormat?.mode === "salted";
  const saltPositionHint = selectedHashFormat?.name.endsWith("_salt_pass")
    ? "Salt is combined before the input by this format."
    : "Salt is combined after the input by this format.";
  const runIdentify = async (event) => {
    event.preventDefault();
    setIdentifyLoading(true); setIdentifyError(""); setIdentifyResult(null);
    try { setIdentifyResult(await adapter.identify(identifyInput)); }
    catch (error) { setIdentifyError(error instanceof Error ? error.message : "Hash identification failed."); }
    finally { setIdentifyLoading(false); }
  };
  const runHash = async (event) => {
    event.preventDefault();
    setHashLoading(true); setHashError(""); setHashResult(null); setHashCopied(false);
    try {
      const algorithm = hashAlgorithm || hashableFormats[0]?.name;
      if (!algorithm) throw new Error("No hashing algorithms are available from this backend.");
      const selectedFormat = hashableFormats.find((format) => format.name === algorithm);
      const salt = selectedFormat?.mode === "salted" ? hashSalt : undefined;
      if (selectedFormat?.mode === "salted" && !salt) throw new Error("Salt is required for this format.");
      setHashResult(await adapter.hash(algorithm, hashValue, salt || undefined));
    } catch (error) { setHashError(error instanceof Error ? error.message : "Digest calculation failed."); }
    finally { setHashLoading(false); }
  };
  const copyTimerRef = useRef(null);
  useEffect(() => () => {
    if (copyTimerRef.current) window.clearTimeout(copyTimerRef.current);
  }, []);
  const copyDigest = async () => {
    if (!hashResult?.digest) return;
    try {
      if (!navigator.clipboard?.writeText) throw new Error("Clipboard unavailable");
      await navigator.clipboard.writeText(hashResult.digest);
      setHashCopied(true);
      if (copyTimerRef.current) window.clearTimeout(copyTimerRef.current);
      copyTimerRef.current = window.setTimeout(() => setHashCopied(false), 1800);
    } catch {
      setHashCopied(false);
    }
  };
  return <div className="app-shell" data-hydrated={hydrated ? "true" : "false"}>
    <a className="skip-link" href="#overview">Skip to main content</a>
    <aside id="primary-sidebar" style={mobileNavOpen ? { display: "flex" } : undefined} className={"sidebar" + (mobileNavOpen ? " mobile-open" : "")} onKeyDown={(event) => { if (event.key === "Escape") { setMobileNavOpen(false); mobileNavTriggerRef.current?.focus(); } }}>
      <a className="brand" href="/" aria-label="HashCrypt home"><span className="brand-mark">H</span><span className="brand-name">HashCrypt</span></a>
      <div><div className="nav-label">Workspace</div><nav className="nav-list" aria-label="Main navigation">{navigation.map((item) => { const Icon = item.icon; return <a className={"nav-link" + (activeHref === item.href ? " active" : "")} href={item.href} key={item.label} aria-label={item.label} title={item.label} aria-current={activeHref === item.href ? "page" : undefined} onClick={() => { setActiveHref(item.href); closeMobileNav(); }}><Icon aria-hidden="true" /><span>{item.label}</span></a>; })}</nav></div>
      <div><div className="nav-label">Security</div><nav className="nav-list" aria-label="Security navigation"><a className="nav-link" href="#security" aria-label="Security & access" title="Security & access" aria-current={activeHref === "#security" ? "page" : undefined} onClick={() => { setActiveHref("#security"); closeMobileNav(); }}><ShieldCheck aria-hidden="true" /><span>Security & access</span></a></nav></div>
      <div className="sidebar-footer"><strong style={{ color: "var(--hc-dce7ef)" }}>Local-first workspace</strong><br />Audit data stays in your configured environment.</div>
    </aside>
    <main className="main-area" id="overview" tabIndex="-1"><header className="topbar"><div className="mobile-brand"><span className="mobile-brand-title"><span className="brand-mark">H</span>HashCrypt</span><button ref={mobileNavTriggerRef} className="mobile-nav-toggle" type="button" aria-label="Toggle navigation" aria-expanded={mobileNavOpen} aria-controls="primary-sidebar" onClick={() => setMobileNavOpen((open) => !open)}>{mobileNavOpen ? "Close" : "Menu"}</button></div><div className="eyebrow">Workspace / Overview</div><div className="topbar-actions"><button className="theme-toggle" type="button" onClick={toggleTheme} aria-label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"} aria-pressed={theme === "light"}><span className="theme-toggle-icon" aria-hidden="true">{theme === "dark" ? <Sun size={14} /> : <Moon size={14} />}</span><span className="theme-toggle-label">{theme === "dark" ? "Light" : "Dark"}</span></button><div className={data.error ? "status-pill status-warning" : "status-pill"} aria-live="polite" aria-atomic="true"><span className="status-dot" aria-hidden="true" />{data.loading ? "Connecting…" : data.error ? "Connection issue" : "Connected · " + data.backend}</div></div></header>
      <section className="content"><div className="page-heading"><div><div className="eyebrow" style={{ marginBottom: 9 }}>SECURITY OPERATIONS</div><h1>Overview</h1><p>Your hash auditing workspace at a glance.</p></div><button className="refresh-button" type="button" onClick={load} disabled={refreshing || data.loading}><RefreshCw size={14} className={refreshing ? "spin" : ""} /> Refresh data</button></div>
        {data.error && <div className="error-banner" role="alert"><div className="error-banner-message"><AlertCircle size={17} /><span>{data.error} Check that the selected HashCrypt v1 API is reachable.</span></div><button className="refresh-button error-retry-button" type="button" onClick={load} disabled={refreshing}><RefreshCw size={13} className={refreshing ? "spin" : ""} />{refreshing ? "Reconnecting…" : "Retry connection"}</button></div>}
        <div className="metric-grid" aria-label="Workspace summary"><article className="panel metric"><div className="metric-label">Active audit jobs</div><div className="metric-value">{data.loading ? "…" : data.error ? "—" : activeJobs}</div><div className="metric-note">Queued, running or paused jobs</div></article><article className="panel metric"><div className="metric-label">Candidate-search formats</div><div className="metric-value">{data.loading ? "…" : data.error ? "—" : data.formats.filter((format) => format.candidate_search).length}</div><div className="metric-note">Formats with candidate verification enabled</div></article><article className="panel metric"><div className="metric-label">Job snapshots</div><div className="metric-value">{data.loading ? "…" : data.error ? "—" : data.jobs.length}</div><div className="metric-note">Current or resumable backend snapshots</div></article></div>
        <div className="workspace-grid"><section className="panel" id="recent-jobs" aria-labelledby="activity-heading"><div className="panel-head"><h2 id="activity-heading">Recent audit jobs</h2><span className="tag">{data.loading ? "Loading" : data.error ? "Unavailable" : data.jobs.length + " records"}</span></div><div className="panel-body">
          {data.loading ? <p className="empty-state">Loading job history…</p> : data.error ? <p className="empty-state">Job history is unavailable until the backend connection is restored.</p> : data.jobs.length === 0 ? <p className="empty-state">No audit jobs have been reported by this backend yet.</p> : <div className="activity-list">{data.jobs.slice(0, 5).map((job, index) => <div className="activity-row" key={job.id || job.backend + "-job-" + index}><div><div className="activity-title">{job.algorithm || "Audit job"}{job.id ? " · " + job.id.slice(0, 8) : ""}</div><div className="activity-meta">{job.progress.completed ?? "—"} / {job.progress.total ?? "—"} candidates · {job.attempts ?? "—"} attempts</div></div><span className={job.status === "completed" ? "tag success" : "tag"}>{String(job.status).replaceAll("_", " ")}</span></div>)}</div>}
        </div></section><section className="panel" aria-labelledby="integration-heading"><div className="panel-head"><h2 id="integration-heading">Job API capabilities</h2><span className="tag">{data.backend || "—"}</span></div><div className="panel-body">
          {data.loading ? <p className="empty-state">Reading job API capabilities…</p> : data.error || !data.capabilities ? <p className="empty-state">Capabilities will appear when the API is connected.</p> : <div className="capability-list">{Object.entries(data.capabilities).map(([name, enabled]) => <div className="capability-row" key={name}><span>{name.replaceAll("_", " ")}</span>{enabled ? <CheckCircle2 size={16} className="capability-on" /> : <span className="capability-off">Not exposed by this API</span>}</div>)}</div>}
          <div className="quick-card"><h3>API scope</h3><p>{data.backend === "python" ? (data.capabilities?.read_detail && data.capabilities?.create ? "Python exposes the versioned Jobs lifecycle for one current worker per process: create, list, detail, pause, resume, cancel, and server-owned checkpoint inspect/discard. Completed audit records remain in Audit History." : "This older Python API exposes read-only Job snapshots. Python Live Session remains available through compatibility session endpoints until the backend is upgraded.") : "Rust exposes asynchronous multi-job lifecycle operations. Supported job creation, detail, pause, resume, cancel, checkpoint recovery, and discard are managed in the Audit Jobs workspace."}</p></div>
        </div></section></div>
        <Analytics adapter={adapter} backend={data.backend} connectionLoading={data.loading} />
        <PythonSession adapter={adapter} backend={data.backend} wordlistLibraryRevision={wordlistLibraryRevision} preferredWordlistId={preferredWordlistId} currentWordlist={wordlist} onWordlistSaved={setWordlist} onRefresh={load} onLibraryChange={(id) => { if (id) setPreferredWordlistId(id); setWordlistLibraryRevision((revision) => revision + 1); }} />
        <BenchmarkWorkspace adapter={adapter} backend={data.backend} formats={data.formats} connectionLoading={data.loading} />
        {data.backend === "rust" && <AuditJobs adapter={adapter} jobs={data.jobs} capabilities={data.capabilities} loading={data.loading} error={data.error} onRefresh={load} wordlist={wordlist} formats={data.formats} candidateTransfer={candidateTransfer} wordlistLibraryRevision={wordlistLibraryRevision} />}
        <section className="analysis-section" id="hash-analysis" aria-labelledby="analysis-heading">
          <div className="section-heading"><div><div className="eyebrow">TOOLS</div><h2 id="analysis-heading">Hash analysis</h2><p>Identify a digest format or calculate a digest using the connected backend.</p></div></div>
          <div className="analysis-grid">
            <section className="panel" aria-labelledby="identify-heading"><div className="panel-head"><h2 id="identify-heading">Identify a hash</h2><span className="tag">Read-only</span></div><div className="panel-body">
              <form className="tool-form" onSubmit={runIdentify}>
                <label htmlFor="identify-hash">Hash value</label><textarea id="identify-hash" rows="3" value={identifyInput} onChange={(event) => setIdentifyInput(event.target.value)} placeholder={data.backend === "python" ? "Paste a digest or recognized encoded hash" : "Paste a hexadecimal digest"} required maxLength={data.backend === "python" ? 16384 : 512} />
                <button className="refresh-button" type="submit" disabled={!adapter || data.loading || !!data.error || identifyLoading || !identifyInput.trim()}>{identifyLoading ? "Identifying…" : "Identify format"}</button>
              </form>
              {identifyError && <p className="form-error" role="alert">{identifyError}</p>}
              {identifyResult && <div className="result-card" aria-live="polite"><strong>{identifyResult.candidates.length ? "Possible formats" : "No matching format found"}</strong>{identifyResult.ambiguous && <span className="tag">Ambiguous</span>}{identifyResult.candidates.length > 0 && <ul className="identify-result-list">{identifyResult.candidates.map((candidate) => {
                const format = data.formats.find((item) => item.name === candidate);
                const identificationOnly = format?.identifiable && !format?.candidate_search;
                return <li className="identify-result-item" key={candidate}>
                  <div className="identify-result-heading"><strong>{candidate}</strong>{identificationOnly ? <span className="tag">Identification only</span> : format?.candidate_search ? <span className="tag success">Candidate search supported</span> : null}</div>
                  {identificationOnly && <p className="identify-result-note">The selected backend can recognize this format but cannot run candidate search for it.</p>}
                </li>;
              })}</ul>}</div>}
            </div></section>
            <section className="panel" aria-labelledby="digest-heading"><div className="panel-head"><h2 id="digest-heading">Calculate a digest</h2><span className="tag">{hashableFormats.length} available</span></div><div className="panel-body">
              <form className="tool-form" onSubmit={runHash}>
                <label htmlFor="hash-algorithm">Algorithm</label><select id="hash-algorithm" value={hashAlgorithm || hashableFormats[0]?.name || ""} onChange={(event) => { setHashAlgorithm(event.target.value); setHashSalt(""); }} required disabled={hashableFormats.length === 0}>{hashableFormats.map((format) => <option value={format.name} key={format.name}>{format.label}</option>)}</select>
                <label htmlFor="hash-value">Input value</label><textarea id="hash-value" rows="2" value={hashValue} onChange={(event) => setHashValue(event.target.value)} placeholder="Enter text to hash" required maxLength={65536} />
                {hashRequiresSalt && <>
                  <label htmlFor="hash-salt">Salt <span className="required-label">Required</span></label>
                  <input id="hash-salt" value={hashSalt} onChange={(event) => setHashSalt(event.target.value)} maxLength={1024} required placeholder="Enter the salt for this format" />
                  <p className="salt-hint">{saltPositionHint}</p>
                </>}
                <button className="refresh-button" type="submit" disabled={!adapter || data.loading || !!data.error || hashLoading || !hashValue.length || hashableFormats.length === 0 || (hashRequiresSalt && !hashSalt.length)}>{hashLoading ? "Calculating…" : "Calculate digest"}</button>
              </form>
              {hashError && <p className="form-error" role="alert">{hashError}</p>}
              {hashResult && <div className="result-card" aria-live="polite"><strong>{hashResult.algorithm}</strong><code>{hashResult.digest}</code><button type="button" className="copy-button" onClick={copyDigest}>{hashCopied ? "Copied" : "Copy digest"}</button></div>}
            </div></section>
          </div>
          <p className="tool-disclaimer">These tools analyze supplied values only. They do not attempt password recovery or start audit jobs.</p>
        </section>
        <MutationWorkspace adapter={adapter} backendLoading={data.loading} backendError={data.error} onUseCandidates={(candidates) => setCandidateTransfer((previous) => ({ id: (previous?.id ?? 0) + 1, candidates }))} />
        <Wordlists adapter={adapter} currentWordlist={wordlist} onImport={setWordlist} onClear={() => setWordlist(null)} libraryRevision={wordlistLibraryRevision} onLibraryChange={(id) => { if (id) setPreferredWordlistId(id); setWordlistLibraryRevision((revision) => revision + 1); }} />
        <HashlistImport adapter={adapter} onLibraryChange={() => setWordlistLibraryRevision((revision) => revision + 1)} />
        <AuditHistory adapter={adapter} backend={data.backend} formats={data.formats} connectionLoading={data.loading} activeJobs={activeJobs} />
        <section className="panel security-panel" id="security" aria-labelledby="security-heading">
          <div className="panel-head"><h2 id="security-heading">Security & access</h2><span className="tag">Local-first</span></div>
          <div className="panel-body">
            <p className="security-intro">The dashboard keeps sensitive access material out of persistent browser storage and leaves recovered values protected by default.</p>
            <ul className="security-list">
              <li>API credentials supplied to the backend adapter remain in memory for the active page session.</li>
              <li>History unlock tokens are held in memory and cleared when the history is locked or the page is closed.</li>
              <li>Recovered values stay redacted unless history is unlocked and reveal is explicitly enabled.</li>
            </ul>
          </div>
        </section>
      </section></main></div>;
}
