import React, { useEffect, useRef, useState } from "react";
import { InlineConfirm } from "./InlineConfirm.jsx";

const emptyFilters = { algorithm: "all", status: "all", query: "", dateFrom: "", dateTo: "", limit: "25" };

export default function AuditHistory({ adapter, backend, formats = [], connectionLoading, activeJobs = 0 }) {
  const availableAlgorithms = formats
    .filter((item) => item && item.candidate_search === true && typeof item.name === "string")
    .slice()
    .sort((left, right) => (left.label || left.name).localeCompare(right.label || right.name));
  const [filters, setFilters] = useState(emptyFilters);
  const [history, setHistory] = useState([]);
  const [stats, setStats] = useState(null);
  const [nextOffset, setNextOffset] = useState(0);
  const [hasMore, setHasMore] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [loaded, setLoaded] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [clearing, setClearing] = useState(false);
  const [confirmingClear, setConfirmingClear] = useState(false);
  const [notice, setNotice] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [unlocking, setUnlocking] = useState(false);
  const [unlocked, setUnlocked] = useState(
    () => Boolean(adapter && backend && adapter.isHistoryUnlocked?.(backend))
  );
  const [showPlaintext, setShowPlaintext] = useState(false);
  const preserveErrorOnNextLoad = useRef(false);
  const historyRequestRef = useRef(0);

  useEffect(() => {
    if (!adapter || !backend) {
      setUnlocked(false);
      setShowPlaintext(false);
      return undefined;
    }
    const syncUnlockState = () => {
      const active = Boolean(adapter.isHistoryUnlocked?.(backend));
      setUnlocked((current) => current === active ? current : active);
      if (!active) setShowPlaintext(false);
    };
    setShowPlaintext(false);
    syncUnlockState();
    const timer = window.setInterval(syncUnlockState, 5000);
    const onVisibilityChange = () => {
      if (!document.hidden) syncUnlockState();
    };
    document.addEventListener("visibilitychange", onVisibilityChange);
    return () => {
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisibilityChange);
    };
  }, [adapter, backend]);

  const loadHistory = async (event, selectedFilters = filters, selectedOffset = 0, append = false) => {
    event?.preventDefault();
    if (!adapter || !backend) return;
    const requestId = ++historyRequestRef.current;
    const preserveError = preserveErrorOnNextLoad.current;
    preserveErrorOnNextLoad.current = false;
    setLoading(true);
    setLoadingMore(append);
    if (!preserveError) setError("");
    try {
      const result = await adapter.getHistory({ ...selectedFilters, offset: selectedOffset }, backend, showPlaintext);
      if (requestId !== historyRequestRef.current) return;
      setHistory((current) => append ? [...current, ...result.history] : result.history);
      setStats(result.stats);
      setNextOffset(result.offset + result.history.length);
      setHasMore(result.history.length === Number(selectedFilters.limit || 25));
      setLoaded(true);
    } catch (cause) {
      if (requestId !== historyRequestRef.current) return;
      setError(cause instanceof Error ? cause.message : "Audit history could not be loaded.");
      if (!append) { setHistory([]); setStats(null); }
      setLoaded(true);
      if (cause?.status === 401) {
        setUnlocked(false);
        setShowPlaintext(false);
      }
    } finally {
      if (requestId === historyRequestRef.current) {
        setLoading(false);
        setLoadingMore(false);
      }
    }
  };

  useEffect(() => {
    if (!connectionLoading && backend) loadHistory();
  }, [adapter, backend, connectionLoading, showPlaintext]);

  const unlockHistory = async (event) => {
    event.preventDefault();
    if (!adapter || !backend) return;
    setUnlocking(true); setError("");
    try {
      await adapter.unlockHistory(passphrase, backend);
      setPassphrase("");
      setUnlocked(true);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "History could not be unlocked.");
    } finally { setUnlocking(false); }
  };

  const lockHistory = async () => {
    if (!adapter || !backend) return;
    setError("");
    try {
      await adapter.lockHistory(backend);
      setUnlocked(false);
      setShowPlaintext(false);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "History could not be locked.");
      if (cause?.status === 401) {
        setUnlocked(false);
        setShowPlaintext(false);
      }
    }
  };

  const requestClearHistory = () => {
    if (!adapter || !backend || unlocked || activeJobs > 0) return;
    setConfirmingClear(true);
  };

  const clearHistory = async () => {
    if (!adapter || !backend || unlocked) return;
    setClearing(true); setError(""); setNotice("");
    try {
      const result = await adapter.clearHistory(backend);
      setHistory([]);
      setStats(null);
      setNextOffset(0);
      setHasMore(false);
      setLoaded(true);
      setShowPlaintext(false);
      setNotice(`Cleared ${result.sessions_deleted} audit records and ${result.wordlists_deleted} cached wordlist statistics.`);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Audit history could not be cleared.");
    } finally {
      setClearing(false);
      setConfirmingClear(false);
    }
  };

  const exportHistory = async () => {
    if (!adapter || !backend) return;
    setExporting(true); setError("");
    try {
      const payload = await adapter.exportHistory(filters, backend, showPlaintext);
      const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = "hashcrypt-audit-" + new Date().toISOString().slice(0, 10) + ".json";
      document.body.appendChild(link);
      link.click();
      link.remove();
      // Give mobile browsers time to begin consuming the Blob before revoking it.
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Audit history export failed.");
      if (cause?.status === 401) {
        preserveErrorOnNextLoad.current = true;
        setUnlocked(false);
        setShowPlaintext(false);
      }
    } finally { setExporting(false); }
  };

  const exportHistoryCsv = async () => {
    if (!adapter || !backend) return;
    setExporting(true); setError("");
    try {
      const payload = await adapter.exportHistory(filters, backend, showPlaintext);
      const columns = [
        "id", "ts_utc", "hash_algo", "target_hash", "method", "found",
        "attempts", "total_candidates", "elapsed_sec", "rate_hps", "workers", "engine",
        ...(showPlaintext ? ["plaintext"] : [])
      ];
      const cell = (value) => {
        let text = value === null || value === undefined ? "" : String(value);
        if (/^[\t\r\n ]*[=+\-@]/.test(text)) text = "'" + text;
        return '"' + text.replaceAll('"', '""') + '"';
      };
      const csv = "\uFEFF" + [
        columns.map(cell).join(","),
        ...payload.history.map((row) => columns.map((column) => cell(row[column])).join(","))
      ].join("\r\n");
      const blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = "hashcrypt-audit-" + new Date().toISOString().slice(0, 10) + ".csv";
      document.body.appendChild(link);
      link.click();
      link.remove();
      // Give mobile browsers time to begin consuming the Blob before revoking it.
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Audit history CSV export failed.");
      if (cause?.status === 401) {
        preserveErrorOnNextLoad.current = true;
        setUnlocked(false);
        setShowPlaintext(false);
      }
    } finally { setExporting(false); }
  };

  const update = (key, value) => {
    setFilters((old) => ({ ...old, [key]: value }));
    setHasMore(false);
  };

  return <section className="history-workspace" id="audit-history" aria-labelledby="history-heading">
    <div className="section-heading"><div><div className="eyebrow">RECORDS</div><h2 id="history-heading">Audit History</h2><p>Search saved audit sessions. Recovered values stay hidden until you unlock and explicitly reveal them.</p></div><div className="wordlist-actions"><button className="secondary-button" type="button" onClick={requestClearHistory} disabled={clearing || exporting || loading || connectionLoading || unlocked || activeJobs > 0} title={unlocked ? "Lock history before clearing" : activeJobs > 0 ? "Stop active audit jobs before clearing" : undefined}>{clearing ? "Clearing…" : "Clear history"}</button><button className="secondary-button" type="button" onClick={exportHistoryCsv} disabled={exporting || loading || connectionLoading}>{exporting ? "Exporting…" : "Export CSV"}</button><button className="secondary-button" type="button" onClick={exportHistory} disabled={exporting || loading || connectionLoading}>{exporting ? "Exporting…" : "Export JSON"}</button><button className="refresh-button" type="button" onClick={() => loadHistory()} disabled={loading || connectionLoading}>{loading ? "Loading…" : "Refresh history"}</button></div></div>
    {confirmingClear && !unlocked && activeJobs === 0 && (
      <InlineConfirm
        message="Clear all saved audit records and cached wordlist statistics? This cannot be undone."
        confirmLabel={clearing ? "Clearing…" : "Confirm clear"}
        busy={clearing}
        onConfirm={clearHistory}
        onCancel={() => setConfirmingClear(false)}
      />
    )}
    <p className="history-summary-note" role="note">
      CSV and JSON downloads include at most the latest 1,000 records matching the current filters. Narrow filters to target older or specific records.
    </p>
    <section className="panel">
      <div className="panel-head"><h2>Recovered value access</h2><span className="tag">{unlocked ? "Unlocked" : "Locked"}</span></div>
      <div className="panel-body">
        {!unlocked ? <form className="history-filters" onSubmit={unlockHistory}>
          <div className="history-query"><label htmlFor="history-passphrase">Encryption passphrase</label><input id="history-passphrase" type="password" autoComplete="current-password" value={passphrase} onChange={(event) => setPassphrase(event.target.value)} minLength={12} maxLength={1024} placeholder="Enter your history passphrase" /></div>
          <button className="refresh-button" type="submit" disabled={unlocking || !passphrase || connectionLoading}>{unlocking ? "Unlocking…" : "Unlock history"}</button>
        </form> : <div className="history-filters">
          <label className="history-query" htmlFor="history-show-plaintext"><input id="history-show-plaintext" type="checkbox" checked={showPlaintext} onChange={(event) => setShowPlaintext(event.target.checked)} /> Reveal recovered values and include them in CSV and JSON exports</label>
          <button className="secondary-button" type="button" onClick={lockHistory} disabled={loading || exporting}>Lock history</button>
          <span className="tag">Session expires after 15 minutes of inactivity</span>
        </div>}
      </div>
    </section>
    {stats && <p className="history-summary-note">All-time totals across saved audit records. Filters below change the table and exports, not these summary totals.</p>}
    {stats && <div className="history-stats">
      <article className="panel metric"><div className="metric-label">Total sessions</div><div className="metric-value">{stats.sessions ?? "—"}</div></article>
      <article className="panel metric"><div className="metric-label">Recovered</div><div className="metric-value">{stats.recovered ?? "—"}</div></article>
      <article className="panel metric"><div className="metric-label">Total attempts</div><div className="metric-value">{stats.attempts ?? "—"}</div></article>
    </div>}
    <section className="panel">
      <div className="panel-head"><h2>Filter audit records</h2><span className="tag">{backend || "—"} backend</span></div>
      <div className="panel-body">
        <form className="history-filters" onSubmit={loadHistory}>
          <div><label htmlFor="history-algorithm">Algorithm</label><select id="history-algorithm" value={filters.algorithm} onChange={(event) => update("algorithm", event.target.value)}><option value="all">All algorithms</option>{availableAlgorithms.map((item) => <option value={item.name} key={item.name}>{item.label || item.name}</option>)}</select></div>
          <div><label htmlFor="history-status">Result</label><select id="history-status" value={filters.status} onChange={(event) => update("status", event.target.value)}><option value="all">All results</option><option value="recovered">Recovered</option><option value="failed">Not recovered</option></select></div>
          <div className="history-query"><label htmlFor="history-query">Target hash contains</label><input id="history-query" value={filters.query} onChange={(event) => update("query", event.target.value)} maxLength={128} placeholder="Search hash text" /></div>
          <div><label htmlFor="history-from">From date</label><input id="history-from" type="date" value={filters.dateFrom} onChange={(event) => update("dateFrom", event.target.value)} /></div>
          <div><label htmlFor="history-to">To date</label><input id="history-to" type="date" value={filters.dateTo} onChange={(event) => update("dateTo", event.target.value)} min={filters.dateFrom || undefined} /></div>
          <div><label htmlFor="history-limit">Rows</label><select id="history-limit" value={filters.limit} onChange={(event) => update("limit", event.target.value)}><option value="25">25</option><option value="50">50</option><option value="100">100</option></select></div>
          <button className="refresh-button" type="submit" disabled={loading || connectionLoading}>{loading ? "Searching…" : "Apply filters"}</button>
          <button className="secondary-button" type="button" onClick={() => { setFilters(emptyFilters); loadHistory(undefined, emptyFilters); }} disabled={loading || connectionLoading}>Reset filters</button>
        </form>
        {error && <p className="form-error" role="alert">{error}</p>}
        {notice && <p className="history-summary-note" role="status">{notice}</p>}
        {connectionLoading ? <p className="empty-state">Connecting to the backend…</p> : loading && !loaded ? <p className="empty-state">Loading audit history…</p> : history.length === 0 ? <p className="empty-state">{loaded && !error ? "No audit records match these filters." : "Audit history is not available."}</p> :
          <div className="history-table-wrap" tabIndex={0} role="region" aria-label="Audit history records table"><table className="history-table">
            <thead><tr><th scope="col">Date (UTC)</th><th scope="col">Algorithm</th><th scope="col">Target hash</th><th scope="col">Result</th>{showPlaintext && <th scope="col">Recovered value</th>}<th scope="col">Attempts</th><th scope="col">Duration</th><th scope="col">Engine</th></tr></thead>
            <tbody>{history.map((row) => <tr key={row.id}><td>{row.ts_utc}</td><td>{row.hash_algo}</td><td><code>{row.target_hash}</code></td><td><span className={"tag" + (row.found ? " success" : "")}>{row.found ? "Recovered" : "Not recovered"}</span></td>{showPlaintext && <td>{row.found ? row.plaintext ? <code>{row.plaintext}</code> : "Not retained" : "—"}</td>}<td>{row.attempts.toLocaleString()}</td><td>{row.elapsed_sec.toFixed(2)} s</td><td>{row.engine || row.method}</td></tr>)}</tbody>
          </table></div>}
        {hasMore && history.length > 0 && <div className="history-pagination"><button className="secondary-button" type="button" onClick={() => loadHistory(undefined, filters, nextOffset, true)} disabled={loading || connectionLoading}>{loadingMore ? "Loading more…" : "Load more records"}</button><span className="tool-disclaimer">Showing {history.length.toLocaleString()} records</span></div>}
        <p className="tool-disclaimer">History results are read-only. CSV and JSON exports include up to 1,000 matching records. Recovered values are excluded unless the history session is unlocked and the reveal option is enabled.</p>
      </div>
    </section>
  </section>;
}
