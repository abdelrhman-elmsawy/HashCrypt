import React, { useEffect, useMemo, useState } from "react";

export default function Analytics({ adapter, backend, connectionLoading }) {
  const [days, setDays] = useState(30);
  const [report, setReport] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [loaded, setLoaded] = useState(false);

  useEffect(() => {
    let active = true;
    if (connectionLoading || !backend || !adapter) return () => { active = false; };
    setLoading(true);
    setError("");
    adapter.getReports(days, backend).then((result) => {
      if (active) {
        setReport(result.report);
        setLoaded(true);
      }
    }).catch((cause) => {
      if (active) {
        setError(cause instanceof Error ? cause.message : "Audit analytics could not be loaded.");
        setReport(null);
        setLoaded(true);
      }
    }).finally(() => {
      if (active) setLoading(false);
    });
    return () => { active = false; };
  }, [adapter, backend, connectionLoading, days]);

  const maxPasses = useMemo(
    () => Math.max(1, ...(report?.daily || []).map((item) => item.passes)),
    [report]
  );
  const totals = useMemo(() => (report?.daily || []).reduce((result, item) => ({
    passes: result.passes + item.passes,
    recovered: result.recovered + item.recovered,
    failed: result.failed + item.failed,
    attempts: result.attempts + item.attempts
  }), { passes: 0, recovered: 0, failed: 0, attempts: 0 }), [report]);

  return <section className="analytics-workspace" id="analytics" aria-labelledby="analytics-heading">
    <div className="section-heading">
      <div><div className="eyebrow">PERFORMANCE</div><h2 id="analytics-heading">Audit analytics</h2>
        <p>Compare recorded audit outcomes and daily activity across the selected period.</p></div>
      <div className="analytics-controls">
        <label htmlFor="analytics-period">Reporting period</label>
        <select id="analytics-period" value={days} onChange={(event) => setDays(Number(event.target.value))} disabled={loading || connectionLoading}>
          <option value={7}>Last 7 days</option><option value={30}>Last 30 days</option><option value={90}>Last 90 days</option>
        </select>
      </div>
    </div>
    {error && <p className="form-error" role="alert">{error}</p>}
    {connectionLoading || (loading && !loaded) ? <p className="empty-state" role="status">Loading audit analytics…</p> :
      error ? <p className="empty-state">Analytics are unavailable until the reports API is reachable.</p> :
      !report ? <p className="empty-state">No analytics report is available.</p> : <>
        <div className="history-stats">
          <article className="panel metric"><div className="metric-label">Audit passes</div><div className="metric-value">{totals.passes.toLocaleString()}</div><div className="metric-note">Across {days} days</div></article>
          <article className="panel metric"><div className="metric-label">Recovered</div><div className="metric-value">{totals.recovered.toLocaleString()}</div><div className="metric-note">Recorded successful passes</div></article>
          <article className="panel metric"><div className="metric-label">Total attempts</div><div className="metric-value">{totals.attempts.toLocaleString()}</div><div className="metric-note">Candidate verifications recorded</div></article>
        </div>
        <section className="panel analytics-panel">
          <div className="panel-head"><h3>Daily audit activity</h3><span className="tag">{report.from} – {report.to}</span></div>
          <div className="panel-body">
            {report.daily.every((item) => item.passes === 0) ? <p className="empty-state">No audit activity was recorded during this period.</p> :
              <div className="analytics-chart" role="img" aria-label={"Daily audit passes from " + report.from + " to " + report.to + ". Total " + totals.passes + " passes."}>
                {report.daily.map((item) => <div className="analytics-day" key={item.day} title={item.day + ": " + item.passes + " passes"}>
                  <span className="analytics-bar-value">{item.passes || ""}</span>
                  <div className="analytics-bar-track"><span className="analytics-bar" style={{ height: Math.max(item.passes ? 4 : 0, item.passes / maxPasses * 100) + "%" }} /></div>
                  <span className="analytics-day-label">{item.day.slice(5)}</span>
                </div>)}
              </div>}
            <div className="history-table-wrap" tabIndex={0} role="region" aria-label="Daily audit totals table">
              <table className="history-table"><caption className="analytics-caption">Daily totals (accessible data table)</caption>
                <thead><tr><th scope="col">Date</th><th scope="col">Passes</th><th scope="col">Recovered</th><th scope="col">Failed</th><th scope="col">Attempts</th></tr></thead>
                <tbody>{report.daily.map((item) => <tr key={item.day}><td>{item.day}</td><td>{item.passes}</td><td>{item.recovered}</td><td>{item.failed}</td><td>{item.attempts.toLocaleString()}</td></tr>)}</tbody>
              </table>
            </div>
          </div>
        </section>
        <section className="panel analytics-panel">
          <div className="panel-head"><h3>Algorithm comparison</h3><span className="tag">{report.algorithms.length} algorithms</span></div>
          <div className="panel-body">
            {report.algorithms.length === 0 ? <p className="empty-state">No algorithm audit records have been collected yet.</p> :
              <div className="history-table-wrap" tabIndex={0} role="region" aria-label="Algorithm comparison table"><table className="history-table">
                <thead><tr><th scope="col">Algorithm</th><th scope="col">Passes</th><th scope="col">Recovered</th><th scope="col">Failed</th><th scope="col">Success rate</th><th scope="col">Avg. time</th><th scope="col">Avg. rate</th><th scope="col">Peak rate</th></tr></thead>
                <tbody>{report.algorithms.map((item) => <tr key={item.algorithm}><th scope="row">{item.algorithm}</th><td>{item.passes.toLocaleString()}</td><td>{item.recovered.toLocaleString()}</td><td>{item.failed.toLocaleString()}</td><td>{item.success_rate.toFixed(1)}%</td><td>{item.average_elapsed.toFixed(3)} s</td><td>{item.average_rate.toFixed(2)} H/s</td><td>{item.peak_rate.toFixed(2)} H/s</td></tr>)}</tbody>
              </table></div>}
          </div>
        </section>
      </>}
  </section>;
}
