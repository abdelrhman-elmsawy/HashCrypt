import React, { useEffect, useState } from "react";

const DURATIONS = [0.1, 0.25, 0.5, 1, 2];

export default function BenchmarkWorkspace({ adapter, backend, formats, connectionLoading }) {
  const available = (formats || []).filter((item) => item.supports_hashing === true);
  const [selected, setSelected] = useState([]);
  const [seconds, setSeconds] = useState(0.25);
  const [results, setResults] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  useEffect(() => {
    setSelected((current) => {
      const retained = current.filter((name) => available.some((item) => item.name === name));
      return retained.length ? retained : available.slice(0, 4).map((item) => item.name);
    });
  }, [backend, formats]);

  const toggleAlgorithm = (name) => {
    setSelected((current) => current.includes(name)
      ? current.filter((item) => item !== name)
      : current.length < 8 ? [...current, name] : current);
    setResults(null);
    setNotice("");
  };

  const run = async (event) => {
    event.preventDefault();
    setLoading(true);
    setError("");
    setNotice("");
    setResults(null);
    try {
      const response = await adapter.runBenchmark(selected, seconds, backend);
      setResults(response.results);
      setNotice("Benchmark completed. Results were not saved to audit history.");
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Benchmark could not be completed.");
    } finally {
      setLoading(false);
    }
  };

  return <section className="benchmark-workspace" id="benchmark" aria-labelledby="benchmark-heading">
    <div className="section-heading">
      <div><div className="eyebrow">PERFORMANCE</div><h2 id="benchmark-heading">Local benchmark</h2>
        <p>Measure synthetic digest throughput without target hashes, candidate lists, or audit-history writes.</p></div>
    </div>
    {connectionLoading ? <p className="empty-state" role="status">Waiting for the backend connection…</p> :
      backend !== "python" ? <div className="panel benchmark-unavailable">
        <div className="panel-head"><h3>{backend ? "Python backend required" : "Backend connection required"}</h3><span className="tag">Not available</span></div>
        <div className="panel-body"><p>{backend ? "The current backend does not expose a compatible benchmark endpoint yet. Rust benchmark parity is still pending; no results are simulated." : "Connect the dashboard to a supported backend before running a benchmark. No results are simulated."}</p></div>
      </div> : <section className="panel benchmark-panel" aria-label="Benchmark controls">
        <div className="panel-head"><h3>Select algorithms</h3><span className="tag">{available.length} available</span></div>
        <div className="panel-body">
          {available.length === 0 ? <p className="empty-state">This backend has no digest algorithms available for benchmarking.</p> : <>
            <form className="benchmark-form" onSubmit={run}>
              <fieldset className="benchmark-algorithms">
                <legend>Algorithms (select 1–8)</legend>
                <div className="benchmark-algorithm-grid">
                  {available.map((item) => <label className="benchmark-algorithm" key={item.name}>
                    <input type="checkbox" checked={selected.includes(item.name)}
                      disabled={loading || (!selected.includes(item.name) && selected.length >= 8)}
                      onChange={() => toggleAlgorithm(item.name)} />
                    <span>{item.label || item.name}</span>
                  </label>)}
                </div>
              </fieldset>
              <div className="benchmark-controls">
                <label htmlFor="benchmark-duration">Duration per algorithm</label>
                <select id="benchmark-duration" value={seconds} onChange={(event) => setSeconds(Number(event.target.value))} disabled={loading}>
                  {DURATIONS.map((value) => <option value={value} key={value}>{value} seconds</option>)}
                </select>
                <button className="refresh-button" type="submit" disabled={!adapter || loading || selected.length < 1 || selected.length > 8}>
                  {loading ? "Benchmark running…" : "Run benchmark"}
                </button>
              </div>
            </form>
            {error && <p className="form-error" role="alert">{error}</p>}
            {notice && <p className="success-message" role="status">{notice}</p>}
            {results && <div className="benchmark-results" aria-live="polite">
              <div className="panel-head"><h3>Throughput results</h3><span className="tag">{results.length} algorithms</span></div>
              <div className="history-table-wrap">
                <table className="history-table">
                  <caption className="analytics-caption">Synthetic benchmark results; candidates per second are measurements from this machine.</caption>
                  <thead><tr><th scope="col">Algorithm</th><th scope="col">Candidates</th><th scope="col">Elapsed</th><th scope="col">Throughput</th></tr></thead>
                  <tbody>{results.map((item) => <tr key={item.algorithm}>
                    <th scope="row">{item.name}</th>
                    <td>{item.candidates.toLocaleString()}</td>
                    <td>{item.elapsed.toFixed(3)} s</td>
                    <td>{item.rate.toLocaleString(undefined, { maximumFractionDigits: 2 })} H/s</td>
                  </tr>)}</tbody>
                </table>
              </div>
            </div>}
          </>}
        </div>
      </section>}
  </section>;
}
