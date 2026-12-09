import React, { useCallback, useEffect, useRef, useState } from "react";

const ACTIVE = ["queued", "running", "paused", "cancelling"];

function formatDuration(seconds) {
  if (!Number.isFinite(seconds)) return "—";
  const value = Math.max(0, Math.floor(seconds));
  if (value < 60) return value + "s";
  if (value < 3600) return Math.floor(value / 60) + "m " + (value % 60) + "s";
  return Math.floor(value / 3600) + "h " + Math.floor((value % 3600) / 60) + "m";
}

export default function PythonSession({ adapter, backend }) {
  const [session, setSession] = useState(null);
  const [checkpoint, setCheckpoint] = useState(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const lastCheckpointRead = useRef(0);

  const refresh = useCallback(async () => {
    if (!adapter || backend !== "python") return;
    try {
      const [nextSession, nextCheckpoint] = await Promise.all([
        adapter.getPythonSession(),
        adapter.getPythonSessionCheckpoint()
      ]);
      setSession(nextSession);
      setCheckpoint(nextCheckpoint);
      lastCheckpointRead.current = Date.now();
      setError("");
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Python live session is unavailable.");
    } finally {
      setLoading(false);
    }
  }, [adapter, backend]);

  useEffect(() => {
    if (backend !== "python" || !adapter) return undefined;
    let active = true;
    let inFlight = false;
    const poll = async () => {
      if (inFlight) return;
      inFlight = true;
      try {
        const nextSession = await adapter.getPythonSession();
        if (active) {
          setSession(nextSession);
          setError("");
        }
        const now = Date.now();
        if (now - lastCheckpointRead.current >= 10000) {
          const nextCheckpoint = await adapter.getPythonSessionCheckpoint();
          lastCheckpointRead.current = now;
          if (active) setCheckpoint(nextCheckpoint);
        }
      } catch (cause) {
        if (active) setError(cause instanceof Error ? cause.message : "Python live session is unavailable.");
      } finally {
        inFlight = false;
        if (active) setLoading(false);
      }
    };
    poll();
    const interval = window.setInterval(poll, 1000);
    return () => {
      active = false;
      window.clearInterval(interval);
    };
  }, [adapter, backend]);

  const runAction = async (action, label) => {
    setBusy(action);
    setError("");
    setNotice("");
    try {
      await adapter.controlPythonSession(action);
      await refresh();
      setNotice(label);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Python session action failed.");
    } finally {
      setBusy("");
    }
  };

  if (backend !== "python") return null;
  const status = session?.status || "idle";
  const active = ACTIVE.includes(status);
  const progress = session?.progress || { completed: 0, total: 0, percent: 0 };

  return <section className="panel python-session-panel" aria-labelledby="python-session-heading">
    <div className="panel-head">
      <div><h2 id="python-session-heading">Python live session</h2><p className="panel-subtitle">Legacy Flask audit session bridged into the Astro workspace</p></div>
      <span className={"tag" + (status === "running" ? " success" : "")}>{status.replaceAll("_", " ")}</span>
    </div>
    <div className="panel-body">
      {loading && !session ? <p className="empty-state" role="status">Loading Python session…</p> : error && !session ? <p className="empty-state" role="alert">{error}</p> : <>
        <div className="python-session-progress">
          <div className="detail-pair"><span>Progress</span><strong>{progress.completed.toLocaleString()} / {progress.total.toLocaleString()} ({progress.percent.toFixed(1)}%)</strong></div>
          <progress max="100" value={progress.percent} aria-label="Python audit session progress">{progress.percent}%</progress>
        </div>
        <div className="python-session-metrics">
          <div className="detail-pair"><span>Algorithm</span><strong>{session?.algorithm || "—"}</strong></div>
          <div className="detail-pair"><span>Mode</span><strong>{session?.mode || "—"}</strong></div>
          <div className="detail-pair"><span>Speed</span><strong>{session ? Math.round(session.rate_per_second).toLocaleString() + " candidates/s" : "—"}</strong></div>
          <div className="detail-pair"><span>ETA</span><strong>{formatDuration(session?.eta_seconds)}</strong></div>
          <div className="detail-pair"><span>Elapsed</span><strong>{formatDuration(session?.elapsed_seconds)}</strong></div>
          <div className="detail-pair"><span>Attempts</span><strong>{session?.attempts?.toLocaleString() ?? "—"}</strong></div>
          <div className="detail-pair"><span>Workers</span><strong>{session?.workers ?? "—"}</strong></div>
          <div className="detail-pair"><span>Match found</span><strong>{session?.found ? "Yes" : "No"}</strong></div>
        </div>
        {session?.error && <p className="form-error" role="alert">{session.error}</p>}
        <div className="job-actions">
          {status === "running" && <button className="secondary-button" type="button" onClick={() => runAction("pause", "Python session paused.")} disabled={!!busy}>{busy === "pause" ? "Pausing…" : "Pause"}</button>}
          {status === "paused" && <button className="refresh-button" type="button" onClick={() => runAction("resume", "Python session resumed.")} disabled={!!busy}>{busy === "resume" ? "Resuming…" : "Resume"}</button>}
          {["queued", "running", "paused"].includes(status) && <button className="danger-button" type="button" onClick={() => runAction("stop", "Stop requested. The checkpoint will remain available when the backend saves it.")} disabled={!!busy}>{busy === "stop" ? "Stopping…" : "Stop"}</button>}
          <button className="secondary-button" type="button" onClick={refresh} disabled={!!busy}>Refresh session</button>
        </div>
        <div className="checkpoint-card">
          <strong>Persistent checkpoint</strong>
          {checkpoint?.available ? <>
            <p>{checkpoint.next_index.toLocaleString()} candidates completed · {checkpoint.phase} · {checkpoint.algorithm}</p>
            {!active && <button className="refresh-button" type="button" onClick={() => runAction("resume_checkpoint", "Checkpoint resume started as a new Python session.")} disabled={!!busy}>{busy === "resume_checkpoint" ? "Resuming checkpoint…" : "Resume from checkpoint"}</button>}
          </> : <p>No validated checkpoint is currently available.</p>}
        </div>
      </>}
      {error && session && <p className="form-error" role="alert">{error}</p>}
      {notice && <p className="success-message" role="status">{notice}</p>}
    </div>
  </section>;
}
