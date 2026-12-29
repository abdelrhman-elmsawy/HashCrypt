import React, { useEffect, useRef, useState } from "react";
import { InlineConfirm } from "./InlineConfirm.jsx";

function statusLabel(status) {
  return String(status || "unknown").replaceAll("_", " ");
}

function formatEta(seconds) {
  if (!Number.isFinite(seconds)) return "—";
  const value = Math.max(0, Math.ceil(seconds));
  if (value < 60) return value + "s";
  if (value < 3600) return Math.floor(value / 60) + "m " + (value % 60) + "s";
  return Math.floor(value / 3600) + "h " + Math.floor((value % 3600) / 60) + "m";
}

export default function AuditJobs({ adapter, jobs, capabilities, loading, error, onRefresh, wordlist, formats = [], candidateTransfer, wordlistLibraryRevision = 0 }) {
  const [selectedId, setSelectedId] = useState("");
  const [detail, setDetail] = useState(null);
  const [checkpoint, setCheckpoint] = useState(null);
  const [algorithm, setAlgorithm] = useState("sha256");
  const selectedFormat = Array.isArray(formats)
    ? formats.find((format) => format?.name === algorithm)
    : null;
  const candidateLimit = Number.isSafeInteger(selectedFormat?.candidate_limit) &&
    selectedFormat.candidate_limit > 0 ? selectedFormat.candidate_limit : 250000;
  const candidateLimitLabel = selectedFormat?.label || algorithm || "selected format";
  const [jobMode, setJobMode] = useState("single");
  const [target, setTarget] = useState("");
  const [salt, setSalt] = useState("");
  const [savedWordlists, setSavedWordlists] = useState([]);
  const [savedWordlistsLoading, setSavedWordlistsLoading] = useState(false);
  const [savedWordlistsError, setSavedWordlistsError] = useState("");
  const [hashlistId, setHashlistId] = useState("");
  const [hashlistCandidatesId, setHashlistCandidatesId] = useState("");
  const [jobCandidates, setJobCandidates] = useState("");
  const [resumeCandidates, setResumeCandidates] = useState("");
  const [busy, setBusy] = useState("");
  const [confirmingDiscard, setConfirmingDiscard] = useState(false);
  const [message, setMessage] = useState("");
  const [formError, setFormError] = useState("");
  const [liveMetrics, setLiveMetrics] = useState({ rate: null, eta: null });
  const lastProgressRef = useRef(null);
  const importedCandidatesRef = useRef(null);
  const wordlistRequestRef = useRef(0);

  useEffect(() => {
    if (!adapter || !capabilities?.create) return undefined;
    let active = true;
    const requestId = ++wordlistRequestRef.current;
    setSavedWordlistsLoading(true);
    adapter.getWordlists().then((result) => {
      if (active && requestId === wordlistRequestRef.current) {
        setSavedWordlists(result.wordlists);
        setSavedWordlistsError("");
      }
    }).catch((cause) => {
      if (active && requestId === wordlistRequestRef.current) {
        setSavedWordlistsError(cause instanceof Error ? cause.message : "Unable to refresh saved wordlists.");
      }
    }).finally(() => {
      if (active && requestId === wordlistRequestRef.current) setSavedWordlistsLoading(false);
    });
    return () => { active = false; wordlistRequestRef.current += 1; };
  }, [adapter, capabilities?.create, wordlistLibraryRevision]);

  useEffect(() => {
    const ids = new Set(savedWordlists.map((item) => item.id));
    if (hashlistId && !ids.has(hashlistId)) setHashlistId("");
    if (hashlistCandidatesId && !ids.has(hashlistCandidatesId)) setHashlistCandidatesId("");
  }, [savedWordlists, hashlistId, hashlistCandidatesId]);

  useEffect(() => {
    if (wordlist && Array.isArray(wordlist.entries)) {
      const importedCandidates = wordlist.entries.join("\n");
      importedCandidatesRef.current = importedCandidates;
      setJobCandidates(importedCandidates);
      setMessage("Loaded " + wordlist.name + " into the audit form.");
      setFormError("");
    } else if (importedCandidatesRef.current !== null) {
      const previousImport = importedCandidatesRef.current;
      importedCandidatesRef.current = null;
      setJobCandidates((current) => current === previousImport ? "" : current);
    }
  }, [wordlist]);

  useEffect(() => {
    if (candidateTransfer && Array.isArray(candidateTransfer.candidates)) {
      setJobCandidates(candidateTransfer.candidates.join("\n"));
      setMessage("Loaded " + candidateTransfer.candidates.length.toLocaleString() + " generated candidates from Mutation into the audit job form.");
      setFormError("");
    }
  }, [candidateTransfer]);

  useEffect(() => {
    lastProgressRef.current = null;
    setLiveMetrics({ rate: null, eta: null });
  }, [selectedId]);

  useEffect(() => {
    if (!adapter || !selectedId || !capabilities?.read_detail ||
        !["queued", "running"].includes(detail?.status)) return;
    let active = true;
    let inFlight = false;
    const poll = async () => {
      if (inFlight) return;
      inFlight = true;
      try {
        const result = await adapter.getJob(selectedId);
        if (!active) return;
        const completed = result.progress.completed;
        const total = result.progress.total;
        const serverRate = Number.isFinite(result.rate_per_second) ? result.rate_per_second : null;
        const serverEta = Number.isFinite(result.eta_seconds) ? result.eta_seconds : null;
        const now = Date.now();
        const previous = lastProgressRef.current;
        if (serverRate !== null) {
          setLiveMetrics({ rate: serverRate, eta: serverEta });
        } else if (Number.isFinite(completed) && Number.isFinite(total)) {
          if (previous && completed >= previous.completed && now > previous.at) {
            const rate = (completed - previous.completed) / ((now - previous.at) / 1000);
            const remaining = Math.max(0, total - completed);
            setLiveMetrics({ rate, eta: rate > 0 ? remaining / rate : null });
          }
        }
        if (Number.isFinite(completed) && Number.isFinite(total)) {
          lastProgressRef.current = { completed, at: now };
        }
        setDetail(result);
        if (!["queued", "running"].includes(result.status)) {
          await onRefresh?.();
        }
      } catch (_) {
        // Keep the last server-confirmed snapshot visible during transient polling failures.
      } finally {
        inFlight = false;
      }
    };
    poll();
    const interval = window.setInterval(poll, 1000);
    return () => {
      active = false;
      window.clearInterval(interval);
    };
  }, [adapter, selectedId, capabilities?.read_detail, detail?.status]);

  const candidatesFrom = (value) => { const normalized = value.replace(/\r\n/g, "\n").replace(/\r/g, "\n").replace(/\n$/, ""); return normalized.length ? normalized.split("\n") : []; };
  const run = async (label, action) => {
    setBusy(label); setFormError(""); setMessage("");
    try { await action(); }
    catch (cause) { setFormError(cause instanceof Error ? cause.message : "The job operation failed."); }
    finally { setBusy(""); }
  };
  const selectJob = async (id) => {
    setSelectedId(id); setDetail(null); setCheckpoint(null); setResumeCandidates(""); setConfirmingDiscard(false);
    if (!id) return;
    const selectedJob = jobs.find((job) => job.id === id);
    // Persisted jobs marked interrupted are no longer in the process-local
    // detail store. Go straight to the durable checkpoint instead of issuing
    // an expected 404 detail request.
    if (selectedJob?.status === "interrupted") return;
    await run("detail", async () => {
      const result = await adapter.getJob(id);
      setDetail(result);
    });
  };
  const refreshCheckpoint = async () => {
    if (!selectedId) return;
    setConfirmingDiscard(false);
    await run("checkpoint", async () => {
      const result = await adapter.getJobCheckpoint(selectedId);
      setCheckpoint(result);
      setMessage("Checkpoint loaded. To resume, provide the exact original candidate list in the same order.");
    });
  };
  const control = async (action) => run(action, async () => {
    const result = await adapter.controlJob(selectedId, action);
    setDetail(result);
    setMessage("Job " + action + " request completed: " + statusLabel(result.status) + ".");
    await onRefresh();
  });
  const create = async (event) => {
    event.preventDefault();
    await run("create", async () => {
      let result;
      if (jobMode === "hashlist") {
        if (!hashlistId || !hashlistCandidatesId || hashlistId === hashlistCandidatesId) {
          throw new Error("Select different saved files for the hashlist and candidate wordlist.");
        }
        result = await adapter.createHashlistJob({
          hashlist_wordlist_id: hashlistId,
          wordlist_id: hashlistCandidatesId,
          default_algorithm: algorithm
        });
        setMessage("Hashlist audit job created for " + result.target_count.toLocaleString() + " targets: " + result.id);
      } else {
        const candidates = candidatesFrom(jobCandidates);
        if (!candidates.length) throw new Error("Enter at least one candidate, one per line.");
        if (candidates.length > candidateLimit) {
          throw new Error(
            candidateLimitLabel + " supports at most " + candidateLimit.toLocaleString() + " candidates per job."
          );
        }
        const request = { algorithm, target, candidates };
        if (salt) request.salt = salt;
        result = await adapter.createJob(request);
        setMessage("Audit job created: " + result.id);
      }
      setSelectedId(result.id); setDetail(result); setCheckpoint(null);
      await onRefresh();
    });
  };
  const requestDiscardCheckpoint = () => {
    if (!selectedId) return;
    setConfirmingDiscard(true);
  };
  const discardCheckpoint = async () => {
    if (!selectedId) return;
    const id = selectedId;
    setConfirmingDiscard(false);
    await run("discard-checkpoint", async () => {
      const result = await adapter.discardJobCheckpoint(id);
      setCheckpoint(null);
      setResumeCandidates("");
      setDetail(null);
      setSelectedId("");
      setMessage(result.discarded
        ? "Discarded the checkpoint for " + id + ". Audit History was retained."
        : "No saved checkpoint was available for " + id + ". Audit History was retained.");
      await onRefresh();
    });
  };
  const resume = async (event) => {
    event.preventDefault();
    await run("resume", async () => {
      if (!checkpoint) throw new Error("Load a checkpoint before resuming.");
      const candidates = candidatesFrom(resumeCandidates);
      if (!candidates.length) throw new Error("Provide the original candidate list, one candidate per line.");
      const result = await adapter.resumeJob(checkpoint, candidates);
      setSelectedId(result.id); setDetail(result); setCheckpoint(null);
      setMessage("Resumed as a new job: " + result.id);
      await onRefresh();
    });
  };

  return <section className="jobs-workspace" id="audit-jobs" aria-labelledby="jobs-heading">
    <div className="section-heading"><div><div className="eyebrow">OPERATIONS</div><h2 id="jobs-heading">Audit Jobs</h2><p>Inspect job progress and use only the lifecycle operations supported by the connected backend.</p></div><button className="refresh-button" type="button" onClick={onRefresh} disabled={loading || !!busy}>Refresh jobs</button></div>
    {savedWordlistsError && <p className="form-error" role="alert">Saved inputs could not be refreshed: {savedWordlistsError}. Current selections are retained.</p>}
    <div className="jobs-grid">
      <section className="panel" aria-labelledby="jobs-list-heading">
        <div className="panel-head"><h2 id="jobs-list-heading">Job queue & history</h2><span className="tag">{jobs.length} records</span></div>
        <div className="panel-body">
          {loading ? <p className="empty-state">Loading jobs…</p> : error ? <p className="empty-state">Jobs are unavailable while the backend is disconnected.</p> : jobs.length === 0 ? <p className="empty-state">No jobs are recorded yet.</p> :
            <div className="jobs-list">{jobs.map((job) => <button type="button" key={job.id || job.algorithm + job.status} className={"job-list-item" + (selectedId === job.id ? " selected" : "")} onClick={() => job.id && selectJob(job.id)} disabled={!job.id || !!busy}>
              <span className="job-list-main"><strong>{job.algorithm || "Audit job"}</strong><small>{job.id || "No stable job ID from this backend"}</small><small>{job.progress.completed ?? "—"} / {job.progress.total ?? "—"} candidates · {job.attempts ?? "—"} attempts</small></span>
              <span className={"tag" + (job.status === "completed" ? " success" : "")}>{statusLabel(job.status)}</span>
            </button>)}</div>}
        </div>
      </section>
      <section className="panel" aria-labelledby="job-detail-heading">
        <div className="panel-head"><h2 id="job-detail-heading">Job details & controls</h2><span className="tag">{capabilities?.read_detail ? "Detail API" : "List only"}</span></div>
        <div className="panel-body">
          {!selectedId ? <p className="empty-state">Select a job to inspect its status and available operations.</p> : busy === "detail" ? <p className="empty-state">Loading job details…</p> : detail ? <div className="job-detail">
            <div className="detail-pair"><span>Job ID</span><code>{detail.id}</code></div>
            <div className="detail-pair"><span>Algorithm</span><strong>{detail.algorithm}</strong></div>
            <div className="detail-pair"><span>Status</span><span className="tag">{statusLabel(detail.status)}</span></div>
            <div className="detail-pair"><span>Progress</span><strong>{detail.progress.completed ?? "—"} / {detail.progress.total ?? "—"}</strong></div>
            <div className="detail-pair"><span>Elapsed</span><strong>{formatEta(detail.elapsed_seconds)}</strong></div>
            <div className="detail-pair"><span>Speed</span><strong>{liveMetrics.rate === null ? "Estimating…" : Math.round(liveMetrics.rate).toLocaleString() + " candidates/s"}</strong></div>
            <div className="detail-pair"><span>ETA</span><strong>{formatEta(liveMetrics.eta)}</strong></div>
            <div className="detail-pair"><span>Attempts</span><strong>{detail.attempts ?? "—"}</strong></div>
            <div className="detail-pair"><span>Match found</span><strong>{detail.matched ? "Yes" : "No"}</strong></div>
            {detail.target_count > 1 && <>
              <div className="detail-pair"><span>Targets</span><strong>{detail.target_count.toLocaleString()}</strong></div>
              <div className="detail-pair"><span>Matched targets</span><strong>{(detail.matched_count || 0).toLocaleString()}</strong></div>
            </>}
            {detail.error && <p className="form-error">{detail.error}</p>}
            <div className="job-actions">
              {capabilities?.pause && ["queued", "running"].includes(detail.status) && <button className="secondary-button" type="button" onClick={() => control("pause")} disabled={!!busy}>Pause</button>}
              {capabilities?.resume && detail.status === "paused" && <button className="refresh-button" type="button" onClick={() => control("resume")} disabled={!!busy}>Resume</button>}
              {capabilities?.cancel && ["queued", "running", "paused"].includes(detail.status) && <button className="danger-button" type="button" onClick={() => control("cancel")} disabled={!!busy}>Cancel</button>}
              {capabilities?.checkpoint && <button className="secondary-button" type="button" onClick={refreshCheckpoint} disabled={!!busy}>Load checkpoint</button>}
            </div>
            {checkpoint && <div className="checkpoint-card"><strong>Checkpoint v{checkpoint.version}</strong><p>{checkpoint.next_index} of {checkpoint.total_candidates} candidates completed. Fingerprint: <code>{checkpoint.candidate_fingerprint}</code></p></div>}
          </div> : <><p className="empty-state">Detailed status is not available for this job. A persisted checkpoint may still be available.</p>{capabilities?.checkpoint && <button className="secondary-button" type="button" onClick={refreshCheckpoint} disabled={!!busy}>Load checkpoint</button>}</>}
        </div>
      </section>
    </div>

    {capabilities?.create && <section className="panel create-job-panel" aria-labelledby="create-job-heading">
      <div className="panel-head"><h2 id="create-job-heading">Create an audit job</h2><span className="tag">Rust backend</span></div>
      <div className="panel-body"><form className="tool-form job-form" onSubmit={create}>
        <label htmlFor="job-mode">Audit mode</label>
        <select id="job-mode" value={jobMode} onChange={(event) => setJobMode(event.target.value)}>
          <option value="single">Single target</option>
          <option value="hashlist">Hashlist (multiple targets)</option>
        </select>
        <label htmlFor="job-algorithm">{jobMode === "hashlist" ? "Default hash format (optional)" : "Hash format"}</label>
        <input id="job-algorithm" value={algorithm} onChange={(event) => setAlgorithm(event.target.value)} required={jobMode === "single"} maxLength={64} placeholder="Leave blank for prefixed mixed-format targets" />
        {jobMode === "single" ? <>
          <label htmlFor="job-target">Target digest</label><input id="job-target" value={target} onChange={(event) => setTarget(event.target.value)} required maxLength={16384} placeholder="Digest to audit" />
          <label htmlFor="job-salt">Salt <span className="optional-label">Required only for salted formats</span></label><input id="job-salt" value={salt} onChange={(event) => setSalt(event.target.value)} maxLength={1024} />
          <label htmlFor="job-candidates">Candidate values <span className="optional-label">One per line</span></label>
          {wordlist && <div className="imported-wordlist"><span>{wordlist.name} · {wordlist.entries.length.toLocaleString()} entries loaded</span><button className="secondary-button" type="button" onClick={() => { setJobCandidates(wordlist.entries.join("\n")); setMessage("Loaded the imported wordlist into this job form."); }}>Use imported wordlist</button></div>}
          <textarea id="job-candidates" rows="5" value={jobCandidates} onChange={(event) => setJobCandidates(event.target.value)} required maxLength={1048576} placeholder={"candidate-one\ncandidate-two"} />
          <p className="tool-disclaimer candidate-limit" role="note">
            Candidate limit for {candidateLimitLabel}: {candidateLimit.toLocaleString()} candidates.
          </p>
        </> : <>
          <label htmlFor="job-hashlist-file">Saved hashlist file</label>
          <select id="job-hashlist-file" value={hashlistId} onChange={(event) => setHashlistId(event.target.value)} disabled={savedWordlistsLoading}>
            <option value="">{savedWordlistsLoading ? "Loading saved files…" : "Select a saved hashlist"}</option>
            {savedWordlists.filter((item) => item.id !== hashlistCandidatesId).map((item) => <option key={item.id} value={item.id}>{item.name} · {item.entries.toLocaleString()} lines</option>)}
          </select>
          <label htmlFor="job-hashlist-candidates">Saved candidate wordlist</label>
          <select id="job-hashlist-candidates" value={hashlistCandidatesId} onChange={(event) => setHashlistCandidatesId(event.target.value)} disabled={savedWordlistsLoading}>
            <option value="">{savedWordlistsLoading ? "Loading saved files…" : "Select a candidate wordlist"}</option>
            {savedWordlists.filter((item) => item.id !== hashlistId).map((item) => <option key={item.id} value={item.id}>{item.name} · {item.entries.toLocaleString()} candidates</option>)}
          </select>
          <p className="tool-disclaimer">Hashlist files accept prefixed mixed-format targets. Rust enforces 100,000 ordinary targets, 128 salted targets, and 128 targets/candidates for adaptive or encoded formats. Candidate files are loaded from the backend's private library.</p>
        </>}
        <p className="tool-disclaimer">Only submit hashes and candidate lists you own or are explicitly authorized to audit. Candidate values are sent to the configured backend.</p>
        <button className="refresh-button" type="submit" disabled={!!busy || (jobMode === "single" ? (!target.trim() || !jobCandidates.trim()) : (!hashlistId || !hashlistCandidatesId || hashlistId === hashlistCandidatesId))}>{busy === "create" ? "Creating…" : jobMode === "hashlist" ? "Create hashlist job" : "Create job"}</button>
      </form></div>
    </section>}

    {checkpoint && capabilities?.resume && !checkpoint.found && <section className="panel resume-panel" aria-labelledby="resume-job-heading">
      <div className="panel-head"><h2 id="resume-job-heading">Resume from checkpoint</h2><span className="tag">Exact list required</span></div>
      <div className="panel-body"><form className="tool-form" onSubmit={resume}>
        <label htmlFor="resume-candidates">Original candidate list, same order and exact values</label>
        {wordlist && <div className="imported-wordlist"><span>{wordlist.name} · {wordlist.entries.length.toLocaleString()} entries loaded</span><button className="secondary-button" type="button" onClick={() => { setResumeCandidates(wordlist.entries.join("\n")); setMessage("Loaded " + wordlist.name + " into the resume form. The backend will verify its exact order and contents."); }}>Use imported wordlist for resume</button></div>}
        <textarea id="resume-candidates" rows="5" value={resumeCandidates} onChange={(event) => setResumeCandidates(event.target.value)} required maxLength={1048576} placeholder="Paste the original candidate list, one per line" />
        <button className="refresh-button" type="submit" disabled={!!busy || !resumeCandidates.trim()}>{busy === "resume" ? "Resuming…" : "Resume as new job"}</button>
      </form></div>
    </section>}

    {checkpoint && capabilities?.discard_checkpoint && <div className="job-actions">
      <button className="danger-button" type="button" onClick={requestDiscardCheckpoint} disabled={!!busy}>
        {busy === "discard-checkpoint" ? "Discarding…" : "Discard checkpoint"}
      </button>
    </div>}
    {confirmingDiscard && checkpoint && capabilities?.discard_checkpoint && (
      <InlineConfirm
        message="Discard the saved checkpoint for this job? The job will be removed from Audit Jobs, but its Audit History record will be retained."
        confirmLabel={busy === "discard-checkpoint" ? "Discarding…" : "Confirm discard"}
        busy={!!busy}
        onConfirm={discardCheckpoint}
        onCancel={() => setConfirmingDiscard(false)}
      />
    )}
    {checkpoint?.found && <p className="tool-disclaimer">This checkpoint already records a completed match and cannot be resumed.</p>}
    {formError && <p className="form-error" role="alert">{formError}</p>}
    {message && <p className="success-message" role="status">{message}</p>}
  </section>;
}
