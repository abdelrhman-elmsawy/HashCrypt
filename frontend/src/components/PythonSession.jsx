import React, { useCallback, useEffect, useRef, useState } from "react";
import { InlineConfirm } from "./InlineConfirm.jsx";

const ACTIVE = ["queued", "running", "paused", "cancelling"];
const LOCAL_WORDLIST = "__local_imported_wordlist__";

function formatDuration(seconds) {
  if (!Number.isFinite(seconds)) return "—";
  const value = Math.max(0, Math.floor(seconds));
  if (value < 60) return value + "s";
  if (value < 3600) return Math.floor(value / 60) + "m " + (value % 60) + "s";
  return Math.floor(value / 3600) + "h " + Math.floor((value % 3600) / 60) + "m";
}

function estimateBruteForce(charset, minLength, maxLength, budget) {
  const characters = Array.from(charset);
  if (!characters.length) return { state: "NO CHARSET", total: 0, withinBudget: true, note: "No brute-force fallback configured. A saved dictionary can still run." };
  if (characters.length > 32 || new Set(characters).size !== characters.length) {
    return { state: "CHECK CHARSET", total: null, withinBudget: false, note: "Use 1–32 unique characters." };
  }
  if (!Number.isInteger(minLength) || !Number.isInteger(maxLength) ||
      minLength < 1 || maxLength > 8 || minLength > maxLength) {
    return { state: "CHECK LENGTHS", total: null, withinBudget: false, note: "Lengths must satisfy 1 ≤ minimum ≤ maximum ≤ 8." };
  }
  if (!Number.isInteger(budget) || budget < 1 || budget > 10000000) {
    return { state: "CHECK BUDGET", total: null, withinBudget: false, note: "Candidate budget must be between 1 and 10,000,000." };
  }
  let total = 0;
  for (let length = minLength; length <= maxLength; length++) total += Math.pow(characters.length, length);
  return {
    state: total > budget ? "OVER BUDGET" : total > 1000000 ? "LARGE SPACE" : "ESTIMATE READY",
    total,
    withinBudget: total <= budget,
    note: total > budget
      ? "The planned keyspace exceeds this session's candidate budget; execution remains capped by the configured budget."
      : total > 1000000
        ? "Large keyspace. Consider narrowing the character set or length range."
        : "Estimate covers the brute-force phase only; the dictionary phase is not included."
  };
}

export default function PythonSession({ adapter, backend, wordlistLibraryRevision = 0, preferredWordlistId = "", currentWordlist = null, onWordlistSaved, onLibraryChange, onRefresh }) {
  const [session, setSession] = useState(null);
  const [checkpoint, setCheckpoint] = useState(null);
  const [checkpointError, setCheckpointError] = useState("");
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState("");
  const [confirmingDiscard, setConfirmingDiscard] = useState(false);
  const [error, setError] = useState("");
  const [pollError, setPollError] = useState("");
  const [notice, setNotice] = useState("");
  const [wordlistError, setWordlistError] = useState("");
  const [wordlists, setWordlists] = useState([]);
  const [startMode, setStartMode] = useState("single");
  const [startHash, setStartHash] = useState("");
  const [startAlgorithm, setStartAlgorithm] = useState("sha256");
  const [selectedWordlistId, setSelectedWordlistId] = useState("");
  const [selectedHashlistId, setSelectedHashlistId] = useState("");
  const [selectedHashlistWordlistId, setSelectedHashlistWordlistId] = useState("");
  const [startCharset, setStartCharset] = useState("");
  const [startMinLength, setStartMinLength] = useState(1);
  const [startMaxLength, setStartMaxLength] = useState(6);
  const [startCandidateBudget, setStartCandidateBudget] = useState(1000000);
  const [startThreads, setStartThreads] = useState(4);
  const [startRules, setStartRules] = useState([]);
  const [startSalt, setStartSalt] = useState("");
  const [startSaltPosition, setStartSaltPosition] = useState("append");
  const [serverEstimate, setServerEstimate] = useState(null);
  const [estimateLoading, setEstimateLoading] = useState(false);
  const [estimateError, setEstimateError] = useState("");
  const estimateRequest = useRef(0);
  const lastCheckpointRead = useRef(0);
  const checkpointRequestInFlight = useRef(false);
  const wordlistRequest = useRef(0);
  const currentWordlistId = useRef("");
  const onRefreshRef = useRef(onRefresh);
  const lastSyncedSessionKeyRef = useRef(null);

  useEffect(() => {
    onRefreshRef.current = onRefresh;
  }, [onRefresh]);

  const syncParentSession = useCallback((nextSession, force = false) => {
    const nextKey = nextSession ? `${nextSession.id || ""}:${nextSession.status || ""}` : "idle";
    const previousKey = lastSyncedSessionKeyRef.current;
    lastSyncedSessionKeyRef.current = nextKey;
    if (force || (previousKey !== null && previousKey !== nextKey)) {
      return onRefreshRef.current?.();
    }
    return undefined;
  }, []);

  const refreshWordlists = useCallback(async (preferredId) => {
    if (!adapter || backend !== "python") return;
    const requestId = ++wordlistRequest.current;
    try {
      const library = await adapter.getWordlists();
      if (requestId !== wordlistRequest.current) return;
      const nextWordlists = library.wordlists;
      setWordlists(nextWordlists);
      setWordlistError("");
      if (preferredId && nextWordlists.some((item) => item.id === preferredId)) {
        setSelectedWordlistId(preferredId);
      }
    } catch (cause) {
      if (requestId === wordlistRequest.current) {
        setWordlistError(cause instanceof Error ? cause.message : "Unable to refresh saved wordlists.");
      }
    }
  }, [adapter, backend]);

  useEffect(() => {
    const requestId = ++estimateRequest.current;
    if (backend !== "python" || startMode !== "single" || !startHash.trim()) {
      setServerEstimate(null);
      setEstimateError("");
      setEstimateLoading(false);
      return undefined;
    }
    setServerEstimate(null);
    setEstimateLoading(true);
    setEstimateError("");
    const timer = setTimeout(async () => {
      try {
        const result = await adapter.estimatePythonSession({
          hash: startHash, algorithm: startAlgorithm, charset: startCharset,
          min_length: startMinLength, max_length: startMaxLength,
          candidate_budget: startCandidateBudget
        });
        if (requestId === estimateRequest.current) setServerEstimate(result);
      } catch (cause) {
        if (requestId === estimateRequest.current) {
          setServerEstimate(null);
          setEstimateError(cause instanceof Error ? cause.message : "The backend estimate is unavailable.");
        }
      } finally {
        if (requestId === estimateRequest.current) setEstimateLoading(false);
      }
    }, 200);
    return () => {
      clearTimeout(timer);
      if (estimateRequest.current === requestId) estimateRequest.current += 1;
    };
  }, [adapter, backend, startMode, startHash, startAlgorithm, startCharset,
      startMinLength, startMaxLength, startCandidateBudget]);

  const refreshCheckpoint = useCallback(async (jobId, isCurrent = () => true) => {
    if (!adapter || backend !== "python" || checkpointRequestInFlight.current) return;
    if (!jobId) {
      setCheckpoint({ available: false });
      setCheckpointError("");
      lastCheckpointRead.current = Date.now();
      return;
    }
    checkpointRequestInFlight.current = true;
    // Record the attempt before awaiting: rejected checkpoint reads must still be throttled.
    lastCheckpointRead.current = Date.now();
    try {
      const nextCheckpoint = await adapter.getPythonSessionCheckpoint(jobId);
      if (!isCurrent()) return;
      setCheckpoint(nextCheckpoint);
      setCheckpointError("");
    } catch (cause) {
      if (!isCurrent()) return;
      setCheckpoint(null);
      setCheckpointError(cause instanceof Error ? cause.message : "Python checkpoint is unavailable.");
    } finally {
      checkpointRequestInFlight.current = false;
    }
  }, [adapter, backend]);

  const applyJobDetail = (detail) => ({
    id: detail.id, status: detail.status, algorithm: detail.algorithm,
    mode: detail.mode, progress: detail.progress, attempts: detail.attempts,
    elapsed_seconds: detail.elapsed_seconds, rate_per_second: detail.rate_per_second,
    eta_seconds: detail.eta_seconds, workers: detail.workers,
    found: detail.matched === true, target_count: detail.target_count ?? 0,
    match_count: detail.matched_count ?? 0, error: detail.error
  });

  const refresh = useCallback(async (forceParentSync = false) => {
    if (!adapter || backend !== "python") return;
    try {
      const nextSession = await adapter.getPythonSession();
      setSession(nextSession);
      setPollError("");
      await refreshCheckpoint(nextSession?.id);
      await syncParentSession(nextSession, forceParentSync);
    } catch (cause) {
      setPollError(cause instanceof Error ? cause.message : "Python live session is unavailable.");
    } finally {
      setLoading(false);
    }
  }, [adapter, backend, refreshCheckpoint, syncParentSession]);

  useEffect(() => {
    if (backend !== "python" || !adapter) return undefined;
    let active = true;
    let inFlight = false;
    const poll = async () => {
      if (inFlight || document.visibilityState === "hidden") return;
      inFlight = true;
      let nextSession = null;
      let pollSucceeded = false;
      try {
        try {
          nextSession = await adapter.getPythonSession();
          pollSucceeded = true;
          if (active) {
            setSession(nextSession);
            setPollError("");
          }
        } catch (cause) {
          if (active) setPollError(cause instanceof Error ? cause.message : "Python live session is unavailable.");
        }
        if (pollSucceeded && active) {
          void syncParentSession(nextSession);
        }
        if (Date.now() - lastCheckpointRead.current >= 10000 && nextSession) {
          await refreshCheckpoint(nextSession.id, () => active);
        }
      } finally {
        inFlight = false;
        if (active) setLoading(false);
      }
    };
    const handleVisibilityChange = () => {
      if (document.visibilityState !== "hidden") poll();
    };
    document.addEventListener("visibilitychange", handleVisibilityChange);
    poll();
    const interval = window.setInterval(poll, 1000);
    return () => {
      active = false;
      document.removeEventListener("visibilitychange", handleVisibilityChange);
      window.clearInterval(interval);
    };
  }, [adapter, backend, refreshCheckpoint, syncParentSession]);

  useEffect(() => {
    if (backend !== "python" || !adapter) return;
    refreshWordlists(preferredWordlistId);
    return () => { wordlistRequest.current += 1; };
  }, [adapter, backend, wordlistLibraryRevision, preferredWordlistId, refreshWordlists]);

  useEffect(() => {
    const ids = new Set(wordlists.map((item) => item.id));
    const previousId = currentWordlistId.current;
    if (!currentWordlist) {
      if (previousId) {
        setSelectedWordlistId((selected) => selected === previousId ? "" : selected);
        setSelectedHashlistWordlistId((selected) => selected === previousId ? "" : selected);
      }
      currentWordlistId.current = "";
      return;
    }
    const currentId = currentWordlist.id || LOCAL_WORDLIST;
    if (previousId && previousId !== currentId) {
      setSelectedWordlistId((selected) => selected === previousId ? "" : selected);
      setSelectedHashlistWordlistId((selected) => selected === previousId ? "" : selected);
    }
    currentWordlistId.current = currentId;
    if (currentId === LOCAL_WORDLIST || ids.has(currentId)) setSelectedWordlistId(currentId);
    else setSelectedWordlistId((selected) => selected === currentId ? "" : selected);
  }, [wordlists, currentWordlist]);

  useEffect(() => {
    const ids = new Set(wordlists.map((item) => item.id));
    if (selectedWordlistId && selectedWordlistId !== LOCAL_WORDLIST && !ids.has(selectedWordlistId)) setSelectedWordlistId("");
    if (selectedHashlistId && !ids.has(selectedHashlistId)) setSelectedHashlistId("");
    if (selectedHashlistWordlistId && selectedHashlistWordlistId !== LOCAL_WORDLIST && !ids.has(selectedHashlistWordlistId)) setSelectedHashlistWordlistId("");
  }, [wordlists, selectedWordlistId, selectedHashlistId, selectedHashlistWordlistId]);

  const runAction = async (action, label) => {
    if (!session?.id) {
      setError("Select a Python job before requesting a lifecycle action.");
      return;
    }
    setBusy(action);
    setError("");
    setNotice("");
    try {
      await adapter.controlPythonSession(action, session.id);
      await refresh();
      setNotice(label);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Python job action failed.");
    } finally {
      setBusy("");
    }
  };

  const readJobDetails = async () => {
    if (!session?.id) return;
    setBusy("details");
    setError("");
    setNotice("");
    try {
      if (session.legacy) throw new Error("Read Detail is not exposed by this legacy Python Jobs API.");
      const detail = await adapter.getJob(session.id);
      const updated = applyJobDetail(detail);
      setSession(updated);
      await syncParentSession(updated);
      setNotice("Latest Python job details retrieved from the Jobs API.");
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Python job details are unavailable.");
    } finally {
      setBusy("");
    }
  };

  const requestDiscardCheckpoint = () => {
    setConfirmingDiscard(true);
  };

  const discardCheckpoint = async () => {
    setBusy("discard_checkpoint");
    setError("");
    setNotice("");
    try {
      const result = await adapter.discardPythonSessionCheckpoint(session?.id);
      await refresh();
      setNotice(result.discarded
        ? "Saved checkpoint discarded."
        : "No saved checkpoint remained to discard.");
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Python checkpoint could not be discarded.");
    } finally {
      setBusy("");
      setConfirmingDiscard(false);
    }
  };

  const startSession = async (event) => {
    event.preventDefault();
    setBusy("start");
    setError("");
    setNotice("");
    try {
      let startedNotice = "";
      if (startMode === "hashlist") {
        let candidateWordlistId = selectedHashlistWordlistId;
        const localWordlistSelected = candidateWordlistId === LOCAL_WORDLIST;
        if (localWordlistSelected) {
          if (!currentWordlist?.content) throw new Error("The imported candidate wordlist is no longer available. Import it again before starting the audit.");
          const saved = await adapter.uploadWordlist(currentWordlist.name, currentWordlist.content);
          candidateWordlistId = saved.id;
          setSelectedHashlistWordlistId(saved.id);
          onWordlistSaved?.({ ...currentWordlist, id: saved.id, name: saved.name, bytes: saved.bytes });
          onLibraryChange?.(saved.id);
        }
        const result = await adapter.startPythonHashlistSession({
          hashlist_wordlist_id: selectedHashlistId,
          wordlist_id: candidateWordlistId,
          algorithm: startAlgorithm,
          salt: startSalt,
          salt_pos: startSaltPosition,
          rules: startRules
        });
        startedNotice = localWordlistSelected
          ? "Imported candidate wordlist saved to the backend library and Python hashlist audit started for " + result.target_count.toLocaleString() + " targets."
          : "Python hashlist audit started for " + result.target_count.toLocaleString() + " targets.";
      } else {
        let wordlistId = selectedWordlistId;
        if (wordlistId === LOCAL_WORDLIST) {
          if (!currentWordlist?.content) throw new Error("The imported wordlist is no longer available. Import it again before starting the audit.");
          const saved = await adapter.uploadWordlist(currentWordlist.name, currentWordlist.content);
          wordlistId = saved.id;
          setSelectedWordlistId(saved.id);
          onWordlistSaved?.({ ...currentWordlist, id: saved.id, name: saved.name, bytes: saved.bytes });
          onLibraryChange?.(saved.id);
        }
        await adapter.startPythonSession({
          hash: startHash,
          algorithm: startAlgorithm,
          wordlist_id: wordlistId || undefined,
          charset: startCharset,
          min_length: startMinLength,
          max_length: startMaxLength,
          max_candidates: startCandidateBudget,
          threads: startThreads,
          rules: startRules,
          salt: startSalt || undefined,
          salt_pos: startSaltPosition
        });
        startedNotice = selectedWordlistId === LOCAL_WORDLIST
          ? "Imported wordlist saved to the backend library and Python audit session started."
          : "Python audit session started.";
      }
      await refresh(true);
      setNotice(startedNotice);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Python session could not be started.");
    } finally {
      setBusy("");
    }
  };

  if (backend !== "python") return null;
  const status = session?.status || "idle";
  const active = ACTIVE.includes(status);
  const progress = session?.progress || { completed: 0, total: 0, percent: 0 };
  const localBruteForceEstimate = estimateBruteForce(
    startCharset, startMinLength, startMaxLength, startCandidateBudget
  );
  const bruteForceEstimate = serverEstimate ? {
    state: !serverEstimate.enabled ? "NO CHARSET" :
      !serverEstimate.within_budget ? "OVER BUDGET" :
      serverEstimate.warning_level === "none" ? "ESTIMATE READY" : "LARGE SPACE",
    total: serverEstimate.total_candidates,
    withinBudget: serverEstimate.within_budget,
    note: serverEstimate.algorithm_count > 1
      ? serverEstimate.total_candidates.toLocaleString() + " candidates across " +
        serverEstimate.algorithm_count + " possible algorithms (" +
        serverEstimate.candidates_per_algorithm.toLocaleString() + " per algorithm). " +
        serverEstimate.note
      : (serverEstimate.warning || serverEstimate.note)
  } : (startHash.trim() ? {
    state: estimateLoading ? "CALCULATING…" : estimateError ? "ESTIMATE UNAVAILABLE" : "WAITING FOR ESTIMATE",
    total: null, withinBudget: false,
    note: estimateError || "Waiting for the selected Python backend to validate this target and calculate the candidate space."
  } : localBruteForceEstimate);
  const autoFit = () => {
    const normalizedAlgorithm = startAlgorithm.toLowerCase().replaceAll("-", "").replaceAll("_", "");
    const slowFormats = new Set([
      "bcrypt", "md5crypt", "sha256crypt", "sha512crypt", "phpass", "lm",
      "scrypt", "argon2", "argon2id", "argon2i", "argon2d",
      "pbkdf2sha1", "pbkdf2sha256", "pbkdf2sha512",
      "djangopbkdf2sha256", "djangopbkdf2sha1", "djangosha1",
      "drupal7", "joomlamd5", "joomla", "aspnetidentityv3", "aspnet",
      "netntlmv1", "netntlmv2", "wpapmkid", "wpaeapol", "wpa",
      "krb5tgs", "krb5asrep"
    ]);
    if (slowFormats.has(normalizedAlgorithm)) {
      setError("Auto-fit is not offered for adaptive or LM formats; choose a small, deliberate candidate range.");
      return;
    }
    const charset = startCharset || "abcdefghijklmnopqrstuvwxyz0123456789";
    const chars = Array.from(charset);
    if (!chars.length || chars.length > 32 || new Set(chars).size !== chars.length) {
      setError("Auto-fit requires 1–32 unique characters.");
      return;
    }
    const algorithmCount = serverEstimate && serverEstimate.algorithm_count > 0
      ? serverEstimate.algorithm_count : 1;
    let total = 0;
    let maxLength = 0;
    for (let length = 1; length <= 8; length++) {
      const candidates = Math.pow(chars.length, length);
      if ((total + candidates) * algorithmCount > startCandidateBudget) break;
      total += candidates;
      maxLength = length;
    }
    if (!maxLength) {
      setError("The selected charset is too large for the configured candidate budget.");
      return;
    }
    setStartCharset(charset);
    setStartMinLength(1);
    setStartMaxLength(maxLength);
    setError("");
    setNotice("Auto-fit set lengths 1–" + maxLength + " within " + total.toLocaleString() + " candidates.");
  };

  return <section className="panel python-session-panel" id="audit-jobs" aria-labelledby="python-session-heading">
    <div className="panel-head">
      <div><h2 id="python-session-heading">Python live session</h2><p className="panel-subtitle">Python Jobs API lifecycle · one active worker per process</p></div>
      <span className={"tag" + (status === "running" ? " success" : "")}>{status.replaceAll("_", " ")}</span>
    </div>
    <div className="panel-body">
      {loading && !session ? <p className="empty-state" role="status">Loading Python session…</p> : (pollError || error) && !session ? <p className="empty-state" role="alert">{pollError || error}</p> : <>
        {!active && <form className="tool-form python-session-start" onSubmit={startSession}>
          <h3>Start a Python audit</h3>
          <label htmlFor="python-session-mode">Audit mode</label>
          <select id="python-session-mode" value={startMode} onChange={(event) => setStartMode(event.target.value)}>
            <option value="single">Single target</option>
            <option value="hashlist">Hashlist (multiple targets)</option>
          </select>
          {startMode === "single" ? <>
            <label htmlFor="python-session-hash">Target hash</label>
            <input id="python-session-hash" value={startHash} onChange={(event) => setStartHash(event.target.value)} maxLength={16384} required placeholder="Paste the target hash" />
            <label htmlFor="python-session-algorithm">Hash format <span className="optional-label">Use auto-detect or select a format</span></label>
            <input id="python-session-algorithm" value={startAlgorithm} onChange={(event) => setStartAlgorithm(event.target.value)} maxLength={64} placeholder="sha256" />
            <label htmlFor="python-session-wordlist">Saved candidate wordlist</label>
            <select id="python-session-wordlist" value={selectedWordlistId} onChange={(event) => setSelectedWordlistId(event.target.value)}>
              <option value="">No saved wordlist</option>
              {currentWordlist && !currentWordlist.id && <option value={LOCAL_WORDLIST}>Imported: {currentWordlist.name} · {currentWordlist.entries.length.toLocaleString()} entries (saved when audit starts)</option>}
              {wordlists.map((item) => <option key={item.id} value={item.id}>{item.name} · {item.entries.toLocaleString()} entries</option>)}
            </select>
            <label htmlFor="python-session-charset">Brute-force character set <span className="optional-label">Optional fallback after the dictionary phase</span></label>
            <input id="python-session-charset" value={startCharset} onChange={(event) => setStartCharset(event.target.value)} maxLength={32} placeholder="abc123" />
            <div className="python-keyspace-fields">
              <div><label htmlFor="python-session-min-length">Minimum length</label><input id="python-session-min-length" type="number" min="1" max="8" value={startMinLength} onChange={(event) => setStartMinLength(Number(event.target.value))} /></div>
              <div><label htmlFor="python-session-max-length">Maximum length</label><input id="python-session-max-length" type="number" min="1" max="8" value={startMaxLength} onChange={(event) => setStartMaxLength(Number(event.target.value))} /></div>
              <div><label htmlFor="python-session-candidate-budget">Candidate budget</label><input id="python-session-candidate-budget" type="number" min="1" max="10000000" step="1" value={startCandidateBudget} onChange={(event) => setStartCandidateBudget(Number(event.target.value))} /></div>
            </div>
            <div className="python-keyspace-preview" role="status" aria-live="polite" aria-atomic="true">
              <div><strong>{bruteForceEstimate.state}</strong><span>{bruteForceEstimate.total === null ? "—" : bruteForceEstimate.total.toLocaleString() + " candidates"}</span></div>
              <p>{bruteForceEstimate.note}</p>
              {estimateError && <p className="form-error" role="alert">{estimateError}</p>}
              {estimateLoading && <p className="tool-disclaimer" role="status">Checking the selected hash format and keyspace with Python…</p>}
              <button className="secondary-button" type="button" onClick={autoFit} disabled={estimateLoading}>Auto-fit lengths</button>
            </div>
            <label htmlFor="python-session-threads">Worker limit</label>
            <input id="python-session-threads" type="number" min="1" max="16" value={startThreads} onChange={(event) => setStartThreads(Number(event.target.value))} />

          </> : <>
            <label htmlFor="python-session-hashlist">Saved hashlist file</label>
            <select id="python-session-hashlist" value={selectedHashlistId} onChange={(event) => setSelectedHashlistId(event.target.value)}>
              <option value="">Select a saved hashlist</option>
              {wordlists.filter((item) => item.id !== selectedHashlistWordlistId).map((item) => <option key={item.id} value={item.id}>{item.name} · {item.entries.toLocaleString()} targets/lines</option>)}
            </select>
            <label htmlFor="python-session-hashlist-wordlist">Saved candidate wordlist</label>
            <select id="python-session-hashlist-wordlist" value={selectedHashlistWordlistId} onChange={(event) => setSelectedHashlistWordlistId(event.target.value)}>
              <option value="">Select candidate wordlist</option>
              {currentWordlist && !currentWordlist.id && <option value={LOCAL_WORDLIST}>Imported candidates: {currentWordlist.name} · {currentWordlist.entries.length.toLocaleString()} entries (saved when audit starts)</option>}
              {wordlists.filter((item) => item.id !== selectedHashlistId).map((item) => <option key={item.id} value={item.id}>{item.name} · {item.entries.toLocaleString()} candidates</option>)}
            </select>
            <label htmlFor="python-session-algorithm">Default hash format <span className="optional-label">Optional; use when hashlist lines omit a format prefix</span></label>
            <input id="python-session-algorithm" value={startAlgorithm} onChange={(event) => setStartAlgorithm(event.target.value)} maxLength={64} placeholder="Auto-detect mixed formats" />
          </>}
          <label htmlFor="python-session-rules">Dictionary mutation rules <span className="optional-label">Optional</span></label>
          <select id="python-session-rules" multiple size="4" value={startRules} onChange={(event) => setStartRules(Array.from(event.target.selectedOptions).map((option) => option.value))}>
            <option value="capitalize">Capitalize</option>
            <option value="upper">Uppercase</option>
            <option value="lower">Lowercase</option>
            <option value="leetspeak">Leetspeak</option>
            <option value="append-digits">Append 00–99</option>
            <option value="append-years">Append 2000–2030</option>
          </select>
                    <label htmlFor="python-session-salt">External salt <span className="optional-label">Only for a supported single salted format</span></label>
          <input id="python-session-salt" value={startSalt} onChange={(event) => setStartSalt(event.target.value)} maxLength={256} placeholder="Optional salt" />
          <label htmlFor="python-session-salt-position">Salt position</label><select id="python-session-salt-position" value={startSaltPosition} onChange={(event) => setStartSaltPosition(event.target.value)}><option value="append">Append to candidate</option><option value="prepend">Prepend to candidate</option></select>
          <p className="tool-disclaimer">Only start audits for hashes and candidate lists you own or are explicitly authorized to test. Locally imported wordlists are saved to the backend library when a Python audit starts. Hashlist mode supports mixed formats; salted hashlist mode requires one selected compatible format.</p>
          <button className="refresh-button" type="submit" disabled={!!busy || (startMode === "single" ? (!startHash.trim() || (!selectedWordlistId && !startCharset) ||
            !Number.isInteger(startMinLength) || !Number.isInteger(startMaxLength) ||
            startMinLength < 1 || startMaxLength > 8 || startMinLength > startMaxLength ||
            !Number.isInteger(startCandidateBudget) || startCandidateBudget < 1 || startCandidateBudget > 10000000 ||
            !Number.isInteger(startThreads) || startThreads < 1 || startThreads > 16 ||
            (startCharset && (Array.from(startCharset).length > 32 || new Set(Array.from(startCharset)).size !== Array.from(startCharset).length))) : (!selectedHashlistId || !selectedHashlistWordlistId || selectedHashlistId === selectedHashlistWordlistId))}>{busy === "start" ? "Starting…" : startMode === "hashlist" ? "Start Python hashlist audit" : "Start Python audit"}</button>
        </form>}
        {wordlistError && <p className="form-error" role="alert">Saved wordlists could not be refreshed: {wordlistError}. Current choices are retained.</p>}
        <div className="python-session-progress">
          <div className="detail-pair"><span>Progress</span><strong>{progress.completed.toLocaleString()} / {progress.total.toLocaleString()} ({progress.percent.toFixed(1)}%)</strong></div>
          <progress max="100" value={progress.percent} aria-label="Python audit session progress">{progress.percent}%</progress>
        </div>
        <div className="python-session-metrics">
          <div className="detail-pair"><span>Job ID</span><strong>{session?.legacy ? "No stable job ID from this backend" : session?.id || "—"}</strong></div>
          <div className="detail-pair"><span>Algorithm</span><strong>{session?.algorithm || "—"}</strong></div>
          <div className="detail-pair"><span>Mode</span><strong>{session?.mode || "—"}</strong></div>
          <div className="detail-pair"><span>Speed</span><strong>{session ? Math.round(session.rate_per_second).toLocaleString() + " candidates/s" : "—"}</strong></div>
          <div className="detail-pair"><span>ETA</span><strong>{formatDuration(session?.eta_seconds)}</strong></div>
          <div className="detail-pair"><span>Elapsed</span><strong>{formatDuration(session?.elapsed_seconds)}</strong></div>
          <div className="detail-pair"><span>Attempts</span><strong>{session?.attempts?.toLocaleString() ?? "—"}</strong></div>
          <div className="detail-pair"><span>Workers</span><strong>{session?.workers ?? "—"}</strong></div>
          <div className="detail-pair"><span>Match found</span><strong>{session?.found ? "Yes" : "No"}</strong></div>
          {session?.mode === "hashlist" && <>
            <div className="detail-pair"><span>Targets</span><strong>{(session.target_count || 0).toLocaleString()}</strong></div>
            <div className="detail-pair"><span>Matched targets</span><strong>{(session.match_count || 0).toLocaleString()}</strong></div>
          </>}
        </div>
        {session?.error && <p className="form-error" role="alert">{session.error}</p>}
        <div className="job-actions">
          {status === "running" && <button className="secondary-button" type="button" onClick={() => runAction("pause", "Python job paused.")} disabled={!!busy}>{busy === "pause" ? "Pausing…" : "Pause"}</button>}
          {status === "paused" && <button className="refresh-button" type="button" onClick={() => runAction("resume", "Python job resumed.")} disabled={!!busy}>{busy === "resume" ? "Resuming…" : "Resume"}</button>}
          {["queued", "running", "paused", "cancelling"].includes(status) && <button className="danger-button" type="button" onClick={() => runAction("stop", "Cancel requested. The server will retain a validated checkpoint when one is available.")} disabled={!!busy}>{busy === "stop" ? "Cancelling…" : "Cancel"}</button>}
          <button className="secondary-button" type="button" onClick={readJobDetails} disabled={!!busy || !session?.id || session?.legacy}>{busy === "details" ? "Reading details…" : "Read job details"}</button>
          <button className="secondary-button" type="button" onClick={refresh} disabled={!!busy}>Refresh session</button>
        </div>
        <div className="checkpoint-card">
          <strong>Persistent checkpoint</strong>
          {checkpointError ? <>
            <p className="form-error" role="alert">{checkpointError}</p>
            {!active && session?.id && <div className="job-actions">
              <button className="danger-button" type="button" onClick={requestDiscardCheckpoint} disabled={!!busy}>
                {busy === "discard_checkpoint" ? "Discarding unavailable checkpoint…" : "Discard unavailable checkpoint"}
              </button>
            </div>}
          </> : checkpoint?.available ? <>
            <p>{checkpoint.next_index.toLocaleString()} candidates completed · {checkpoint.phase} · {checkpoint.algorithm}</p>
            {!active && <div className="job-actions">
              <button className="refresh-button" type="button" onClick={() => runAction("resume", "Python job resumed from its server-side checkpoint.")} disabled={!!busy}>{busy === "resume" ? "Resuming checkpoint…" : "Resume from checkpoint"}</button>
              <button className="danger-button" type="button" onClick={requestDiscardCheckpoint} disabled={!!busy}>{busy === "discard_checkpoint" ? "Discarding checkpoint…" : "Discard checkpoint"}</button>
            </div>}
          </> : <p>No validated checkpoint is currently available.</p>}
          {confirmingDiscard && !active && (checkpointError ? Boolean(session?.id) : Boolean(checkpoint?.available)) && (
            <InlineConfirm
              message="Discard the saved Python checkpoint? This cannot be undone."
              confirmLabel={busy === "discard_checkpoint" ? "Discarding…" : "Confirm discard"}
              busy={!!busy}
              onConfirm={discardCheckpoint}
              onCancel={() => setConfirmingDiscard(false)}
            />
          )}
        </div>
      </>}
      {(error || pollError) && session && <p className="form-error" role="alert">{error || pollError}</p>}
      {notice && <p className="success-message" role="status">{notice}</p>}
    </div>
  </section>;
}
