const $ = id => document.getElementById(id);
const fmt = n => (n===undefined||n===null) ? "—" : Number(n).toLocaleString();
const backend = window.HashCryptBackend.createBackendAdapter();
const fmtRate = n => !n ? "0 h/s" : (n>=1e6 ? (n/1e6).toFixed(1)+"M" :
                     n>=1e3 ? (n/1e3).toFixed(1)+"k" : Math.round(n)) + " h/s";
const fmtEta = seconds => {
  if (seconds === undefined || seconds === null || !Number.isFinite(Number(seconds))) return "—";
  const value = Math.max(0, Math.floor(Number(seconds)));
  if (value < 60) return value + "s";
  if (value < 3600) return Math.floor(value/60) + "m " + (value%60) + "s";
  const hours = Math.floor(value/3600), minutes = Math.floor((value%3600)/60);
  return hours + "h " + minutes + "m";
};

/* ---------------- server-authoritative format catalog ---------------- */
function loadFormatCatalog() {
  return backend.getFormats().then(payload => {
    const formats = Array.isArray(payload.formats) ? payload.formats : [];
    if (!formats.length) return;
    const datalist = $("algos");
    if (datalist) {
      datalist.replaceChildren();
      formats.forEach(format => {
        const option = document.createElement("option");
        option.value = format.name;
        option.label = format.label || format.name;
        datalist.appendChild(option);
      });
    }
    const historySelect = $("history-algo");
    if (historySelect) {
      const selected = historySelect.value || "all";
      const all = document.createElement("option");
      all.value = "all";
      all.textContent = "All algorithms";
      historySelect.replaceChildren(all);
      formats.forEach(format => {
        const option = document.createElement("option");
        option.value = format.name;
        option.textContent = format.label || format.name;
        historySelect.appendChild(option);
      });
      historySelect.value = formats.some(format => format.name === selected)
        ? selected : "all";
    }
  }).catch(() => {
    // Keep the template's static options as a usable offline fallback.
  });
}

/* ---------------- appearance and audit mode ---------------- */
const themeButton = $("theme-toggle");
function applyTheme(theme) {
  const selected = theme === "light" ? "light" : "dark";
  document.documentElement.dataset.theme = selected;
  themeButton.textContent = selected === "dark" ? "☼ Light" : "☾ Dark";
  themeButton.setAttribute("aria-label", selected === "dark" ? "Switch to light theme" : "Switch to dark theme");
}
let initialTheme = "dark";
try { initialTheme = localStorage.getItem("hashcrypt-theme") || "dark"; } catch (_) {}
applyTheme(initialTheme);
themeButton.addEventListener("click", () => {
  const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
  applyTheme(next);
  try { localStorage.setItem("hashcrypt-theme", next); } catch (_) {}
});

function syncAuditMode() {
  const hashlistMode = $("audit-mode").value === "hashlist";
  $("hash-target-fields").hidden = hashlistMode;
  $("hashlist-fields").hidden = !hashlistMode;
  $("hash").required = !hashlistMode;
  $("hashlist").required = hashlistMode;
  const currentState = $("st-state").textContent;
  if (hashlistMode) {
    $("idbox").style.display = "none";
    setEstimateState("HASHLIST MODE", "Hashlist mode scans one selected wordlist against many hashes in a single pass.");
  } else {
    scheduleEstimate();
  }
}
$("audit-mode").addEventListener("change", syncAuditMode);

/* ---------------- live identification preview ---------------- */
let idTimer = null;
let identifyRequestId = 0;
$("hash").addEventListener("input", () => {
  scheduleEstimate();
  const requestId = ++identifyRequestId;
  clearTimeout(idTimer);
  const h = $("hash").value.trim();
  if (h.length < 6) { $("idbox").style.display = "none"; return; }
  idTimer = setTimeout(() => {
    fetch("/identify", {method:"POST",
        headers:{"Content-Type":"application/x-www-form-urlencoded"},
        body:new URLSearchParams({hash:h})})
      .then(r => {
        if (!r.ok) throw new Error("identification request failed");
        return r.json();
      }).then(j => {
        if (requestId !== identifyRequestId || j.error) return;
        const box = $("idbox");
        box.style.display = "block";
        box.replaceChildren();
        const best = document.createElement("span");
        best.className = "best";
        best.textContent = j.best || "unknown";
        box.append(best, document.createTextNode(
          ` length: ${j.length} · ${j.charset}`));
        const candidates = document.createElement("div");
        candidates.className = "cands";
        j.candidates.slice(0,4).forEach((candidate, index) => {
          if (index) candidates.append(document.createTextNode(" · "));
          candidates.append(document.createTextNode(String(candidate.name || "")));
          const confidence = document.createElement("span");
          confidence.style.opacity = ".6";
          confidence.textContent = ` ${Math.round(candidate.confidence*100)}%`;
          candidates.append(confidence);
        });
        box.append(candidates);
        const scoreNote = document.createElement("div");
        scoreNote.className = "score-note";
        scoreNote.textContent =
          "Scores are heuristic rankings, not probabilities.";
        box.append(scoreNote);
      }).catch(() => {});
  }, 350);
});

/* ---------------- pre-flight keyspace estimate ---------------- */
let estimateTimer = null;
let estimateRequestId = 0;
function setEstimateState(state, note, level="") {
  const box = $("estimate-box");
  const chip = $("estimate-state");
  box.className = "estimate-card" + (level ? " " + level : "");
  chip.className = "estimate-state" + (level ? " " + level : "");
  chip.textContent = state;
  $("estimate-note").textContent = note;
}
function scheduleEstimate() {
  const requestId = ++estimateRequestId;
  clearTimeout(estimateTimer);
  if ($("audit-mode").value === "hashlist") {
    setEstimateState("HASHLIST MODE", "Brute-force estimates are available in single-target mode.");
    return;
  }
  const hash = $("hash").value.trim();
  const charset = $("charset").value.trim();
  if (!hash) {
    setEstimateState("WAITING", "Enter a target hash and charset to preview the search space.");
    return;
  }
  if (!charset) {
    $("estimate-each").textContent = "—";
    $("estimate-algorithms").textContent = "—";
    $("estimate-total").textContent = "—";
    setEstimateState("NO CHARSET", "No brute-force fallback is configured. The dictionary phase can still run.");
    return;
  }
  setEstimateState("CALCULATING", "Validating the charset and calculating the candidate space…");
  estimateTimer = setTimeout(() => {
    const body = new URLSearchParams({
      hash: hash,
      algo: $("algo").value.trim(),
      charset: charset,
      minlen: $("minlen").value,
      maxlen: $("maxlen").value,
      candidate_budget: $("candidate-budget").value
    });
    fetch("/estimate", {
      method:"POST",
      headers:{"Content-Type":"application/x-www-form-urlencoded"},
      body:body
    }).then(async response => {
      let data;
      try { data = await response.json(); }
      catch (_) { throw new Error("estimate service returned an invalid response"); }
      if (!response.ok || data.error) {
        throw new Error(data.error || ("estimate failed (HTTP " + response.status + ")"));
      }
      if (requestId !== estimateRequestId) return;
      $("estimate-each").textContent = fmt(data.candidates_per_algorithm);
      $("estimate-algorithms").textContent =
        data.algorithm_count + " · " + data.algorithms.join(" / ");
      $("estimate-total").textContent = fmt(data.total_candidates);
      const level = data.within_budget === false ? "high" :
                    data.warning_level === "high" ? "high" :
                    data.warning_level === "warning" ? "warning" : "";
      const note = data.note + " " + (data.warning ||
        "No large-keyspace warning for these settings.");
      setEstimateState(data.within_budget === false ? "OVER BUDGET" :
                       level === "high" ? "VERY LARGE" :
                       level === "warning" ? "LARGE SPACE" : "ESTIMATE READY",
                       note, level);
    }).catch(error => {
      if (requestId !== estimateRequestId) return;
      $("estimate-each").textContent = "—";
      $("estimate-algorithms").textContent = "—";
      $("estimate-total").textContent = "—";
      setEstimateState("CHECK INPUTS", error.message, "warning");
    });
  }, 220);
}
["algo", "charset", "minlen", "maxlen", "candidate-budget"].forEach(id => {
  $(id).addEventListener("input", scheduleEstimate);
  $(id).addEventListener("change", scheduleEstimate);
});

function autoFit() {
  if ($("audit-mode").value === "hashlist") {
    toast("Auto-fit is available for single-target brute-force mode.");
    return;
  }
  const hash = $("hash").value.trim();
  if (!hash) { toast("Paste a target hash before using Auto-fit."); return; }
  const algorithm = $("algo").value.trim().toLowerCase().replaceAll("-", "").replaceAll("_", "");
  if ([
    "bcrypt", "md5crypt", "sha256crypt", "sha512crypt", "phpass", "lm",
    "joomlamd5", "djangosha1", "djangopbkdf2sha256", "djangopbkdf2sha1",
    "pbkdf2sha1", "pbkdf2sha256", "pbkdf2sha512", "drupal7",
    "aspnetidentityv3", "netntlmv1", "netntlmv2", "wpapmkid", "wpaeapol",
    "krb5tgs", "krb5asrep", "scrypt", "argon2",
  ].includes(algorithm)) {
    toast("Auto-fit is not offered for adaptive, encoded, or LM formats; use a small, deliberate candidate range.");
    return;
  }
  const charset = $("charset").value.trim() || "abcdefghijklmnopqrstuvwxyz0123456789";
  $("charset").value = charset;
  const algorithmCount = !algorithm && hash.length === 32 ? 3 : 1;
  const configuredBudget = Number($("candidate-budget").value);
  if (!Number.isInteger(configuredBudget) || configuredBudget < 1 || configuredBudget > 10000000) {
    toast("Candidate budget must be between 1 and 10,000,000.");
    return;
  }
  const limit = Math.min(configuredBudget, 10000000);
  let total = 0, maxLength = 0;
  for (let length = 1; length <= 8; length++) {
    const next = total + Math.pow(charset.length, length) * algorithmCount;
    if (next > limit) break;
    total = next;
    maxLength = length;
  }
  if (!maxLength) {
    toast("The selected charset is too large for the 10-million candidate Auto-fit budget.");
    return;
  }
  $("minlen").value = "1";
  $("maxlen").value = String(maxLength);
  scheduleEstimate();
  toast(`Auto-fit set lengths 1–${maxLength} within ${fmt(total)} candidates.`, true);
}
$("autofit").addEventListener("click", autoFit);

/* ---------------- bounded input uploads ---------------- */
async function uploadDashboardFile(kind) {
  if (!["wordlist", "hashlist"].includes(kind)) return;
  const fileInput = $(kind + "-file");
  const button = $(kind + "-upload-button");
  const status = $(kind + "-upload-status");
  const file = fileInput.files && fileInput.files[0];
  if (!file) {
    toast("Choose a " + kind + " file first.");
    return;
  }
  if (file.size > 10 * 1024 * 1024) {
    status.textContent = "File exceeds the 10 MiB upload limit.";
    return;
  }
  const form = new FormData();
  form.append("file", file);
  button.disabled = true;
  status.textContent = "Uploading and validating…";
  try {
    const response = await fetch("/upload/" + kind, {
      method: "POST",
      body: form
    });
    let payload;
    try { payload = await response.json(); }
    catch (_) { throw new Error("upload service returned an invalid response"); }
    if (!response.ok || !payload.ok) {
      throw new Error(payload.error || ("upload failed (HTTP " + response.status + ")"));
    }
    const target = kind === "wordlist" ? $("wordlist") : $("hashlist");
    target.value = payload.filename;
    status.textContent =
      payload.filename + " · " + fmt(payload.bytes) + " bytes · " +
      fmt(payload.entries) + " entries";
    fileInput.value = "";
    if (kind === "wordlist") scheduleEstimate();
    toast(kind + " uploaded to private local storage.", true);
  } catch (error) {
    status.textContent = error.message || "Upload failed.";
    toast(status.textContent);
  } finally {
    button.disabled = false;
  }
}

/* ---------------- submit ---------------- */
function submitHash(ev) {
  ev.preventDefault();
  if (sessionActionInFlight) return false;
  const currentSessionState = $("st-state").getAttribute("data-state");
  if (["running", "starting", "stopping", "paused"].includes(currentSessionState)) {
    toast("An audit is already active. Stop it before starting another.");
    return false;
  }
  jobDone = false;
  const mode = $("audit-mode").value;
  const body = new URLSearchParams({
    wordlist: $("wordlist").value.trim(),
    algo: $("algo").value.trim(),
    threads: $("threads").value,
    charset: $("charset").value.trim(),
    minlen: $("minlen").value,
    maxlen: $("maxlen").value,
    max_candidates: $("candidate-budget").value,
    salt: $("salt").value,
    salt_pos: $("salt-pos").value
  });
  if (mode === "hashlist") body.set("hashlist", $("hashlist").value.trim());
  else body.set("hash", $("hash").value.trim());
  Array.from($("rules").selectedOptions).forEach(option => body.append("rules", option.value));
  // Serialize job creation with pause, resume, stop and checkpoint actions.
  beginSessionAction();
  $("go").disabled = true;
  $("result").className = "result";
  $("result").replaceChildren();
  $("histempty").textContent = "";
  const endpoint = mode === "hashlist" ? "/hashlist" : "/crack";
  fetch(endpoint, {method:"POST",
      headers:{"Content-Type":"application/x-www-form-urlencoded"}, body})
    .then(async r => {
      let j;
      try { j = await r.json(); }
      catch (_) { throw new Error("dashboard returned an invalid response"); }
      if (!r.ok || j.error) {
        throw new Error(j.error || `request failed (HTTP ${r.status})`);
      }
      sessionActionInFlight = false;
      setSessionActionControlsDisabled(false);
      pollStatus();
    }).catch(err => {
      sessionActionInFlight = false;
      setSessionActionControlsDisabled(false);
      toast(err.message || "dashboard unreachable");
      // Reconcile with the server; a rejected start must not overwrite an active session.
      pollStatus();
    });
  return false;
}

let sessionActionInFlight = false;
let statusRequestVersion = 0;
let checkpointStatusRequestVersion = 0;
function beginSessionAction() {
  sessionActionInFlight = true;
  statusRequestVersion += 1;
  setSessionActionControlsDisabled(true);
}
function beginCheckpointAction() {
  checkpointStatusRequestVersion += 1;
  beginSessionAction();
}
function setSessionActionControlsDisabled(disabled) {
  ["pausebtn", "resumebtn", "stopbtn", "resume-saved-btn", "discard-saved-btn"]
    .forEach(id => { $(id).disabled = disabled; });
}
async function postSessionAction(endpoint, successMessage, fallbackMessage) {
  if (sessionActionInFlight) return;
  beginSessionAction();
  try {
    const response = await fetch(endpoint, {method:"POST"});
    let payload;
    try { payload = await response.json(); }
    catch (_) { throw new Error("dashboard returned an invalid response"); }
    if (!response.ok || payload.error) {
      throw new Error(payload.error || (endpoint.slice(1) + " request failed (HTTP " + response.status + ")"));
    }
    if (endpoint === "/stop") {
      $("st-state").textContent = "stopping…";
      $("st-state").setAttribute("data-state", "stopping");
    }
    toast(successMessage, endpoint !== "/pause");
  } catch (error) {
    toast(error.message || fallbackMessage);
  } finally {
    sessionActionInFlight = false;
    setSessionActionControlsDisabled(false);
    refreshStatus();
  }
}
function requestPause() {
  return postSessionAction("/pause", "Audit paused", "could not pause audit");
}
function requestResume() {
  return postSessionAction("/resume", "Audit resumed", "could not resume audit");
}
function requestStop() {
  return postSessionAction("/stop", "Stop requested", "could not contact dashboard");
}


async function checkSavedCheckpoint() {
  const requestVersion = ++checkpointStatusRequestVersion;
  try {
    const response = await fetch("/checkpoint");
    let state;
    try { state = await response.json(); }
    catch (_) { throw new Error("dashboard returned an invalid checkpoint response"); }
    // Only the most recent checkpoint lookup may update the saved-job controls.
    if (requestVersion !== checkpointStatusRequestVersion) return;
    $("saved-checkpoint-row").hidden = !response.ok || !state.available;
    if (state.available) {
      $("resume-saved-btn").textContent =
        "Resume saved " + state.phase + " checkpoint · " + fmt(state.candidate_index) + " checked";
    }
  } catch (_) {
    if (requestVersion !== checkpointStatusRequestVersion) return;
    $("saved-checkpoint-row").hidden = true;
  }
}
async function resumeSavedCheckpoint() {
  const currentState = $("st-state").getAttribute("data-state");
  if (sessionActionInFlight ||
      ["running", "starting", "stopping", "paused"].includes(currentState)) return;
  beginCheckpointAction();
  const startWasDisabled = $("go").disabled;
  $("go").disabled = true;
  let resumed = false;
  try {
    const response = await fetch("/resume-checkpoint", {method:"POST"});
    let result;
    try { result = await response.json(); }
    catch (_) { throw new Error("dashboard returned an invalid response"); }
    if (!response.ok || result.error) throw new Error(result.error || "resume failed");
    resumed = true;
    $("saved-checkpoint-row").hidden = true;
    jobDone = false;
    $("result").className = "result";
    $("result").replaceChildren();
    pollStatus();
    toast("Saved audit resumed", true);
  } catch (err) {
    $("go").disabled = startWasDisabled;
    toast(err.message || "could not resume saved audit");
    await checkSavedCheckpoint();
  } finally {
    sessionActionInFlight = false;
    setSessionActionControlsDisabled(false);
    if (!resumed) $("go").disabled = startWasDisabled;
    refreshStatus();
  }
}
async function discardSavedCheckpoint() {
  const currentState = $("st-state").getAttribute("data-state");
  if (sessionActionInFlight ||
      ["running", "starting", "stopping", "paused"].includes(currentState)) return;
  beginCheckpointAction();
  try {
    const response = await fetch("/discard-checkpoint", {method:"POST"});
    let result;
    try { result = await response.json(); }
    catch (_) { throw new Error("dashboard returned an invalid response"); }
    if (!response.ok || result.error) throw new Error(result.error || "discard failed");
    $("saved-checkpoint-row").hidden = true;
    toast("Saved checkpoint discarded", true);
  } catch (err) {
    toast(err.message || "could not discard checkpoint");
    await checkSavedCheckpoint();
  } finally {
    sessionActionInFlight = false;
    setSessionActionControlsDisabled(false);
    refreshStatus();
  }
}

/* ---------------- polling ---------------- */
let pollTimer = null;
let jobDone = false;                     // guards duplicate terminal renders
let pollNetworkErrorShown = false;
let statusRequestInFlight = false;
function stopStatusPolling() {
  if (pollTimer) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
}
function pollStatus() {
  if (document.visibilityState === "hidden") {
    stopStatusPolling();
    return;
  }
  if (!pollTimer) pollTimer = setInterval(refreshStatus, 450);
  refreshStatus();
}
function handleDashboardVisibilityChange() {
  if (document.visibilityState === "hidden") stopStatusPolling();
  else pollStatus();
}
document.addEventListener("visibilitychange", handleDashboardVisibilityChange);
function refreshStatus() {
  if (statusRequestInFlight || sessionActionInFlight) return;
  statusRequestInFlight = true;
  const requestVersion = statusRequestVersion;
  fetch("/status").then(r => {
    if (!r.ok) throw new Error("status request failed");
    return r.json();
  }).then(j => {
    // Drop status snapshots that were requested before a session action began.
    if (requestVersion !== statusRequestVersion || sessionActionInFlight) return;
    pollNetworkErrorShown = false;
    $("pct").textContent = (j.percent || 0).toFixed(1);
    $("bar").style.width = (j.percent || 0) + "%";
    $("bar").className = "progress-bar" +
      ((j.state === "running" || j.state === "starting") ? " busy" : "");
    $("st-state").textContent = j.state;
    $("st-state").setAttribute("data-state", j.state);
    $("session-label").textContent = ({
      idle: "READY", starting: "STARTING", running: "RUNNING",
      stopping: "STOPPING", paused: "PAUSED", done: "COMPLETED", aborted: "STOPPED", error: "ERROR"
    })[j.state] || String(j.state).toUpperCase();
    $("st-algo").textContent = j.algorithm || "—";
    $("progress-shell").setAttribute("aria-valuenow", String(j.percent || 0));
    const terminal = ["done", "aborted", "error"].includes(j.state);
    $("st-count").textContent = fmt(terminal ? (j.attempts ?? j.progress) : j.progress);
    $("st-total").textContent = fmt(j.total) || "—";
    $("st-rate").textContent = j.rate ? fmtRate(j.rate) : "0 h/s";
    $("st-engine").textContent = j.engine || "—";
    $("st-method").textContent = j.method || "—";
    $("st-eta").textContent = fmtEta(j.eta_seconds);
    const activeSession = ["running", "starting", "stopping", "paused"].includes(j.state);
    $("go").disabled = sessionActionInFlight || activeSession;
    $("pausebtn").disabled = sessionActionInFlight || j.state !== "running";
    $("resumebtn").disabled = sessionActionInFlight || j.state !== "paused";
    $("stopbtn").disabled = sessionActionInFlight || !["running", "starting", "paused"].includes(j.state);
    $("resume-saved-btn").disabled = sessionActionInFlight || activeSession;
    $("discard-saved-btn").disabled = sessionActionInFlight || activeSession;
    $("jobstate").style.display = activeSession ? "" : "none";
    if (j.state === "stopping") $("jobstate").textContent = "STOPPING";
    else if (j.state === "starting") $("jobstate").textContent = "STARTING";
    else if (j.state === "running") $("jobstate").textContent = "RUNNING";
    else if (j.state === "paused") $("jobstate").textContent = "PAUSED";

    // The initial dashboard state is idle, not a completed search.
    if (j.state === "idle") {
      jobDone = true;
      stopStatusPolling();
      $("go").disabled = false; $("stopbtn").disabled = true;
      $("pausebtn").disabled = true; $("resumebtn").disabled = true;
      return;
    }
    if (jobDone) return;
    if (activeSession) return;
    jobDone = true;
    clearInterval(pollTimer); pollTimer = null;
    $("go").disabled = false; $("stopbtn").disabled = true;
    $("pausebtn").disabled = true; $("resumebtn").disabled = true;
    $("bar").className = "progress-bar";
    const box = $("result");
    if (j.state === "aborted") {
      box.className = "result bad";
      box.innerHTML = `<div class="pw">⏹ aborted</div>
        <div class="sub">${fmt(j.attempts)} attempts scanned across ${fmt(j.pass_count || 0)} pass(es) before stop.</div>`;
    } else if (j.state !== "error" && j.mode === "hashlist" && Array.isArray(j.matches)) {
      box.className = j.matches.length ? "result ok" : "result bad";
      const heading = document.createElement("div");
      heading.className = "pw";
      heading.textContent = `${fmt(j.match_count || 0)} / ${fmt(j.hashlist_targets || 0)} hashes matched`;
      const summary = document.createElement("div");
      summary.className = "sub";
      summary.textContent = `${fmt(j.unmatched_count || 0)} unmatched · ${fmt(j.attempts)} candidates checked · ${(j.elapsed || 0).toFixed(2)}s`;
      const list = document.createElement("div");
      list.className = "hashlist-results";
      j.matches.slice(0, 100).forEach(item => {
        const row = document.createElement("div");
        row.className = "hashlist-result-row";
        const hash = document.createElement("span");
        hash.textContent = `${item.algorithm || "hash"} · ${item.hash}`;
        const plaintext = document.createElement("code");
        plaintext.textContent = item.plaintext;
        const copy = document.createElement("button");
        copy.className = "copy";
        copy.textContent = "COPY";
        copy.onclick = () => copyText(item.plaintext);
        row.append(hash, plaintext, copy);
        list.appendChild(row);
      });
      if (j.matches.length > 100) {
        const more = document.createElement("div");
        more.className = "sub";
        more.textContent = `Showing first 100 of ${fmt(j.matches.length)} matches.`;
        list.appendChild(more);
      }
      box.append(heading, summary, list);
    } else if (j.found) {
      box.className = "result ok";
      const pw = document.createElement("div"); pw.className = "pw";
      pw.innerHTML = `<span class="pwtext"></span>`;
      pw.querySelector(".pwtext").textContent = "🔓 " + j.plaintext;
      const cp = document.createElement("button");
      cp.className = "copy"; cp.textContent = "COPY";
      cp.onclick = () => copyText(j.plaintext);
      pw.appendChild(cp);
      const sub = document.createElement("div"); sub.className = "sub";
      sub.textContent = `algorithm: ${j.algorithm} · passes: ${fmt(j.pass_count || 1)} · candidates: ` +
        `${fmt(j.total)} · attempts: ${fmt(j.attempts)} · time: ${(j.elapsed||0).toFixed(2)}s · ` +
        `engine: ${j.engine||"—"} × ${j.workers||"—"}`;
      box.appendChild(pw); box.appendChild(sub);
    } else if (j.state === "error") {
      box.className = "result bad";
      const heading = document.createElement("div");
      heading.className = "pw";
      heading.textContent = "⚠ error";
      const detail = document.createElement("div");
      detail.className = "sub";
      detail.textContent = j.error || "unknown";
      box.append(heading, detail);
    } else {
      box.className = "result bad";
      box.innerHTML = `<div class="pw">✗ not recovered</div>
        <div class="sub">${fmt(j.attempts)} attempts across ${fmt(j.pass_count || 1)} algorithm pass(es) · ${fmt(j.total)} candidates checked.</div>`;
    }
    loadHistoryStats();
    if (typeof loadReports === "function") loadReports();
    if (typeof checkSavedCheckpoint === "function") checkSavedCheckpoint();
    loadHistory();
  }).catch(() => {
    if (requestVersion !== statusRequestVersion || sessionActionInFlight) return;
    if (!pollNetworkErrorShown) {
      toast("connection to dashboard lost; retrying status…");
      pollNetworkErrorShown = true;
    }
  }).finally(() => {
    statusRequestInFlight = false;
  });
}

/* ---------------- local benchmark ---------------- */
async function runDashboardBenchmark() {
  const button = $("benchmark-run");
  const resultsBox = $("benchmark-results");
  button.disabled = true;
  $("benchmark-status").textContent = "Benchmark running…";
  resultsBox.replaceChildren();
  try {
    const response = await fetch("/benchmark", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({seconds: Number($("benchmark-seconds").value)})
    });
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error || "benchmark failed");
    const table = document.createElement("table");
    table.innerHTML = "<thead><tr><th>Algorithm</th><th>Candidates</th><th>Elapsed</th><th>Speed</th></tr></thead>";
    const body = document.createElement("tbody");
    (payload.results || []).forEach(item => {
      const row = document.createElement("tr");
      [item.name, fmt(item.candidates), Number(item.elapsed).toFixed(3) + "s",
       fmtRate(item.rate)].forEach(value => {
        const cell = document.createElement("td");
        cell.textContent = String(value);
        row.appendChild(cell);
      });
      body.appendChild(row);
    });
    table.appendChild(body);
    resultsBox.appendChild(table);
    $("benchmark-status").textContent =
      `Measured ${fmt(payload.count)} algorithm(s) · ${payload.seconds}s each · synthetic sample · no audit writes`;
  } catch (error) {
    $("benchmark-status").textContent = error.message || "Benchmark unavailable.";
  } finally {
    button.disabled = false;
  }
}

loadFormatCatalog();

/* ---------------- history ---------------- */
let historyRequestId = 0;
let historySearchTimer = null;

function historyQueryString(includeLimit=true) {
  const params = new URLSearchParams();
  const query = $("history-q").value.trim();
  const algo = $("history-algo").value;
  const status = $("history-status").value;
  const dateFrom = $("history-from").value;
  const dateTo = $("history-to").value;
  if (query) params.set("q", query);
  if (algo && algo !== "all") params.set("algo", algo);
  if (status && status !== "all") params.set("status", status);
  if (dateFrom) params.set("from", dateFrom);
  if (dateTo) params.set("to", dateTo);
  if (includeLimit) params.set("limit", "25");
  return params.toString();
}

function loadHistory() {
  const requestId = ++historyRequestId;
  const query = historyQueryString(true);
  const tableWrap = $("history-table-wrap");
  tableWrap.setAttribute("aria-busy", "true");
  $("history-count").textContent = "Loading matching audit passes…";
  $("histempty").textContent = "Loading audit history…";
  $("histempty").style.display = "block";
  fetch("/history" + (query ? "?" + query : "")).then(r => {
    if (!r.ok) throw new Error("history unavailable");
    return r.json();
  }).then(j => {
    if (requestId !== historyRequestId) return;
    tableWrap.setAttribute("aria-busy", "false");
    const tb = $("histrows");
    tb.innerHTML = "";
    $("histempty").textContent = "no audit passes match these filters";
    $("histempty").style.display = j.history.length ? "none" : "block";
    $("history-count").textContent =
      `Showing ${fmt(j.history.length)} matching pass(es), newest first (up to ${fmt(j.limit)}). CSV export includes every match.`;
    j.history.forEach(r => {
      const tr = document.createElement("tr");
      const badge = r.found ? `<span class="badge cracked">RECOVERED</span>`
                            : `<span class="badge failed">FAILED</span>`;
      tr.innerHTML =
        `<td>${fmt(r.id)}</td><td>${escapeHtml(String(r.ts_utc || ""))}</td>` +
        `<td><span class="algo">${escapeHtml(String(r.hash_algo || ""))}</span></td>` +
        `<td class="mono">${escapeHtml(String(r.target_hash || "").slice(0,12))}…</td><td>${badge}</td>` +
        `<td class="mono">${r.found ? escapeHtml(r.plaintext || (r.plaintext_encrypted ? "[encrypted]" : "")) : "—"}</td>` +
        `<td>${fmt(r.attempts)}</td><td>${(r.elapsed_sec||0).toFixed(2)}s</td>` +
        `<td>${fmtRate(r.rate_hps)}</td>`;
      tb.appendChild(tr);
    });
  }).catch(() => {
    if (requestId !== historyRequestId) return;
    tableWrap.setAttribute("aria-busy", "false");
    $("histrows").innerHTML = "";
    $("history-count").textContent = "The audit history could not be loaded.";
    $("histempty").textContent = "audit history is currently unavailable";
    $("histempty").style.display = "block";
  });
}

function exportHistory() {
  const query = historyQueryString(false);
  window.location.assign("/history/export" + (query ? "?" + query : ""));
}


function exportHistoryJSON() {
  const query = historyQueryString(false);
  window.location.assign("/history/export.json" + (query ? "?" + query : ""));
}


async function clearHistory() {
  const button = $("clear-history");
  if (!window.confirm("Permanently delete all audit history and cached wordlist statistics? This cannot be undone.")) {
    return;
  }
  button.disabled = true;
  try {
    const response = await fetch("/history/clear", {method: "POST"});
    const payload = await response.json().catch(() => ({}));
    if (!response.ok || !payload.ok) {
      throw new Error(payload.error || "history could not be cleared");
    }
    toast(
      `Deleted ${fmt(payload.sessions_deleted)} audit pass(es) and ${fmt(payload.wordlists_deleted)} cached wordlist record(s).`,
      true
    );
    loadHistory();
    window["loadHistoryStats"]();
    loadReports();
  } catch (error) {
    toast(error.message || "history could not be cleared");
  } finally {
    button.disabled = false;
  }
}

function resetHistoryFilters() {
  $("history-q").value = "";
  $("history-algo").value = "all";
  $("history-status").value = "all";
  $("history-from").value = "";
  $("history-to").value = "";
  loadHistory();
}

$("history-q").addEventListener("input", () => {
  clearTimeout(historySearchTimer);
  historySearchTimer = setTimeout(loadHistory, 250);
});
["history-algo", "history-status", "history-from", "history-to"]
  .forEach(id => $(id).addEventListener("change", loadHistory));

let reportRequestId = 0;
function loadReports() {
  const requestId = ++reportRequestId;
  const days = $("report-days").value || "30";
  $("analytics-status").textContent = "Loading audit analytics…";
  const analyticsPanel = $("analytics");
  analyticsPanel.setAttribute("aria-busy", "true");
  fetch("/reports?days=" + encodeURIComponent(days)).then(r => {
    if (!r.ok) throw new Error("analytics unavailable");
    return r.json();
  }).then(report => {
    if (requestId !== reportRequestId) return;
    const rows = $("algo-report-rows");
    rows.replaceChildren();
    const algorithms = report.algorithms || [];
    $("algo-report-empty").hidden = algorithms.length > 0;
    algorithms.forEach(item => {
      const tr = document.createElement("tr");
      const name = document.createElement("td");
      name.className = "algo-name";
      name.textContent = item.algorithm;
      const passes = document.createElement("td");
      passes.textContent = fmt(item.passes);
      const outcomes = document.createElement("td");
      outcomes.textContent = `${fmt(item.recovered)} / ${fmt(item.failed)}`;
      const rate = document.createElement("td");
      const rateText = document.createElement("span");
      rateText.className = "algo-rate-value";
      rateText.textContent = (Number(item.success_rate) || 0).toFixed(1) + "%";
      const track = document.createElement("div");
      track.className = "algo-rate-track";
      const fill = document.createElement("span");
      fill.style.width = Math.max(0, Math.min(100, Number(item.success_rate) || 0)) + "%";
      track.appendChild(fill);
      rate.append(rateText, track);
      const attempts = document.createElement("td");
      attempts.textContent = fmt(item.attempts);
      const elapsed = document.createElement("td");
      elapsed.textContent = (Number(item.average_elapsed) || 0).toFixed(3) + "s";
      const speed = document.createElement("td");
      speed.textContent = fmtRate(item.average_rate);
      tr.append(name, passes, outcomes, rate, attempts, elapsed, speed);
      rows.appendChild(tr);
    });

    const trend = $("daily-trend");
    trend.replaceChildren();
    const daily = report.daily || [];
    const maxPasses = Math.max(1, ...daily.map(day => Number(day.passes) || 0));
    daily.forEach(day => {
      const column = document.createElement("div");
      column.className = "trend-day";
      const recovered = Number(day.recovered) || 0;
      const failed = Number(day.failed) || 0;
      const passes = Number(day.passes) || 0;
      column.title = `${day.day}: ${passes} pass(es), ${recovered} recovered, ${failed} not recovered, ${fmt(day.attempts)} attempts`;
      column.setAttribute("aria-label", column.title);
      const stack = document.createElement("div");
      stack.className = "trend-stack";
      const failPart = document.createElement("div");
      failPart.className = "trend-failed";
      failPart.style.height = (failed / maxPasses * 100) + "%";
      const recoveredPart = document.createElement("div");
      recoveredPart.className = "trend-recovered";
      recoveredPart.style.height = (recovered / maxPasses * 100) + "%";
      stack.append(failPart, recoveredPart);
      const label = document.createElement("small");
      label.textContent = day.day.slice(5).replace("-", "/");
      column.append(stack, label);
      trend.appendChild(column);
    });
    $("trend-empty").hidden = daily.some(day => Number(day.passes) > 0);
    analyticsPanel.setAttribute("aria-busy", "false");
    $("analytics-status").textContent =
      `Showing ${fmt(algorithms.length)} algorithm(s) · ${fmt(report.days)} UTC days · ${report.from} to ${report.to}`;
  }).catch(() => {
    if (requestId !== reportRequestId) return;
    $("algo-report-rows").replaceChildren();
    $("daily-trend").replaceChildren();
    $("algo-report-empty").hidden = false;
    $("trend-empty").hidden = false;
    analyticsPanel.setAttribute("aria-busy", "false");
    $("analytics-status").textContent = "Audit analytics are currently unavailable.";
  });
}
$("report-days").addEventListener("change", loadReports);

let historyStatsRequestId = 0;
function loadHistoryStats() {
  const requestId = ++historyStatsRequestId;
  fetch("/stats").then(r => {
    if (!r.ok) throw new Error("statistics unavailable");
    return r.json();
  }).then(s => {
    if (requestId !== historyStatsRequestId) return;
    $("hs-sessions").textContent = fmt(s.sessions);
    $("hs-recovered").textContent = fmt(s.recovered);
    $("hs-success").textContent = (Number(s.success_rate) || 0).toFixed(1) + "%";
    $("hs-attempts").textContent = fmt(s.total_attempts);
  }).catch(() => {
    if (requestId !== historyStatsRequestId) return;
    ["hs-sessions", "hs-recovered", "hs-success", "hs-attempts"]
      .forEach(id => { $(id).textContent = "—"; });
  });
}
function escapeHtml(s) {
  return (s||"").replace(/[&<>"']/g, m =>
    ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[m]));
}

/* ---------------- helpers ---------------- */
async function copyText(t) {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(t);
    } else {
      const ta = document.createElement("textarea");
      ta.value = t;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      const copied = document.execCommand("copy");
      ta.remove();
      if (!copied) throw new Error("clipboard unavailable");
    }
    toast("Copied to clipboard", true);
  } catch (_) {
    toast("Copy failed. Select the value and copy it manually.");
  }
}
function toast(msg, okStyle) {
  const t = $("toast");
  t.textContent = msg;
  t.style.display = "block";
  if (okStyle) { t.style.color = "var(--ok)"; t.style.borderColor =
                 "rgba(52,211,153,.4)"; t.style.background = "#0f2018"; }
  else { t.style.color = "var(--bad)"; t.style.borderColor =
         "rgba(248,113,113,.4)"; t.style.background = "#1c0f14"; }
  clearTimeout(t._h);
  t._h = setTimeout(() => t.style.display = "none", 3200);
}
loadHistoryStats();
loadHistory();
loadReports();
scheduleEstimate();
checkSavedCheckpoint();
pollStatus();
