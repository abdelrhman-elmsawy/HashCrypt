/* Backend-neutral client for the shipped HashCrypt v1 read/hash contract.
 * Configure a different Rust or Python API origin at construction time. Tokens
 * are held in memory only; callers must never persist API credentials in browser storage.
 */
(function (root) {
  "use strict";

  function createBackendAdapter(options) {
    const config = options || {};
    const baseUrl = String(config.baseUrl || "").replace(/\/+$/, "");
    const fetchImpl = config.fetchImpl || root.fetch;
    const token = typeof config.token === "string" ? config.token : null;
    const historyUnlockTokens = new Map();

    const MAX_PYTHON_HASH_TARGET_CHARS = 16384;
    // Compatibility bridge for Python releases whose v1 Jobs endpoint only exposed list snapshots.
    const LEGACY_PYTHON_SESSION_ID = "python-legacy-session";

    function validatePythonHashTarget(value) {
      if (typeof value !== "string") {
        throw new TypeError("hash must be a string");
      }
      const hash = value.trim();
      const printable = Array.from(hash).every((char) => char.charCodeAt(0) >= 32);
      const overlongRawHex = hash.length > 512 && /^[0-9a-f]+$/i.test(hash);
      if (!hash || hash.length > MAX_PYTHON_HASH_TARGET_CHARS || !printable || overlongRawHex) {
        throw new TypeError(
          "hash must be printable; encoded targets are limited to 16,384 characters and raw hexadecimal targets to 512"
        );
      }
      return hash;
    }

    function getHistoryUnlockSession(backend) {
      const session = historyUnlockTokens.get(backend);
      if (!session) return null;
      if (!Number.isFinite(session.expiresAt) || Date.now() >= session.expiresAt) {
        historyUnlockTokens.delete(backend);
        return null;
      }
      return session;
    }

    function touchHistoryUnlockSession(backend) {
      const session = getHistoryUnlockSession(backend);
      if (!session) return false;
      session.expiresAt = Date.now() + session.ttlMs;
      return true;
    }

    if (typeof fetchImpl !== "function") {
      throw new TypeError("A Fetch-compatible function is required");
    }

    async function request(path, method, payload, extraHeaders, requestOptions) {
      const headers = { Accept: "application/json" };
      if (extraHeaders && typeof extraHeaders === "object") {
        Object.entries(extraHeaders).forEach(([name, value]) => {
          if (typeof value === "string" && value) headers[name] = value;
        });
      }
      const init = { method: method || "GET", headers };
      if (requestOptions && requestOptions.keepalive === true) init.keepalive = true;
      if (payload !== undefined) {
        headers["Content-Type"] = "application/json";
        init.body = JSON.stringify(payload);
      }
      if (token) headers.Authorization = "Bearer " + token;

      const response = await fetchImpl(baseUrl + path, init);
      if (response.status === 204) return null;
      let body;
      try {
        body = await response.json();
      } catch (_) {
        throw new Error("HashCrypt API returned a non-JSON response (HTTP " + response.status + ")");
      }
      if (!response.ok || (body && typeof body.error === "string")) {
        const error = new Error(
          body && typeof body.error === "string"
            ? body.error
            : "HashCrypt API request failed (HTTP " + response.status + ")"
        );
        error.status = response.status;
        throw error;
      }
      return body;
    }

    async function requestForm(path, values) {
      const headers = { Accept: "application/json", "Content-Type": "application/x-www-form-urlencoded;charset=UTF-8" };
      if (token) headers.Authorization = "Bearer " + token;
      const body = new URLSearchParams();
      Object.entries(values).forEach(([key, value]) => body.set(key, String(value)));
      const response = await fetchImpl(baseUrl + path, { method: "POST", headers, body: body.toString() });
      let payload;
      try { payload = await response.json(); }
      catch (_) { throw new Error("HashCrypt estimate returned a non-JSON response (HTTP " + response.status + ")"); }
      if (!response.ok || (payload && typeof payload.error === "string")) {
        const error = new Error(payload && typeof payload.error === "string"
          ? payload.error : "HashCrypt estimate request failed (HTTP " + response.status + ")");
        error.status = response.status;
        throw error;
      }
      return payload;
    }

    function validateEnvelope(payload, field) {
      if (!payload || payload.api_version !== 1) {
        throw new Error("Unsupported HashCrypt API version");
      }
      if (field && !Array.isArray(payload[field])) {
        throw new Error("HashCrypt API response is missing " + field);
      }
      return payload;
    }

    function normalizeJob(job, backend) {
      if (!job || typeof job.status !== "string" ||
          (job.algorithm !== null && job.algorithm !== undefined && typeof job.algorithm !== "string")) {
        throw new Error("HashCrypt job response has an invalid shape");
      }
      const sourceProgress = job.progress && typeof job.progress === "object" &&
        !Array.isArray(job.progress) ? job.progress : {};
      const safeCount = (value) => Number.isSafeInteger(value) && value >= 0;
      let completed = safeCount(sourceProgress.completed) ? sourceProgress.completed :
        (safeCount(job.next_index) ? job.next_index : null);
      let total = safeCount(sourceProgress.total) ? sourceProgress.total :
        (safeCount(job.total_candidates) ? job.total_candidates : null);
      if (completed !== null && total !== null && completed > total) {
        completed = null;
        total = null;
      }
      const sourcePercent = sourceProgress.percent;
      const percent = typeof sourcePercent === "number" && Number.isFinite(sourcePercent) &&
        sourcePercent >= 0 && sourcePercent <= 100
        ? sourcePercent
        : (completed !== null && total !== null && total > 0
          ? completed / total * 100 : null);
      let targetCount = safeCount(job.target_count) ? job.target_count : null;
      let matchedCount = safeCount(job.matched_count) ? job.matched_count : null;
      if (targetCount !== null && matchedCount !== null && matchedCount > targetCount) {
        targetCount = null;
        matchedCount = null;
      }
      return Object.freeze({
        id: typeof job.id === "string" && job.id ? job.id : null,
        backend,
        status: job.status,
        algorithm: typeof job.algorithm === "string" ? job.algorithm : null,
        progress: Object.freeze({ completed, total, percent }),
        attempts: safeCount(job.attempts) ? job.attempts : null,
        elapsed_seconds: typeof job.elapsed_seconds === "number" &&
          Number.isFinite(job.elapsed_seconds) && job.elapsed_seconds >= 0
          ? job.elapsed_seconds : null,
        rate_per_second: typeof job.rate_per_second === "number" &&
          Number.isFinite(job.rate_per_second) && job.rate_per_second >= 0
          ? job.rate_per_second : null,
        eta_seconds: safeCount(job.eta_seconds) ? job.eta_seconds : null,
        matched: typeof job.matched === "boolean" ? job.matched : null,
        target_count: targetCount,
        matched_count: matchedCount,
        matched_candidate: typeof job.matched_candidate === "string" ? job.matched_candidate : null,
        mode: typeof job.mode === "string" ? job.mode : null,
        workers: safeCount(job.workers) ? job.workers : null,
        error: typeof job.error === "string" ? job.error : null
      });
    }

    function normalizeHistoryStats(stats) {
      const counts = ["sessions", "recovered", "attempts", "wordlists_tracked"];
      const metrics = ["average_elapsed", "best_rate"];
      if (!stats || typeof stats !== "object" || Array.isArray(stats) ||
          !counts.every((key) => Number.isSafeInteger(stats[key]) && stats[key] >= 0) ||
          stats.recovered > stats.sessions ||
          !metrics.every((key) => typeof stats[key] === "number" &&
            Number.isFinite(stats[key]) && stats[key] >= 0)) {
        throw new Error("HashCrypt audit history stats have an invalid shape");
      }
      return Object.freeze({
        sessions: stats.sessions,
        recovered: stats.recovered,
        attempts: stats.attempts,
        average_elapsed: stats.average_elapsed,
        best_rate: stats.best_rate,
        wordlists_tracked: stats.wordlists_tracked
      });
    }

    function validateAuditRow(row, message) {
      const countFields = ["attempts", "total_candidates", "workers"];
      const metricFields = ["elapsed_sec", "rate_hps"];
      const stringFields = ["ts_utc", "method", "engine"];
      if (!row || !Number.isSafeInteger(row.id) || row.id < 0 ||
          typeof row.hash_algo !== "string" || typeof row.target_hash !== "string" ||
          typeof row.found !== "boolean" ||
          !countFields.every((key) => !Object.prototype.hasOwnProperty.call(row, key) ||
            (Number.isSafeInteger(row[key]) && row[key] >= 0)) ||
          !metricFields.every((key) => !Object.prototype.hasOwnProperty.call(row, key) ||
            (typeof row[key] === "number" && Number.isFinite(row[key]) && row[key] >= 0)) ||
          !stringFields.every((key) => !Object.prototype.hasOwnProperty.call(row, key) ||
            typeof row[key] === "string") ||
          (Object.prototype.hasOwnProperty.call(row, "plaintext") && typeof row.plaintext !== "string") ||
          (Object.prototype.hasOwnProperty.call(row, "plaintext_encrypted") &&
            typeof row.plaintext_encrypted !== "boolean")) {
        throw new Error(message);
      }
      return row;
    }

    async function readCapabilities() {
      const payload = validateEnvelope(await request("/api/v1/jobs"), "jobs");
      if (typeof payload.backend !== "string") {
        throw new Error("HashCrypt jobs response is missing backend metadata");
      }
      const capabilityNames = ["read", "read_detail", "create", "pause", "resume", "cancel", "checkpoint", "discard_checkpoint"];
      if (!payload.capabilities ||
          !capabilityNames.every((name) => typeof payload.capabilities[name] === "boolean")) {
        throw new Error("HashCrypt jobs response is missing explicit lifecycle capabilities");
      }
      return {
        ...payload,
        capabilities: Object.freeze(Object.fromEntries(
          capabilityNames.map((name) => [name, payload.capabilities[name]])
        ))
      };
    }

    return Object.freeze({
      async getFormats() {
        const payload = validateEnvelope(await request("/api/v1/formats"), "formats");
        if (typeof payload.backend !== "string") {
          throw new Error("HashCrypt format catalog is missing backend metadata");
        }
        const formats = payload.formats.map((item) => {
          if (!item || typeof item.name !== "string" || typeof item.mode !== "string") {
            throw new Error("HashCrypt format catalog contains an invalid entry");
          }
          return Object.freeze({
            ...item,
            label: typeof item.label === "string" && item.label ? item.label : item.name,
            supports_hashing: item.supports_hashing === true,
            identifiable: item.identifiable === true,
            candidate_search: item.candidate_search === true,
            supports_hashlist: item.supports_hashlist === true,
            hashlist_target_limit: Number.isInteger(item.hashlist_target_limit) && item.hashlist_target_limit > 0
              ? item.hashlist_target_limit : null,
            candidate_limit: Number.isInteger(item.candidate_limit) && item.candidate_limit > 0
              ? item.candidate_limit : null
          });
        });
        return Object.freeze({
          api_version: 1,
          backend: payload.backend,
          formats: Object.freeze(formats)
        });
      },

      async mutate(words, rules, maxCandidates) {
        if (!Array.isArray(words) || words.length < 1 || words.length > 10000 ||
            !words.every((word) => typeof word === "string")) {
          throw new TypeError("words must be an array of 1 to 10000 strings");
        }
        if (!Array.isArray(rules) || !rules.every((rule) => typeof rule === "string")) {
          throw new TypeError("rules must be an array of strings");
        }
        const payload = { words, rules };
        if (maxCandidates !== undefined) {
          if (!Number.isInteger(maxCandidates) || maxCandidates < 1 || maxCandidates > 50000) {
            throw new RangeError("maxCandidates must be between 1 and 50000");
          }
          payload.max_candidates = maxCandidates;
        }
        const result = validateEnvelope(await request("/api/v1/mutate", "POST", payload));
        if (!Array.isArray(result.rules) || !result.rules.every((rule) => typeof rule === "string") ||
            !Array.isArray(result.candidates) ||
            !result.candidates.every((candidate) => typeof candidate === "string") ||
            !Number.isInteger(result.candidate_count) ||
            result.candidate_count !== result.candidates.length) {
          throw new Error("HashCrypt mutation response has an invalid shape");
        }
        return Object.freeze({
          rules: Object.freeze(result.rules.slice()),
          candidate_count: result.candidate_count,
          candidates: Object.freeze(result.candidates.slice())
        });
      },

      async identify(hash) {
        if (typeof hash !== "string" || !hash.trim()) {
          throw new TypeError("hash must be a non-empty string");
        }
        const payload = await request("/api/v1/identify", "POST", { hash: hash.trim() });
        if (typeof payload.input !== "string" || !Array.isArray(payload.candidates) ||
            typeof payload.ambiguous !== "boolean" ||
            !payload.candidates.every((candidate) => typeof candidate === "string")) {
          throw new Error("HashCrypt identify response has an invalid shape");
        }
        return Object.freeze({
          input: payload.input,
          candidates: Object.freeze(payload.candidates.slice()),
          ambiguous: payload.ambiguous
        });
      },

      async hash(algorithm, value, salt) {
        if (typeof algorithm !== "string" || !algorithm.trim() ||
            typeof value !== "string") {
          throw new TypeError("algorithm and value must be strings");
        }
        const payload = { algorithm: algorithm.trim(), value };
        if (salt !== undefined) payload.salt = salt;
        const result = validateEnvelope(await request("/api/v1/hash", "POST", payload));
        if (typeof result.algorithm !== "string" || typeof result.digest !== "string") {
          throw new Error("HashCrypt hash response has an invalid shape");
        }
        return Object.freeze({ algorithm: result.algorithm, digest: result.digest });
      },

      async createJob(job) {
        const jobs = await readCapabilities();
        if (!jobs.capabilities.create) throw new Error("This backend does not support v1 job creation");
        if (jobs.backend === "python") {
          if (!job || typeof job !== "object" || Array.isArray(job) ||
              typeof (job.hash ?? job.target) !== "string") {
            throw new TypeError("Python job creation requires a hash target and saved wordlist ID or brute-force charset");
          }
          if (Array.isArray(job.candidates)) {
            throw new TypeError("Python Jobs API does not accept inline candidate arrays; save the wordlist first and pass wordlist_id");
          }
          return this.startPythonSession({
            ...job,
            hash: job.hash ?? job.target,
            algorithm: job.algorithm
          });
        }
        if (!job || typeof job.algorithm !== "string" || typeof job.target !== "string" ||
            !Array.isArray(job.candidates) || !job.candidates.every((item) => typeof item === "string")) {
          throw new TypeError("Rust job requires algorithm, target and a string candidate array");
        }
        const envelope = validateEnvelope(await request("/api/v1/jobs", "POST", job));
        if (envelope.backend !== jobs.backend || typeof envelope.id !== "string" ||
            typeof envelope.status !== "string" || !Number.isInteger(envelope.total_candidates)) {
          throw new Error("HashCrypt create-job response has an invalid shape");
        }
        return normalizeJob({ ...envelope, algorithm: job.algorithm, next_index: 0 }, jobs.backend);
      },

      async createHashlistJob(options) {
        const jobs = await readCapabilities();
        if (!jobs.capabilities.create) {
          throw new Error("This backend does not support hashlist job creation");
        }
        if (!options || typeof options !== "object" || Array.isArray(options)) {
          throw new TypeError("hashlist job requires an options object");
        }
        if (jobs.backend === "python") return this.startPythonHashlistSession(options);
        if (jobs.backend !== "rust") throw new Error("Unsupported hashlist job backend");
        const validId = (value) => typeof value === "string" && /^[a-f0-9]{32}$/i.test(value);
        if (!validId(options.hashlist_wordlist_id) || !validId(options.wordlist_id)) {
          throw new TypeError("hashlist and candidate inputs must be saved wordlist identifiers");
        }
        if (options.hashlist_wordlist_id.toLowerCase() === options.wordlist_id.toLowerCase()) {
          throw new TypeError("hashlist and candidate wordlist must be different saved files");
        }
        const payloadBody = {
          hashlist_wordlist_id: options.hashlist_wordlist_id,
          wordlist_id: options.wordlist_id
        };
        if (options.default_algorithm !== undefined) {
          if (typeof options.default_algorithm !== "string" || options.default_algorithm.length > 64) {
            throw new TypeError("default algorithm must be a string of at most 64 characters");
          }
          payloadBody.default_algorithm = options.default_algorithm;
        }
        const envelope = validateEnvelope(await request("/api/v1/jobs/hashlist", "POST", payloadBody));
        if (envelope.backend !== jobs.backend || typeof envelope.id !== "string" ||
            typeof envelope.status !== "string" || !Number.isInteger(envelope.total_candidates) ||
            !Number.isInteger(envelope.target_count) || envelope.target_count < 1 ||
            envelope.total_candidates < 1) {
          throw new Error("HashCrypt create-hashlist response has an invalid shape");
        }
        return normalizeJob({
          ...envelope, algorithm: "hashlist", next_index: 0,
          matched: false, matched_count: 0
        }, jobs.backend);
      },

      async getJob(id) {
        const jobs = await readCapabilities();
        if (!jobs.capabilities.read_detail) throw new Error("This backend does not support v1 individual job reads");
        if (typeof id !== "string" || !id) throw new TypeError("job id must be a non-empty string");
        const payload = await request("/api/v1/jobs/" + encodeURIComponent(id));
        if (payload.id !== id || typeof payload.status !== "string" ||
            typeof payload.algorithm !== "string" || !Number.isInteger(payload.next_index) ||
            !Number.isInteger(payload.total_candidates)) {
          throw new Error("HashCrypt job-status response has an invalid shape");
        }
        return normalizeJob(payload, jobs.backend);
      },

      async controlJob(id, action) {
        const jobs = await readCapabilities();
        if (!["pause", "resume", "cancel"].includes(action)) throw new TypeError("unsupported job action");
        if (!jobs.capabilities[action]) throw new Error("This backend does not support v1 job " + action);
        if (typeof id !== "string" || !id) throw new TypeError("job id must be a non-empty string");
        const payload = validateEnvelope(
          await request("/api/v1/jobs/" + encodeURIComponent(id) + "/" + action, "POST")
        );
        if (payload.backend !== jobs.backend || typeof payload.id !== "string" ||
            (payload.id !== id && !(jobs.backend === "python" && action === "resume")) ||
            typeof payload.status !== "string") {
          throw new Error("HashCrypt job-control response has an invalid shape");
        }
        return normalizeJob(payload, jobs.backend);
      },

      async getJobCheckpoint(id) {
        const jobs = await readCapabilities();
        if (!jobs.capabilities.checkpoint) throw new Error("This backend does not support v1 job checkpoints");
        if (typeof id !== "string" || !id) throw new TypeError("job id must be a non-empty string");
        const envelope = validateEnvelope(
          await request("/api/v1/jobs/" + encodeURIComponent(id) + "/checkpoint")
        );
        const payload = envelope.checkpoint;
        if (envelope.backend === "python") {
          if (!payload || typeof payload !== "object" ||
              typeof payload.available !== "boolean" ||
              (payload.available && (
                payload.job_id !== id || typeof payload.phase !== "string" ||
                typeof payload.algorithm !== "string" ||
                !Number.isSafeInteger(payload.next_index) || payload.next_index < 0 ||
                !Number.isSafeInteger(payload.total_candidates) ||
                payload.total_candidates < payload.next_index
              ))) {
            throw new Error("HashCrypt Python checkpoint response has an invalid shape");
          }
          return Object.freeze({ ...payload });
        }
        if (envelope.backend !== "rust" || !payload || typeof payload !== "object" ||
            (payload.version !== 1 && payload.version !== 2) || typeof payload.algorithm !== "string" ||
            typeof payload.target !== "string" || !Number.isInteger(payload.next_index) ||
            !Number.isInteger(payload.total_candidates) || typeof payload.candidate_fingerprint !== "string") {
          throw new Error("HashCrypt checkpoint response has an invalid shape");
        }
        return Object.freeze(payload);
      },

      async discardJobCheckpoint(id) {
        const jobs = await readCapabilities();
        if (!jobs.capabilities.discard_checkpoint) {
          throw new Error("This backend does not support job checkpoint discard");
        }
        if (typeof id !== "string" || !id) throw new TypeError("job id must be a non-empty string");
        const envelope = validateEnvelope(
          await request("/api/v1/jobs/" + encodeURIComponent(id) + "/checkpoint/discard", "POST")
        );
        if (envelope.backend !== jobs.backend || envelope.id !== id ||
            typeof envelope.discarded !== "boolean") {
          throw new Error("HashCrypt checkpoint-discard response has an invalid shape");
        }
        return Object.freeze({ discarded: envelope.discarded });
      },

      async resumeJob(checkpoint, candidates) {
        const jobs = await readCapabilities();
        if (!jobs.capabilities.resume) throw new Error("This backend does not support v1 job resume");
        if (jobs.backend === "python") {
          if (checkpoint && checkpoint.job_id === LEGACY_PYTHON_SESSION_ID) {
            return this.controlPythonSession("resume_checkpoint", LEGACY_PYTHON_SESSION_ID);
          }
          if (!checkpoint || typeof checkpoint.job_id !== "string" ||
              !/^[a-f0-9]{32}$/.test(checkpoint.job_id)) {
            throw new TypeError("Python resume requires the saved checkpoint's job ID");
          }
          return this.controlJob(checkpoint.job_id, "resume");
        }
        if (!checkpoint || !Array.isArray(candidates) ||
            !candidates.every((item) => typeof item === "string")) {
          throw new TypeError("resume requires a checkpoint and a string candidate array");
        }
        const envelope = validateEnvelope(
          await request("/api/v1/jobs/resume", "POST", { checkpoint, candidates })
        );
        if (envelope.backend !== jobs.backend || typeof envelope.id !== "string" ||
            typeof envelope.status !== "string" || !Number.isInteger(envelope.total_candidates)) {
          throw new Error("HashCrypt resume-job response has an invalid shape");
        }
        return normalizeJob({ ...envelope, next_index: checkpoint.next_index, attempts: checkpoint.attempts, algorithm: checkpoint.algorithm }, jobs.backend);
      },

      async startPythonSession(options) {
        if (!options || typeof options !== "object" || Array.isArray(options)) {
          throw new TypeError("Python session start requires an options object");
        }
        const hash = validatePythonHashTarget(options.hash);
        if (options.algorithm !== undefined &&
            (typeof options.algorithm !== "string" || options.algorithm.length > 64)) {
          throw new TypeError("algorithm must be a string of at most 64 characters");
        }
        if (options.salt_pos !== undefined && !["append", "prepend"].includes(options.salt_pos)) {
          throw new TypeError("salt_pos must be append or prepend");
        }
        if (options.wordlist_id !== undefined &&
            (typeof options.wordlist_id !== "string" || !/^[a-f0-9]{32}$/i.test(options.wordlist_id))) {
          throw new TypeError("wordlist_id must be a saved wordlist identifier");
        }
        if (options.charset !== undefined &&
            (typeof options.charset !== "string" || options.charset.length > 32 ||
             new Set(options.charset).size !== options.charset.length)) {
          throw new TypeError("charset must contain at most 32 unique characters");
        }
        if (!options.wordlist_id && !options.charset) {
          throw new TypeError("select a saved wordlist or provide a brute-force character set");
        }
        const integerOptions = {
          threads: [options.threads ?? 4, 1, 16],
          min_length: [options.min_length ?? 1, 1, 8],
          max_length: [options.max_length ?? 6, 1, 8],
          max_candidates: [options.max_candidates ?? 1000000, 1, 10000000]
        };
        for (const [name, [value, minimum, maximum]] of Object.entries(integerOptions)) {
          if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
            throw new RangeError(name + " must be an integer between " + minimum + " and " + maximum);
          }
        }
        const minLength = integerOptions.min_length[0];
        const maxLength = integerOptions.max_length[0];
        if (minLength > maxLength) {
          throw new RangeError("min_length must not exceed max_length");
        }
        const body = {
          hash,
          algorithm: options.algorithm || "",
          charset: options.charset || "",
          threads: integerOptions.threads[0],
          min_length: minLength,
          max_length: maxLength,
          max_candidates: integerOptions.max_candidates[0],
          rules: options.rules ?? [],
          salt_pos: options.salt_pos ?? "append"
        };
        if (options.wordlist_id) body.wordlist_id = options.wordlist_id;
        if (options.salt) body.salt = options.salt;
        const currentApi = await readCapabilities();
        if (currentApi.backend === "python" && !currentApi.capabilities.create) {
          const legacy = await request("/api/v1/session/start", "POST", body);
          if (!legacy || legacy.api_version !== 1 || legacy.backend !== "python" ||
              legacy.started !== true || !["queued", "running"].includes(legacy.state)) {
            throw new Error("HashCrypt legacy Python session start response has an invalid shape");
          }
          return Object.freeze({
            ...legacy, id: LEGACY_PYTHON_SESSION_ID, status: legacy.state,
            total_candidates: 0, legacy: true
          });
        }
        const payload = await request("/api/v1/jobs", "POST", body);
        if (!payload || payload.api_version !== 1 || payload.backend !== "python" ||
            payload.started !== true || typeof payload.id !== "string" ||
            !["queued", "running"].includes(payload.status) ||
            !Number.isSafeInteger(payload.total_candidates) || payload.total_candidates < 0) {
          throw new Error("HashCrypt Python job-create response has an invalid shape");
        }
        return Object.freeze({ ...payload, state: payload.status });
      },

      async startPythonHashlistSession(options) {
        if (!options || typeof options !== "object" || Array.isArray(options)) {
          throw new TypeError("Python hashlist start requires an options object");
        }
        const validId = (value) => typeof value === "string" && /^[a-f0-9]{32}$/i.test(value);
        if (!validId(options.hashlist_wordlist_id) || !validId(options.wordlist_id)) {
          throw new TypeError("hashlist and candidate inputs must be saved wordlist identifiers");
        }
        if (options.hashlist_wordlist_id.toLowerCase() === options.wordlist_id.toLowerCase()) {
          throw new TypeError("hashlist and candidate wordlist must be different saved files");
        }
        if (options.algorithm !== undefined &&
            (typeof options.algorithm !== "string" || options.algorithm.length > 64)) {
          throw new TypeError("algorithm must be a string of at most 64 characters");
        }
        if (options.salt !== undefined &&
            (typeof options.salt !== "string" || options.salt.length > 256)) {
          throw new TypeError("salt must be a string of at most 256 characters");
        }
        if (options.salt_pos !== undefined && !["append", "prepend"].includes(options.salt_pos)) {
          throw new TypeError("salt position must be append or prepend");
        }
        if (options.rules !== undefined &&
            (!Array.isArray(options.rules) || !options.rules.every((rule) => typeof rule === "string"))) {
          throw new TypeError("rules must be an array of strings");
        }
        const body = {
          hashlist_wordlist_id: options.hashlist_wordlist_id,
          wordlist_id: options.wordlist_id,
          algorithm: options.algorithm || "",
          salt: options.salt || "",
          salt_pos: options.salt_pos || "append",
          rules: options.rules || []
        };
        const currentApi = await readCapabilities();
        if (currentApi.backend === "python" && !currentApi.capabilities.create) {
          const legacy = await request("/api/v1/session/hashlist/start", "POST", body);
          if (!legacy || legacy.api_version !== 1 || legacy.backend !== "python" ||
              legacy.started !== true || !["queued", "running"].includes(legacy.state) ||
              !Number.isInteger(legacy.target_count) || legacy.target_count < 1 ||
              !Array.isArray(legacy.algorithms) ||
              !legacy.algorithms.every((algorithm) => typeof algorithm === "string")) {
            throw new Error("HashCrypt legacy Python hashlist start response has an invalid shape");
          }
          return Object.freeze({
            ...legacy, id: LEGACY_PYTHON_SESSION_ID, status: legacy.state,
            total_candidates: 0, legacy: true,
            algorithms: Object.freeze([...legacy.algorithms])
          });
        }
        const payload = await request("/api/v1/jobs/hashlist", "POST", body);
        if (!payload || payload.api_version !== 1 || payload.backend !== "python" ||
            payload.started !== true || typeof payload.id !== "string" ||
            !["queued", "running"].includes(payload.status) ||
            !Number.isSafeInteger(payload.total_candidates) || payload.total_candidates < 0 ||
            !Number.isInteger(payload.target_count) || payload.target_count < 1 ||
            !Array.isArray(payload.algorithms) ||
            !payload.algorithms.every((algorithm) => typeof algorithm === "string")) {
          throw new Error("HashCrypt Python hashlist job-create response has an invalid shape");
        }
        return Object.freeze({ ...payload, state: payload.status, algorithms: Object.freeze([...payload.algorithms]) });
      },

      async getPythonSession() {
        const jobs = await readCapabilities();
        if (jobs.backend !== "python" || !jobs.capabilities.read) {
          throw new Error("Python live session requires the Python Jobs API");
        }
        if (!Array.isArray(jobs.jobs) || jobs.jobs.length > 1) {
          throw new Error("HashCrypt Python Jobs API returned an invalid singleton job list");
        }
        if (!jobs.capabilities.read_detail) {
          const payload = await request("/api/v1/session");
          const session = payload && payload.session;
          const validStatuses = ["idle", "queued", "running", "paused", "cancelling", "completed", "cancelled", "interrupted", "failed"];
          const progress = session && session.progress;
          const count = (value) => Number.isSafeInteger(value) && value >= 0;
          const metric = (value) => typeof value === "number" && Number.isFinite(value) && value >= 0;
          if (!payload || payload.api_version !== 1 || payload.backend !== "python" ||
              !session || !validStatuses.includes(session.status) ||
              (session.algorithm !== null && session.algorithm !== undefined && typeof session.algorithm !== "string") ||
              (session.mode !== null && session.mode !== undefined && typeof session.mode !== "string") ||
              !progress || !count(progress.completed) || !count(progress.total) ||
              progress.completed > progress.total ||
              typeof progress.percent !== "number" || !Number.isFinite(progress.percent) ||
              progress.percent < 0 || progress.percent > 100 ||
              !count(session.attempts) || !metric(session.elapsed_seconds) ||
              !metric(session.rate_per_second) ||
              (session.eta_seconds !== null && !count(session.eta_seconds)) ||
              (session.workers !== null && session.workers !== undefined &&
                (!Number.isSafeInteger(session.workers) || session.workers < 1 || session.workers > 16)) ||
              typeof session.found !== "boolean" ||
              (session.error !== null && session.error !== undefined && typeof session.error !== "string") ||
              (session.target_count !== undefined && !count(session.target_count)) ||
              (session.match_count !== undefined && !count(session.match_count)) ||
              (session.target_count !== undefined && session.match_count !== undefined &&
                session.match_count > session.target_count)) {
            throw new Error("HashCrypt legacy Python session response has an invalid shape");
          }
          return Object.freeze({
            ...session, id: LEGACY_PYTHON_SESSION_ID, legacy: true,
            progress: Object.freeze({ ...session.progress })
          });
        }
        if (jobs.jobs.length === 0) {
          return Object.freeze({
            id: null, status: "idle", algorithm: null, mode: null,
            progress: Object.freeze({ completed: 0, total: 0, percent: 0 }),
            attempts: 0, elapsed_seconds: 0, rate_per_second: 0,
            eta_seconds: null, workers: null, found: false,
            target_count: 0, match_count: 0, error: null
          });
        }
        const job = normalizeJob(jobs.jobs[0], "python");
        if (!job.id || !["queued", "running", "paused", "cancelling", "completed", "cancelled", "interrupted", "failed"].includes(job.status) ||
            !job.progress || !Number.isSafeInteger(job.progress.completed) ||
            !Number.isSafeInteger(job.progress.total) ||
            typeof job.progress.percent !== "number" ||
            !Number.isSafeInteger(job.attempts) ||
            typeof job.elapsed_seconds !== "number" ||
            typeof job.rate_per_second !== "number") {
          throw new Error("HashCrypt Python job snapshot has an invalid shape");
        }
        return Object.freeze({
          id: job.id, status: job.status, algorithm: job.algorithm,
          mode: job.mode, progress: job.progress, attempts: job.attempts,
          elapsed_seconds: job.elapsed_seconds, rate_per_second: job.rate_per_second,
          eta_seconds: job.eta_seconds, workers: job.workers,
          found: job.matched === true, target_count: job.target_count ?? 0,
          match_count: job.matched_count ?? 0, error: job.error
        });
      },

      async getPythonSessionCheckpoint(jobId) {
        if (!jobId) return Object.freeze({ available: false });
        if (jobId === LEGACY_PYTHON_SESSION_ID) {
          const payload = await request("/api/v1/session/checkpoint");
          const checkpoint = payload && payload.checkpoint;
          if (!payload || payload.api_version !== 1 || payload.backend !== "python" ||
              !checkpoint || typeof checkpoint.available !== "boolean" ||
              (checkpoint.available && (
                typeof checkpoint.phase !== "string" ||
                typeof checkpoint.algorithm !== "string" ||
                !Number.isSafeInteger(checkpoint.next_index ?? checkpoint.candidate_index) ||
                (checkpoint.total_candidates !== undefined &&
                  !Number.isSafeInteger(checkpoint.total_candidates))
              ))) {
            throw new Error("HashCrypt legacy Python checkpoint response has an invalid shape");
          }
          return Object.freeze({
            ...checkpoint,
            job_id: LEGACY_PYTHON_SESSION_ID,
            next_index: checkpoint.next_index ?? checkpoint.candidate_index ?? 0,
            total_candidates: checkpoint.total_candidates ?? checkpoint.next_index ?? checkpoint.candidate_index ?? 0
          });
        }
        return this.getJobCheckpoint(jobId);
      },

      async discardPythonSessionCheckpoint(jobId) {
        if (jobId === LEGACY_PYTHON_SESSION_ID) {
          const payload = await request("/api/v1/session/checkpoint/discard", "POST");
          if (!payload || payload.api_version !== 1 || payload.backend !== "python" ||
              typeof payload.discarded !== "boolean") {
            throw new Error("HashCrypt legacy Python checkpoint-discard response has an invalid shape");
          }
          return Object.freeze({ discarded: payload.discarded });
        }
        if (typeof jobId !== "string" || !jobId) {
          throw new TypeError("Python checkpoint discard requires a job ID");
        }
        return this.discardJobCheckpoint(jobId);
      },

      async estimatePythonSession(options) {
        if (!options || typeof options !== "object" || Array.isArray(options)) throw new TypeError("Python estimate requires an options object");
        const hash = validatePythonHashTarget(options.hash);
        const algorithm = options.algorithm === undefined ? "" : options.algorithm;
        const charset = options.charset === undefined ? "" : options.charset;
        if (typeof algorithm !== "string" || algorithm.length > 64) throw new TypeError("algorithm must be a string of at most 64 characters");
        if (typeof charset !== "string" || charset.length > 32) throw new TypeError("charset must contain at most 32 characters");
        const minLength = options.min_length ?? 1;
        const maxLength = options.max_length ?? 6;
        const budget = options.candidate_budget ?? 1000000;
        if (!Number.isSafeInteger(minLength) || minLength < 1 || minLength > 8 ||
            !Number.isSafeInteger(maxLength) || maxLength < minLength || maxLength > 8) {
          throw new RangeError("candidate lengths must satisfy 1 <= min <= max <= 8");
        }
        if (!Number.isSafeInteger(budget) || budget < 1 || budget > 10000000) {
          throw new RangeError("candidate budget must be between 1 and 10,000,000");
        }
        const payload = await requestForm("/estimate", {
          hash, algo: algorithm, charset,
          minlen: minLength, maxlen: maxLength, candidate_budget: budget
        });
        const count = (value) => Number.isSafeInteger(value) && value >= 0;
        if (!payload || typeof payload.enabled !== "boolean" ||
            !Array.isArray(payload.algorithms) || !payload.algorithms.every((item) => typeof item === "string") ||
            !count(payload.algorithm_count) || payload.algorithm_count !== payload.algorithms.length ||
            !count(payload.charset_size) || payload.charset_size !== Array.from(charset).length ||
            payload.min_length !== minLength || payload.max_length !== maxLength ||
            !count(payload.candidates_per_algorithm) || !count(payload.total_candidates) ||
            payload.total_candidates !== payload.candidates_per_algorithm * payload.algorithm_count ||
            payload.candidate_budget !== budget || typeof payload.within_budget !== "boolean" ||
            payload.within_budget !== (payload.total_candidates <= budget) ||
            !["none", "warning", "high"].includes(payload.warning_level) ||
            typeof payload.warning !== "string" || typeof payload.note !== "string") {
          throw new Error("HashCrypt Python estimate response has an invalid shape");
        }
        return Object.freeze({ ...payload, algorithms: Object.freeze([...payload.algorithms]) });
      },

      async runBenchmark(algorithms, seconds, backend) {
        if (backend !== "python" && backend !== "rust") {
          throw new Error("Connect a supported Python or Rust backend before benchmarking");
        }
        if (!Array.isArray(algorithms) || algorithms.length < 1 || algorithms.length > 8 ||
            !algorithms.every((algorithm) => typeof algorithm === "string" && algorithm.trim())) {
          throw new TypeError("benchmark requires between 1 and 8 algorithm names");
        }
        if (typeof seconds !== "number" || !Number.isFinite(seconds) ||
            seconds < 0.05 || seconds > 2) {
          throw new RangeError("benchmark duration must be between 0.05 and 2 seconds");
        }
        const rust = backend === "rust";
        const payload = await request(rust ? "/api/v1/benchmark" : "/benchmark",
          "POST", { algorithms, seconds });
        if (!payload || !Array.isArray(payload.results) ||
            payload.count !== payload.results.length || payload.seconds !== seconds ||
            payload.audit_saved !== false ||
            (rust && (payload.api_version !== 1 || payload.backend !== "rust")) ||
            !payload.results.every((item) => item && typeof item.algorithm === "string" &&
              typeof item.name === "string" &&
              Number.isSafeInteger(item.candidates) && item.candidates >= 0 &&
              ["elapsed", "rate"].every((key) =>
                typeof item[key] === "number" && Number.isFinite(item[key]) && item[key] >= 0))) {
          throw new Error("HashCrypt benchmark response has an invalid shape");
        }
        return Object.freeze({
          seconds: payload.seconds,
          audit_saved: false,
          results: Object.freeze(payload.results.map((item) => Object.freeze({ ...item })))
        });
      },

      async controlPythonSession(action, jobId) {
        const actions = {
          pause: "pause", resume: "resume", stop: "cancel", cancel: "cancel",
          resume_checkpoint: "resume"
        };
        if (!Object.prototype.hasOwnProperty.call(actions, action)) {
          throw new TypeError("unsupported Python session action");
        }
        if (jobId === LEGACY_PYTHON_SESSION_ID) {
          const routes = {
            pause: "/pause", resume: "/resume", stop: "/stop",
            cancel: "/stop", resume_checkpoint: "/resume-checkpoint"
          };
          await request(routes[action], "POST");
          return this.getPythonSession();
        }
        return this.controlJob(jobId, actions[action]);
      },

      async getJobs() {
        const payload = await readCapabilities();
        if (!payload.capabilities.read) {
          throw new Error("This backend does not support v1 job listing");
        }
        return Object.freeze({
          backend: payload.backend,
          capabilities: payload.capabilities,
          jobs: Object.freeze(payload.jobs.map((job) => normalizeJob(job, payload.backend)))
        });
      },

      async unlockHistory(passphrase, backend) {
        const selectedBackend = backend || (await readCapabilities()).backend;
        if (selectedBackend !== "rust" && selectedBackend !== "python") {
          throw new Error("Unsupported HashCrypt history backend");
        }
        if (typeof passphrase !== "string" || passphrase.length < 12 || passphrase.length > 1024) {
          throw new TypeError("history passphrase must contain 12 to 1024 characters");
        }
        const existingSession = getHistoryUnlockSession(selectedBackend);
        if (existingSession) {
          try {
            await request("/api/v1/history/lock", "POST", undefined,
              { "X-HashCrypt-Unlock-Token": existingSession.token });
          } catch (error) {
            if (!error || error.status !== 401) throw error;
          }
          historyUnlockTokens.delete(selectedBackend);
        }
        const payload = await request("/api/v1/history/unlock", "POST", { passphrase });
        if (!payload || payload.api_version !== 1 || payload.backend !== selectedBackend ||
            payload.unlocked !== true || typeof payload.session_token !== "string" ||
            payload.session_token.length < 32 || !Number.isSafeInteger(payload.expires_in_seconds) ||
            payload.expires_in_seconds <= 0 || payload.expires_in_seconds > 86400) {
          throw new Error("HashCrypt history unlock response has an invalid shape");
        }
        const ttlMs = payload.expires_in_seconds * 1000;
        historyUnlockTokens.set(selectedBackend, {
          token: payload.session_token,
          ttlMs,
          expiresAt: Date.now() + ttlMs
        });
        return Object.freeze({
          backend: selectedBackend, unlocked: true,
          expires_in_seconds: payload.expires_in_seconds
        });
      },

      async lockHistory(backend, requestOptions) {
        const selectedBackend = backend || (await readCapabilities()).backend;
        if (selectedBackend !== "rust" && selectedBackend !== "python") {
          throw new Error("Unsupported HashCrypt history backend");
        }
        const session = getHistoryUnlockSession(selectedBackend);
        if (!session) {
          throw new Error("History is not unlocked for the selected backend");
        }
        let payload;
        try {
          payload = await request(
            "/api/v1/history/lock", "POST", undefined,
            { "X-HashCrypt-Unlock-Token": session.token },
            requestOptions && requestOptions.keepalive === true ? { keepalive: true } : undefined
          );
        } catch (error) {
          if (error && error.status === 401) historyUnlockTokens.delete(selectedBackend);
          throw error;
        }
        if (!payload || payload.api_version !== 1 || payload.backend !== selectedBackend ||
            payload.locked !== true) {
          throw new Error("HashCrypt history lock response has an invalid shape");
        }
        historyUnlockTokens.delete(selectedBackend);
        return Object.freeze({ backend: selectedBackend, locked: true });
      },

      async clearHistory(backend) {
        const selectedBackend = backend || (await readCapabilities()).backend;
        if (selectedBackend !== "rust" && selectedBackend !== "python") {
          throw new Error("Unsupported HashCrypt history backend");
        }
        const payload = await request("/api/v1/history/clear", "POST");
        if (!payload || payload.api_version !== 1 || payload.backend !== selectedBackend ||
            !Number.isInteger(payload.sessions_deleted) || payload.sessions_deleted < 0 ||
            !Number.isInteger(payload.wordlists_deleted) || payload.wordlists_deleted < 0) {
          throw new Error("HashCrypt history clear response has an invalid shape");
        }
        return Object.freeze({
          backend: selectedBackend,
          sessions_deleted: payload.sessions_deleted,
          wordlists_deleted: payload.wordlists_deleted
        });
      },

      isHistoryUnlocked(backend) {
        return Boolean(getHistoryUnlockSession(backend));
      },

      async getReports(days, backend) {
        const selectedBackend = backend || (await readCapabilities()).backend;
        if (selectedBackend !== "rust" && selectedBackend !== "python") {
          throw new Error("Unsupported HashCrypt reports backend");
        }
        const period = days === undefined ? 30 : days;
        if (![7, 30, 90].includes(period)) {
          throw new TypeError("report period must be 7, 30, or 90 days");
        }
        const payload = await request("/api/v1/reports?days=" + period);
        const report = payload && payload.report;
        const validIsoDay = (value) => {
          if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
          const timestamp = Date.parse(value + "T00:00:00.000Z");
          return Number.isFinite(timestamp) && new Date(timestamp).toISOString().slice(0, 10) === value;
        };
        const shiftIsoDay = (value, offset) =>
          new Date(Date.parse(value + "T00:00:00.000Z") + offset * 86400000)
            .toISOString().slice(0, 10);
        if (!payload || payload.api_version !== 1 || payload.backend !== selectedBackend ||
            !report || report.days !== period || !validIsoDay(report.from) ||
            !validIsoDay(report.to) || shiftIsoDay(report.from, period - 1) !== report.to ||
            !Array.isArray(report.algorithms) ||
            !Array.isArray(report.daily) || report.daily.length !== period) {
          throw new Error("HashCrypt audit reports response has an invalid shape");
        }
        const seenAlgorithms = new Set();
        const algorithms = report.algorithms.map((row) => {
          const countsValid = row &&
            ["passes", "recovered", "failed", "attempts"].every((key) =>
              Number.isSafeInteger(row[key]) && row[key] >= 0);
          const metricsValid = row &&
            ["success_rate", "average_elapsed", "average_rate", "peak_rate"].every((key) =>
              typeof row[key] === "number" && Number.isFinite(row[key]) && row[key] >= 0);
          const expectedRate = row && row.passes > 0 ? row.recovered / row.passes * 100 : 0;
          if (!row || typeof row.algorithm !== "string" || !row.algorithm.trim() ||
              seenAlgorithms.has(row.algorithm) || !countsValid || !metricsValid ||
              row.recovered > row.passes || row.failed !== row.passes - row.recovered ||
              row.success_rate > 100 || Math.abs(row.success_rate - expectedRate) > 0.11) {
            throw new Error("HashCrypt audit reports contain an invalid algorithm aggregate");
          }
          seenAlgorithms.add(row.algorithm);
          return Object.freeze({ ...row });
        });
        const daily = report.daily.map((row, index) => {
          const expectedDay = shiftIsoDay(report.from, index);
          if (!row || !validIsoDay(row.day) || row.day !== expectedDay ||
              !["passes", "recovered", "failed", "attempts"].every((key) =>
                Number.isSafeInteger(row[key]) && row[key] >= 0) ||
              row.recovered > row.passes || row.failed !== row.passes - row.recovered) {
            throw new Error("HashCrypt audit reports contain an invalid daily aggregate");
          }
          return Object.freeze({ ...row });
        });
        return Object.freeze({
          backend: selectedBackend,
          report: Object.freeze({
            days: period, from: report.from, to: report.to,
            algorithms: Object.freeze(algorithms), daily: Object.freeze(daily)
          })
        });
      },

      async getHistory(filters, backend, includePlaintext) {
        const selectedBackend = backend || (await readCapabilities()).backend;
        if (selectedBackend !== "rust" && selectedBackend !== "python") {
          throw new Error("Unsupported HashCrypt history backend");
        }
        const values = filters || {};
        const params = new URLSearchParams();
        const fields = {
          algorithm: "algo", status: "status", query: "q",
          dateFrom: "from", dateTo: "to", limit: "limit", offset: "offset"
        };
        Object.entries(fields).forEach(([key, parameter]) => {
          const value = values[key];
          if (value !== undefined && value !== null && String(value).length) {
            params.set(parameter, String(value));
          }
        });
        if (!params.has("limit")) params.set("limit", "25");
        if (includePlaintext === true) params.set("include_plaintext", "true");
        const session = includePlaintext === true
          ? getHistoryUnlockSession(selectedBackend) : null;
        const headers = session ? { "X-HashCrypt-Unlock-Token": session.token } : undefined;
        let payload;
        try {
          payload = await request("/api/v1/history?" + params.toString(), "GET", undefined, headers);
          if (session) touchHistoryUnlockSession(selectedBackend);
        } catch (error) {
          if (error && error.status === 401 && session) historyUnlockTokens.delete(selectedBackend);
          throw error;
        }
        if (!payload || payload.api_version !== 1 || payload.backend !== selectedBackend ||
            !Number.isSafeInteger(payload.limit) || payload.limit < 1 || payload.limit > 100 ||
            !Number.isSafeInteger(payload.offset) || payload.offset < 0 || payload.offset > 1_000_000 ||
            payload.offset !== Number(params.get("offset") || 0) || !Array.isArray(payload.history)) {
          throw new Error("HashCrypt audit history response has an invalid shape");
        }
        const stats = normalizeHistoryStats(payload.stats);
        const history = payload.history.map((row) => {
          validateAuditRow(row, "HashCrypt audit history contains an invalid entry");
          const normalized = {
            id: row.id,
            ts_utc: row.ts_utc || "",
            hash_algo: row.hash_algo,
            target_hash: row.target_hash,
            method: row.method || "",
            found: row.found,
            plaintext_encrypted: row.plaintext_encrypted === true,
            attempts: row.attempts ?? 0,
            total_candidates: row.total_candidates ?? 0,
            elapsed_sec: row.elapsed_sec ?? 0,
            rate_hps: row.rate_hps ?? 0,
            workers: row.workers ?? 0,
            engine: row.engine || ""
          };
          if (includePlaintext === true && typeof row.plaintext === "string") normalized.plaintext = row.plaintext;
          return Object.freeze(normalized);
        });
        return Object.freeze({
          backend: selectedBackend,
          limit: payload.limit,
          offset: payload.offset,
          stats,
          history: Object.freeze(history)
        });
      },

      async exportHistory(filters, backend, includePlaintext) {
        const selectedBackend = backend || (await readCapabilities()).backend;
        if (selectedBackend !== "rust" && selectedBackend !== "python") {
          throw new Error("Unsupported HashCrypt history backend");
        }
        const values = filters || {};
        const params = new URLSearchParams();
        const fields = {
          algorithm: "algo", status: "status", query: "q",
          dateFrom: "from", dateTo: "to"
        };
        Object.entries(fields).forEach(([key, parameter]) => {
          const value = values[key];
          if (value !== undefined && value !== null && String(value).length) {
            params.set(parameter, String(value));
          }
        });
        // Export the full filtered result set up to the API's 1,000-row cap.
        // The table's page-size control must not silently truncate downloads.
        params.set("limit", "1000");
        if (includePlaintext === true) params.set("include_plaintext", "true");
        const session = includePlaintext === true
          ? getHistoryUnlockSession(selectedBackend) : null;
        const headers = session ? { "X-HashCrypt-Unlock-Token": session.token } : undefined;
        let payload;
        try {
          payload = await request("/api/v1/history/export?" + params.toString(), "GET", undefined, headers);
          if (session) touchHistoryUnlockSession(selectedBackend);
        } catch (error) {
          if (error && error.status === 401 && session) historyUnlockTokens.delete(selectedBackend);
          throw error;
        }
        if (!payload || payload.api_version !== 1 || payload.backend !== selectedBackend ||
            !Array.isArray(payload.history) || !Number.isSafeInteger(payload.count) ||
            payload.count < 0 || payload.count > 1000 || payload.count !== payload.history.length ||
            typeof payload.exported_at !== "string" || !payload.exported_at.trim() ||
            !Number.isFinite(Date.parse(payload.exported_at)) ||
            !payload.filters || typeof payload.filters !== "object" || Array.isArray(payload.filters)) {
          throw new Error("HashCrypt audit history export has an invalid shape");
        }
        const allowed = ["id", "ts_utc", "hash_algo", "target_hash", "method", "found",
          "attempts", "total_candidates", "elapsed_sec", "rate_hps", "workers", "engine",
          "plaintext", "plaintext_encrypted"];
        const history = payload.history.map((row) => {
          validateAuditRow(row, "HashCrypt audit history export contains an invalid entry");
          const safe = {};
          allowed.forEach((key) => {
            if (key === "plaintext" && includePlaintext !== true) return;
            if (Object.prototype.hasOwnProperty.call(row, key)) safe[key] = row[key];
          });
          return Object.freeze(safe);
        });
        return Object.freeze({
          api_version: 1, backend: selectedBackend, exported_at: payload.exported_at,
          count: payload.count, filters: Object.freeze(payload.filters || {}),
          history: Object.freeze(history)
        });
      },

      async getWordlists() {
        const payload = await request("/api/v1/wordlists");
        if (!payload || payload.api_version !== 1 ||
            !["rust", "python"].includes(payload.backend) || !Array.isArray(payload.wordlists)) {
          throw new Error("HashCrypt wordlist library response has an invalid shape");
        }
        const wordlists = payload.wordlists.map((item) => {
          if (!item || typeof item.id !== "string" || !/^[a-f0-9]{32}$/i.test(item.id) ||
              typeof item.name !== "string" || !Number.isInteger(item.bytes) ||
              !Number.isInteger(item.entries)) {
            throw new Error("HashCrypt wordlist library contains an invalid entry");
          }
          return Object.freeze({ id: item.id, name: item.name, bytes: item.bytes, entries: item.entries });
        });
        return Object.freeze({ backend: payload.backend, wordlists: Object.freeze(wordlists) });
      },

      async getWordlist(id) {
        if (typeof id !== "string" || !/^[a-f0-9]{32}$/i.test(id)) {
          throw new TypeError("wordlist id must be a 32-character hexadecimal identifier");
        }
        const payload = await request("/api/v1/wordlists/" + encodeURIComponent(id));
        if (!payload || payload.api_version !== 1 ||
            typeof payload.id !== "string" || payload.id.toLowerCase() !== id.toLowerCase() ||
            typeof payload.name !== "string" || typeof payload.content !== "string" ||
            !Number.isInteger(payload.bytes) || !Number.isInteger(payload.entries)) {
          throw new Error("HashCrypt wordlist detail response has an invalid shape");
        }
        return Object.freeze({
          id: payload.id, name: payload.name, content: payload.content,
          bytes: payload.bytes, entries: payload.entries
        });
      },

      async uploadWordlist(name, content) {
        if (typeof name !== "string" || !name.trim() || typeof content !== "string") {
          throw new TypeError("wordlist upload requires a name and UTF-8 content");
        }
        const payload = await request("/api/v1/wordlists", "POST", { name, content });
        if (!payload || payload.api_version !== 1 ||
            typeof payload.id !== "string" || !/^[a-f0-9]{32}$/i.test(payload.id) ||
            typeof payload.name !== "string" || !Number.isInteger(payload.bytes) ||
            !Number.isInteger(payload.entries)) {
          throw new Error("HashCrypt wordlist upload response has an invalid shape");
        }
        return Object.freeze({ id: payload.id, name: payload.name, bytes: payload.bytes, entries: payload.entries });
      },

      async deleteWordlist(id) {
        if (typeof id !== "string" || !/^[a-f0-9]{32}$/i.test(id)) {
          throw new TypeError("wordlist id must be a 32-character hexadecimal identifier");
        }
        await request("/api/v1/wordlists/" + encodeURIComponent(id), "DELETE");
        return true;
      }
    });
  }

  const api = Object.freeze({ createBackendAdapter });
  root.HashCryptBackend = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
