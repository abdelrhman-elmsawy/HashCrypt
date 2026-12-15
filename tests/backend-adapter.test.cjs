"use strict";

const fs = require("node:fs");
const path = require("node:path");

const test = require("node:test");
const assert = require("node:assert/strict");
const { createBackendAdapter } = require("../hashcrypt/static/backend-adapter.js");

function fakeFetch(payload, status = 200, capture = {}) {
  return async (url, init) => {
    capture.url = url;
    capture.init = init;
    return {
      ok: status >= 200 && status < 300,
      status,
      async json() { return payload; }
    };
  };
}

test("Python brute-force estimate uses the legacy server route and validates the full result", async () => {
  const capture = {};
  const response = {
    enabled: true, algorithms: ["md5", "ntlm", "md4"], algorithm_count: 3,
    charset_size: 2, min_length: 1, max_length: 3,
    candidates_per_algorithm: 14, total_candidates: 42,
    candidate_budget: 100, within_budget: true, warning_level: "none",
    warning: "", note: "Dictionary phase is excluded."
  };
  const adapter = createBackendAdapter({ fetchImpl: fakeFetch(response, 200, capture) });
  const result = await adapter.estimatePythonSession({
    hash: "a".repeat(32), algorithm: "", charset: "ab",
    min_length: 1, max_length: 3, candidate_budget: 100
  });
  assert.equal(capture.url, "/estimate");
  assert.equal(capture.init.method, "POST");
  assert.match(capture.init.headers["Content-Type"], /application\/x-www-form-urlencoded/);
  assert.deepEqual(Object.fromEntries(new URLSearchParams(capture.init.body).entries()), {
    hash: "a".repeat(32), algo: "", charset: "ab", minlen: "1", maxlen: "3", candidate_budget: "100"
  });
  assert.equal(result.total_candidates, 42);
  assert.deepEqual(result.algorithms, ["md5", "ntlm", "md4"]);
  await assert.rejects(adapter.estimatePythonSession({ hash: "x", min_length: 4, max_length: 2 }), /candidate lengths/);
  const malformed = createBackendAdapter({ fetchImpl: fakeFetch({ ...response, total_candidates: 41 }) });
  await assert.rejects(malformed.estimatePythonSession({
    hash: "a".repeat(32), algorithm: "", charset: "ab",
    min_length: 1, max_length: 3, candidate_budget: 100
  }), /invalid shape/);
});

test("format catalog is normalized without discarding backend capabilities", async () => {
  const adapter = createBackendAdapter({
    baseUrl: "http://127.0.0.1:8080/",
    fetchImpl: fakeFetch({
      api_version: 1, backend: "rust",
      formats: [
        { name: "sha256", mode: "digest", label: "SHA-256",
          supports_hashing: true, candidate_search: true, supports_hashlist: true,
          hashlist_target_limit: 100000, candidate_limit: null },
        { name: "sha256_pass_salt", mode: "salted", label: "SHA-256 + salt",
          supports_hashing: true, candidate_search: true, supports_hashlist: true,
          hashlist_target_limit: 128, candidate_limit: 250000 },
        { name: "bcrypt", mode: "adaptive", label: "bcrypt",
          supports_hashing: false, identifiable: false, candidate_search: true, supports_hashlist: true,
          hashlist_target_limit: 128, candidate_limit: 128 },
        { name: "yescrypt", mode: "identify", label: "yescrypt",
          supports_hashing: false, identifiable: true, candidate_search: false,
          supports_hashlist: false, hashlist_target_limit: null, candidate_limit: null }
      ]
    })
  });
  const result = await adapter.getFormats();
  assert.equal(result.backend, "rust");
  assert.equal(result.formats[0].name, "sha256");
  assert.equal(result.formats[0].supports_hashing, true);
  assert.equal(result.formats[0].candidate_limit, null);
  assert.equal(result.formats[0].hashlist_target_limit, 100000);
  assert.equal(result.formats[1].supports_hashing, true);
  assert.equal(result.formats[1].supports_hashlist, true);
  assert.equal(result.formats[1].hashlist_target_limit, 128);
  assert.equal(result.formats[1].candidate_limit, 250000);
  assert.equal(result.formats[2].supports_hashing, false);
  assert.equal(result.formats[2].identifiable, false);
  assert.equal(result.formats[2].supports_hashlist, true);
  assert.equal(result.formats[2].hashlist_target_limit, 128);
  assert.equal(result.formats[2].candidate_limit, 128);
  assert.equal(result.formats[3].identifiable, true);
  assert.equal(result.formats[3].candidate_search, false);
  assert.equal(result.formats[3].supports_hashing, false);
  assert.equal(result.formats[3].supports_hashlist, false);
});

test("mutation uses the shared v1 endpoint and validates bounded response data", async () => {
  const capture = {};
  const adapter = createBackendAdapter({
    fetchImpl: fakeFetch({
      api_version: 1, rules: ["capitalize"], candidate_count: 2,
      candidates: ["dragon", "Dragon"]
    }, 200, capture)
  });
  const result = await adapter.mutate(["dragon"], ["capitalize"], 100);
  assert.equal(capture.url, "/api/v1/mutate");
  assert.deepEqual(JSON.parse(capture.init.body), {
    words: ["dragon"], rules: ["capitalize"], max_candidates: 100
  });
  assert.equal(result.candidate_count, 2);
  assert.deepEqual(result.candidates, ["dragon", "Dragon"]);
  await assert.rejects(adapter.mutate([], []), /1 to 10000 strings/);
  await assert.rejects(adapter.mutate(["x"], [1]), /array of strings/);
  await assert.rejects(adapter.mutate(["x"], [], 50001), /between 1 and 50000/);

  const malformed = createBackendAdapter({
    fetchImpl: fakeFetch({
      api_version: 1, rules: [], candidate_count: 3, candidates: ["only-one"]
    })
  });
  await assert.rejects(malformed.mutate(["x"], []), /invalid shape/);
});

test("identify uses the shared v1 request and validates candidate shape", async () => {
  const capture = {};
  const adapter = createBackendAdapter({
    fetchImpl: fakeFetch({
      input: "a".repeat(32), candidates: ["md5", "ntlm", "md4"], ambiguous: true
    }, 200, capture)
  });
  const result = await adapter.identify("  " + "a".repeat(32) + "  ");
  assert.equal(capture.url, "/api/v1/identify");
  assert.deepEqual(JSON.parse(capture.init.body), { hash: "a".repeat(32) });
  assert.equal(result.ambiguous, true);
  assert.deepEqual(result.candidates, ["md5", "ntlm", "md4"]);
});

test("hash sends the explicit salt only when supplied", async () => {
  const capture = {};
  const adapter = createBackendAdapter({
    fetchImpl: fakeFetch({ api_version: 1, algorithm: "sha256", digest: "abc" }, 200, capture)
  });
  const result = await adapter.hash("sha256", "value");
  assert.deepEqual(JSON.parse(capture.init.body), { algorithm: "sha256", value: "value" });
  assert.deepEqual(result, { algorithm: "sha256", digest: "abc" });
});

test("adapter attaches an in-memory bearer token and uses configured origin", async () => {
  const capture = {};
  const adapter = createBackendAdapter({
    baseUrl: "https://hashcrypt.example",
    token: "test-token",
    fetchImpl: fakeFetch({ api_version: 1, backend: "python", capabilities: {
      read: true, read_detail: false, create: false, pause: false, resume: false, cancel: false, checkpoint: false, discard_checkpoint: false
    }, jobs: [] }, 200, capture)
  });
  const jobs = await adapter.getJobs();
  assert.equal(jobs.capabilities.read, true);
  assert.equal(jobs.capabilities.create, false);
  assert.equal(capture.url, "https://hashcrypt.example/api/v1/jobs");
  assert.equal(capture.init.headers.Authorization, "Bearer test-token");
});

test("each job capability independently gates its matching adapter operation", async () => {
  const cases = [
    ["read", (adapter) => adapter.getJobs()],
    ["read_detail", (adapter) => adapter.getJob("job-1")],
    ["create", (adapter) => adapter.createJob({ algorithm: "sha256", target: "abc", candidates: ["one"] })],
    ["pause", (adapter) => adapter.controlJob("job-1", "pause")],
    ["resume", (adapter) => adapter.resumeJob({ version: 1, algorithm: "sha256", target: "abc", next_index: 0, attempts: 0 }, ["one"])],
    ["cancel", (adapter) => adapter.controlJob("job-1", "cancel")],
    ["checkpoint", (adapter) => adapter.getJobCheckpoint("job-1")],
    ["discard_checkpoint", (adapter) => adapter.discardJobCheckpoint("job-1")]
  ];
  for (const [disabledCapability, invoke] of cases) {
    const capabilities = {
      read: true, read_detail: true, create: true, pause: true,
      resume: true, cancel: true, checkpoint: true, discard_checkpoint: true
    };
    capabilities[disabledCapability] = false;
    const capture = {};
    const adapter = createBackendAdapter({
      fetchImpl: fakeFetch({ api_version: 1, backend: "rust", capabilities, jobs: [] }, 200, capture)
    });
    await assert.rejects(invoke(adapter), /does not support/);
    assert.equal(capture.url, "/api/v1/jobs", disabledCapability);
  }
});

test("job lifecycle methods use versioned routes and gate unsupported operations", async () => {
  const calls = [];
  const capabilities = {
    read: true, read_detail: true, create: true, pause: true, resume: true, cancel: true, checkpoint: true, discard_checkpoint: true
  };
  const fetchImpl = async (url, init) => {
    calls.push({ url, init });
    let body = { api_version: 1, backend: "rust", capabilities, jobs: [] };
    if (url.endsWith("/api/v1/jobs/hashlist") && init.method === "POST") {
      body = { api_version: 1, backend: "rust", id: "job-hashlist", status: "queued", total_candidates: 3, target_count: 2 };
    } else if (url.endsWith("/api/v1/jobs") && init.method === "POST") {
      body = { api_version: 1, backend: "rust", id: "job-1", status: "queued", total_candidates: 2 };
    } else if (url.endsWith("/api/v1/jobs/job-1")) {
      body = { id: "job-1", status: "running", algorithm: "sha256", next_index: 1, total_candidates: 2 };
    } else if (url.endsWith("/api/v1/jobs/job-1/pause")) {
      body = { api_version: 1, backend: "rust", id: "job-1", status: "paused" };
    } else if (url.endsWith("/api/v1/jobs/job-1/checkpoint")) {
      body = { api_version: 1, backend: "rust", checkpoint: {
        version: 1, algorithm: "sha256", target: "abc", next_index: 1, attempts: 1,
        total_candidates: 2, candidate_fingerprint: "fingerprint"
      } };
    } else if (url.endsWith("/api/v1/jobs/job-1/checkpoint/discard")) {
      body = { api_version: 1, backend: "rust", id: "job-1", discarded: true };
    } else if (url.endsWith("/api/v1/jobs/resume")) {
      body = { api_version: 1, backend: "rust", id: "job-2", status: "queued", total_candidates: 2 };
    }
    return { ok: true, status: 200, json: async () => body };
  };
  const adapter = createBackendAdapter({ fetchImpl });
  const created = await adapter.createJob({
    algorithm: "sha256", target: "abc", candidates: ["one", "two"],
    rules: ["capitalize", "append-years"], max_candidates: 50000
  });
  const createCall = calls.find((call) =>
    call.url.endsWith("/api/v1/jobs") && call.init.method === "POST"
  );
  assert.deepEqual(JSON.parse(createCall.init.body), {
    algorithm: "sha256", target: "abc", candidates: ["one", "two"],
    rules: ["capitalize", "append-years"], max_candidates: 50000
  });
  assert.equal(created.id, "job-1");
  assert.deepEqual(created.progress, { completed: 0, total: 2, percent: 0 });
  assert.equal(created.backend, "rust");
  for (const invalidEnvelope of [
    { api_version: 2, backend: "rust", id: "bad-version", status: "queued", total_candidates: 2 },
    { api_version: 1, backend: "python", id: "bad-backend", status: "queued", total_candidates: 2 }
  ]) {
    const invalidCreateAdapter = createBackendAdapter({
      fetchImpl: async (url) => url.endsWith("/api/v1/jobs")
        ? { ok: true, status: 200, json: async () => ({ api_version: 1, backend: "rust", capabilities, jobs: [] }) }
        : { ok: true, status: 200, json: async () => invalidEnvelope }
    });
    await assert.rejects(invalidCreateAdapter.createJob({
      algorithm: "sha256", target: "abc", candidates: ["one"]
    }), /create-job response has an invalid shape|Unsupported HashCrypt API version/);
  }
  const hashlistJob = await adapter.createHashlistJob({
    hashlist_wordlist_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    wordlist_id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    default_algorithm: "sha256"
  });
  assert.equal(hashlistJob.id, "job-hashlist");
  assert.equal(hashlistJob.algorithm, "hashlist");
  assert.equal(hashlistJob.target_count, 2);
  assert.equal(hashlistJob.matched_count, 0);
  const invalidHashlistAdapter = createBackendAdapter({
    fetchImpl: async (url) => url.endsWith("/api/v1/jobs")
      ? { ok: true, status: 200, json: async () => ({ api_version: 1, backend: "rust", capabilities, jobs: [] }) }
      : { ok: true, status: 200, json: async () => ({ api_version: 1, backend: "python", id: "bad-backend", status: "queued", total_candidates: 3, target_count: 2 }) }
  });
  await assert.rejects(invalidHashlistAdapter.createHashlistJob({
    hashlist_wordlist_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    wordlist_id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
  }), /create-hashlist response has an invalid shape/);
  const hashlistCall = calls.find((call) => call.url.endsWith("/api/v1/jobs/hashlist"));
  assert.deepEqual(JSON.parse(hashlistCall.init.body), {
    hashlist_wordlist_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    wordlist_id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    default_algorithm: "sha256"
  });
  await assert.rejects(adapter.createHashlistJob({
    hashlist_wordlist_id: "../../outside",
    wordlist_id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
  }), /saved wordlist identifiers/);
  const detail = await adapter.getJob("job-1");
  assert.equal(detail.status, "running");
  assert.deepEqual(detail.progress, { completed: 1, total: 2, percent: 50 });
  assert.equal((await adapter.controlJob("job-1", "pause")).status, "paused");
  assert.equal((await adapter.getJobCheckpoint("job-1")).version, 1);
  assert.deepEqual(await adapter.discardJobCheckpoint("job-1"), { discarded: true });
  assert.ok(calls.some((call) => call.url.endsWith("/api/v1/jobs/job-1/checkpoint/discard") && call.init.method === "POST"));
  for (const invalidEnvelope of [
    { api_version: 2, backend: "rust", checkpoint: { version: 1 } },
    { api_version: 1, backend: "python", checkpoint: { version: 1 } },
    { api_version: 1, backend: "rust", checkpoint: { version: 2 } }
  ]) {
    const invalidCheckpointAdapter = createBackendAdapter({
      fetchImpl: async (url) => url.endsWith("/api/v1/jobs")
        ? { ok: true, status: 200, json: async () => ({ api_version: 1, backend: "rust", capabilities, jobs: [] }) }
        : { ok: true, status: 200, json: async () => invalidEnvelope }
    });
    await assert.rejects(invalidCheckpointAdapter.getJobCheckpoint("job-1"),
      /checkpoint response has an invalid shape|Unsupported HashCrypt API version/);
  }
  const resumed = await adapter.resumeJob({ version: 1, next_index: 1, attempts: 1, algorithm: "sha256" }, ["one", "two"]);
  assert.equal(resumed.id, "job-2");
  assert.deepEqual(resumed.progress, { completed: 1, total: 2, percent: 50 });
  assert.equal(resumed.attempts, 1);
  for (const invalidEnvelope of [
    { api_version: 2, backend: "rust", id: "bad-version", status: "queued", total_candidates: 2 },
    { api_version: 1, backend: "python", id: "bad-backend", status: "queued", total_candidates: 2 }
  ]) {
    const invalidResumeAdapter = createBackendAdapter({
      fetchImpl: async (url) => url.endsWith("/api/v1/jobs")
        ? { ok: true, status: 200, json: async () => ({ api_version: 1, backend: "rust", capabilities, jobs: [] }) }
        : { ok: true, status: 200, json: async () => invalidEnvelope }
    });
    await assert.rejects(invalidResumeAdapter.resumeJob(
      { version: 1, next_index: 1, attempts: 1, algorithm: "sha256" }, ["one", "two"]
    ), /resume-job response has an invalid shape|Unsupported HashCrypt API version/);
  }
  assert.ok(calls.some((call) => call.url.endsWith("/api/v1/jobs/job-1/pause")));

  const pythonAdapter = createBackendAdapter({
    fetchImpl: fakeFetch({ api_version: 1, backend: "python", capabilities: {
      read: true, read_detail: true, create: true, pause: true, resume: true,
      cancel: true, checkpoint: true, discard_checkpoint: true
    }, jobs: [] })
  });
  await assert.rejects(pythonAdapter.createJob({
    hash: "a".repeat(64), algorithm: "sha256", candidates: ["inline-secret"]
  }), /does not accept inline candidate arrays/);
});

test("API errors preserve HTTP status and server message", async () => {
  const adapter = createBackendAdapter({
    fetchImpl: fakeFetch({ api_version: 1, error: "unsupported hash algorithm" }, 400)
  });
  await assert.rejects(adapter.hash("unknown", "value"), (error) => {
    assert.equal(error.status, 400);
    assert.match(error.message, /unsupported hash algorithm/);
    return true;
  });
});

test("invalid API envelopes and malformed identify responses are rejected", async () => {
  const wrongVersion = createBackendAdapter({
    fetchImpl: fakeFetch({ api_version: 2, backend: "python", formats: [] })
  });
  await assert.rejects(wrongVersion.getFormats(), /Unsupported HashCrypt API version/);

  const malformedIdentify = createBackendAdapter({
    fetchImpl: fakeFetch({ input: "abc", candidates: [42], ambiguous: false })
  });
  await assert.rejects(malformedIdentify.identify("abc"), /invalid shape/);

  const missingCapabilities = createBackendAdapter({
    fetchImpl: fakeFetch({ api_version: 1, backend: "python", jobs: [] })
  });
  await assert.rejects(missingCapabilities.getJobs(), /explicit lifecycle capabilities/);
});


test("Python Jobs API adapter supports the full ID-based lifecycle", async () => {
  const id = "a".repeat(32);
  const calls = [];
  let status = "queued";
  let checkpointAvailable = true;
  const capabilities = {
    read: true, read_detail: true, create: true, pause: true,
    resume: true, cancel: true, checkpoint: true, discard_checkpoint: true
  };
  const snapshot = () => ({
    api_version: 1, backend: "python", id, status,
    algorithm: "sha256", mode: "dictionary",
    progress: { completed: 1, total: 2, percent: 50 }, next_index: 1,
    total_candidates: 2, attempts: 1, elapsed_seconds: 0.5,
    rate_per_second: 2, eta_seconds: 1, matched: false,
    target_count: 1, matched_count: 0, workers: 1, error: null
  });
  const fetchImpl = async (url, init = {}) => {
    calls.push({ url, init });
    let body = { api_version: 1, backend: "python", capabilities, jobs: [snapshot()] };
    if (url.endsWith("/api/v1/jobs") && init.method === "POST") {
      status = "queued";
      body = { api_version: 1, backend: "python", started: true, id,
        status, state: status, total_candidates: 2 };
    } else if (url.endsWith("/api/v1/jobs") && init.method !== "POST") {
      body = { api_version: 1, backend: "python", capabilities, jobs: [snapshot()] };
    } else if (url.endsWith("/api/v1/jobs/hashlist") && init.method === "POST") {
      body = { api_version: 1, backend: "python", started: true, id,
        status: "queued", state: "queued", total_candidates: 2,
        target_count: 2, algorithms: ["sha256"] };
    } else if (url.endsWith("/api/v1/jobs/" + id + "/checkpoint/discard")) {
      checkpointAvailable = false;
      body = { api_version: 1, backend: "python", id, discarded: true };
    } else if (url.endsWith("/api/v1/jobs/" + id + "/checkpoint")) {
      body = { api_version: 1, backend: "python", checkpoint: checkpointAvailable
        ? { available: true, job_id: id, phase: "dictionary", next_index: 1,
            total_candidates: 2, algorithm: "sha256" }
        : { available: false } };
    } else if (url.endsWith("/api/v1/jobs/" + id + "/pause")) {
      status = "paused"; body = snapshot();
    } else if (url.endsWith("/api/v1/jobs/" + id + "/resume")) {
      status = "running"; body = snapshot();
    } else if (url.endsWith("/api/v1/jobs/" + id + "/cancel")) {
      status = "cancelling"; body = snapshot();
    } else if (url.endsWith("/api/v1/jobs/" + id)) {
      body = snapshot();
    }
    return { ok: true, status: 200, json: async () => body };
  };
  const adapter = createBackendAdapter({ fetchImpl });
  const started = await adapter.createJob({
    hash: "a".repeat(64), algorithm: "sha256", charset: "ab",
    min_length: 1, max_length: 1, max_candidates: 2, threads: 1
  });
  assert.equal(started.id, id);
  assert.equal(started.status, "queued");
  const startCall = calls.find((call) => call.url === "/api/v1/jobs" && call.init.method === "POST");
  const startBody = JSON.parse(startCall.init.body);
  assert.equal(startBody.hash, "a".repeat(64));
  assert.equal(startBody.charset, "ab");
  assert.ok(!("candidates" in startBody));

  const list = await adapter.getPythonSession();
  assert.equal(list.id, id);
  assert.equal(list.status, "queued");
  const detail = await adapter.getJob(id);
  assert.equal(detail.id, id);
  assert.equal(detail.progress.completed, 1);

  assert.equal((await adapter.controlPythonSession("pause", id)).status, "paused");
  assert.equal((await adapter.controlPythonSession("resume", id)).status, "running");
  assert.equal((await adapter.controlPythonSession("stop", id)).status, "cancelling");
  const checkpoint = await adapter.getPythonSessionCheckpoint(id);
  assert.deepEqual(checkpoint, {
    available: true, job_id: id, phase: "dictionary",
    next_index: 1, total_candidates: 2, algorithm: "sha256"
  });
  assert.deepEqual(await adapter.discardPythonSessionCheckpoint(id), { discarded: true });

  const hashlist = await adapter.createHashlistJob({
    hashlist_wordlist_id: "b".repeat(32), wordlist_id: "c".repeat(32),
    algorithm: "sha256", rules: []
  });
  assert.equal(hashlist.id, id);
  assert.ok(calls.some((call) => call.url === "/api/v1/jobs/hashlist" && call.init.method === "POST"));
  assert.ok(calls.some((call) => call.url.endsWith("/api/v1/jobs/" + id + "/pause")));
  assert.ok(calls.some((call) => call.url.endsWith("/api/v1/jobs/" + id + "/resume")));
  assert.ok(calls.some((call) => call.url.endsWith("/api/v1/jobs/" + id + "/cancel")));
  assert.ok(calls.some((call) => call.url.endsWith("/api/v1/jobs/" + id)));
  await assert.rejects(adapter.createJob({
    hash: "a".repeat(64), algorithm: "sha256", candidates: ["inline-secret"]
  }), /does not accept inline candidate arrays/);
  assert.equal(JSON.stringify(calls).includes("inline-secret"), false);
});

test("job lists normalize Python single-job and Rust persisted-job snapshots", async () => {
  const pythonAdapter = createBackendAdapter({
    fetchImpl: fakeFetch({
      api_version: 1, backend: "python",
      capabilities: {
        read: true, read_detail: true, create: true, pause: true,
        resume: true, cancel: true, checkpoint: true, discard_checkpoint: true
      },
      jobs: [{
        id: "a".repeat(32), status: "running", algorithm: "sha256", mode: "dictionary",
        progress: { completed: 3, total: 10, percent: 30 },
        attempts: 3, matched: false, target_count: 1, matched_count: 0,
        elapsed_seconds: 1.5, rate_per_second: 2, eta_seconds: 4, workers: 1, error: null
      }]
    })
  });
  const pythonJobs = await pythonAdapter.getJobs();
  assert.equal(pythonJobs.capabilities.create, true);
  assert.equal(pythonJobs.capabilities.read_detail, true);
  assert.equal(pythonJobs.jobs[0].id, "a".repeat(32));
  assert.equal(pythonJobs.jobs[0].backend, "python");
  assert.equal(pythonJobs.jobs[0].mode, "dictionary");
  assert.equal(pythonJobs.jobs[0].workers, 1);
  assert.deepEqual(pythonJobs.jobs[0].progress, {
    completed: 3, total: 10, percent: 30
  });

  const rustAdapter = createBackendAdapter({
    fetchImpl: fakeFetch({
      api_version: 1, backend: "rust",
      capabilities: {
        read: true, read_detail: true, create: true, pause: true,
        resume: true, cancel: true, checkpoint: true, discard_checkpoint: true
      },
      jobs: [{
        id: "job-rust", status: "completed", algorithm: "sha256",
        progress: { completed: 4, total: 4, percent: 100 },
        attempts: 4, matched: true, elapsed_seconds: 1.25,
        rate_per_second: 3.2, eta_seconds: 4, error: null
      }]
    })
  });
  const rustJobs = await rustAdapter.getJobs();
  assert.equal(rustJobs.jobs[0].id, "job-rust");
  assert.equal(rustJobs.jobs[0].matched, true);
  assert.equal(rustJobs.jobs[0].progress.percent, 100);
  assert.equal(rustJobs.jobs[0].elapsed_seconds, 1.25);
  assert.equal(rustJobs.jobs[0].rate_per_second, 3.2);
  assert.equal(rustJobs.jobs[0].eta_seconds, 4);
});


test("Python session start uses the versioned route and validates its response", async () => {
  const calls = [];
  const capabilities = {
    read: true, read_detail: true, create: true, pause: true,
    resume: true, cancel: true, checkpoint: true, discard_checkpoint: true
  };
  const adapter = createBackendAdapter({
    fetchImpl: async (url, init = {}) => {
      calls.push({ url, method: init.method || "GET", body: init.body });
      if (url === "/api/v1/jobs" && (init.method || "GET") === "GET") {
        return { ok: true, status: 200, json: async () => ({
          api_version: 1, backend: "python", capabilities, jobs: []
        }) };
      }
      return {
        ok: true, status: 202,
        json: async () => ({
          api_version: 1, backend: "python", started: true,
          id: "a".repeat(32), status: "queued", state: "queued", total_candidates: 12
        })
      };
    }
  });
  const result = await adapter.startPythonSession({
    hash: "a".repeat(32), algorithm: "md5",
    wordlist_id: "0123456789abcdef0123456789abcdef",
    salt: "pepper", threads: 2
  });
  assert.equal(result.started, true);
  assert.equal(result.id, "a".repeat(32));
  assert.equal(result.total_candidates, 12);
  const createCall = calls.find((call) => call.url === "/api/v1/jobs" && call.method === "POST");
  assert.ok(createCall);
  assert.deepEqual(JSON.parse(createCall.body), {
    hash: "a".repeat(32), algorithm: "md5", charset: "",
    threads: 2, min_length: 1, max_length: 6,
    max_candidates: 1000000, rules: [], salt_pos: "append",
    wordlist_id: "0123456789abcdef0123456789abcdef", salt: "pepper"
  });
  await assert.rejects(adapter.startPythonSession({
    hash: "abc", charset: "", wordlist_id: "../../outside"
  }), /saved wordlist identifier/);
  await assert.rejects(adapter.startPythonSession({
    hash: "abc", charset: "ab", salt_pos: "sideways"
  }), /salt_pos must be append or prepend/);
  await assert.rejects(adapter.startPythonSession({ hash: "abc" }),
    /saved wordlist or provide/);
  await assert.rejects(adapter.startPythonSession({
    hash: "abc", charset: "ab", min_length: 0
  }), /min_length must be an integer between 1 and 8/);
  await assert.rejects(adapter.startPythonSession({
    hash: "abc", charset: "ab", min_length: 4, max_length: 2
  }), /min_length must not exceed max_length/);
  await assert.rejects(adapter.startPythonSession({
    hash: "abc", charset: "ab", max_candidates: 10000001
  }), /max_candidates must be an integer between 1 and 10000000/);
  await assert.rejects(adapter.startPythonSession({
    hash: "abc", charset: "ab", threads: 17
  }), /threads must be an integer between 1 and 16/);

  const malformed = createBackendAdapter({
    fetchImpl: async (url, init = {}) => {
      if (url === "/api/v1/jobs" && (init.method || "GET") === "GET") {
        return { ok: true, status: 200, json: async () => ({
          api_version: 1, backend: "python", capabilities, jobs: []
        }) };
      }
      return fakeFetch({ api_version: 1, backend: "python", started: false, state: "idle" }, 202)(url, init);
    }
  });
  await assert.rejects(malformed.startPythonSession({
    hash: "abc", charset: "ab"
  }), /invalid shape/);
});


test("Python hashlist session start validates opaque ids and response envelope", async () => {
  const calls = [];
  const capabilities = {
    read: true, read_detail: true, create: true, pause: true,
    resume: true, cancel: true, checkpoint: true, discard_checkpoint: true
  };
  const adapter = createBackendAdapter({
    fetchImpl: async (url, init = {}) => {
      calls.push({ url, method: init.method || "GET", body: init.body });
      if (url === "/api/v1/jobs" && (init.method || "GET") === "GET") {
        return { ok: true, status: 200, json: async () => ({
          api_version: 1, backend: "python", capabilities, jobs: []
        }) };
      }
      return {
        ok: true, status: 202,
        json: async () => ({
          api_version: 1, backend: "python", started: true,
          id: "a".repeat(32), status: "queued", state: "queued",
          total_candidates: 25, target_count: 2, algorithms: ["md5", "sha256"]
        })
      };
    }
  });
  const result = await adapter.startPythonHashlistSession({
    hashlist_wordlist_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    wordlist_id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    algorithm: "", salt: "", salt_pos: "append"
  });
  assert.equal(result.id, "a".repeat(32));
  assert.equal(result.target_count, 2);
  assert.equal(result.total_candidates, 25);
  assert.deepEqual(result.algorithms, ["md5", "sha256"]);
  const createCall = calls.find((call) => call.url === "/api/v1/jobs/hashlist" && call.method === "POST");
  assert.ok(createCall);
  assert.deepEqual(JSON.parse(createCall.body), {
    hashlist_wordlist_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    wordlist_id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    algorithm: "", salt: "", salt_pos: "append", rules: []
  });
  await assert.rejects(adapter.startPythonHashlistSession({
    hashlist_wordlist_id: "../../outside",
    wordlist_id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
  }), /saved wordlist identifiers/);
  await assert.rejects(adapter.startPythonHashlistSession({
    hashlist_wordlist_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    wordlist_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  }), /different saved files/);
  const malformed = createBackendAdapter({
    fetchImpl: async (url, init = {}) => {
      if (url === "/api/v1/jobs" && (init.method || "GET") === "GET") {
        return { ok: true, status: 200, json: async () => ({
          api_version: 1, backend: "python", capabilities, jobs: []
        }) };
      }
      return fakeFetch({
        api_version: 1, backend: "python", started: true,
        id: "a".repeat(32), status: "queued", total_candidates: 0,
        target_count: 0, algorithms: []
      }, 202)(url, init);
    }
  });
  await assert.rejects(malformed.startPythonHashlistSession({
    hashlist_wordlist_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    wordlist_id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
  }), /invalid shape/);
});


test("Python Live Session adapter uses ID-based Jobs API read, controls and checkpoint routes", async () => {
  const calls = [];
  const id = "a".repeat(32);
  let status = "running";
  let checkpointAvailable = true;
  const capabilities = {
    read: true, read_detail: true, create: true, pause: true,
    resume: true, cancel: true, checkpoint: true, discard_checkpoint: true
  };
  const job = () => ({
    id, status, algorithm: "sha256", mode: "dictionary",
    progress: { completed: 5, total: 20, percent: 25 },
    next_index: 5, total_candidates: 20,
    attempts: 5, elapsed_seconds: 2.5, rate_per_second: 2,
    eta_seconds: 7, workers: 1, matched: false,
    target_count: 1, matched_count: 0, error: null
  });
  const fetchImpl = async (url, init = {}) => {
    calls.push({ url, method: init.method || "GET" });
    if (url === "/api/v1/jobs") return {
      ok: true, status: 200, json: async () => ({
        api_version: 1, backend: "python", capabilities, jobs: [job()]
      })
    };
    if (url === "/api/v1/jobs/" + id) return {
      ok: true, status: 200, json: async () => ({
        api_version: 1, backend: "python", ...job()
      })
    };
    if (url === "/api/v1/jobs/" + id + "/checkpoint") return {
      ok: true, status: 200, json: async () => ({
        api_version: 1, backend: "python",
        checkpoint: checkpointAvailable ? {
          available: true, job_id: id, phase: "dictionary",
          next_index: 5, total_candidates: 20, algorithm: "sha256"
        } : { available: false }
      })
    };
    if (url === "/api/v1/jobs/" + id + "/checkpoint/discard" && init.method === "POST") {
      checkpointAvailable = false;
      return {
        ok: true, status: 200, json: async () => ({
          api_version: 1, backend: "python", id, discarded: true
        })
      };
    }
    if (url === "/api/v1/jobs/" + id + "/pause" && init.method === "POST") {
      status = "paused";
      return { ok: true, status: 200, json: async () => ({
        api_version: 1, backend: "python", ...job()
      }) };
    }
    if (url === "/api/v1/jobs/" + id + "/resume" && init.method === "POST") {
      status = "running";
      return { ok: true, status: 200, json: async () => ({
        api_version: 1, backend: "python", ...job()
      }) };
    }
    if (url === "/api/v1/jobs/" + id + "/cancel" && init.method === "POST") {
      status = "cancelling";
      return { ok: true, status: 200, json: async () => ({
        api_version: 1, backend: "python", ...job()
      }) };
    }
    return { ok: false, status: 404, json: async () => ({ error: "not found" }) };
  };
  const adapter = createBackendAdapter({ fetchImpl });
  const session = await adapter.getPythonSession();
  assert.equal(session.id, id);
  assert.equal(session.status, "running");
  assert.deepEqual(session.progress, { completed: 5, total: 20, percent: 25 });
  assert.equal(session.eta_seconds, 7);
  const detail = await adapter.getJob(id);
  assert.equal(detail.id, id);
  assert.equal(detail.progress.completed, 5);

  const checkpoint = await adapter.getPythonSessionCheckpoint(id);
  assert.equal(checkpoint.available, true);
  assert.equal(checkpoint.job_id, id);
  assert.equal(checkpoint.next_index, 5);
  const discarded = await adapter.discardPythonSessionCheckpoint(id);
  assert.equal(discarded.discarded, true);
  assert.ok(calls.some((call) => call.url === "/api/v1/jobs/" + id + "/checkpoint/discard" && call.method === "POST"));

  const paused = await adapter.controlPythonSession("pause", id);
  assert.equal(paused.status, "paused");
  const resumed = await adapter.controlPythonSession("resume", id);
  assert.equal(resumed.status, "running");
  const cancelled = await adapter.controlPythonSession("stop", id);
  assert.equal(cancelled.status, "cancelling");
  for (const action of ["pause", "resume", "cancel"]) {
    assert.ok(calls.some((call) => call.url === "/api/v1/jobs/" + id + "/" + action && call.method === "POST"));
  }
  assert.ok(calls.some((call) => call.url === "/api/v1/jobs/" + id));
  assert.ok(calls.every((call) => !call.url.startsWith("/api/v1/session") && call.url !== "/pause"));

  const malformedCapabilities = {
    read: true, read_detail: true, create: true, pause: true,
    resume: true, cancel: true, checkpoint: true, discard_checkpoint: true
  };
  const malformed = createBackendAdapter({
    fetchImpl: fakeFetch({
      api_version: 1, backend: "python", capabilities: malformedCapabilities,
      jobs: [{ id, status: "unknown", algorithm: "sha256", progress: {
        completed: 5, total: 20, percent: 25
      }, attempts: 5, elapsed_seconds: 2.5, rate_per_second: 2 }]
    })
  });
  await assert.rejects(malformed.getPythonSession(), /invalid shape/);
  await assert.rejects(adapter.controlPythonSession("delete", id), /unsupported Python session action/);
  assert.deepEqual(await adapter.getPythonSessionCheckpoint(), { available: false });
  await assert.rejects(adapter.discardPythonSessionCheckpoint(), /job ID/);
});


test("runs bounded Python and Rust benchmarks through the shared adapter", async () => {
  const calls = [];
  const adapter = createBackendAdapter({
    fetchImpl: async (url, init = {}) => {
      calls.push({ url, method: init.method || "GET", body: init.body });
      if (url === "/benchmark" && init.method === "POST") return {
        ok: true, status: 200, json: async () => ({
          results: [{ algorithm: "sha256", name: "SHA-256", candidates: 1000,
            elapsed: 0.25, rate: 4000 }],
          count: 1, seconds: 0.25, audit_saved: false
        })
      };
      if (url === "/api/v1/benchmark" && init.method === "POST") return {
        ok: true, status: 200, json: async () => ({
          api_version: 1, backend: "rust",
          results: [{ algorithm: "sha256", name: "SHA-256", candidates: 1200,
            elapsed: 0.25, rate: 4800 }],
          count: 1, seconds: 0.25, audit_saved: false
        })
      };
      return { ok: false, status: 404, json: async () => ({ error: "not found" }) };
    }
  });
  const python = await adapter.runBenchmark(["sha256"], 0.25, "python");
  assert.equal(python.audit_saved, false);
  assert.equal(python.results[0].rate, 4000);
  assert.equal(calls[0].url, "/benchmark");
  assert.equal(calls[0].method, "POST");
  assert.deepEqual(JSON.parse(calls[0].body), { algorithms: ["sha256"], seconds: 0.25 });

  const rust = await adapter.runBenchmark(["sha256"], 0.25, "rust");
  assert.equal(rust.results[0].rate, 4800);
  assert.equal(calls[1].url, "/api/v1/benchmark");
  assert.deepEqual(JSON.parse(calls[1].body), { algorithms: ["sha256"], seconds: 0.25 });
  await assert.rejects(adapter.runBenchmark([], 0.25, "python"), /between 1 and 8/);
  await assert.rejects(adapter.runBenchmark(["sha256"], 2.1, "rust"), /between 0.05 and 2/);
  await assert.rejects(adapter.runBenchmark(["sha256"], 0.25, "unknown"), /Python or Rust backend/);

  const malformed = createBackendAdapter({
    fetchImpl: fakeFetch({ results: [{ algorithm: "sha256" }], count: 1,
      seconds: 0.25, audit_saved: false })
  });
  await assert.rejects(malformed.runBenchmark(["sha256"], 0.25, "python"), /invalid shape/);
});

test("Astro frontend ships the exact shared backend adapter source", () => {
  const sharedPath = path.join(__dirname, "..", "hashcrypt", "static", "backend-adapter.js");
  const frontendPath = path.join(__dirname, "..", "frontend", "public", "backend-adapter.js");
  assert.equal(fs.readFileSync(frontendPath, "utf8"), fs.readFileSync(sharedPath, "utf8"));
});


test("manages persistent wordlists through the versioned backend adapter", async () => {
  const calls = [];
  const id = "0123456789abcdef0123456789abcdef";
  const adapter = createBackendAdapter({
    fetchImpl: async (url, init = {}) => {
      calls.push({ url, method: init.method || "GET", body: init.body });
      const method = init.method || "GET";
      if (url === "/api/v1/wordlists" && method === "GET") return {
        ok: true, status: 200, json: async () => ({ api_version: 1, backend: "rust",
          wordlists: [{ id, name: "team.txt", bytes: 11, entries: 2, path: "/private/path" }] })
      };
      if (url === "/api/v1/wordlists" && method === "POST") return {
        ok: true, status: 201, json: async () => ({ api_version: 1, id, name: "team.txt", bytes: 11, entries: 2 })
      };
      if (url === "/api/v1/wordlists/" + id && method === "GET") return {
        ok: true, status: 200, json: async () => ({ api_version: 1, id, name: "team.txt",
          bytes: 11, entries: 2, content: "alpha\nbeta\n", path: "/private/path" })
      };
      if (url === "/api/v1/wordlists/" + id && method === "DELETE") return {
        ok: true, status: 204, json: async () => { throw new Error("204 has no JSON body"); }
      };
      return { ok: false, status: 404, json: async () => ({ error: "not found" }) };
    }
  });
  const listed = await adapter.getWordlists();
  assert.equal(listed.backend, "rust");
  assert.equal(listed.wordlists[0].id, id);
  assert.equal("path" in listed.wordlists[0], false);
  const uploaded = await adapter.uploadWordlist("team.txt", "alpha\nbeta\n");
  assert.equal(uploaded.entries, 2);
  const detail = await adapter.getWordlist(id);
  assert.equal(detail.content, "alpha\nbeta\n");
  assert.equal("path" in detail, false);
  assert.equal(await adapter.deleteWordlist(id), true);
  assert.equal(calls.at(-1).method, "DELETE");
  assert.equal(JSON.parse(calls[1].body).content, "alpha\nbeta\n");
  await assert.rejects(adapter.getWordlist("../escape"), /32-character hexadecimal/);
  await assert.rejects(adapter.deleteWordlist("../escape"), /32-character hexadecimal/);
});

test("reads versioned Python and Rust audit history through one adapter contract", async () => {
  const calls = [];
  const adapter = createBackendAdapter({
    fetchImpl: async (url) => {
      calls.push(url);
      const isRust = calls.length === 1;
      return {
        ok: true, status: 200,
        json: async () => isRust ? {
          api_version: 1, backend: "rust", limit: 50, offset: 0,
          stats: { sessions: 2, recovered: 1, attempts: 12, average_elapsed: 0.5, best_rate: 20, wordlists_tracked: 1 },
          history: [{ id: 7, ts_utc: "2026-12-07 10:00:00 UTC", hash_algo: "sha256",
            target_hash: "abc", method: "async-job", found: true, attempts: 12,
            total_candidates: 20, elapsed_sec: 1.5, rate_hps: 8, workers: 1, engine: "rust-async",
            plaintext_encrypted: true }]
        } : {
          api_version: 1, backend: "python", limit: 25, offset: 0,
          stats: { sessions: 1, recovered: 0, attempts: 3, average_elapsed: 0.4, best_rate: 7.5, wordlists_tracked: 0 },
          history: [{ id: 8, ts_utc: "2026-12-06 10:00:00 UTC", hash_algo: "md5",
            target_hash: "def", method: "dictionary", found: false, attempts: 3,
            total_candidates: 9, elapsed_sec: 0.4, rate_hps: 7.5, workers: 1, engine: "python",
            plaintext_encrypted: true }]
        }
      };
    }
  });
  const rust = await adapter.getHistory({ algorithm: "sha256", status: "recovered", query: "abc", limit: 50 }, "rust");
  assert.equal(calls[0], "/api/v1/history?algo=sha256&status=recovered&q=abc&limit=50");
  assert.equal(rust.stats.sessions, 2);
  assert.equal(rust.history[0].found, true);
  assert.equal("plaintext" in rust.history[0], false);

  const python = await adapter.getHistory({ algorithm: "md5", status: "failed", limit: 25 }, "python");
  assert.equal(calls[1], "/api/v1/history?algo=md5&status=failed&limit=25");
  assert.equal(python.backend, "python");
  assert.equal(python.history[0].hash_algo, "md5");
  assert.equal("plaintext" in python.history[0], false);
});

test("history unlock tokens stay in memory and gate plaintext reads and exports", async () => {
  const calls = [];
  const adapter = createBackendAdapter({
    fetchImpl: async (url, init) => {
      calls.push({ url, init });
      if (url.endsWith("/api/v1/history/unlock")) {
        return { ok: true, status: 200, json: async () => ({
          api_version: 1, backend: "rust", unlocked: true,
          session_token: "a".repeat(64), expires_in_seconds: 900
        }) };
      }
      if (url.includes("/api/v1/history?")) {
        return { ok: true, status: 200, json: async () => ({
          api_version: 1, backend: "rust", limit: 25, offset: 0, stats: { sessions: 1, recovered: 1, attempts: 5, average_elapsed: 1, best_rate: 5, wordlists_tracked: 0 },
          history: [{ id: 1, hash_algo: "sha256", target_hash: "abc",
            found: true, plaintext: "recovered-secret", plaintext_encrypted: true }]
        }) };
      }
      if (url.includes("/api/v1/history/export?")) {
        return { ok: true, status: 200, json: async () => ({
          api_version: 1, backend: "rust", exported_at: "2026-12-08T00:00:00Z",
          count: 1, filters: {},
          history: [{ id: 1, hash_algo: "sha256", target_hash: "abc",
            found: true, plaintext: "recovered-secret", plaintext_encrypted: true }]
        }) };
      }
      if (url.endsWith("/api/v1/history/lock")) {
        return { ok: true, status: 200, json: async () => ({
          api_version: 1, backend: "rust", locked: true
        }) };
      }
      throw new Error("unexpected request: " + url);
    }
  });
  const unlocked = await adapter.unlockHistory("correct horse battery staple", "rust");
  assert.equal(unlocked.unlocked, true);
  assert.equal(adapter.isHistoryUnlocked("rust"), true);
  const history = await adapter.getHistory({}, "rust", true);
  assert.equal(history.history[0].plaintext, "recovered-secret");
  assert.equal(calls[1].url, "/api/v1/history?limit=25&include_plaintext=true");
  assert.equal(calls[1].init.headers["X-HashCrypt-Unlock-Token"], "a".repeat(64));
  const exported = await adapter.exportHistory({}, "rust", true);
  assert.equal(exported.history[0].plaintext, "recovered-secret");
  assert.equal(calls[2].init.headers["X-HashCrypt-Unlock-Token"], "a".repeat(64));
  const locked = await adapter.lockHistory("rust", { keepalive: true });
  assert.equal(locked.locked, true);
  assert.equal(adapter.isHistoryUnlocked("rust"), false);
  assert.equal(calls[3].init.headers["X-HashCrypt-Unlock-Token"], "a".repeat(64));
  assert.equal(calls[3].init.keepalive, true);
});


test("history unlock state expires after inactivity and refreshes on plaintext access", async () => {
  const calls = [];
  const originalNow = Date.now;
  let now = 1_000_000;
  Date.now = () => now;
  const adapter = createBackendAdapter({
    fetchImpl: async (url, init) => {
      calls.push({ url, init });
      if (url.endsWith("/api/v1/history/unlock")) {
        return { ok: true, status: 200, json: async () => ({
          api_version: 1, backend: "rust", unlocked: true,
          session_token: "b".repeat(64), expires_in_seconds: 900
        }) };
      }
      if (url.includes("/api/v1/history?")) {
        return { ok: true, status: 200, json: async () => ({
          api_version: 1, backend: "rust", limit: 25, offset: 0,
          stats: { sessions: 0, recovered: 0, attempts: 0, average_elapsed: 0, best_rate: 0, wordlists_tracked: 0 },
          history: []
        }) };
      }
      throw new Error("unexpected request: " + url);
    }
  });
  try {
    await adapter.unlockHistory("correct horse battery staple", "rust");
    assert.equal(adapter.isHistoryUnlocked("rust"), true);

    now += 14 * 60 * 1000;
    await adapter.getHistory({}, "rust", true);
    assert.equal(calls[1].init.headers["X-HashCrypt-Unlock-Token"], "b".repeat(64));
    assert.equal(adapter.isHistoryUnlocked("rust"), true);

    now += 14 * 60 * 1000;
    assert.equal(adapter.isHistoryUnlocked("rust"), true,
      "successful plaintext access should refresh the local idle deadline");

    now += 901 * 1000;
    assert.equal(adapter.isHistoryUnlocked("rust"), false,
      "an inactive unlock session should no longer appear unlocked");
  } finally {
    Date.now = originalNow;
  }
});

test("loads validated versioned audit reports for the selected backend", async () => {
  const calls = [];
  const adapter = createBackendAdapter({
    fetchImpl: async (url) => {
      calls.push(url);
      return {
        ok: true, status: 200,
        json: async () => ({
          api_version: 1, backend: "rust",
          report: {
            days: 7, from: "2026-12-03", to: "2026-12-09",
            algorithms: [{
              algorithm: "sha256", passes: 2, recovered: 1, failed: 1,
              attempts: 12, success_rate: 50, average_elapsed: 0.5,
              average_rate: 12, peak_rate: 20
            }],
            daily: Array.from({ length: 7 }, (_, index) => ({
              day: "2026-12-0" + (3 + index), passes: index === 6 ? 2 : 0,
              recovered: index === 6 ? 1 : 0, failed: index === 6 ? 1 : 0,
              attempts: index === 6 ? 12 : 0
            }))
          }
        })
      };
    }
  });
  const result = await adapter.getReports(7, "rust");
  assert.equal(calls[0], "/api/v1/reports?days=7");
  assert.equal(result.backend, "rust");
  assert.equal(result.report.algorithms[0].success_rate, 50);
  assert.equal(result.report.daily.length, 7);
  await assert.rejects(() => adapter.getReports(14, "rust"), /7, 30, or 90/);
});

test("rejects inconsistent report totals, rates, and calendar ranges", async () => {
  const validReport = {
    api_version: 1, backend: "rust",
    report: {
      days: 7, from: "2026-12-03", to: "2026-12-09",
      algorithms: [{
        algorithm: "sha256", passes: 2, recovered: 1, failed: 1,
        attempts: 12, success_rate: 50, average_elapsed: 0.5,
        average_rate: 12, peak_rate: 20
      }],
      daily: Array.from({ length: 7 }, (_, index) => ({
        day: "2026-12-" + String(3 + index).padStart(2, "0"),
        passes: index === 6 ? 2 : 0,
        recovered: index === 6 ? 1 : 0,
        failed: index === 6 ? 1 : 0,
        attempts: index === 6 ? 12 : 0
      }))
    }
  };
  const invalidPayloads = [];
  for (const patch of [
    { algorithms: [{ ...validReport.report.algorithms[0], passes: -1 }] },
    { algorithms: [{ ...validReport.report.algorithms[0], recovered: 3 }] },
    { algorithms: [{ ...validReport.report.algorithms[0], failed: 0 }] },
    { algorithms: [{ ...validReport.report.algorithms[0], success_rate: 101 }] },
    { algorithms: [{ ...validReport.report.algorithms[0], success_rate: 25 }] },
    { algorithms: [{ ...validReport.report.algorithms[0], average_elapsed: -1 }] },
    { algorithms: [
      validReport.report.algorithms[0],
      validReport.report.algorithms[0]
    ] },
    { daily: validReport.report.daily.map((row, index) =>
      index === 0 ? { ...row, day: "2026-02-30" } : row) },
    { daily: validReport.report.daily.map((row, index) =>
      index === 0 ? { ...row, recovered: 1 } : row) },
    { daily: validReport.report.daily.map((row, index) =>
      index === 1 ? { ...row, day: "2026-12-03" } : row) },
    { from: "2026-12-04" },
    { to: "2026-12-10" }
  ]) {
    const payload = {
      ...validReport,
      report: { ...validReport.report, ...patch }
    };
    const adapter = createBackendAdapter({ fetchImpl: fakeFetch(payload) });
    await assert.rejects(adapter.getReports(7, "rust"), /audit reports/);
  }
});

test("clears Python and Rust audit history through the shared versioned adapter", async () => {
  for (const backend of ["python", "rust"]) {
    const capture = {};
    const adapter = createBackendAdapter({
      fetchImpl: fakeFetch({
        api_version: 1, backend, sessions_deleted: 3, wordlists_deleted: 2
      }, 200, capture)
    });
    const result = await adapter.clearHistory(backend);
    assert.equal(capture.url, "/api/v1/history/clear");
    assert.equal(capture.init.method, "POST");
    assert.equal(result.backend, backend);
    assert.equal(result.sessions_deleted, 3);
    assert.equal(result.wordlists_deleted, 2);
  }
});

test("rejects mismatched and malformed audit history clear responses", async () => {
  for (const payload of [
    { api_version: 1, backend: "python", sessions_deleted: 0, wordlists_deleted: 0 },
    { api_version: 1, backend: "rust", sessions_deleted: -1, wordlists_deleted: 0 },
    { api_version: 1, backend: "rust", sessions_deleted: 1.5, wordlists_deleted: 0 }
  ]) {
    const adapter = createBackendAdapter({ fetchImpl: fakeFetch(payload) });
    await assert.rejects(adapter.clearHistory("rust"), /history clear response has an invalid shape/);
  }
});

test("exports bounded versioned audit history without sensitive columns", async () => {
  const calls = [];
  const adapter = createBackendAdapter({
    fetchImpl: async (url) => {
      calls.push(url);
      return {
        ok: true, status: 200,
        json: async () => ({
          api_version: 1, backend: "rust", exported_at: "2026-12-07T14:00:00Z",
          count: 1, filters: { status: "recovered" },
          history: [{
            id: 4, ts_utc: "2026-12-07 10:00:00 UTC", hash_algo: "sha256",
            target_hash: "abc", method: "async-job", found: true, attempts: 5,
            total_candidates: 9, elapsed_sec: 1, rate_hps: 5, workers: 1, engine: "rust-async",
            plaintext: "secret", plaintext_encrypted: true, wordlist: "/private/list"
          }]
        })
      };
    }
  });
  const result = await adapter.exportHistory({ algorithm: "sha256", status: "recovered", limit: "25" }, "rust");
  assert.equal(calls[0], "/api/v1/history/export?algo=sha256&status=recovered&limit=1000");
  assert.equal(result.count, 1);
  assert.equal(result.history[0].target_hash, "abc");
  assert.equal("plaintext" in result.history[0], false);
  assert.equal(result.history[0].plaintext_encrypted, true);
  assert.equal("wordlist" in result.history[0], false);
});

test("normalizes invalid live job metrics without exposing negative ETA or rates", async () => {
  const adapter = createBackendAdapter({
    fetchImpl: fakeFetch({
      api_version: 1, backend: "rust",
      capabilities: {
        read: true, read_detail: true, create: true, pause: true,
        resume: true, cancel: true, checkpoint: true, discard_checkpoint: true
      },
      jobs: [{
        id: "job-edge", status: "running", algorithm: "sha256",
        progress: { completed: 12, total: 10, percent: 145 },
        attempts: -1, elapsed_seconds: -1, rate_per_second: -2,
        eta_seconds: -3, matched: false, target_count: 1, matched_count: 2, error: null
      }]
    })
  });

  const job = (await adapter.getJobs()).jobs[0];
  assert.deepEqual(job.progress, { completed: null, total: null, percent: null });
  assert.equal(job.attempts, null);
  assert.equal(job.elapsed_seconds, null);
  assert.equal(job.rate_per_second, null);
  assert.equal(job.eta_seconds, null);
  assert.equal(job.target_count, null);
  assert.equal(job.matched_count, null);
});

test("rejects inconsistent or malformed audit export envelopes and rows", async () => {
  const inconsistentCount = createBackendAdapter({
    fetchImpl: fakeFetch({
      api_version: 1, backend: "rust", exported_at: "2026-12-09T00:00:00Z",
      count: 2, filters: {}, history: [{
        id: 1, hash_algo: "sha256", target_hash: "abc", found: false
      }]
    })
  });
  await assert.rejects(
    inconsistentCount.exportHistory({}, "rust"),
    /audit history export has an invalid shape/
  );

  const malformedRow = createBackendAdapter({
    fetchImpl: fakeFetch({
      api_version: 1, backend: "rust", exported_at: "2026-12-09T00:00:00Z",
      count: 1, filters: {}, history: [{
        id: "not-an-integer", hash_algo: "sha256", target_hash: "abc", found: false
      }]
    })
  });
  await assert.rejects(
    malformedRow.exportHistory({}, "rust"),
    /audit history export contains an invalid entry/
  );
});


 
test("validates audit statistics and rejects malformed history and export metadata", async () => {
  const validStats = {
    sessions: 2, recovered: 1, attempts: 12,
    average_elapsed: 0.5, best_rate: 20, wordlists_tracked: 1
  };
  const validHistory = {
    api_version: 1, backend: "rust", limit: 25, offset: 0, stats: validStats,
    history: [{
      id: 1, ts_utc: "2026-12-09 10:00:00 UTC", hash_algo: "sha256",
      target_hash: "abc", method: "dictionary", found: true,
      attempts: 3, total_candidates: 5, elapsed_sec: 0.5, rate_hps: 6,
      workers: 1, engine: "rust"
    }]
  };
  const valid = await createBackendAdapter({
    fetchImpl: fakeFetch(validHistory)
  }).getHistory({}, "rust");
  assert.deepEqual(valid.stats, validStats);
  assert.equal(valid.history[0].attempts, 3);

  for (const stats of [
    { ...validStats, sessions: -1 },
    { ...validStats, recovered: 1.5 },
    { ...validStats, average_elapsed: -0.1 },
    { ...validStats, best_rate: "fast" },
    { ...validStats, wordlists_tracked: Number.MAX_SAFE_INTEGER + 1 },
    []
  ]) {
    const adapter = createBackendAdapter({
      fetchImpl: fakeFetch({ ...validHistory, stats })
    });
    await assert.rejects(adapter.getHistory({}, "rust"), /audit history stats have an invalid shape/);
  }

  for (const row of [
    { ...validHistory.history[0], attempts: -1 },
    { ...validHistory.history[0], total_candidates: 1.2 },
    { ...validHistory.history[0], elapsed_sec: "0.5" },
    { ...validHistory.history[0], rate_hps: -2 },
    { ...validHistory.history[0], plaintext_encrypted: "true" }
  ]) {
    const adapter = createBackendAdapter({
      fetchImpl: fakeFetch({ ...validHistory, history: [row] })
    });
    await assert.rejects(adapter.getHistory({}, "rust"), /audit history contains an invalid entry/);
  }

  const malformedExport = createBackendAdapter({
    fetchImpl: fakeFetch({
      api_version: 1, backend: "rust", exported_at: "not-a-date",
      count: 0, filters: [], history: []
    })
  });
  await assert.rejects(
    malformedExport.exportHistory({}, "rust"),
    /audit history export has an invalid shape/
  );

  const oversizedExport = createBackendAdapter({
    fetchImpl: fakeFetch({
      api_version: 1, backend: "rust", exported_at: "2026-12-09T00:00:00Z",
      count: 1001, filters: {}, history: Array.from({ length: 1001 }, () => ({}))
    })
  });
  await assert.rejects(
    oversizedExport.exportHistory({}, "rust"),
    /audit history export has an invalid shape/
  );
});
