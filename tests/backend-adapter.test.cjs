"use strict";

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

test("format catalog is normalized without discarding backend capabilities", async () => {
  const adapter = createBackendAdapter({
    baseUrl: "http://127.0.0.1:8080/",
    fetchImpl: fakeFetch({
      api_version: 1, backend: "rust",
      formats: [{ name: "sha256", mode: "digest", label: "SHA-256",
        supports_hashing: true, candidate_search: true, supports_hashlist: true }]
    })
  });
  const result = await adapter.getFormats();
  assert.equal(result.backend, "rust");
  assert.equal(result.formats[0].name, "sha256");
  assert.equal(result.formats[0].supports_hashing, true);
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
      read: true, create: false, pause: false, resume: false, cancel: false, checkpoint: false
    }, jobs: [] }, 200, capture)
  });
  const jobs = await adapter.getJobs();
  assert.equal(jobs.capabilities.read, true);
  assert.equal(jobs.capabilities.create, false);
  assert.equal(capture.url, "https://hashcrypt.example/api/v1/jobs");
  assert.equal(capture.init.headers.Authorization, "Bearer test-token");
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
