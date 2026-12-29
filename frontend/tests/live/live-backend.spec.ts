import { createHash, pbkdf2Sync } from "node:crypto";
import { readFileSync } from "node:fs";
import { expect, test, type Page } from "@playwright/test";

const digest = createHash("sha256").update("dragon").digest("hex");

const digestVectors = JSON.parse(
  readFileSync(new URL("../../../test-vectors/hash-digests.json", import.meta.url), "utf8")
);
const rawDigestVectors = digestVectors.raw;

const legacyProtocolVectors = JSON.parse(
  readFileSync(new URL("../../../rust/tests/fixtures/legacy-protocol-vectors.json", import.meta.url), "utf8")
);

test.afterEach(async ({ page }) => {
  // Let in-flight background dashboard requests settle before the page fixture
  // closes; otherwise Playwright can report "route.fetch: Test ended" against
  // the next live test even when the previous API assertions passed.
  await page.unrouteAll({ behavior: "ignoreErrors" });
});

async function forwardApiToBackend(page: Page, port: number, includePythonEstimate = false) {
  const forward = async (route) => {
    const request = route.request();
    const original = new URL(request.url());
    const headers = { ...request.headers() };
    delete headers.host;
    delete headers.origin;
    delete headers.referer;
    delete headers["content-length"];
    delete headers["accept-encoding"];
    const postData = request.postData();
    const response = await route.fetch({
      url: `http://127.0.0.1:${port}${original.pathname}${original.search}`,
      method: request.method(),
      headers,
      ...(postData === null ? {} : { postData })
    });
    await route.fulfill({ response });
  };
  await page.route("**/api/**", forward);
  if (includePythonEstimate) {
    await page.route("**/estimate", forward);
    await page.route("**/benchmark", forward);
    await page.route("**/pause", forward);
    await page.route("**/resume", forward);
    await page.route("**/stop", forward);
  }
}

async function selectSavedWordlist(select, name: string) {
  const option = select.locator("option").filter({ hasText: name });
  await expect(option).toHaveCount(1, { timeout: 15_000 });
  const id = await option.getAttribute("value");
  if (!id) throw new Error("Backend did not return an opaque saved wordlist ID for " + name);
  await select.selectOption(id);
}

async function verifyPythonHistoryClearActiveGuard(page: Page) {
  const started = await page.evaluate(async () => {
    const target = "$2a$10$abcdefghijklmnopqrstuvABCDEFGHIJKLMNOPQRSTUVWXYZ01234";
    const startResponse = await fetch("/api/v1/jobs", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        hash: target, algorithm: "bcrypt", charset: "abc",
        min_length: 4, max_length: 4, max_candidates: 81, threads: 1
      }),
      cache: "no-store"
    });
    const startPayload = await startResponse.json();
    if (startResponse.status !== 202 || typeof startPayload.id !== "string") {
      return { startStatus: startResponse.status, startPayload, id: null,
        activeState: "unknown", pauseStatus: 0, pausedState: "unknown" };
    }
    const id = startPayload.id;
    const deadline = Date.now() + 8_000;
    let activeState = "unknown";
    while (Date.now() < deadline) {
      const response = await fetch("/api/v1/jobs/" + id, { cache: "no-store" });
      const job = await response.json();
      activeState = job.status ?? "unknown";
      if (activeState === "running") break;
      if (["completed", "cancelled", "failed"].includes(activeState)) break;
      await new Promise((resolve) => setTimeout(resolve, 25));
    }
    let pauseStatus = 0;
    let pausedState = "not-paused";
    if (activeState === "running") {
      const pauseResponse = await fetch("/api/v1/jobs/" + id + "/pause", {
        method: "POST", cache: "no-store"
      });
      pauseStatus = pauseResponse.status;
      const pauseDeadline = Date.now() + 5_000;
      while (Date.now() < pauseDeadline) {
        const pausedResponse = await fetch("/api/v1/jobs/" + id, { cache: "no-store" });
        const pausedPayload = await pausedResponse.json();
        pausedState = pausedPayload.status ?? "unknown";
        if (pausedState === "paused") break;
        await new Promise((resolve) => setTimeout(resolve, 25));
      }
    }
    return { startStatus: startResponse.status, id, activeState, pauseStatus, pausedState };
  });

  expect(started.startStatus, JSON.stringify(started)).toBe(202);
  expect(started.id).toMatch(/^[a-f0-9]{32}$/);
  expect(started.activeState, JSON.stringify(started)).toBe("running");
  expect(started.pauseStatus, JSON.stringify(started)).toBe(200);
  expect(started.pausedState, JSON.stringify(started)).toBe("paused");

  const duplicatePauseStatus = await page.evaluate(async (id) =>
    (await fetch("/api/v1/jobs/" + id + "/pause", { method: "POST" })).status, started.id
  );
  expect(duplicatePauseStatus).toBe(409);

  const activeCheckpointDiscard = await page.evaluate(async (id) => {
    const response = await fetch("/api/v1/jobs/" + id + "/checkpoint/discard", { method: "POST" });
    return { status: response.status, payload: await response.json() };
  }, started.id);
  expect(activeCheckpointDiscard.status).toBe(409);
  expect(activeCheckpointDiscard.payload.api_version).toBe(1);
  expect(activeCheckpointDiscard.payload.backend).toBe("python");
  expect(activeCheckpointDiscard.payload.error).toContain("active");

  let injectedPollFailures = 0;
  let allowPollingRecovery = false;
  await page.route("**/api/v1/jobs", async (route, request) => {
    if (request.method() === "GET" && !allowPollingRecovery) {
      injectedPollFailures += 1;
      await route.fulfill({
        status: 503,
        contentType: "application/json",
        body: JSON.stringify({ api_version: 1, backend: "python", error: "temporary Jobs API polling failure" })
      });
      return;
    }
    await route.fallback();
  });
  const pollingAlert = page.locator(".python-session-panel .empty-state[role='alert'], .python-session-panel .form-error[role='alert']");
  await expect(pollingAlert).toBeVisible({ timeout: 5_000 });
  await expect.poll(() => injectedPollFailures, { timeout: 5_000 }).toBeGreaterThanOrEqual(2);
  allowPollingRecovery = true;
  await expect(pollingAlert).toBeHidden({ timeout: 5_000 });
  await page.unroute("**/api/v1/jobs");

  const result = await page.evaluate(async (id) => {
    const clearResponse = await fetch("/api/v1/history/clear", { method: "POST" });
    const clearPayload = await clearResponse.json();
    const resumeResponse = await fetch("/api/v1/jobs/" + id + "/resume", { method: "POST" });
    const duplicateResumeResponse = await fetch("/api/v1/jobs/" + id + "/resume", { method: "POST" });
    const cancelResponse = await fetch("/api/v1/jobs/" + id + "/cancel", { method: "POST" });
    const repeatedCancelResponse = await fetch("/api/v1/jobs/" + id + "/cancel", { method: "POST" });
    const deadline = Date.now() + 8_000;
    let finalState = "unknown";
    while (Date.now() < deadline) {
      const response = await fetch("/api/v1/jobs/" + id, { cache: "no-store" });
      const job = await response.json();
      finalState = job.status ?? "unknown";
      if (["completed", "cancelled", "failed"].includes(finalState)) break;
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    return {
      clearStatus: clearResponse.status, clearPayload,
      resumeStatus: resumeResponse.status, duplicateResumeStatus: duplicateResumeResponse.status,
      cancelStatus: cancelResponse.status, repeatedCancelStatus: repeatedCancelResponse.status,
      finalState
    };
  }, started.id);
  expect(result.clearStatus, JSON.stringify(result)).toBe(409);
  expect(result.clearPayload.api_version).toBe(1);
  expect(result.clearPayload.error).toContain("active");
  expect(result.resumeStatus, JSON.stringify(result)).toBe(200);
  expect(result.duplicateResumeStatus, JSON.stringify(result)).toBe(409);
  expect(result.cancelStatus, JSON.stringify(result)).toBe(200);
  expect(result.repeatedCancelStatus, JSON.stringify(result)).toBe(200);
  expect(["cancelled", "completed"]).toContain(result.finalState);
}
async function verifyRustHistoryClearActiveGuard(page: Page) {
  const result = await page.evaluate(async () => {
    const candidates = Array.from(
      { length: 250_000 },
      (_, index) => `history-clear-guard-${index}-${"x".repeat(160)}`
    );
    const startResponse = await fetch("/api/v1/jobs", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        algorithm: "sha512",
        target: "0".repeat(128),
        candidates
      })
    });
    const startPayload = await startResponse.json();
    const id = startPayload.id ?? startPayload.job?.id;
    if (!id) {
      return { startStatus: startResponse.status, startPayload };
    }
    const pauseResponse = await fetch(`/api/v1/jobs/${id}/pause`, { method: "POST" });
    const pausePayload = await pauseResponse.json();
    const clearResponse = await fetch("/api/v1/history/clear", { method: "POST" });
    const clearPayload = await clearResponse.json();
    const cancelResponse = await fetch(`/api/v1/jobs/${id}/cancel`, { method: "POST" });
    const cancelPayload = await cancelResponse.json();
    return {
      startStatus: startResponse.status,
      startPayload,
      pauseStatus: pauseResponse.status,
      pausePayload,
      clearStatus: clearResponse.status,
      clearPayload,
      cancelStatus: cancelResponse.status,
      cancelPayload
    };
  });

  expect(result.startStatus, JSON.stringify(result)).toBe(200);
  expect(result.startPayload.api_version).toBe(1);
  expect(result.startPayload.backend).toBe("rust");
  expect(result.pauseStatus, JSON.stringify(result)).toBe(200);
  expect(result.pausePayload.status).toBe("paused");
  expect(result.clearStatus, JSON.stringify(result)).toBe(409);
  expect(result.clearPayload.api_version).toBe(1);
  expect(result.clearPayload.error).toContain("active");
  expect(result.cancelStatus, JSON.stringify(result)).toBe(200);
  expect(result.cancelPayload.status).toBe("cancelled");
}

async function verifyHistoryFilters(page: Page, targetHash: string, timestamp: string) {
  const result = await page.evaluate(async ({ targetHash, timestamp }) => {
    const day = timestamp.slice(0, 10);
    const params = new URLSearchParams({
      algo: "sha256",
      status: "RECOVERED",
      q: targetHash.slice(0, 12),
      from: day,
      to: day,
      limit: "1",
      include_plaintext: "false"
    });
    const filteredResponse = await fetch(`/api/v1/history?${params}`, { cache: "no-store" });
    const filteredPayload = await filteredResponse.json();
    const allResponse = await fetch("/api/v1/history?limit=25", { cache: "no-store" });
    const allPayload = await allResponse.json();
    const firstPageResponse = await fetch("/api/v1/history?limit=1&offset=0", { cache: "no-store" });
    const firstPagePayload = await firstPageResponse.json();
    const secondPageResponse = await fetch("/api/v1/history?limit=1&offset=1", { cache: "no-store" });
    const secondPagePayload = await secondPageResponse.json();
    const failedResponse = await fetch(
      `/api/v1/history?algo=sha256&status=failed&q=${encodeURIComponent(targetHash.slice(0, 12))}&limit=25`,
      { cache: "no-store" }
    );
    const failedPayload = await failedResponse.json();
    const aliasResponse = await fetch(
      `/api/v1/history?algo=SHA-256&status=RECOVERED&q=${encodeURIComponent(targetHash.slice(0, 12).toUpperCase())}&from=${day}&limit=25`,
      { cache: "no-store" }
    );
    const aliasPayload = await aliasResponse.json();
    const upperDateResponse = await fetch(
      `/api/v1/history?algo=sha256&status=all&to=${day}&limit=25`,
      { cache: "no-store" }
    );
    const upperDatePayload = await upperDateResponse.json();
    const lowerDateResponse = await fetch(
      `/api/v1/history?algo=sha256&status=recovered&from=${day}&limit=25`,
      { cache: "no-store" }
    );
    const lowerDatePayload = await lowerDateResponse.json();
    const failedExportResponse = await fetch(
      `/api/v1/history/export?algo=sha256&status=failed&q=${encodeURIComponent(targetHash.slice(0, 12))}&limit=25`,
      { cache: "no-store" }
    );
    const failedExportPayload = await failedExportResponse.json();
    const maxHistoryResponse = await fetch("/api/v1/history?limit=100", { cache: "no-store" });
    const maxHistoryPayload = await maxHistoryResponse.json();
    const exportResponse = await fetch(`/api/v1/history/export?${params}`, { cache: "no-store" });
    const exportPayload = await exportResponse.json();
    const maxExportResponse = await fetch("/api/v1/history/export?limit=1000", { cache: "no-store" });
    const maxExportPayload = await maxExportResponse.json();

    const invalidQueries = [
      "/api/v1/history?algo=not_a_real_hash_algorithm",
      "/api/v1/history?status=unknown",
      `/api/v1/history?q=${"x".repeat(129)}`,
      "/api/v1/history?from=2026-02-30",
      "/api/v1/history?from=2026-12-13&to=2026-12-12",
      "/api/v1/history?limit=0",
      "/api/v1/history?limit=101",
      "/api/v1/history?limit=not-a-number",
      "/api/v1/history?offset=-1",
      "/api/v1/history?offset=1000001",
      "/api/v1/history/export?limit=0",
      "/api/v1/history/export?limit=1001",
      "/api/v1/history/export?limit=not-a-number"
    ];
    const invalidStatuses = [];
    for (const path of invalidQueries) {
      const response = await fetch(path, { cache: "no-store" });
      invalidStatuses.push(response.status);
    }
    const row = filteredPayload.history?.[0] ?? null;
    return {
      filteredStatus: filteredResponse.status,
      filteredPayload,
      allStatus: allResponse.status,
      allPayload,
      firstPageStatus: firstPageResponse.status,
      firstPagePayload,
      secondPageStatus: secondPageResponse.status,
      secondPagePayload,
      failedStatus: failedResponse.status,
      failedPayload,
      aliasStatus: aliasResponse.status,
      aliasPayload,
      upperDateStatus: upperDateResponse.status,
      upperDatePayload,
      lowerDateStatus: lowerDateResponse.status,
      lowerDatePayload,
      failedExportStatus: failedExportResponse.status,
      failedExportPayload,
      maxHistoryStatus: maxHistoryResponse.status,
      maxHistoryCount: maxHistoryPayload.history?.length,
      exportStatus: exportResponse.status,
      exportPayload,
      maxExportStatus: maxExportResponse.status,
      maxExportCount: maxExportPayload.count,
      invalidStatuses,
      rowHasPlaintext: !!row && Object.prototype.hasOwnProperty.call(row, "plaintext")
    };
  }, { targetHash, timestamp });

  expect(result.filteredStatus, JSON.stringify(result)).toBe(200);
  expect(result.filteredPayload.api_version).toBe(1);
  expect(result.filteredPayload.history).toHaveLength(1);
  expect(result.filteredPayload.history[0].target_hash).toBe(targetHash);
  expect(result.filteredPayload.history[0].hash_algo).toBe("sha256");
  expect(result.filteredPayload.history[0].found).toBe(true);
  expect(result.rowHasPlaintext).toBe(false);
  expect(result.allStatus).toBe(200);
  expect(result.allPayload.api_version).toBe(1);
  expect(result.firstPageStatus).toBe(200);
  expect(result.secondPageStatus).toBe(200);
  expect(result.firstPagePayload.offset).toBe(0);
  expect(result.secondPagePayload.offset).toBe(1);
  expect(result.firstPagePayload.history).toHaveLength(1);
  const expectedSecondPageCount = result.allPayload.history.length > 1 ? 1 : 0;
  expect(result.secondPagePayload.history).toHaveLength(expectedSecondPageCount);
  if (expectedSecondPageCount === 1) {
    expect(result.firstPagePayload.history[0].id).not.toBe(result.secondPagePayload.history[0].id);
  }
  expect(result.filteredPayload.stats).toEqual(result.allPayload.stats);
  expect(result.failedStatus).toBe(200);
  expect(result.failedPayload.history).toEqual([]);
  expect(result.aliasStatus).toBe(200);
  expect(result.aliasPayload.history.some((row) => row.target_hash === targetHash)).toBe(true);
  expect(result.upperDateStatus).toBe(200);
  expect(result.upperDatePayload.history.some((row) => row.target_hash === targetHash)).toBe(true);
  expect(result.lowerDateStatus).toBe(200);
  expect(result.lowerDatePayload.history.some((row) => row.target_hash === targetHash)).toBe(true);
  expect(result.failedExportStatus).toBe(200);
  expect(result.failedExportPayload.count).toBe(0);
  expect(result.failedExportPayload.history).toEqual([]);
  expect(result.maxHistoryStatus).toBe(200);
  expect(result.maxHistoryCount).toBeGreaterThanOrEqual(1);
  expect(result.maxHistoryCount).toBeLessThanOrEqual(100);
  expect(result.exportStatus).toBe(200);
  expect(result.exportPayload.count).toBe(1);
  expect(result.exportPayload.history).toHaveLength(1);
  expect(result.exportPayload.history[0].target_hash).toBe(targetHash);
  expect(result.exportPayload.history[0]).not.toHaveProperty("plaintext");
  expect(result.maxExportStatus).toBe(200);
  expect(result.maxExportCount).toBeGreaterThanOrEqual(1);
  expect(result.maxExportCount).toBeLessThanOrEqual(1000);
  expect(result.invalidStatuses).toEqual(Array(13).fill(400));
}

async function verifyEncryptedHistory(page: Page, expectedPlaintext: string | null, backend: "python" | "rust") {
  const passphrase = process.env.HASHCRYPT_ENCRYPTION_PASSPHRASE || "hashcrypt-live-history-passphrase-2026";
  const tokenChecks = await page.evaluate(async (unlockPassphrase) => {
    const unlockResponse = await fetch("/api/v1/history/unlock", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ passphrase: unlockPassphrase })
    });
    const unlockPayload = await unlockResponse.json();
    if (unlockResponse.status !== 200 || typeof unlockPayload.session_token !== "string") {
      return { unlockStatus: unlockResponse.status, unlockPayload };
    }
    const token = unlockPayload.session_token;
    const invalidTokenStatuses = [];
    for (const path of [
      "/api/v1/history?include_plaintext=true",
      "/api/v1/history/export?include_plaintext=true"
    ]) {
      const missing = await fetch(path, { cache: "no-store" });
      const forged = await fetch(path, {
        cache: "no-store",
        headers: { "X-HashCrypt-Unlock-Token": "invalid-live-history-token" }
      });
      invalidTokenStatuses.push([missing.status, forged.status]);
    }
    const lockResponse = await fetch("/api/v1/history/lock", {
      method: "POST",
      headers: { "X-HashCrypt-Unlock-Token": token }
    });
    const revokedStatuses = [];
    for (const path of [
      "/api/v1/history?include_plaintext=true",
      "/api/v1/history/export?include_plaintext=true"
    ]) {
      const response = await fetch(path, {
        cache: "no-store",
        headers: { "X-HashCrypt-Unlock-Token": token }
      });
      revokedStatuses.push(response.status);
    }
    return {
      unlockStatus: unlockResponse.status,
      backend: unlockPayload.backend,
      expiresInSeconds: unlockPayload.expires_in_seconds,
      invalidTokenStatuses,
      lockStatus: lockResponse.status,
      revokedStatuses
    };
  }, passphrase);
  expect(tokenChecks.unlockStatus, JSON.stringify(tokenChecks)).toBe(200);
  expect(tokenChecks.backend).toBe(backend);
  expect(tokenChecks.expiresInSeconds).toBe(900);
  // A configured HASHCRYPT_ENCRYPTION_PASSPHRASE is the documented non-interactive fallback;
  // missing tokens may use it, but forged tokens must still be rejected.
  expect(tokenChecks.invalidTokenStatuses).toEqual([[200, 401], [200, 401]]);
  expect(tokenChecks.lockStatus).toBe(200);
  expect(tokenChecks.revokedStatuses).toEqual([401, 401]);

  const history = page.locator(".history-workspace");
  await page.getByRole("link", { name: "Audit history" }).click();
  await history.getByLabel("Encryption passphrase").fill(passphrase);
  await history.getByRole("button", { name: "Unlock history" }).click();
  await expect(history.getByText("Unlocked", { exact: true })).toBeVisible();
  await history.getByLabel("Reveal recovered values and include them in CSV and JSON exports").check();
  let record: any;
  await expect
    .poll(
      async () => {
        const historyResponsePromise = page.waitForResponse(
          (response) =>
            response.url().includes("/api/v1/history?") &&
            response.url().includes("include_plaintext=true") &&
            response.status() === 200
        );
        await history.getByRole("button", { name: "Refresh history" }).click();
        const historyResponse = await historyResponsePromise;
        const payload = await historyResponse.json();
        record = payload.history.find((row: { target_hash: string }) => row.target_hash === digest);
        return Boolean(record);
      },
      { timeout: 15_000, intervals: [250, 500, 1000] }
    )
    .toBe(true);
  expect(record).toBeTruthy();
  expect(record.found).toBe(true);
  if (expectedPlaintext) expect(record.plaintext).toBe(expectedPlaintext);
  else expect(Object.prototype.hasOwnProperty.call(record, "plaintext")).toBe(false);
  await verifyHistoryFilters(page, digest, record.ts_utc);
  const table = history.locator(".history-table");
  await expect(table).toContainText(digest);
  if (expectedPlaintext) await expect(table).toContainText(expectedPlaintext);
  else await expect(table).toContainText("Not retained");
  const exportResponsePromise = page.waitForResponse((response) =>
    response.url().includes("/api/v1/history/export") && response.status() === 200
  );
  const jsonDownloadPromise = page.waitForEvent("download");
  await history.getByRole("button", { name: "Export JSON" }).click();
  const [exportResponse, jsonDownload] = await Promise.all([
    exportResponsePromise,
    jsonDownloadPromise
  ]);
  expect(jsonDownload.suggestedFilename()).toMatch(/\.json$/);
  const exported = await exportResponse.text();
  if (expectedPlaintext) expect(exported).toContain(expectedPlaintext);
  else expect(exported).not.toContain("dragon");

  await expect(history.getByRole("button", { name: "Clear history" })).toBeDisabled();
  const csvDownloadPromise = page.waitForEvent("download");
  await history.getByRole("button", { name: "Export CSV" }).click();
  const csvDownload = await csvDownloadPromise;
  const csvStream = await csvDownload.createReadStream();
  let csv = "";
  for await (const chunk of csvStream) csv += chunk.toString("utf8");
  expect(csv).toContain(digest);
  if (expectedPlaintext) expect(csv).toContain(expectedPlaintext);
  else expect(csv).not.toContain("dragon");

  await history.getByRole("button", { name: "Lock history" }).click();
  await expect(history.getByText("Locked", { exact: true })).toBeVisible();

  if (backend === "python") {
    await verifyPythonHistoryClearActiveGuard(page);
  } else {
    await verifyRustHistoryClearActiveGuard(page);
  }

  const clearButton = history.getByRole("button", { name: "Clear history" });
  await expect(clearButton).toBeEnabled();
  const clearResponsePromise = page.waitForResponse((response) =>
    response.url().includes("/api/v1/history/clear") && response.request().method() === "POST"
  );
  await clearButton.click();
  await history.getByRole("alertdialog").getByRole("button", { name: "Confirm clear" }).click();
  const clearResponse = await clearResponsePromise;
  expect(clearResponse.status()).toBe(200);
  const clearResult = await clearResponse.json();
  expect(clearResult.sessions_deleted).toBeGreaterThanOrEqual(1);
  await expect(history.getByRole("status")).toContainText("Cleared");
  await expect(history.locator(".history-table")).toHaveCount(0);

  const refreshEmptyResponsePromise = page.waitForResponse((response) =>
    response.url().includes("/api/v1/history?") && response.status() === 200
  );
  await history.getByRole("button", { name: "Refresh history" }).click();
  const refreshEmptyResponse = await refreshEmptyResponsePromise;
  const refreshedEmpty = await refreshEmptyResponse.json();
  expect(refreshedEmpty.api_version).toBe(1);
  expect(refreshedEmpty.history).toEqual([]);
  await expect(history.locator(".history-table")).toHaveCount(0);

  const emptyJsonResponsePromise = page.waitForResponse((response) =>
    response.url().includes("/api/v1/history/export") && response.status() === 200
  );
  const emptyJsonDownloadPromise = page.waitForEvent("download");
  await history.getByRole("button", { name: "Export JSON" }).click();
  const [emptyJsonResponse, emptyJsonDownload] = await Promise.all([
    emptyJsonResponsePromise,
    emptyJsonDownloadPromise
  ]);
  expect(emptyJsonDownload.suggestedFilename()).toMatch(/\.json$/);
  const emptyJson = await emptyJsonResponse.json();
  expect(emptyJson.count).toBe(0);
  expect(emptyJson.history).toEqual([]);
  expect(JSON.stringify(emptyJson)).not.toContain(digest);
  if (expectedPlaintext) expect(JSON.stringify(emptyJson)).not.toContain(expectedPlaintext);

  const emptyCsvDownloadPromise = page.waitForEvent("download");
  await history.getByRole("button", { name: "Export CSV" }).click();
  const emptyCsvDownload = await emptyCsvDownloadPromise;
  const emptyCsvStream = await emptyCsvDownload.createReadStream();
  let emptyCsv = "";
  for await (const chunk of emptyCsvStream) emptyCsv += chunk.toString("utf8");
  const emptyCsvRows = emptyCsv.replace(/^\uFEFF/, "").split(/\r?\n/).filter(Boolean);
  expect(emptyCsvRows).toHaveLength(1);
  expect(emptyCsvRows[0]).toContain('"target_hash"');
  expect(emptyCsv).not.toContain(digest);
  if (expectedPlaintext) expect(emptyCsv).not.toContain(expectedPlaintext);
}

const structuredIdentificationVectors = [
  ...digestVectors.adaptive.map((vector) => ({
    hash: vector.algorithm === "lm" ? `$lm$${vector.target}` : vector.target,
    candidates: [vector.algorithm]
  })),
  ...digestVectors.encoded.map((vector) => ({
    hash: vector.target,
    candidates: vector.algorithm === "pbkdf2_sha1"
      ? ["pbkdf2_sha1", "pbkdf2_sha256", "pbkdf2_sha512"]
      : [vector.algorithm]
  })),
  { hash: "$krb5tgs$23$realm$user$spn$checksum$" + "a".repeat(32), candidates: ["krb5tgs"] },
  { hash: "$krb5asrep$23$user@realm:" + "a".repeat(32), candidates: ["krb5asrep"] },
  { hash: "$y$j9T$salt$" + "a".repeat(43), candidates: ["yescrypt"] },
  { hash: "$apr1$salt$" + "a".repeat(22), candidates: ["apr1"] },
  { hash: "SCRAM-SHA-256$4096:c2FsdA==$c3RvcmVk:a2V5", candidates: ["scram_sha256"] },
  { hash: "$DCC2$10240#tom#domain#" + "a".repeat(32), candidates: ["ms_cache2"] },
  { hash: "*" + "a".repeat(40), candidates: ["mysql41"] },
  { hash: "a".repeat(32) + ":" + "b".repeat(32), candidates: ["joomla_md5", "ntlm_hash_pair"] },
  { hash: "$NT$" + "a".repeat(32), candidates: ["ntlm"] },
  { hash: "$lm$" + "a".repeat(32), candidates: ["lm"] },
  { hash: "$pbkdf2$10000$c2FsdA$aGFzaA", candidates: ["pbkdf2_sha1", "pbkdf2_sha256", "pbkdf2_sha512"] }
];

async function verifyIdentificationCatalog(page: Page, backend: "python" | "rust") {
  const result = await page.evaluate(async ({ raw, structured }) => {
    const candidatesByLength = {
      32: ["md5", "ntlm", "md4"],
      40: ["sha1", "ripemd160"],
      56: ["sha224", "sha512_224", "sha3_224"],
      64: ["sha256", "sha512_256", "sha3_256", "blake2s"],
      96: ["sha384", "sha3_384"],
      128: ["sha512", "sha3_512", "blake2b"]
    };
    const identify = async (hash) => {
      const response = await fetch("/api/v1/identify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ hash })
      });
      return { status: response.status, payload: await response.json() };
    };
    const rawResults = [];
    for (const vector of raw) rawResults.push(await identify(vector.digest));
    const noMatch = [];
    for (const hash of ["a", "a".repeat(30), "a".repeat(129)]) noMatch.push(await identify(hash));
    const invalid = [];
    for (const hash of ["", "x".repeat(513), "not-a-hash", "g".repeat(32)]) {
      invalid.push((await identify(hash)).status);
    }
    const structuredResults = [];
    for (const item of structured) structuredResults.push(await identify(item.hash));
    return { candidatesByLength, rawResults, noMatch, invalid, structuredResults };
  }, { raw: rawDigestVectors, structured: structuredIdentificationVectors });

  expect(result.rawResults).toHaveLength(17);
  for (let index = 0; index < rawDigestVectors.length; index += 1) {
    const response = result.rawResults[index];
    const vector = rawDigestVectors[index];
    const expected = result.candidatesByLength[vector.digest.length] || [];
    expect(response.status).toBe(200);
    expect(response.payload.input).toBe(vector.digest);
    expect(response.payload.candidates).toEqual(expected);
    expect(response.payload.ambiguous).toBe(expected.length > 1);
  }
  expect(result.noMatch).toHaveLength(3);
  for (const response of result.noMatch) {
    expect(response.status).toBe(200);
    expect(response.payload.candidates).toEqual([]);
    expect(response.payload.ambiguous).toBe(false);
  }
  expect(result.invalid).toEqual(Array(4).fill(400));

  expect(result.structuredResults).toHaveLength(structuredIdentificationVectors.length);
  for (let index = 0; index < structuredIdentificationVectors.length; index += 1) {
    const response = result.structuredResults[index];
    const expected = structuredIdentificationVectors[index].candidates;
    if (backend === "python") {
      expect(response.status).toBe(200);
      expect(response.payload.candidates).toEqual(expected);
      expect(response.payload.ambiguous).toBe(expected.length > 1);
    } else {
      expect(response.status).toBe(400);
    }
  }
}

async function verifyRawDigestVectors(page: Page) {
  const result = await page.evaluate(async (vectors) => {
    const responses = [];
    for (const vector of vectors) {
      const response = await fetch("/api/v1/hash", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ algorithm: vector.algorithm, value: vector.password })
      });
      responses.push({ status: response.status, payload: await response.json() });
    }
    const invalid = [];
    for (const payload of [
      { algorithm: "unknown-digest", value: "password" },
      { algorithm: "bcrypt", value: "password" },
      { algorithm: "lm", value: "password" },
      { algorithm: "sha256", value: "x".repeat(65537) },
      { algorithm: "sha256", value: "password", salt: "pepper" },
      { algorithm: "sha256_pass_salt", value: "password" },
      { algorithm: "sha256_pass_salt", value: "password", salt: "x".repeat(1025) }
    ]) {
      const response = await fetch("/api/v1/hash", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });
      invalid.push(response.status);
    }
    return { responses, invalid };
  }, rawDigestVectors);

  expect(result.responses).toHaveLength(17);
  for (let index = 0; index < rawDigestVectors.length; index += 1) {
    const response = result.responses[index];
    const vector = rawDigestVectors[index];
    expect(response.status).toBe(200);
    expect(response.payload.api_version).toBe(1);
    expect(response.payload.algorithm).toBe(vector.algorithm);
    expect(response.payload.digest).toBe(vector.digest);
  }
  expect(result.invalid).toEqual(Array(7).fill(400));
}

async function verifySaltedDigest(page: Page) {
  const algorithm = page.locator("#hash-algorithm");
  const saltInput = page.locator("#hash-salt");
  const calculate = page.getByRole("button", { name: "Calculate digest" });
  const inputField = page.getByLabel("Input value");
  const salt = "pepper";
  const input = "hashcrypt";
  await inputField.fill(input);
  // Fixed known-answer vectors shared with test-vectors/hash-digests.json.
  // Verify both concatenation orders for every advertised explicit salted
  // digest format against each real backend.
  const scenarios = [
    {
      algorithm: "md5_pass_salt",
      hint: "Salt is combined after the input by this format.",
      expected: "713db9bd41b83ff541be83e116be089f"
    },
    {
      algorithm: "md5_salt_pass",
      hint: "Salt is combined before the input by this format.",
      expected: "969e5689058959fcc1a53d41aafe015c"
    },
    {
      algorithm: "sha1_pass_salt",
      hint: "Salt is combined after the input by this format.",
      expected: "2ef49fe2208a5939f0e9c6e58ea004bca4646920"
    },
    {
      algorithm: "sha1_salt_pass",
      hint: "Salt is combined before the input by this format.",
      expected: "7808575f5bd36df54b5e7c4775dd202d68d17d34"
    },
    {
      algorithm: "sha256_pass_salt",
      hint: "Salt is combined after the input by this format.",
      expected: "093244db39b2dbc9b6f79fbacb803243d6a68662d9fe09d39af8d16a55fe56eb"
    },
    {
      algorithm: "sha256_salt_pass",
      hint: "Salt is combined before the input by this format.",
      expected: "c05da413ae710eb27c663b37c16a524da5b5bc91d68db764e27d12c2acb85555"
    },
    {
      algorithm: "sha512_pass_salt",
      hint: "Salt is combined after the input by this format.",
      expected: "185e50975036472436c72e7ae12bc46176cd86990e3b34c51cd3bd0d390773aa5c862c9b45bcc257c30cf57a5f7f0d1f7e2df679394008f009d54e93803b45c3"
    },
    {
      algorithm: "sha512_salt_pass",
      hint: "Salt is combined before the input by this format.",
      expected: "203a8b3d7bab07ad890e4d2e12063aba00849e81cebdce2d9ae5d617bf0940b260b81ad7efd237b72b3e6be7949e3608d7de63c57e5bee7f57cbd7642e14ee08"
    }
  ];

  for (const scenario of scenarios) {
    await algorithm.selectOption(scenario.algorithm);
    await expect(saltInput).toBeVisible();
    await expect(page.locator(".salt-hint")).toHaveText(scenario.hint);
    await expect(calculate).toBeDisabled();
    await saltInput.fill(salt);

    const responsePromise = page.waitForResponse((response) =>
      response.url().includes("/api/v1/hash") && response.request().method() === "POST"
    );
    await calculate.click();
    const response = await responsePromise;
    expect(response.status()).toBe(200);
    const payload = await response.json();
    expect(payload.api_version).toBe(1);
    expect(payload.algorithm).toBe(scenario.algorithm);
    expect(payload.digest).toBe(scenario.expected);
    await expect(page.locator(".result-card code")).toHaveText(scenario.expected);

    await saltInput.fill("");
    await expect(calculate).toBeDisabled();
  }

  const invalidCases = [
    { algorithm: "sha256_pass_salt", value: input, salt: "" },
    { algorithm: "sha256_pass_salt", value: input, salt: "x".repeat(1025) },
    { algorithm: "sha256", value: input, salt }
  ];
  for (const body of invalidCases) {
    const result = await page.evaluate(async (requestBody) => {
      const response = await fetch("/api/v1/hash", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(requestBody)
      });
      return { status: response.status, payload: await response.json() };
    }, body);
    expect(result.status).toBe(400);
    expect(result.payload.api_version).toBe(1);
    expect(result.payload.error).toEqual(expect.any(String));
  }
}

test("Astro identifies structured Python signatures and labels identification-only formats", async ({ page }) => {
  await forwardApiToBackend(page, 5001, true);
  await page.goto("/");
  await expect(page.getByText("Connected · python")).toBeVisible();
  const hashInput = page.getByLabel("Hash value");
  await expect(hashInput).toHaveAttribute("placeholder", "Paste a digest or recognized encoded hash");

  const cases = [
    { hash: "$y$j9T$salt$" + "a".repeat(43), candidates: ["yescrypt"], tags: ["Identification only"], ambiguous: false },
    { hash: "$apr1$salt$" + "a".repeat(22), candidates: ["apr1"], tags: ["Identification only"], ambiguous: false },
    { hash: "SCRAM-SHA-256$4096:c2FsdA==$c3RvcmVk:a2V5", candidates: ["scram_sha256"], tags: ["Identification only"], ambiguous: false },
    { hash: "$DCC2$10240#tom#domain#e4e938d12fe5974dc42a90120bd9c90f", candidates: ["ms_cache2"], tags: ["Identification only"], ambiguous: false },
    { hash: "*" + "A".repeat(40), candidates: ["mysql41"], tags: ["Identification only"], ambiguous: false },
    { hash: "a".repeat(32) + ":" + "b".repeat(32), candidates: ["joomla_md5", "ntlm_hash_pair"], tags: ["Candidate search supported", "Identification only"], ambiguous: true },
    { hash: "$2a$10$abcdefghijklmnopqrstuvABCDEFGHIJKLMNOPQRSTUVWXYZ01234", candidates: ["bcrypt"], tags: ["Candidate search supported"], ambiguous: false },
    { hash: "$lm$" + "a".repeat(32), candidates: ["lm"], tags: ["Candidate search supported"], ambiguous: false },
    { hash: "$NT$" + "a".repeat(32), candidates: ["ntlm"], tags: ["Candidate search supported"], ambiguous: false },
    { hash: "$pbkdf2$10000$c2FsdA$aGFzaA", candidates: ["pbkdf2_sha1", "pbkdf2_sha256", "pbkdf2_sha512"], tags: ["Candidate search supported", "Candidate search supported", "Candidate search supported"], ambiguous: true }
  ];

  for (const scenario of cases) {
    await hashInput.fill(scenario.hash);
    const responsePromise = page.waitForResponse((response) =>
      response.url().includes("/api/v1/identify") && response.request().method() === "POST"
    );
    await page.getByRole("button", { name: "Identify format" }).click();
    const response = await responsePromise;
    expect(response.status()).toBe(200);
    const payload = await response.json();
    expect(payload.input).toBe(scenario.hash);
    expect(payload.candidates).toEqual(scenario.candidates);
    expect(payload.ambiguous).toBe(scenario.ambiguous);

    const result = page.locator(".result-card").filter({ hasText: "Possible formats" });
    const rows = result.locator(".identify-result-item");
    await expect(rows).toHaveCount(scenario.candidates.length);
    for (const [candidateIndex, candidate] of scenario.candidates.entries()) {
      const row = rows.filter({ hasText: candidate }).first();
      await expect(row.locator(".identify-result-heading")).toContainText(candidate);
      await expect(row.locator(".tag")).toHaveText(scenario.tags[candidateIndex]);
    }
    if (scenario.ambiguous) {
      await expect(result.getByText("Ambiguous", { exact: true })).toBeVisible();
    }
  }

  await hashInput.fill("$DCC2$10240#tom#e4e938d12fe5974dc42");
  const malformedResponsePromise = page.waitForResponse((response) =>
    response.url().includes("/api/v1/identify") && response.request().method() === "POST"
  );
  await page.getByRole("button", { name: "Identify format" }).click();
  const malformedResponse = await malformedResponsePromise;
  expect(malformedResponse.status()).toBe(400);
  await expect(page.getByRole("alert")).toContainText("does not match");
});

test("Astro identifies the remaining Python structural formats and raw digest collisions", async ({ page }) => {
  test.setTimeout(60_000);
  await forwardApiToBackend(page, 5001, true);
  await page.goto("/");
  await expect(page.getByText("Connected · python")).toBeVisible();
  const hashInput = page.getByLabel("Hash value");

  const eapolProbe = Buffer.alloc(99);
  eapolProbe[0] = 0x02;
  eapolProbe[1] = 0x03;
  eapolProbe[2] = 0x00;
  eapolProbe[3] = 0x5f;
  eapolProbe[4] = 2;
  eapolProbe.writeUInt16BE(0x010a, 5);
  eapolProbe.fill(0x01, 17, 49);
  const wpaEapol =
    "WPA*02*" + "a".repeat(32) + "*001122334455*66778899aabb*48617368*"
    + "b".repeat(64) + "*" + eapolProbe.toString("hex") + "*00";

  const cases = [
    { hash: "$1$salt$" + "a".repeat(22), candidates: ["md5crypt"], ambiguous: false },
    { hash: "$5$salt$" + "a".repeat(43), candidates: ["sha256crypt"], ambiguous: false },
    { hash: "$6$rounds=5000$salt$" + "a".repeat(86), candidates: ["sha512crypt"], ambiguous: false },
    { hash: "$P$8ohUJ.1sdFw09/bMaAQPTGDNi2BIUt1", candidates: ["phpass"], ambiguous: false },
    { hash: "$pbkdf2-sha1$1000$c2FsdA$" + "A".repeat(28), candidates: ["pbkdf2_sha1"], ambiguous: false },
    { hash: "$pbkdf2-sha256$1000$c2FsdA$" + "A".repeat(44), candidates: ["pbkdf2_sha256"], ambiguous: false },
    { hash: "$pbkdf2-sha512$1000$c2FsdA$" + "A".repeat(88), candidates: ["pbkdf2_sha512"], ambiguous: false },
    { hash: "pbkdf2_sha256$260000$salt$" + "A".repeat(44), candidates: ["django_pbkdf2_sha256"], ambiguous: false },
    { hash: "pbkdf2_sha1$100000$salt$" + "A".repeat(28), candidates: ["django_pbkdf2_sha1"], ambiguous: false },
    { hash: "sha1$salt$" + "a".repeat(40), candidates: ["django_sha1"], ambiguous: false },
    { hash: "$scrypt$ln=15,r=8,p=1$c2FsdA$" + "A".repeat(32), candidates: ["scrypt"], ambiguous: false },
    { hash: "$argon2id$v=19$m=65536,t=2,p=1$c2FsdA$" + "A".repeat(32), candidates: ["argon2"], ambiguous: false },
    { hash: "$S$D12345678" + "a".repeat(43), candidates: ["drupal7"], ambiguous: false },
    { hash: "AQAAAA" + "A".repeat(40), candidates: ["aspnet_identity_v3"], ambiguous: false },
    { hash: "user::DOMAIN:" + "a".repeat(16) + ":" + "b".repeat(48), candidates: ["netntlmv1"], ambiguous: false },
    { hash: "user::DOMAIN:" + "a".repeat(16) + ":" + "b".repeat(32) + ":" + "01010000" + "0".repeat(56), candidates: ["netntlmv2"], ambiguous: false },
    { hash: "$krb5tgs$23$user$realm$spn$" + "a".repeat(32) + "$" + "b".repeat(64), candidates: ["krb5tgs"], ambiguous: false },
    { hash: "$krb5asrep$23$user@REALM:" + "a".repeat(64), candidates: ["krb5asrep"], ambiguous: false },
    { hash: "WPA*01*" + "a".repeat(32) + "*bbbbbbbbbbbb*cccccccccccc*" + "64".repeat(4) + "***", candidates: ["wpa_pmkid"], ambiguous: false },
    { hash: wpaEapol, candidates: ["wpa_eapol"], ambiguous: false },
    { hash: "a".repeat(32), candidates: ["md5", "ntlm", "md4"], ambiguous: true },
    { hash: "a".repeat(40), candidates: ["sha1", "ripemd160"], ambiguous: true },
    { hash: "a".repeat(56), candidates: ["sha224", "sha512_224", "sha3_224"], ambiguous: true },
    { hash: "a".repeat(64), candidates: ["sha256", "sha512_256", "sha3_256", "blake2s"], ambiguous: true },
    { hash: "a".repeat(96), candidates: ["sha384", "sha3_384"], ambiguous: true },
    { hash: "a".repeat(128), candidates: ["sha512", "sha3_512", "blake2b"], ambiguous: true }
  ];

  for (const scenario of cases) {
    await hashInput.fill(scenario.hash);
    const responsePromise = page.waitForResponse((response) =>
      response.url().includes("/api/v1/identify") && response.request().method() === "POST"
    );
    await page.getByRole("button", { name: "Identify format" }).click();
    const response = await responsePromise;
    expect(response.status()).toBe(200);
    const payload = await response.json();
    expect(payload.input).toBe(scenario.hash);
    expect(payload.candidates).toEqual(scenario.candidates);
    expect(payload.ambiguous).toBe(scenario.ambiguous);

    const result = page.locator(".result-card").filter({ hasText: "Possible formats" });
    const rows = result.locator(".identify-result-item");
    await expect(rows).toHaveCount(scenario.candidates.length);
    for (const candidate of scenario.candidates) {
      const row = rows.filter({ hasText: candidate }).first();
      await expect(row.locator(".identify-result-heading")).toContainText(candidate);
      await expect(row.locator(".tag")).toHaveText("Candidate search supported");
    }
    if (scenario.ambiguous) {
      await expect(result.getByText("Ambiguous", { exact: true })).toBeVisible();
    }
  }

  const boundaryResults = await page.evaluate(async () => {
    const cases = [
      { hash: "a".repeat(8), status: 200, candidates: [] },
      { hash: "a".repeat(16), status: 200, candidates: [] },
      { hash: "g".repeat(32), status: 400, candidates: null },
      { hash: "a".repeat(513), status: 400, candidates: null }
    ];
    const results = [];
    for (const item of cases) {
      const response = await fetch("/api/v1/identify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ hash: item.hash })
      });
      results.push({ status: response.status, payload: await response.json(), expected: item });
    }
    return results;
  });
  for (const result of boundaryResults) {
    expect(result.status).toBe(result.expected.status);
    if (result.expected.candidates) {
      expect(result.payload.candidates).toEqual(result.expected.candidates);
    } else {
      expect(result.payload.api_version).toBe(1);
      expect(result.payload.error).toEqual(expect.any(String));
    }
  }
});

test("Astro keeps Rust identification explicitly limited to raw hexadecimal digests", async ({ page }) => {
  await forwardApiToBackend(page, 5002);
  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();
  const hashInput = page.getByLabel("Hash value");
  await expect(hashInput).toHaveAttribute("placeholder", "Paste a hexadecimal digest");
  await hashInput.fill("$y$j9T$salt$" + "a".repeat(43));
  const responsePromise = page.waitForResponse((response) =>
    response.url().includes("/api/v1/identify") && response.request().method() === "POST"
  );
  await page.getByRole("button", { name: "Identify format" }).click();
  const response = await responsePromise;
  expect(response.status()).toBe(400);
  const payload = await response.json();
  expect(payload.api_version).toBe(1);
  expect(payload.error).toContain("hexadecimal");
  await expect(page.getByRole("alert")).toContainText("hexadecimal");
});

test("Astro identifies a real digest and calculates raw and salted SHA-256 digests with Python", async ({ page }) => {
  await forwardApiToBackend(page, 5001, true);
  await page.goto("/");
  await expect(page.getByText("Connected · python")).toBeVisible();

  await page.getByLabel("Hash value").fill("5d41402abc4b2a76b9719d911017c592");
  await page.getByRole("button", { name: "Identify format" }).click();
  const identifyResult = page.locator(".result-card").filter({ hasText: "Possible formats" });
  await expect(identifyResult.locator("li").getByText("md5", { exact: true })).toBeVisible();

  await page.locator("#hash-algorithm").selectOption("sha256");
  await page.getByLabel("Input value").fill("hello");
  await page.getByRole("button", { name: "Calculate digest" }).click();
  await expect(page.getByText("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824", { exact: true })).toBeVisible();
  await verifySaltedDigest(page);
  await verifyRawDigestVectors(page);
  await verifyIdentificationCatalog(page, "python");
});

test("Astro identifies a real digest and calculates raw and salted SHA-256 digests with Rust", async ({ page }) => {
  await forwardApiToBackend(page, 5002);
  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();

  await page.getByLabel("Hash value").fill("5d41402abc4b2a76b9719d911017c592");
  await page.getByRole("button", { name: "Identify format" }).click();
  const identifyResult = page.locator(".result-card").filter({ hasText: "Possible formats" });
  await expect(identifyResult.locator("li").getByText("md5", { exact: true })).toBeVisible();

  await page.locator("#hash-algorithm").selectOption("sha256");
  await page.getByLabel("Input value").fill("hello");
  await page.getByRole("button", { name: "Calculate digest" }).click();
  await expect(page.getByText("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824", { exact: true })).toBeVisible();
  await verifySaltedDigest(page);
  await verifyRawDigestVectors(page);
  await verifyIdentificationCatalog(page, "rust");
});

async function verifyBenchmarkBoundaries(page: Page, backend: "python" | "rust") {
  const endpoint = backend === "python" ? "/benchmark" : "/api/v1/benchmark";
  const result = await page.evaluate(async (path) => {
    const send = async (payload) => {
      const response = await fetch(path, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });
      return { status: response.status, body: await response.json().catch(() => ({})) };
    };
    const eightAlgorithms = ["md4", "md5", "ntlm", "sha1", "sha224", "sha256", "sha384", "sha512"];
    const valid = await send({ algorithms: eightAlgorithms, seconds: 0.05 });
    const invalid = [];
    for (const payload of [
      { algorithms: [], seconds: 0.05 },
      { algorithms: Array(9).fill("md5"), seconds: 0.05 },
      { algorithms: ["not-a-real-hash"], seconds: 0.05 },
      { algorithms: ["sha256_pass_salt"], seconds: 0.05 },
      { algorithms: ["bcrypt"], seconds: 0.05 },
      { algorithms: ["sha256"], seconds: 0.049 },
      { algorithms: ["sha256"], seconds: 2.001 }
    ]) {
      const response = await send(payload);
      invalid.push(response.status);
    }
    return { valid, invalid };
  }, endpoint);

  expect(result.valid.status).toBe(200);
  expect(result.valid.body.count).toBe(8);
  expect(result.valid.body.results).toHaveLength(8);
  expect(result.valid.body.audit_saved).toBe(false);
  expect(result.valid.body.results.map((row) => row.algorithm)).toEqual([
    "md4", "md5", "ntlm", "sha1", "sha224", "sha256", "sha384", "sha512"
  ]);
  expect(result.invalid).toEqual(Array(7).fill(400));
}

async function verifyMutationBoundaries(page: Page, backend: "python" | "rust", port: number) {
  await forwardApiToBackend(page, port);
  await page.goto("/");
  const result = await page.evaluate(async () => {
    const send = async (payload) => {
      const response = await fetch("/api/v1/mutate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });
      return { status: response.status, body: await response.json().catch(() => ({})) };
    };
    const rules = ["capitalize", "upper", "lower", "leetspeak", "append-digits", "append-years"];
    const expectedFor = (selected) => {
      const candidates = ["hash"];
      const seen = new Set(candidates);
      const add = (value) => {
        if (!seen.has(value)) {
          seen.add(value);
          candidates.push(value);
        }
      };
      for (const rule of selected) {
        let variants = [];
        if (rule === "capitalize") variants = ["Hash"];
        else if (rule === "upper") variants = ["HASH"];
        else if (rule === "lower") variants = ["hash"];
        else if (rule === "leetspeak") variants = ["h45h"];
        else if (rule === "append-digits") variants = Array.from({ length: 100 }, (_, n) => `hash${n}`);
        else if (rule === "append-years") variants = Array.from({ length: 31 }, (_, n) => `hash${2000 + n}`);
        variants.forEach(add);
      }
      return candidates;
    };
    const explicit = await send({ words: ["hash", "hash"], rules, max_candidates: 50000 });
    const all = await send({ words: ["hash"], rules: ["all"], max_candidates: 50000 });
    const subsets = [];
    for (let mask = 0; mask < (1 << rules.length); mask += 1) {
      const selected = rules.filter((_, index) => mask & (1 << index));
      const response = await send({ words: ["hash"], rules: selected, max_candidates: 1000 });
      subsets.push({
        status: response.status,
        candidates: response.body.candidates,
        count: response.body.candidate_count,
        expected: expectedFor(selected)
      });
    }
    const exactBudget = await send({ words: ["x"], rules: ["append-digits"], max_candidates: 101 });
    const invalid = [];
    for (const payload of [
      { words: ["x"], rules: ["unknown"] },
      { words: ["x"], rules: ["unknown", "all"] },
      { words: ["x"], rules: ["all", "unknown"] },
      { words: ["x"], rules: ["append-digits"], max_candidates: 100 },
      { words: ["x"], rules: ["upper"], max_candidates: 0 },
      { words: ["x"], rules: ["upper"], max_candidates: 50001 },
      { words: ["x".repeat(257)], rules: ["upper"] },
      { words: Array(10001).fill("x"), rules: ["upper"] }
    ]) {
      invalid.push((await send(payload)).status);
    }
    const tooMuchInput = await send({
      words: Array(4097).fill("x".repeat(256)), rules: ["upper"]
    });
    const largeOutputWords = Array.from({ length: 495 }, (_, index) =>
      "w" + String(index).padStart(4, "0") + "x".repeat(251)
    );
    const tooMuchOutput = await send({
      words: largeOutputWords, rules: ["append-digits"], max_candidates: 50000
    });
    return { explicit, all, subsets, exactBudget, invalid,
      inputStatus: tooMuchInput.status, outputStatus: tooMuchOutput.status };
  });

  expect(result.explicit.status).toBe(200);
  expect(result.explicit.body.candidate_count).toBe(135);
  expect(result.explicit.body.candidates[0]).toBe("hash");
  expect(result.explicit.body.candidates).toContain("h45h");
  expect(result.explicit.body.candidates).toContain("hash99");
  expect(result.explicit.body.candidates).toContain("hash2030");
  expect(result.all.status).toBe(200);
  expect(result.all.body.candidates).toEqual(result.explicit.body.candidates);
  expect(result.subsets).toHaveLength(64);
  for (const subset of result.subsets) {
    expect(subset.status).toBe(200);
    expect(subset.count).toBe(subset.candidates.length);
    expect(subset.candidates).toEqual(subset.expected);
  }
  expect(result.exactBudget.status).toBe(200);
  expect(result.exactBudget.body.candidate_count).toBe(101);
  expect(result.invalid).toEqual(Array(8).fill(400));
  expect(result.inputStatus).toBe(413);
  expect(result.outputStatus).toBe(413);
}

async function verifyMutationAndBenchmark(page: Page, backend: "python" | "rust", port: number) {
  await forwardApiToBackend(page, port, backend === "python");
  await page.goto("/");
  await expect(page.getByText(`Connected · ${backend}`)).toBeVisible();

  await page.locator("#mutation-words").fill("hash");
  const mutationResponsePromise = page.waitForResponse((response) =>
    response.url().includes("/api/v1/mutate") && response.request().method() === "POST"
  );
  await page.getByRole("button", { name: "Expand candidates" }).click();
  const mutationResponse = await mutationResponsePromise;
  expect(mutationResponse.status()).toBe(200);
  const mutation = await mutationResponse.json();
  expect(mutation.api_version).toBe(1);
  expect(mutation.candidate_count).toBe(mutation.candidates.length);
  expect(mutation.candidates).toContain("hash");
  expect(mutation.candidates).toContain("Hash");
  await expect(page.locator(".mutation-result")).toContainText("Generated 2 unique candidates from 1 input words.");
  await expect(page.locator(".mutation-result")).toContainText("Hash");

  const algorithms = page.locator(".benchmark-algorithm");
  let selectedSha256 = false;
  for (let index = 0; index < await algorithms.count(); index += 1) {
    const item = algorithms.nth(index);
    const checkbox = item.locator("input");
    const isSha256 = (await item.innerText()).includes("SHA-256");
    if (isSha256) {
      await checkbox.check();
      selectedSha256 = true;
    } else {
      await checkbox.uncheck().catch(() => undefined);
    }
  }
  expect(selectedSha256).toBe(true);
  await page.locator("#benchmark-duration").selectOption("0.1");
  const benchmarkResponsePromise = page.waitForResponse((response) =>
    response.url().includes("/benchmark") && response.request().method() === "POST"
  );
  await page.getByRole("button", { name: "Run benchmark" }).click();
  const benchmarkResponse = await benchmarkResponsePromise;
  expect(benchmarkResponse.status()).toBe(200);
  const benchmark = await benchmarkResponse.json();
  expect(benchmark.audit_saved).toBe(false);
  expect(benchmark.count).toBe(1);
  expect(benchmark.results).toHaveLength(1);
  expect(benchmark.results[0].algorithm).toBe("sha256");
  expect(benchmark.results[0].candidates).toBeGreaterThan(0);
  await expect(page.locator(".benchmark-results")).toContainText("SHA-256");
  await expect(page.getByRole("status").filter({ hasText: "Results were not saved to audit history" })).toBeVisible();
  await verifyBenchmarkBoundaries(page, backend);
  await verifyMutationBoundaries(page, backend, port);
}

test("Astro runs real mutation and a non-persistent digest benchmark with Python", async ({ page }) => {
  await verifyMutationAndBenchmark(page, "python", 5001);
});

test("Astro runs real mutation and a non-persistent digest benchmark with Rust", async ({ page }) => {
  await verifyMutationAndBenchmark(page, "rust", 5002);
});

async function verifyLiveReportPeriods(page: Page, backend: "python" | "rust", port: number) {
  await forwardApiToBackend(page, port);
  await page.goto("/");
  await expect(page.getByText(`Connected · ${backend}`)).toBeVisible();

  const analytics = page.locator(".analytics-workspace");
  await expect(analytics.getByRole("heading", { name: "Daily audit activity" })).toBeVisible();
  const period = analytics.getByLabel("Reporting period");
  await expect(period).toBeEnabled();

  for (const days of [7, 90, 30]) {
    const responsePromise = page.waitForResponse((response) => {
      const url = new URL(response.url());
      return url.pathname === "/api/v1/reports" &&
        url.searchParams.get("days") === String(days) &&
        response.request().method() === "GET" &&
        response.status() === 200;
    });
    await period.selectOption(String(days));
    const response = await responsePromise;
    const payload = await response.json();
    expect(payload.api_version).toBe(1);
    expect(payload.backend).toBe(backend);

    const report = payload.report;
    expect(report.days).toBe(days);
    expect(report.daily).toHaveLength(days);
    expect(Array.isArray(report.algorithms)).toBe(true);
    const start = Date.parse(report.from + "T00:00:00.000Z");
    const end = Date.parse(report.to + "T00:00:00.000Z");
    expect(Number.isFinite(start)).toBe(true);
    expect(Number.isFinite(end)).toBe(true);
    expect(end - start).toBe((days - 1) * 24 * 60 * 60 * 1000);

    const expectedDays = Array.from({ length: days }, (_, index) =>
      new Date(start + index * 24 * 60 * 60 * 1000).toISOString().slice(0, 10)
    );
    expect(report.daily.map((row) => row.day)).toEqual(expectedDays);
    for (const row of report.daily) {
      for (const key of ["passes", "recovered", "failed", "attempts"]) {
        expect(Number.isSafeInteger(row[key])).toBe(true);
        expect(row[key]).toBeGreaterThanOrEqual(0);
      }
      expect(row.recovered).toBeLessThanOrEqual(row.passes);
      expect(row.failed).toBe(row.passes - row.recovered);
    }
    for (const row of report.algorithms) {
      expect(row.recovered).toBeLessThanOrEqual(row.passes);
      expect(row.failed).toBe(row.passes - row.recovered);
    }

    await expect(analytics.getByRole("table", { name: "Daily totals (accessible data table)" }).locator("tbody tr")).toHaveCount(days);
    await expect(analytics.getByText(`Across ${days} days`)).toBeVisible();
    await expect(period).toBeEnabled();
  }

  const invalidPeriod = await page.evaluate(async () => {
    const response = await fetch("/api/v1/reports?days=14", { cache: "no-store" });
    return { status: response.status, payload: await response.json() };
  });
  expect(invalidPeriod.status).toBe(400);
  expect(invalidPeriod.payload.api_version).toBe(1);
  expect(invalidPeriod.payload.error).toContain("7, 30, or 90 days");
}

test("Python live brute-force estimate enforces candidate budgets and length boundaries", async ({ page }) => {
  await forwardApiToBackend(page, 5001, true);
  await page.goto("/");
  await expect(page.getByText("Connected · python")).toBeVisible();

  const results = await page.evaluate(async () => {
    const estimate = async (values) => {
      const response = await fetch("/estimate", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams(values),
        cache: "no-store"
      });
      return { status: response.status, body: await response.json() };
    };
    const withinBudget = await estimate({
      hash: "5d41402abc4b2a76b9719d911017c592",
      algo: "md5", charset: "ab", minlen: "1", maxlen: "3", candidate_budget: "100"
    });
    const overBudget = await estimate({
      hash: "5d41402abc4b2a76b9719d911017c592",
      algo: "md5", charset: "ab", minlen: "1", maxlen: "3", candidate_budget: "10"
    });
    const invalidLength = await estimate({
      hash: "5d41402abc4b2a76b9719d911017c592",
      algo: "md5", charset: "ab", minlen: "1", maxlen: "9", candidate_budget: "100"
    });
    return { withinBudget, overBudget, invalidLength };
  });

  expect(results.withinBudget.status).toBe(200);
  expect(results.withinBudget.body.total_candidates).toBe(14);
  expect(results.withinBudget.body.within_budget).toBe(true);
  expect(results.withinBudget.body.warning_level).toBe("none");
  expect(results.overBudget.status).toBe(200);
  expect(results.overBudget.body.total_candidates).toBe(14);
  expect(results.overBudget.body.within_budget).toBe(false);
  expect(results.overBudget.body.warning_level).toBe("high");
  expect(results.invalidLength.status).toBe(400);
  expect(results.invalidLength.body.error).toContain("1 <= min <= max <= 8");
});

test("Astro validates live report periods and date boundaries through Python", async ({ page }) => {
  test.setTimeout(60_000);
  await verifyLiveReportPeriods(page, "python", 5001);
});

test("Astro validates live report periods and date boundaries through Rust", async ({ page }) => {
  test.setTimeout(60_000);
  await verifyLiveReportPeriods(page, "rust", 5002);
});

test("Astro completes a real Python audit using a saved backend wordlist", async ({ page }) => {
  test.setTimeout(60_000);
  await forwardApiToBackend(page, 5001, true);
  await page.goto("/");
  await expect(page.getByText("Connected · python")).toBeVisible();

  const name = "live-python-" + Date.now() + ".txt";
  await page.locator(".wordlist-dropzone input").setInputFiles({
    name, mimeType: "text/plain", buffer: Buffer.from("dragon\n")
  });
  await expect(page.locator(".wordlist-loaded")).toContainText(name);
  await page.getByRole("button", { name: "Save to server library" }).click();
  await expect(page.locator(".wordlist-library-list")).toContainText(name);

  const selector = page.locator("#python-session-wordlist");
  const savedOption = selector.locator("option").filter({ hasText: name });
  await expect(savedOption).toHaveCount(1, { timeout: 15_000 });
  const savedId = await savedOption.getAttribute("value");
  if (!savedId) throw new Error("Python backend did not return an opaque saved wordlist ID.");
  await selector.selectOption(savedId);

  const panel = page.locator(".python-session-panel");
  await panel.getByLabel("Target hash").fill(digest);
  await panel.getByLabel("Hash format").fill("sha256");
  await panel.getByLabel("Brute-force character set").fill("ab");
  await panel.getByLabel("Minimum length").fill("1");
  await panel.getByLabel("Maximum length").fill("2");
  await panel.getByLabel("Candidate budget").fill("6");
  await expect(panel.locator(".python-keyspace-preview")).toContainText("6 candidates");
  await panel.getByLabel("Brute-force character set").fill("");
  await panel.getByRole("button", { name: "Start Python audit" }).click();
  await expect(panel.locator(".success-message")).toContainText("Python audit session started.");
  await expect(panel.locator(".panel-head .tag")).toHaveText("completed", { timeout: 45_000 });
  await expect(panel.locator(".python-session-metrics")).toContainText("Yes");
  await verifyEncryptedHistory(page, "dragon", "python");
});

test("Python Jobs API supports create, read, detail, pause, resume, cancel, checkpoint and discard", async ({ page }) => {
  test.setTimeout(60_000);
  await forwardApiToBackend(page, 5001, true);
  await page.goto("/");
  await expect(page.getByText("Connected · python")).toBeVisible();

  const salt = "hashcrypt-lifecycle-salt";
  const target = "$pbkdf2-sha256$1000000$" + Buffer.from(salt).toString("base64") + "$" + pbkdf2Sync("outside-the-candidate-space", salt, 1_000_000, 32, "sha256").toString("base64");
  const started = await page.evaluate(async ({ target }) => {
    const response = await fetch("/api/v1/jobs", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        hash: target,
        algorithm: "pbkdf2_sha256",
        charset: "abcdefghijklmnopqrstuvwxyz012345",
        min_length: 1,
        max_length: 1,
        max_candidates: 32,
        threads: 1
      }),
      cache: "no-store"
    });
    return { status: response.status, data: await response.json() };
  }, { target });
  expect(started.status, JSON.stringify(started)).toBe(202);
  expect(started.data.id).toMatch(/^[a-f0-9]{32}$/);
  expect(started.data.status).toBe("queued");
  const jobId = started.data.id;

  const list = await page.evaluate(async () => {
    const response = await fetch("/api/v1/jobs", { cache: "no-store" });
    return { status: response.status, data: await response.json() };
  });
  expect(list.status).toBe(200);
  expect(list.data.capabilities).toEqual({
    read: true, read_detail: true, create: true, pause: true,
    resume: true, cancel: true, checkpoint: true, discard_checkpoint: true
  });
  expect(list.data.jobs).toHaveLength(1);
  expect(list.data.jobs[0].id).toBe(jobId);

  const detail = await page.evaluate(async (id) => {
    const response = await fetch("/api/v1/jobs/" + id, { cache: "no-store" });
    return { status: response.status, data: await response.json() };
  }, jobId);
  expect(detail.status).toBe(200);
  expect(detail.data.id).toBe(jobId);
  expect(detail.data.status).toMatch(/queued|running/);
  expect(detail.data).not.toHaveProperty("target");
  expect(detail.data).not.toHaveProperty("hash");
  expect(detail.data).not.toHaveProperty("matches");

  const panel = page.locator(".python-session-panel");
  const status = panel.locator(".panel-head .tag");
  await expect(status).toHaveText("running", { timeout: 12_000 });

  await panel.getByRole("button", { name: "Pause" }).click();
  await expect(status).toHaveText("paused", { timeout: 12_000 });
  await expect(panel.getByRole("button", { name: "Resume" })).toBeVisible();

  const pausedCheckpoint = await page.evaluate(async (id) => {
    const response = await fetch("/api/v1/jobs/" + id + "/checkpoint", { cache: "no-store" });
    return { status: response.status, data: await response.json() };
  }, jobId);
  expect(pausedCheckpoint.status).toBe(200);
  expect(pausedCheckpoint.data.checkpoint.available).toBe(true);
  expect(pausedCheckpoint.data.checkpoint.job_id).toBe(jobId);
  expect(pausedCheckpoint.data).not.toHaveProperty("target");
  expect(pausedCheckpoint.data).not.toHaveProperty("candidates");

  const discardWhilePaused = await page.evaluate(async (id) => {
    const response = await fetch("/api/v1/jobs/" + id + "/checkpoint/discard", {
      method: "POST", cache: "no-store"
    });
    return response.status;
  }, jobId);
  expect(discardWhilePaused).toBe(409);

  await panel.getByRole("button", { name: "Resume" }).click();
  await expect(status).toHaveText("running", { timeout: 12_000 });
  await expect(panel.getByRole("button", { name: "Cancel" })).toBeVisible();

  await panel.getByRole("button", { name: "Cancel" }).click();
  await expect(status).toHaveText("cancelled", { timeout: 12_000 });

  const terminal = await page.evaluate(async (id) => {
    const [listResponse, detailResponse, checkpointResponse, stalePause, staleCancel] = await Promise.all([
      fetch("/api/v1/jobs", { cache: "no-store" }),
      fetch("/api/v1/jobs/" + id, { cache: "no-store" }),
      fetch("/api/v1/jobs/" + id + "/checkpoint", { cache: "no-store" }),
      fetch("/api/v1/jobs/" + id + "/pause", { method: "POST", cache: "no-store" }),
      fetch("/api/v1/jobs/" + id + "/cancel", { method: "POST", cache: "no-store" })
    ]);
    return {
      list: await listResponse.json(), detail: await detailResponse.json(),
      checkpoint: await checkpointResponse.json(),
      stalePauseStatus: stalePause.status, staleCancelStatus: staleCancel.status
    };
  }, jobId);
  expect(terminal.list.jobs[0].status).toBe("cancelled");
  expect(terminal.detail.status).toBe("cancelled");
  expect(terminal.checkpoint.checkpoint.available).toBe(true);
  expect(terminal.stalePauseStatus).toBe(409);
  // Cancelling an already-cancelled job is idempotent and returns its terminal snapshot.
  expect(terminal.staleCancelStatus).toBe(200);

  const discarded = await page.evaluate(async (id) => {
    const response = await fetch("/api/v1/jobs/" + id + "/checkpoint/discard", {
      method: "POST", cache: "no-store"
    });
    return { status: response.status, payload: await response.json() };
  }, jobId);
  expect(discarded.status).toBe(200);
  expect(discarded.payload).toMatchObject({ api_version: 1, backend: "python", id: jobId, discarded: true });
  const repeatedDiscard = await page.evaluate(async (id) => {
    const response = await fetch("/api/v1/jobs/" + id + "/checkpoint/discard", {
      method: "POST", cache: "no-store"
    });
    return { status: response.status, payload: await response.json() };
  }, jobId);
  expect(repeatedDiscard.status).toBe(200);
  expect(repeatedDiscard.payload.discarded).toBe(false);
});
test("Astro completes a real Rust audit job through the live Axum API", async ({ page }) => {
  test.setTimeout(60_000);
  await forwardApiToBackend(page, 5002);
  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();

  const name = "live-rust-" + Date.now() + ".txt";
  await page.locator(".wordlist-dropzone input").setInputFiles({
    name, mimeType: "text/plain", buffer: Buffer.from("wrong\ndragon\n")
  });
  await page.getByRole("button", { name: "Save to server library" }).click();
  await expect(page.locator(".wordlist-library-list")).toContainText(name);

  const jobs = page.locator(".jobs-workspace");
  await expect(jobs.locator(".imported-wordlist")).toContainText(name);
  await jobs.getByRole("button", { name: "Use imported wordlist" }).click();
  await jobs.getByLabel("Target digest").fill(digest);
  await jobs.getByLabel("Hash format").fill("sha256");
  await jobs.getByRole("button", { name: "Create job" }).click();
  await expect(jobs.locator(".success-message")).toContainText("Audit job created:");
  const status = jobs.locator(".job-detail .detail-pair").filter({ hasText: "Status" });
  await expect(status).toContainText("completed", { timeout: 45_000 });
  await expect(jobs.locator(".job-detail")).toContainText("Match found");
  await expect(jobs.locator(".job-detail")).toContainText("Yes");
  await verifyEncryptedHistory(page, null, "rust");
});


test("Astro retains Python audit inputs after a real target-validation error and retries successfully", async ({ page }) => {
  test.setTimeout(90_000);
  await forwardApiToBackend(page, 5001, true);
  await page.goto("/");
  await expect(page.getByText("Connected · python")).toBeVisible();

  const name = "live-python-validation-retry-" + Date.now() + ".txt";
  await page.locator(".wordlist-dropzone input").setInputFiles({
    name, mimeType: "text/plain", buffer: Buffer.from("wrong\ndragon\n")
  });
  await page.getByRole("button", { name: "Save to server library" }).click();
  await expect(page.locator(".wordlist-library-list")).toContainText(name);

  const panel = page.locator(".python-session-panel");
  const selector = panel.getByLabel("Saved candidate wordlist");
  await selectSavedWordlist(selector, name);
  const selectedId = await selector.inputValue();
  expect(selectedId).toMatch(/^[a-f0-9]{32}$/i);
  await panel.getByLabel("Brute-force character set").fill("");
  await panel.getByLabel("Hash format").fill("sha256");
  await panel.getByLabel("Target hash").fill("not-a-valid-sha256-digest");

  const invalidResponsePromise = page.waitForResponse((response) =>
    response.url().includes("/api/v1/jobs") && response.request().method() === "POST"
  );
  await panel.getByRole("button", { name: "Start Python audit" }).click();
  const invalidResponse = await invalidResponsePromise;
  expect(invalidResponse.status()).toBe(400);
  await expect(panel.getByRole("alert")).toContainText("target hash does not match the selected algorithm format");
  await expect(panel.getByLabel("Target hash")).toHaveValue("not-a-valid-sha256-digest");
  await expect(selector).toHaveValue(selectedId);

  const validRequestPromise = page.waitForRequest((request) =>
    request.url().includes("/api/v1/jobs") && request.method() === "POST"
  );
  const validResponsePromise = page.waitForResponse((response) =>
    response.url().includes("/api/v1/jobs") && response.request().method() === "POST"
  );
  await panel.getByLabel("Target hash").fill(digest);
  await panel.getByRole("button", { name: "Start Python audit" }).click();
  const [validRequest, validResponse] = await Promise.all([validRequestPromise, validResponsePromise]);
  expect(validRequest.postDataJSON()).toMatchObject({
    hash: digest, algorithm: "sha256", wordlist_id: selectedId
  });
  expect(validResponse.status()).toBe(202);
  await expect(panel.locator(".panel-head .tag")).toHaveText("completed", { timeout: 45_000 });
  await expect(panel.locator(".python-session-metrics")).toContainText("Yes");
  await expect(panel.getByRole("alert")).toHaveCount(0);
});

test("Astro completes Python dictionary audits for all 17 raw digest formats", async ({ page }) => {
  test.setTimeout(180_000);
  await forwardApiToBackend(page, 5001, true);
  await page.goto("/");
  await expect(page.getByText("Connected · python")).toBeVisible();

  const name = "live-python-raw-digest-matrix-" + Date.now() + ".txt";
  await page.locator(".wordlist-dropzone input").setInputFiles({
    name,
    mimeType: "text/plain",
    buffer: Buffer.from("wrong\npassword\n")
  });
  await page.getByRole("button", { name: "Save to server library" }).click();
  await expect(page.locator(".wordlist-library-list")).toContainText(name);
  const selector = page.locator("#python-session-wordlist");
  const option = selector.locator("option").filter({ hasText: name });
  await expect(option).toHaveCount(1, { timeout: 15_000 });
  const savedId = await option.getAttribute("value");
  if (!savedId) throw new Error("Python backend did not return a saved raw-digest wordlist ID.");
  await selector.selectOption(savedId);

  const panel = page.locator(".python-session-panel");
  await panel.getByLabel("Brute-force character set").fill("");
  for (const vector of rawDigestVectors) {
    await panel.getByLabel("Target hash").fill(vector.digest);
    await panel.getByLabel("Hash format").fill(vector.algorithm);
    const responsePromise = page.waitForResponse((response) =>
      response.url().includes("/api/v1/jobs") && response.request().method() === "POST"
    );
    await panel.getByRole("button", { name: "Start Python audit" }).click();
    const response = await responsePromise;
    expect(response.status(), vector.algorithm).toBe(202);
    await expect(response.json(), vector.algorithm).resolves.toMatchObject({
      api_version: 1,
      backend: "python",
      started: true,
      state: "queued"
    });
    await expect(panel.locator(".panel-head .tag"), vector.algorithm)
      .toHaveText("completed", { timeout: 30_000 });
    await expect(panel.locator(".python-session-metrics"), vector.algorithm).toContainText("Yes");
  }
});

test("Astro completes Rust dictionary jobs for all 17 raw digest formats", async ({ page }) => {
  test.setTimeout(180_000);
  await forwardApiToBackend(page, 5002);
  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();

  const name = "live-rust-raw-digest-matrix-" + Date.now() + ".txt";
  await page.locator(".wordlist-dropzone input").setInputFiles({
    name,
    mimeType: "text/plain",
    buffer: Buffer.from("wrong\npassword\n")
  });
  await page.getByRole("button", { name: "Save to server library" }).click();
  await expect(page.locator(".wordlist-library-list")).toContainText(name);

  const jobs = page.locator(".jobs-workspace");
  await expect(jobs.locator(".imported-wordlist")).toContainText(name);
  await jobs.getByRole("button", { name: "Use imported wordlist" }).click();
  for (const vector of rawDigestVectors) {
    await jobs.getByLabel("Target digest").fill(vector.digest);
    await jobs.getByLabel("Hash format").fill(vector.algorithm);
    const createResponsePromise = page.waitForResponse((response) =>
      response.url().includes("/api/v1/jobs") && response.request().method() === "POST"
    );
    await jobs.getByRole("button", { name: "Create job" }).click();
    const createResponse = await createResponsePromise;
    expect(createResponse.status(), vector.algorithm).toBe(200);
    await expect(jobs.locator(".success-message"), vector.algorithm)
      .toContainText("Audit job created:");
    const detail = jobs.locator(".job-detail");
    await expect(detail, vector.algorithm).toContainText(vector.algorithm);
    const status = detail.locator(".detail-pair").filter({ hasText: "Status" });
    await expect(status, vector.algorithm).toContainText("completed", { timeout: 30_000 });
    await expect(detail.locator(".detail-pair").filter({ hasText: "Match found" }), vector.algorithm)
      .toContainText("Yes");
  }
});

test("Rust live job API pauses, resumes, cancels, and rejects controls after cancellation", async ({ page }) => {
  test.setTimeout(60_000);
  await forwardApiToBackend(page, 5002);
  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();

  const vector = digestVectors.adaptive.find((item) => item.algorithm === "sha512crypt");
  expect(vector).toBeTruthy();
  const candidates = [
    ...Array.from({ length: 127 }, (_, index) => "wrong-lifecycle-candidate-" + index),
    vector.password
  ];
  const result = await page.evaluate(async ({ target, candidates }) => {
    const request = async (path: string, method = "GET", body?: unknown) => {
      const response = await fetch(path, {
        method,
        headers: body === undefined ? undefined : { "Content-Type": "application/json" },
        body: body === undefined ? undefined : JSON.stringify(body),
        cache: "no-store"
      });
      const text = await response.text();
      return { status: response.status, data: text ? JSON.parse(text) : {} };
    };
    const created = await request("/api/v1/jobs", "POST", {
      algorithm: "sha512crypt",
      target,
      candidates
    });
    if (created.status !== 200) return { created, id: null };
    const id = encodeURIComponent(created.data.id);
    const paused = await request("/api/v1/jobs/" + id + "/pause", "POST");
    const pausedStatus = await request("/api/v1/jobs/" + id);
    const resumed = await request("/api/v1/jobs/" + id + "/resume", "POST");
    const cancelResponses = await Promise.all([
      request("/api/v1/jobs/" + id + "/cancel", "POST"),
      request("/api/v1/jobs/" + id + "/cancel", "POST")
    ]);
    const cancelled = cancelResponses.find((response) => response.status === 200) ?? cancelResponses[0];
    const duplicateCancel = cancelResponses.find((response) => response.status === 409) ?? null;
    const finalStatus = await request("/api/v1/jobs/" + id);
    const resumeAfterCancel = await request("/api/v1/jobs/" + id + "/resume", "POST");
    const pauseAfterCancel = await request("/api/v1/jobs/" + id + "/pause", "POST");
    const cancelAfterCancel = await request("/api/v1/jobs/" + id + "/cancel", "POST");
    return {
      created,
      id,
      paused,
      pausedStatus,
      resumed,
      cancelStatuses: cancelResponses.map((response) => response.status).sort((left, right) => left - right),
      cancelled,
      duplicateCancel,
      finalStatus,
      resumeAfterCancel,
      pauseAfterCancel,
      cancelAfterCancel
    };
  }, { target: vector.target, candidates });

  expect(result.created.status, JSON.stringify(result.created.data)).toBe(200);
  expect(result.paused.status, JSON.stringify(result.paused.data)).toBe(200);
  expect(result.paused.data.status).toBe("paused");
  expect(result.pausedStatus.status).toBe(200);
  expect(result.pausedStatus.data.status).toBe("paused");
  expect(result.resumed.status, JSON.stringify(result.resumed.data)).toBe(200);
  expect(result.resumed.data.status).toBe("running");
  expect(result.cancelStatuses).toEqual([200, 409]);
  expect(result.cancelled.status, JSON.stringify(result.cancelled.data)).toBe(200);
  expect(result.cancelled.data.status).toBe("cancelled");
  expect(result.duplicateCancel).not.toBeNull();
  expect(result.finalStatus.status).toBe(200);
  expect(result.finalStatus.data.status).toBe("cancelled");
  expect(result.resumeAfterCancel.status).toBe(409);
  expect(result.pauseAfterCancel.status).toBe(409);
  expect(result.cancelAfterCancel.status).toBe(409);
});

test("Rust hashlist jobs support pause, resume, cancel, and reject controls after cancellation", async ({ page }) => {
  test.setTimeout(60_000);
  await forwardApiToBackend(page, 5002);
  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();

  const vector = digestVectors.adaptive.find((item) => item.algorithm === "bcrypt");
  expect(vector).toBeTruthy();
  const candidates = Array.from(
    { length: 127 },
    (_, index) => "wrong-hashlist-lifecycle-candidate-" + index
  );

  const result = await page.evaluate(async ({ target, candidates }) => {
    const request = async (path: string, method = "GET", body?: unknown) => {
      const response = await fetch(path, {
        method,
        headers: body === undefined ? undefined : { "Content-Type": "application/json" },
        body: body === undefined ? undefined : JSON.stringify(body),
        cache: "no-store"
      });
      const text = await response.text();
      return { status: response.status, data: text ? JSON.parse(text) : {} };
    };
    const suffix = Date.now();
    const save = async (name: string, content: string) => {
      const response = await request("/api/v1/wordlists", "POST", { name, content });
      if (response.status !== 201 || typeof response.data.id !== "string") {
        throw new Error("Could not save hashlist lifecycle input: " + response.status);
      }
      return response.data.id as string;
    };
    const hashlistId = await save("live-rust-lifecycle-target-" + suffix + ".txt", "bcrypt:" + target + "\n");
    const candidateId = await save("live-rust-lifecycle-candidates-" + suffix + ".txt", candidates.join("\n") + "\n");
    const created = await request("/api/v1/jobs/hashlist", "POST", {
      hashlist_wordlist_id: hashlistId,
      wordlist_id: candidateId
    });
    // V1JobCreatedResponse flattens JobCreatedResponse into the envelope.
    if (created.status !== 200 || typeof created.data.id !== "string") {
      return { created, id: null };
    }
    const id = encodeURIComponent(created.data.id);
    const paused = await request("/api/v1/jobs/" + id + "/pause", "POST");
    const pausedStatus = await request("/api/v1/jobs/" + id);
    const resumed = await request("/api/v1/jobs/" + id + "/resume", "POST");
    const cancelled = await request("/api/v1/jobs/" + id + "/cancel", "POST");
    const finalStatus = await request("/api/v1/jobs/" + id);
    const resumeAfterCancel = await request("/api/v1/jobs/" + id + "/resume", "POST");
    const pauseAfterCancel = await request("/api/v1/jobs/" + id + "/pause", "POST");
    const cancelAfterCancel = await request("/api/v1/jobs/" + id + "/cancel", "POST");
    return {
      created,
      id,
      paused,
      pausedStatus,
      resumed,
      cancelled,
      finalStatus,
      resumeAfterCancel,
      pauseAfterCancel,
      cancelAfterCancel
    };
  }, { target: vector.target, candidates });

  expect(result.created.status, JSON.stringify(result.created.data)).toBe(200);
  expect(result.paused.status, JSON.stringify(result.paused.data)).toBe(200);
  expect(result.paused.data.job?.status ?? result.paused.data.status).toBe("paused");
  expect(result.pausedStatus.status).toBe(200);
  expect(result.pausedStatus.data.status).toBe("paused");
  expect(result.resumed.status, JSON.stringify(result.resumed.data)).toBe(200);
  expect(result.resumed.data.job?.status ?? result.resumed.data.status).toBe("running");
  expect(result.cancelled.status, JSON.stringify(result.cancelled.data)).toBe(200);
  expect(result.cancelled.data.job?.status ?? result.cancelled.data.status).toBe("cancelled");
  expect(result.finalStatus.status).toBe(200);
  expect(result.finalStatus.data.status).toBe("cancelled");
  expect(result.resumeAfterCancel.status).toBe(409);
  expect(result.pauseAfterCancel.status).toBe(409);
  expect(result.cancelAfterCancel.status).toBe(409);
});

test("Astro verifies Rust async audit jobs for all eight salted digest formats", async ({ page }) => {
  test.setTimeout(120_000);
  await forwardApiToBackend(page, 5002);
  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();

  const jobs = page.locator(".jobs-workspace");
  for (const scenario of digestVectors.salted) {
    await jobs.getByLabel("Target digest").fill(scenario.digest);
    await jobs.getByLabel("Hash format").fill(scenario.algorithm);
    await jobs.locator("#job-salt").fill(scenario.salt);
    await jobs.getByLabel("Candidate values").fill("wrong\n" + scenario.password);

    const requestPromise = page.waitForRequest((request) =>
      request.url().includes("/api/v1/jobs") && request.method() === "POST"
    );
    const responsePromise = page.waitForResponse((response) =>
      response.url().includes("/api/v1/jobs") && response.request().method() === "POST"
    );
    await jobs.getByRole("button", { name: "Create job" }).click();
    const [request, response] = await Promise.all([requestPromise, responsePromise]);
    const payload = request.postDataJSON();
    expect(payload.algorithm).toBe(scenario.algorithm);
    expect(payload.target).toBe(scenario.digest);
    expect(payload.salt).toBe(scenario.salt);
    expect(payload.candidates).toEqual(["wrong", scenario.password]);
    expect(response.status(), await response.text()).toBe(200);

    await expect(jobs.locator(".success-message")).toContainText("Audit job created:");
    const detail = jobs.locator(".job-detail");
    const status = detail.locator(".detail-pair").filter({ hasText: "Status" });
    await expect(status).toContainText("completed", { timeout: 45_000 });
    await expect(detail).toContainText("Match found");
    await expect(detail).toContainText("Yes");
  }
});
test("Astro completes real Rust async jobs for all adaptive formats", async ({ page }) => {
  test.setTimeout(120_000);
  await forwardApiToBackend(page, 5002);
  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();

  const jobs = page.locator(".jobs-workspace");
  for (const vector of digestVectors.adaptive) {
    await jobs.getByLabel("Target digest").fill(vector.target);
    await jobs.getByLabel("Hash format").fill(vector.algorithm);
    await jobs.locator("#job-salt").fill("");
    await jobs.getByLabel("Candidate values").fill("wrong\n" + vector.password);

    await jobs.getByRole("button", { name: "Create job" }).click();
    await expect(jobs.locator(".success-message")).toContainText("Audit job created:");
    const detail = jobs.locator(".job-detail");
    const status = detail.locator(".detail-pair").filter({ hasText: "Status" });
    await expect(status).toContainText("completed", { timeout: 45_000 });
    await expect(detail.locator(".detail-pair").filter({ hasText: "Match found" })).toContainText("Yes");
  }
});

test("Astro completes Rust single-target jobs for all encoded candidate-search vectors", async ({ page }) => {
  test.setTimeout(240_000);
  await forwardApiToBackend(page, 5002);
  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();

  const jobs = page.locator(".jobs-workspace");
  for (const vector of digestVectors.encoded) {
    await jobs.getByLabel("Target digest").fill(vector.target);
    await jobs.getByLabel("Hash format").fill(vector.algorithm);
    await jobs.locator("#job-salt").fill("");
    await jobs.getByLabel("Candidate values").fill("wrong\n" + vector.password);

    await jobs.getByRole("button", { name: "Create job" }).click();
    await expect(jobs.locator(".success-message")).toContainText("Audit job created:");
    const detail = jobs.locator(".job-detail");
    const status = detail.locator(".detail-pair").filter({ hasText: "Status" });
    await expect(status, vector.algorithm).toContainText("completed", { timeout: 45_000 });
    await expect(
      detail.locator(".detail-pair").filter({ hasText: "Match found" }),
      vector.algorithm
    ).toContainText("Yes");
  }
});

test("Astro completes one mixed Rust hashlist job for all adaptive and salted formats", async ({ page }) => {
  test.setTimeout(120_000);
  await forwardApiToBackend(page, 5002);
  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();

  const adaptiveTargets = digestVectors.adaptive.map((vector) =>
    vector.algorithm + ":" + vector.target
  );
  const saltedTargets = digestVectors.salted.map((vector) =>
    vector.algorithm + ":" + vector.salt + ":" + vector.digest
  );
  const targetEntries = adaptiveTargets.concat(saltedTargets);
  const candidates = Array.from(new Set(
    digestVectors.adaptive.map((vector) => vector.password)
      .concat(digestVectors.salted.map((vector) => vector.password))
      .concat(["wrong"])
  ));

  const targetsName = "live-rust-adaptive-salted-targets-" + Date.now() + ".txt";
  const candidatesName = "live-rust-adaptive-salted-candidates-" + Date.now() + ".txt";
  await page.locator("#hashlist-import-file").setInputFiles({
    name: targetsName,
    mimeType: "text/plain",
    buffer: Buffer.from(targetEntries.join("\n") + "\n")
  });
  await expect(page.locator(".hashlist-import-panel .result-card")).toContainText(String(targetEntries.length));
  await page.getByRole("button", { name: "Save hashlist to backend library" }).click();
  await expect(page.locator(".hashlist-import-panel").getByRole("status")).toContainText("Hashlist saved to the backend library");

  await page.locator(".wordlist-dropzone input").setInputFiles({
    name: candidatesName,
    mimeType: "text/plain",
    buffer: Buffer.from(candidates.join("\n") + "\n")
  });
  await page.getByRole("button", { name: "Save to server library" }).click();
  await expect(page.locator(".wordlist-library-list")).toContainText(candidatesName);

  const jobs = page.locator(".jobs-workspace");
  await jobs.getByLabel("Audit mode").selectOption("hashlist");
  await selectSavedWordlist(jobs.locator("#job-hashlist-file"), targetsName);
  await selectSavedWordlist(jobs.locator("#job-hashlist-candidates"), candidatesName);
  await jobs.locator("#job-algorithm").fill("");
  await jobs.getByRole("button", { name: "Create hashlist job" }).click();
  await expect(jobs.locator(".success-message")).toContainText(
    "Hashlist audit job created for " + targetEntries.length + " targets:"
  );

  const detail = jobs.locator(".job-detail");
  const status = detail.locator(".detail-pair").filter({ hasText: "Status" });
  await expect(status).toContainText("completed", { timeout: 60_000 });
  await expect(detail.getByText("Targets" + targetEntries.length, { exact: true })).toBeVisible();
  await expect(detail.locator(".detail-pair").filter({ hasText: "Matched targets" }))
    .toContainText(String(targetEntries.length));
});

test("Astro completes Rust encoded hashlist jobs for all shared encoded vectors", async ({ page }) => {
  test.setTimeout(120_000);
  await forwardApiToBackend(page, 5002);
  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();

  const targetEntries = digestVectors.encoded.map((vector) =>
    vector.algorithm + ":" + vector.target
  );
  const candidates = Array.from(new Set(
    digestVectors.encoded.map((vector) => vector.password).concat(["wrong"])
  ));

  const targetsName = "live-rust-encoded-targets-" + Date.now() + ".txt";
  const candidatesName = "live-rust-encoded-candidates-" + Date.now() + ".txt";
  await page.locator("#hashlist-import-file").setInputFiles({
    name: targetsName,
    mimeType: "text/plain",
    buffer: Buffer.from(targetEntries.join("\n") + "\n")
  });
  await expect(page.locator(".hashlist-import-panel .result-card"))
    .toContainText(String(targetEntries.length));
  await page.getByRole("button", { name: "Save hashlist to backend library" }).click();
  await expect(page.locator(".hashlist-import-panel").getByRole("status"))
    .toContainText("Hashlist saved to the backend library");

  await page.locator(".wordlist-dropzone input").setInputFiles({
    name: candidatesName,
    mimeType: "text/plain",
    buffer: Buffer.from(candidates.join("\n") + "\n")
  });
  await page.getByRole("button", { name: "Save to server library" }).click();
  await expect(page.locator(".wordlist-library-list")).toContainText(candidatesName);

  const jobs = page.locator(".jobs-workspace");
  await jobs.getByLabel("Audit mode").selectOption("hashlist");
  await selectSavedWordlist(jobs.locator("#job-hashlist-file"), targetsName);
  await selectSavedWordlist(jobs.locator("#job-hashlist-candidates"), candidatesName);
  await jobs.locator("#job-algorithm").fill("");
  await jobs.getByRole("button", { name: "Create hashlist job" }).click();
  await expect(jobs.locator(".success-message")).toContainText(
    "Hashlist audit job created for " + targetEntries.length + " targets:"
  );

  const detail = jobs.locator(".job-detail");
  const status = detail.locator(".detail-pair").filter({ hasText: "Status" });
  await expect(status).toContainText("completed", { timeout: 60_000 });
  await expect(detail.getByText("Targets" + targetEntries.length, { exact: true })).toBeVisible();
  await expect(detail.locator(".detail-pair").filter({ hasText: "Matched targets" }))
    .toContainText(String(targetEntries.length));
});

test("Astro rejects malformed and over-limit Rust hashlist inputs", async ({ page }) => {
  test.setTimeout(120_000);
  await forwardApiToBackend(page, 5002);
  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();

  const bcryptAlphabet = "./abcdefghijklmnopqrstuvwxyz0123456789";
  const makeBcryptTarget = (index: number) => {
    let value = index;
    let salt = "";
    for (let position = 0; position < 22; position += 1) {
      salt = bcryptAlphabet[value % bcryptAlphabet.length] + salt;
      value = Math.floor(value / bcryptAlphabet.length);
    }
    return "$2a$05$" + salt + "E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW";
  };

  const adaptiveTargets = Array.from({ length: 129 }, (_, index) =>
    "bcrypt:" + makeBcryptTarget(index)
  );
  const saltedTargets = Array.from({ length: 129 }, (_, index) =>
    "sha256_pass_salt:pepper:" + index.toString(16).padStart(64, "0")
  );
  const oneEncodedTarget = ["argon2:" + legacyProtocolVectors.argon2.targets[0]];
  const malformedAdaptiveTarget = ["bcrypt:not-a-valid-bcrypt"];
  const smallCandidates = ["not-a-match"];
  const oversizedCandidates = Array.from({ length: 129 }, (_, index) => "candidate-" + index);

  const saveHashlist = async (name: string, lines: string[]) => {
    await page.locator("#hashlist-import-file").setInputFiles({
      name,
      mimeType: "text/plain",
      buffer: Buffer.from(lines.join("\n") + "\n")
    });
    await expect(page.locator(".hashlist-import-panel .result-card")).toContainText(String(lines.length));
    await page.getByRole("button", { name: "Save hashlist to backend library" }).click();
    await expect(page.locator(".hashlist-import-panel").getByRole("status"))
      .toContainText("Hashlist saved to the backend library");
  };
  const saveCandidates = async (name: string, lines: string[]) => {
    await page.locator(".wordlist-dropzone input").setInputFiles({
      name,
      mimeType: "text/plain",
      buffer: Buffer.from(lines.join("\n") + "\n")
    });
    await page.getByRole("button", { name: "Save to server library" }).click();
    await expect(page.locator(".wordlist-library-list")).toContainText(name);
  };

  const adaptiveLimitName = "live-rust-adaptive-target-limit-" + Date.now() + ".txt";
  const saltedLimitName = "live-rust-salted-target-limit-" + Date.now() + ".txt";
  const encodedOneName = "live-rust-encoded-one-target-" + Date.now() + ".txt";
  const malformedName = "live-rust-malformed-adaptive-" + Date.now() + ".txt";
  const malformedRawName = "live-rust-malformed-raw-" + Date.now() + ".txt";
  const unsupportedAlgorithmName = "live-rust-unsupported-algorithm-" + Date.now() + ".txt";
  const malformedSaltedName = "live-rust-malformed-salted-" + Date.now() + ".txt";
  const emptySaltName = "live-rust-empty-salt-" + Date.now() + ".txt";
  const malformedPbkdf2Name = "live-rust-malformed-pbkdf2-" + Date.now() + ".txt";
  const malformedEncodedTargets = Array.from(
    new Set(digestVectors.encoded.map((vector) => vector.algorithm)),
    (algorithm) => [algorithm, "not-a-valid-encoded-target"]
  );
  const malformedEncodedNames = malformedEncodedTargets.map(([algorithm]) =>
    "live-rust-malformed-" + algorithm + "-" + Date.now() + ".txt"
  );
  const smallCandidatesName = "live-rust-small-candidates-" + Date.now() + ".txt";
  const largeCandidatesName = "live-rust-large-candidates-" + Date.now() + ".txt";

  await saveHashlist(adaptiveLimitName, adaptiveTargets);
  await saveHashlist(saltedLimitName, saltedTargets);
  await saveHashlist(encodedOneName, oneEncodedTarget);
  await saveHashlist(malformedName, malformedAdaptiveTarget);
  await saveHashlist(malformedRawName, ["sha256:not-a-hex-digest"]);
  await saveHashlist(unsupportedAlgorithmName, ["not-a-real-algorithm:abcd"]);
  await saveHashlist(malformedSaltedName, ["sha256_pass_salt:pepper:not-a-hex-digest"]);
  await saveHashlist(emptySaltName, ["sha256_pass_salt::" + "0".repeat(64)]);
  await saveHashlist(malformedPbkdf2Name, ["pbkdf2_sha256:not-a-phc-target"]);
  for (const [index, [algorithm, target]] of malformedEncodedTargets.entries()) {
    await saveHashlist(malformedEncodedNames[index], [algorithm + ":" + target]);
  }
  await saveCandidates(smallCandidatesName, smallCandidates);
  await saveCandidates(largeCandidatesName, oversizedCandidates);

  const jobs = page.locator(".jobs-workspace");
  await jobs.getByLabel("Audit mode").selectOption("hashlist");
  const submitHashlist = async (targetName: string, candidateName: string) => {
    await selectSavedWordlist(jobs.locator("#job-hashlist-file"), targetName);
    await selectSavedWordlist(jobs.locator("#job-hashlist-candidates"), candidateName);
    await jobs.locator("#job-algorithm").fill("");
    const responsePromise = page.waitForResponse((response) =>
      response.url().includes("/api/v1/jobs") && response.request().method() === "POST"
    );
    await jobs.getByRole("button", { name: "Create hashlist job" }).click();
    return (await responsePromise).status();
  };

  expect(await submitHashlist(adaptiveLimitName, smallCandidatesName)).toBe(400);
  expect(await submitHashlist(saltedLimitName, smallCandidatesName)).toBe(400);
  expect(await submitHashlist(encodedOneName, largeCandidatesName)).toBe(400);
  expect(await submitHashlist(malformedName, smallCandidatesName)).toBe(400);
  expect(await submitHashlist(malformedRawName, smallCandidatesName)).toBe(400);
  expect(await submitHashlist(unsupportedAlgorithmName, smallCandidatesName)).toBe(400);
  expect(await submitHashlist(malformedSaltedName, smallCandidatesName)).toBe(400);
  expect(await submitHashlist(emptySaltName, smallCandidatesName)).toBe(400);
  expect(await submitHashlist(malformedPbkdf2Name, smallCandidatesName)).toBe(400);
  for (const name of malformedEncodedNames) {
    expect(await submitHashlist(name, smallCandidatesName)).toBe(400);
  }

  // The Rust adaptive-candidate boundary is inclusive at 128; prove the
  // immediately adjacent valid request is accepted, then cancel it promptly.
  const boundary = await page.evaluate(async ({ target, candidates }) => {
    const suffix = Date.now();
    const save = async (name: string, content: string) => {
      const response = await fetch("/api/v1/wordlists", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name, content })
      });
      const payload = await response.json();
      if (response.status !== 201 || typeof payload.id !== "string") {
        throw new Error("Could not save Rust adaptive-boundary fixture: " + response.status);
      }
      return payload.id as string;
    };
    const hashlistId = await save(
      "live-rust-adaptive-boundary-target-" + suffix + ".txt",
      "bcrypt:" + target + "\n"
    );
    const candidateId = await save(
      "live-rust-adaptive-boundary-candidates-" + suffix + ".txt",
      candidates.join("\n") + "\n"
    );
    const createdResponse = await fetch("/api/v1/jobs/hashlist", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ hashlist_wordlist_id: hashlistId, wordlist_id: candidateId })
    });
    const created = await createdResponse.json();
    let cancelStatus = 0;
    if (createdResponse.status === 200 && typeof created.id === "string") {
      const cancelled = await fetch("/api/v1/jobs/" + encodeURIComponent(created.id) + "/cancel", {
        method: "POST"
      });
      cancelStatus = cancelled.status;
    }
    return { createStatus: createdResponse.status, cancelStatus, error: created.error };
  }, {
    target: makeBcryptTarget(0).replace("$2a$05$", "$2a$12$"),
    candidates: Array.from({ length: 128 }, (_, index) => "adaptive-boundary-" + index)
  });
  expect(boundary.createStatus, JSON.stringify(boundary)).toBe(200);
  expect([200, 409]).toContain(boundary.cancelStatus);
});

test("Rust API rejects a saved hashlist above the unique-target limit", async ({ page }) => {
  test.setTimeout(120_000);
  await forwardApiToBackend(page, 5002);
  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();

  const status = await page.evaluate(async () => {
    const suffix = Date.now();
    const content = Array.from(
      { length: 100_001 },
      (_, index) => "sha256:" + index.toString(16).padStart(64, "0")
    ).join("\n") + "\n";
    const save = async (name: string, value: string) => {
      const response = await fetch("/api/v1/wordlists", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name, content: value })
      });
      const body = await response.json();
      if (response.status !== 201 || typeof body.id !== "string") {
        throw new Error("Could not save over-limit Rust hashlist: " + response.status);
      }
      return body.id as string;
    };
    const hashlistId = await save("live-rust-over-limit-" + suffix + ".txt", content);
    const candidateId = await save("live-rust-over-limit-candidates-" + suffix + ".txt", "no-match\n");
    const response = await fetch("/api/v1/jobs/hashlist", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        hashlist_wordlist_id: hashlistId,
        wordlist_id: candidateId
      })
    });
    return response.status;
  });

  expect(status).toBe(400);
});

test("Rust wordlist API enforces the 10 MiB saved-input boundary", async ({ page }) => {
  test.setTimeout(120_000);
  await forwardApiToBackend(page, 5002);
  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();

  const status = await page.evaluate(async () => {
    const response = await fetch("/api/v1/wordlists", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "live-rust-over-byte-limit.txt",
        content: "x".repeat(10 * 1024 * 1024 + 1)
      })
    });
    return response.status;
  });

  expect(status).toBe(400);
});

test("Python hashlist start rejects invalid saved-input and configuration payloads", async ({ page }) => {
  await forwardApiToBackend(page, 5001, true);
  await page.goto("/");
  await expect(page.getByText("Connected · python")).toBeVisible();

  const checks = await page.evaluate(async () => {
    const hashlistId = "11111111111111111111111111111111";
    const candidateId = "22222222222222222222222222222222";
    const post = async (payload: Record<string, unknown>) => {
      const response = await fetch("/api/v1/jobs/hashlist", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });
      return response.status;
    };
    const base = { hashlist_wordlist_id: hashlistId, wordlist_id: candidateId };
    return {
      malformedHashlistId: await post({ ...base, hashlist_wordlist_id: "../outside" }),
      sameSavedFileId: await post({ ...base, wordlist_id: hashlistId }),
      missingSavedFiles: await post(base),
      invalidAlgorithmType: await post({ ...base, algorithm: 42 }),
      oversizedAlgorithm: await post({ ...base, algorithm: "x".repeat(65) }),
      oversizedSalt: await post({ ...base, salt: "s".repeat(257) }),
      invalidSaltPosition: await post({ ...base, salt_pos: "middle" }),
      invalidRulesContainer: await post({ ...base, rules: "all" }),
      invalidRuleType: await post({ ...base, rules: ["capitalize", 7] })
    };
  });

  expect(checks).toEqual({
    malformedHashlistId: 400,
    sameSavedFileId: 400,
    missingSavedFiles: 404,
    invalidAlgorithmType: 400,
    oversizedAlgorithm: 400,
    oversizedSalt: 400,
    invalidSaltPosition: 400,
    invalidRulesContainer: 400,
    invalidRuleType: 400
  });
});

test("Python and Rust single-target APIs enforce 128-candidate limits across adaptive and encoded formats", async ({ page }) => {
  test.setTimeout(240_000);
  const vectors = [
    ...digestVectors.adaptive.map((vector) => ({ algorithm: vector.algorithm, target: vector.target })),
    ...digestVectors.encoded.map((vector) => ({ algorithm: vector.algorithm, target: vector.target }))
  ];
  const candidates = Array.from({ length: 129 }, (_, index) => "limit-candidate-" + index);

  await forwardApiToBackend(page, 5001, true);
  await page.goto("/");
  await expect(page.getByText("Connected · python")).toBeVisible();
  const python = await page.evaluate(async ({ vectors, candidates }) => {
    const suffix = Date.now();
    const savedResponse = await fetch("/api/v1/wordlists", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "live-python-single-target-limit-" + suffix + ".txt",
        content: candidates.join("\n") + "\n"
      })
    });
    const saved = await savedResponse.json();
    if (savedResponse.status !== 201 || typeof saved.id !== "string") {
      throw new Error("Could not save Python single-target candidate boundary list: " + savedResponse.status);
    }
    const results = [];
    for (const vector of vectors) {
      const response = await fetch("/api/v1/jobs", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          hash: vector.target,
          algorithm: vector.algorithm,
          wordlist_id: saved.id
        })
      });
      results.push({
        algorithm: vector.algorithm,
        status: response.status,
        payload: await response.json()
      });
    }
    return { savedStatus: savedResponse.status, results };
  }, { vectors, candidates });
  expect(python.savedStatus).toBe(201);
  expect(python.results).toHaveLength(vectors.length);
  for (const result of python.results) {
    expect(result.status, result.algorithm).toBe(400);
    expect(result.payload.api_version, result.algorithm).toBe(1);
    expect(result.payload.backend, result.algorithm).toBe("python");
    expect(String(result.payload.error), result.algorithm).toContain("128");
  }

  await page.unrouteAll({ behavior: "wait" });
  await forwardApiToBackend(page, 5002);
  await page.reload();
  await expect(page.getByText("Connected · rust")).toBeVisible();
  const rust = await page.evaluate(async ({ vectors, candidates }) => {
    const results = [];
    for (const vector of vectors) {
      const response = await fetch("/api/v1/jobs", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          algorithm: vector.algorithm,
          target: vector.target,
          candidates
        })
      });
      results.push({
        algorithm: vector.algorithm,
        status: response.status,
        payload: await response.json()
      });
    }
    return results;
  }, { vectors, candidates });
  expect(rust).toHaveLength(vectors.length);
  for (const result of rust) {
    expect(result.status, result.algorithm).toBe(400);
    expect(result.payload.api_version, result.algorithm).toBe(1);
    // Rust's shared v1 error envelope intentionally guarantees api_version + error only.
    expect(String(result.payload.error), result.algorithm).toContain("128");
  }
});
test("Python hashlist start validates raw/salted inputs and rejects every encoded mixed-list format", async ({ page }) => {
  await forwardApiToBackend(page, 5001, true);
  await page.goto("/");
  await expect(page.getByText("Connected · python")).toBeVisible();

  const encodedCases = digestVectors.encoded.map((vector) => ({
    algorithm: vector.algorithm,
    target: vector.target
  }));
  const results = await page.evaluate(async (encodedFormats) => {
    const suffix = Date.now();
    const save = async (name: string, content: string) => {
      const response = await fetch("/api/v1/wordlists", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name, content })
      });
      const body = await response.json();
      if (response.status !== 201 || typeof body.id !== "string") {
        throw new Error("Could not save live hashlist fixture: " + response.status);
      }
      return body.id as string;
    };
    const candidateId = await save("live-python-validation-candidates-" + suffix + ".txt", "dragon\n");
    const fixtures = [
      { key: "malformedDigest", content: "sha256:not-a-hex-digest\n", algorithm: "" },
      { key: "adaptiveInMixedList", content: "bcrypt:not-a-valid-bcrypt-hash\n", algorithm: "" },
      { key: "saltedInMixedList", content: "sha256_pass_salt:not-a-valid-salted-hash\n", algorithm: "" },
      { key: "malformedSaltedDigest", content: "sha256_pass_salt:pepper:not-a-hex-digest\n", algorithm: "" },
      { key: "emptySalt", content: "sha256_pass_salt::" + "0".repeat(64) + "\n", algorithm: "" },
      { key: "malformedPbkdf2", content: "pbkdf2_sha256:not-a-phc-target\n", algorithm: "" },
      { key: "malformedLegacyDigest", content: "not-a-hex-digest\n", algorithm: "sha256" },
      { key: "unsupportedPrefix", content: "not-a-real-algorithm:abcd\n", algorithm: "" }
    ];
    const statuses: Record<string, number> = {};
    for (const fixture of fixtures) {
      const hashlistId = await save(
        "live-python-validation-" + fixture.key + "-" + suffix + ".txt",
        fixture.content
      );
      const response = await fetch("/api/v1/jobs/hashlist", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          hashlist_wordlist_id: hashlistId,
          wordlist_id: candidateId,
          algorithm: fixture.algorithm
        })
      });
      statuses[fixture.key] = response.status;
    }

    const encodedFormatStatuses: number[] = [];
    for (const [index, fixture] of encodedFormats.entries()) {
      const hashlistId = await save(
        "live-python-encoded-hashlist-unsupported-" + index + "-" + suffix + ".txt",
        fixture.algorithm + ":" + fixture.target + "\n"
      );
      const response = await fetch("/api/v1/jobs/hashlist", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          hashlist_wordlist_id: hashlistId,
          wordlist_id: candidateId,
          algorithm: ""
        })
      });
      encodedFormatStatuses.push(response.status);
    }

    const lmCandidateId = await save(
      "live-python-lm-limit-candidates-" + suffix + ".txt",
      Array.from({ length: 129 }, (_, index) => "lm-candidate-" + index).join("\n") + "\n"
    );
    const lmHashlistId = await save(
      "live-python-lm-limit-target-" + suffix + ".txt",
      "lm:" + "0".repeat(32) + "\n"
    );
    const lmLimitResponse = await fetch("/api/v1/jobs/hashlist", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        hashlist_wordlist_id: lmHashlistId,
        wordlist_id: lmCandidateId,
        algorithm: ""
      })
    });
    statuses.lmCandidateLimit = lmLimitResponse.status;

    const lmBoundaryCandidateId = await save(
      "live-python-lm-boundary-candidates-" + suffix + ".txt",
      Array.from({ length: 128 }, (_, index) => "lm-boundary-" + index).join("\n") + "\n"
    );
    const lmBoundaryResponse = await fetch("/api/v1/jobs/hashlist", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        hashlist_wordlist_id: lmHashlistId,
        wordlist_id: lmBoundaryCandidateId,
        algorithm: ""
      })
    });
    statuses.lmCandidateBoundary = lmBoundaryResponse.status;
    if (lmBoundaryResponse.status === 202) await fetch("/stop", { method: "POST" });
    return { ...statuses, encodedFormatStatuses };
  }, encodedCases);

  expect(results).toMatchObject({
    malformedDigest: 400,
    adaptiveInMixedList: 400,
    saltedInMixedList: 400,
    malformedSaltedDigest: 400,
    emptySalt: 400,
    malformedPbkdf2: 400,
    malformedLegacyDigest: 400,
    unsupportedPrefix: 400,
    lmCandidateLimit: 400,
    lmCandidateBoundary: 202
  });
  expect(results.encodedFormatStatuses).toEqual(Array(20).fill(400));
});test("Python hashlist session can be stopped while processing a full-size saved candidate list", async ({ page }) => {
  test.setTimeout(60_000);
  await forwardApiToBackend(page, 5001, true);
  await page.goto("/");
  await expect(page.getByText("Connected · python")).toBeVisible();

  const targetCandidate = "candidate-249999-abcdefghijklmnop";
  const targetDigest = createHash("sha3-512").update(targetCandidate).digest("hex");
  const result = await page.evaluate(async ({ targetDigest }) => {
    const suffix = Date.now();
    const candidates = Array.from(
      { length: 250_000 },
      (_, index) => "candidate-" + index.toString().padStart(6, "0") + "-abcdefghijklmnop"
    );
    const digest = targetDigest;
    const save = async (name: string, content: string) => {
      const response = await fetch("/api/v1/wordlists", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name, content })
      });
      const body = await response.json();
      if (response.status !== 201 || typeof body.id !== "string") {
        throw new Error("Could not save Python cancellation fixture: " + response.status);
      }
      return body.id as string;
    };
    const hashlistId = await save("live-python-cancel-target-" + suffix + ".txt", digest + "\n");
    const candidateId = await save("live-python-cancel-candidates-" + suffix + ".txt", candidates.join("\n") + "\n");
    const started = await fetch("/api/v1/jobs/hashlist", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        hashlist_wordlist_id: hashlistId,
        wordlist_id: candidateId,
        algorithm: "sha3_512"
      })
    });
    const startPayload = await started.json();
    if (started.status !== 202) {
      return { startStatus: started.status, startPayload, stopStatus: 0, finalStatus: "not-started" };
    }
    const stopped = await fetch("/stop", { method: "POST" });
    let session: any = { status: "unknown", progress: { completed: 0, total: 0 } };
    const deadline = Date.now() + 10_000;
    while (Date.now() < deadline) {
      const response = await fetch("/api/v1/session", { cache: "no-store" });
      const body = await response.json();
      session = body.session ?? session;
      if (["completed", "failed", "cancelled"].includes(session.status)) break;
      await new Promise((resolve) => setTimeout(resolve, 25));
    }
    return {
      startStatus: started.status,
      startPayload,
      jobId: startPayload.id,
      stopStatus: stopped.status,
      finalStatus: session.status,
      completed: session.progress?.completed,
      total: session.progress?.total
    };
  }, { targetDigest });

  expect(result.startStatus, JSON.stringify(result)).toBe(202);
  expect(result.stopStatus, JSON.stringify(result)).toBe(200);
  expect(result.finalStatus, JSON.stringify(result)).toBe("cancelled");
  expect(result.completed, JSON.stringify(result)).toBeLessThan(result.total);

  const panel = page.locator(".python-session-panel");
  // The test starts the job through fetch rather than the UI. Wait until the
  // polling UI has switched away from any previous job before discarding.
  const jobIdMetric = panel.locator(".python-session-metrics .detail-pair")
    .filter({ hasText: "Job ID" }).locator("strong");
  await expect(jobIdMetric).toHaveText(result.jobId, { timeout: 15_000 });
  await expect.poll(async () => page.evaluate(async (id) => {
    const response = await fetch("/api/v1/jobs/" + id + "/checkpoint", { cache: "no-store" });
    const payload = await response.json();
    return { status: response.status, available: payload.checkpoint?.available, jobId: payload.checkpoint?.job_id };
  }, result.jobId), { timeout: 15_000 }).toEqual({
    status: 200, available: true, jobId: result.jobId
  });
  await expect(panel.getByRole("button", { name: "Discard checkpoint" })).toBeVisible({ timeout: 15_000 });
  await panel.getByRole("button", { name: "Discard checkpoint" }).click();
  const confirmDialog = panel.getByRole("alertdialog");
  await expect(confirmDialog).toContainText("Discard the saved Python checkpoint");
  await confirmDialog.getByRole("button", { name: "Confirm discard" }).click();
  await expect(panel.locator(".success-message")).toContainText("Saved checkpoint discarded.", { timeout: 15_000 });
  await expect(panel.locator(".checkpoint-card")).toContainText("No validated checkpoint is currently available.");
});

test("Python and Rust hashlist APIs canonicalize aliases and deduplicate real audit targets", async ({ page }) => {
  test.setTimeout(120_000);
  const targetDigest = createHash("sha256").update("dragon").digest("hex");
  const targetContent = "sha256:" + targetDigest + "\nSHA-256:" + targetDigest.toUpperCase() + "\n";
  const candidateContent = "wrong\ndragon\n";

  await forwardApiToBackend(page, 5001, true);
  await page.goto("/");
  await expect(page.getByText("Connected · python")).toBeVisible();

  const python = await page.evaluate(async ({ targetContent, candidateContent }) => {
    const save = async (name: string, content: string) => {
      const response = await fetch("/api/v1/wordlists", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name, content })
      });
      const body = await response.json();
      if (response.status !== 201 || typeof body.id !== "string") {
        throw new Error("Python alias fixture save failed: " + response.status);
      }
      return body.id as string;
    };
    const suffix = Date.now();
    const hashlistId = await save("live-python-alias-targets-" + suffix + ".txt", targetContent);
    const candidateId = await save("live-python-alias-candidates-" + suffix + ".txt", candidateContent);
    const started = await fetch("/api/v1/jobs/hashlist", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        hashlist_wordlist_id: hashlistId,
        wordlist_id: candidateId,
        algorithm: ""
      })
    });
    const start = await started.json();
    let session: any = { status: "unknown", target_count: 0, match_count: 0 };
    const deadline = Date.now() + 10_000;
    while (Date.now() < deadline) {
      const response = await fetch("/api/v1/session", { cache: "no-store" });
      const body = await response.json();
      session = body.session ?? session;
      if (["completed", "failed", "cancelled"].includes(session.status)) break;
      await new Promise((resolve) => setTimeout(resolve, 25));
    }
    return {
      startStatus: started.status,
      targetCount: start.target_count,
      algorithms: start.algorithms,
      finalStatus: session.status,
      matchCount: session.match_count
    };
  }, { targetContent, candidateContent });

  expect(python.startStatus, JSON.stringify(python)).toBe(202);
  expect(python.targetCount, JSON.stringify(python)).toBe(1);
  expect(python.algorithms, JSON.stringify(python)).toEqual(["sha256"]);
  expect(python.finalStatus, JSON.stringify(python)).toBe("completed");
  expect(python.matchCount, JSON.stringify(python)).toBe(1);

  await page.unrouteAll({ behavior: "ignoreErrors" });
  await forwardApiToBackend(page, 5002);
  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();

  const rust = await page.evaluate(async ({ targetContent, candidateContent }) => {
    const save = async (name: string, content: string) => {
      const response = await fetch("/api/v1/wordlists", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name, content })
      });
      const body = await response.json();
      if (response.status !== 201 || typeof body.id !== "string") {
        throw new Error("Rust alias fixture save failed: " + response.status);
      }
      return body.id as string;
    };
    const suffix = Date.now();
    const hashlistId = await save("live-rust-alias-targets-" + suffix + ".txt", targetContent);
    const candidateId = await save("live-rust-alias-candidates-" + suffix + ".txt", candidateContent);
    const createdResponse = await fetch("/api/v1/jobs/hashlist", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        hashlist_wordlist_id: hashlistId,
        wordlist_id: candidateId
      })
    });
    const created = await createdResponse.json();
    let status: any = { status: "unknown", target_count: 0, matched_count: 0 };
    if (createdResponse.status !== 200 || typeof created.id !== "string") {
      return {
        createStatus: createdResponse.status,
        targetCount: created.target_count,
        finalStatus: status.status,
        matchedCount: status.matched_count,
        error: created.error
      };
    }
    const deadline = Date.now() + 10_000;
    while (Date.now() < deadline) {
      const response = await fetch("/api/v1/jobs/" + encodeURIComponent(created.id), { cache: "no-store" });
      status = await response.json();
      if (["completed", "failed", "cancelled"].includes(status.status)) break;
      await new Promise((resolve) => setTimeout(resolve, 25));
    }
    return {
      createStatus: createdResponse.status,
      targetCount: created.target_count,
      finalStatus: status.status,
      matchedCount: status.matched_count,
      error: status.error
    };
  }, { targetContent, candidateContent });

  expect(rust.createStatus, JSON.stringify(rust)).toBe(200);
  expect(rust.targetCount, JSON.stringify(rust)).toBe(1);
  expect(rust.finalStatus, JSON.stringify(rust)).toBe("completed");
  expect(rust.matchedCount, JSON.stringify(rust)).toBe(1);
});

test("Python API rejects a saved hashlist above the unique-target limit", async ({ page }) => {
  test.setTimeout(120_000);
  await forwardApiToBackend(page, 5001, true);
  await page.goto("/");
  await expect(page.getByText("Connected · python")).toBeVisible();

  const status = await page.evaluate(async () => {
    const suffix = Date.now();
    const content = Array.from(
      { length: 100_001 },
      (_, index) => "sha256:" + index.toString(16).padStart(64, "0")
    ).join("\n") + "\n";
    const save = async (name: string, value: string) => {
      const response = await fetch("/api/v1/wordlists", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name, content: value })
      });
      const body = await response.json();
      if (response.status !== 201 || typeof body.id !== "string") {
        throw new Error("Could not save over-limit Python hashlist: " + response.status);
      }
      return body.id as string;
    };
    const hashlistId = await save("live-python-over-limit-" + suffix + ".txt", content);
    const candidateId = await save("live-python-over-limit-candidates-" + suffix + ".txt", "no-match\n");
    const response = await fetch("/api/v1/jobs/hashlist", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        hashlist_wordlist_id: hashlistId,
        wordlist_id: candidateId,
        algorithm: ""
      })
    });
    return response.status;
  });

  expect(status).toBe(400);
});

test("Python wordlist API enforces the 10 MiB saved-input boundary", async ({ page }) => {
  test.setTimeout(120_000);
  await forwardApiToBackend(page, 5001, true);
  await page.goto("/");
  await expect(page.getByText("Connected · python")).toBeVisible();

  const status = await page.evaluate(async () => {
    const response = await fetch("/api/v1/wordlists", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "live-python-over-byte-limit.txt",
        content: "x".repeat(10 * 1024 * 1024 + 1)
      })
    });
    return response.status;
  });

  expect(status).toBe(400);
});

test("Astro completes Python single-target audits for adaptive and all encoded vectors", async ({ page }) => {
  test.setTimeout(240_000);
  await forwardApiToBackend(page, 5001, true);
  await page.goto("/");
  await expect(page.getByText("Connected · python")).toBeVisible();

  const identifyField = page.locator("#identify-hash");
  await identifyField.fill(legacyProtocolVectors.kerberos.asrep);
  await expect(identifyField).toHaveValue(legacyProtocolVectors.kerberos.asrep);
  await page.getByRole("button", { name: "Identify format" }).click();
  await expect(page.locator(".identify-result-list")).toContainText("krb5asrep");

  const cases = [
    ...digestVectors.adaptive.map((vector) => ({
      algorithm: vector.algorithm,
      target: vector.target,
      plaintext: vector.password
    })),
    ...digestVectors.encoded.map((vector) => ({
      algorithm: vector.algorithm,
      target: vector.target,
      plaintext: vector.password
    }))
  ];
  const candidates = Array.from(new Set([
    legacyProtocolVectors.wrong_candidate,
    ...cases.map((item) => item.plaintext)
  ]));
  const candidatesName = "live-python-encoded-candidates-" + Date.now() + ".txt";

  await page.locator(".wordlist-dropzone input").setInputFiles({
    name: candidatesName,
    mimeType: "text/plain",
    buffer: Buffer.from(candidates.join("\n") + "\n")
  });
  await page.getByRole("button", { name: "Save to server library" }).click();
  await expect(page.locator(".wordlist-library-list")).toContainText(candidatesName);

  const panel = page.locator(".python-session-panel");
  await panel.locator("#python-session-mode").selectOption("single");
  await selectSavedWordlist(panel.locator("#python-session-wordlist"), candidatesName);

  const jobIdPair = panel.locator(".python-session-metrics .detail-pair").filter({ hasText: "Job ID" });
  let previousJobId = (await jobIdPair.textContent()) || "";
  for (const item of cases) {
    await panel.locator("#python-session-hash").fill(item.target);
    await panel.locator("#python-session-algorithm").fill(item.algorithm);
    await panel.getByRole("button", { name: "Start Python audit" }).click();
    await expect(panel.locator(".success-message")).toContainText("Python audit session started.");
    if (previousJobId && !previousJobId.includes("—")) {
      await expect(jobIdPair).not.toHaveText(previousJobId, { timeout: 15_000 });
    }
    await expect(panel.locator(".panel-head .tag")).toHaveText("completed", { timeout: 30_000 });
    await expect(
      panel.locator(".python-session-metrics .detail-pair").filter({ hasText: "Match found" })
    ).toContainText("Yes");
    const attemptsText = await panel
      .locator(".python-session-metrics .detail-pair")
      .filter({ hasText: "Attempts" })
      .textContent();
    expect(Number((attemptsText || "").replace("Attempts", "").trim())).toBeGreaterThan(0);
    previousJobId = (await jobIdPair.textContent()) || "";
  }
});

test("Astro completes a real Python multi-target hashlist audit", async ({ page }) => {
  test.setTimeout(60_000);
  await forwardApiToBackend(page, 5001, true);
  await page.goto("/");
  await expect(page.getByText("Connected · python")).toBeVisible();

  const targetsName = "live-python-targets-" + Date.now() + ".txt";
  const candidatesName = "live-python-candidates-" + Date.now() + ".txt";
  const unmatchedDigest = createHash("sha256").update("not-in-candidates").digest("hex");
  await page.locator("#hashlist-import-file").setInputFiles({
    name: targetsName,
    mimeType: "text/plain",
    buffer: Buffer.from("sha256:" + digest + "\nsha256:" + unmatchedDigest + "\n")
  });
  await expect(page.locator(".hashlist-import-panel .result-card")).toContainText("2");
  await page.getByRole("button", { name: "Save hashlist to backend library" }).click();
  await expect(page.locator(".hashlist-import-panel").getByRole("status")).toContainText("Hashlist saved to the backend library");

  await page.locator(".wordlist-dropzone input").setInputFiles({
    name: candidatesName, mimeType: "text/plain", buffer: Buffer.from("wrong\ndragon\n")
  });
  await page.getByRole("button", { name: "Save to server library" }).click();
  await expect(page.locator(".wordlist-library-list")).toContainText(candidatesName);

  const panel = page.locator(".python-session-panel");
  await panel.getByLabel("Audit mode").selectOption("hashlist");
  await selectSavedWordlist(panel.locator("#python-session-hashlist"), targetsName);
  await selectSavedWordlist(panel.locator("#python-session-hashlist-wordlist"), candidatesName);
  await panel.locator("#python-session-algorithm").fill("sha256");
  await panel.getByRole("button", { name: "Start Python hashlist audit" }).click();
  await expect(panel.locator(".success-message")).toContainText("Python hashlist audit started for 2 targets.");
  await expect(panel.locator(".panel-head .tag")).toHaveText("completed", { timeout: 45_000 });
  await expect(panel.getByText("Targets2", { exact: true })).toBeVisible();
  await expect(panel.locator(".python-session-metrics .detail-pair").filter({ hasText: "Matched targets" })).toContainText("1");
});

test("Astro completes a mixed Python hashlist audit across all 17 raw digest formats", async ({ page }) => {
  test.setTimeout(90_000);
  await forwardApiToBackend(page, 5001, true);
  await page.goto("/");
  await expect(page.getByText("Connected · python")).toBeVisible();

  const targetsName = "live-python-all-raw-targets-" + Date.now() + ".txt";
  const candidatesName = "live-python-all-raw-candidates-" + Date.now() + ".txt";
  const unmatchedDigest = createHash("sha256").update("not-in-candidates").digest("hex");
  const targetEntries = rawDigestVectors
    .map((vector) => vector.algorithm + ":" + vector.digest)
    .concat(["sha256:" + unmatchedDigest]);
  await page.locator("#hashlist-import-file").setInputFiles({
    name: targetsName,
    mimeType: "text/plain",
    buffer: Buffer.from(targetEntries.join("\n") + "\n")
  });
  await expect(page.locator(".hashlist-import-panel .result-card"))
    .toContainText(String(targetEntries.length));
  await page.getByRole("button", { name: "Save hashlist to backend library" }).click();
  await expect(page.locator(".hashlist-import-panel").getByRole("status"))
    .toContainText("Hashlist saved to the backend library");

  await page.locator(".wordlist-dropzone input").setInputFiles({
    name: candidatesName,
    mimeType: "text/plain",
    buffer: Buffer.from("wrong\npassword\n")
  });
  await page.getByRole("button", { name: "Save to server library" }).click();
  await expect(page.locator(".wordlist-library-list")).toContainText(candidatesName);

  const panel = page.locator(".python-session-panel");
  await panel.getByLabel("Audit mode").selectOption("hashlist");
  await selectSavedWordlist(panel.locator("#python-session-hashlist"), targetsName);
  await selectSavedWordlist(panel.locator("#python-session-hashlist-wordlist"), candidatesName);
  await panel.locator("#python-session-algorithm").fill("");
  await panel.getByRole("button", { name: "Start Python hashlist audit" }).click();
  await expect(panel.locator(".success-message"))
    .toContainText("Python hashlist audit started for " + targetEntries.length + " targets.");
  await expect(panel.locator(".panel-head .tag")).toHaveText("completed", { timeout: 60_000 });
  await expect(panel.getByText("Targets" + targetEntries.length, { exact: true })).toBeVisible();
  await expect(
    panel.locator(".python-session-metrics .detail-pair").filter({ hasText: "Matched targets" })
  ).toContainText(String(rawDigestVectors.length));
});

test("Astro completes a Rust mixed hashlist audit across all 17 raw digest formats", async ({ page }) => {
  test.setTimeout(90_000);
  await forwardApiToBackend(page, 5002);
  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();

  const targetsName = "live-rust-all-raw-targets-" + Date.now() + ".txt";
  const candidatesName = "live-rust-all-raw-candidates-" + Date.now() + ".txt";
  const unmatchedDigest = createHash("sha256").update("not-in-candidates").digest("hex");
  const targetEntries = rawDigestVectors
    .map((vector) => vector.algorithm + ":" + vector.digest)
    .concat(["sha256:" + unmatchedDigest]);
  await page.locator("#hashlist-import-file").setInputFiles({
    name: targetsName,
    mimeType: "text/plain",
    buffer: Buffer.from(targetEntries.join("\n") + "\n")
  });
  await expect(page.locator(".hashlist-import-panel .result-card"))
    .toContainText(String(targetEntries.length));
  await page.getByRole("button", { name: "Save hashlist to backend library" }).click();
  await expect(page.locator(".hashlist-import-panel").getByRole("status"))
    .toContainText("Hashlist saved to the backend library");

  await page.locator(".wordlist-dropzone input").setInputFiles({
    name: candidatesName,
    mimeType: "text/plain",
    buffer: Buffer.from("wrong\npassword\n")
  });
  await page.getByRole("button", { name: "Save to server library" }).click();
  await expect(page.locator(".wordlist-library-list")).toContainText(candidatesName);

  const jobs = page.locator(".jobs-workspace");
  await jobs.getByLabel("Audit mode").selectOption("hashlist");
  await selectSavedWordlist(jobs.locator("#job-hashlist-file"), targetsName);
  await selectSavedWordlist(jobs.locator("#job-hashlist-candidates"), candidatesName);
  await jobs.locator("#job-algorithm").fill("");
  await jobs.getByRole("button", { name: "Create hashlist job" }).click();
  await expect(jobs.locator(".success-message"))
    .toContainText("Hashlist audit job created for " + targetEntries.length + " targets:");
  const status = jobs.locator(".job-detail .detail-pair").filter({ hasText: "Status" });
  await expect(status).toContainText("completed", { timeout: 60_000 });
  await expect(jobs.getByText("Targets" + targetEntries.length, { exact: true })).toBeVisible();
  await expect(
    jobs.locator(".job-detail .detail-pair").filter({ hasText: "Matched targets" })
  ).toContainText(String(rawDigestVectors.length));
});

test("Astro completes Python dictionary audits for all eight salted digest formats", async ({ page }) => {
  test.setTimeout(90_000);
  await forwardApiToBackend(page, 5001, true);
  await page.goto("/");
  await expect(page.getByText("Connected · python")).toBeVisible();

  const name = "live-python-all-salted-" + Date.now() + ".txt";
  await page.locator(".wordlist-dropzone input").setInputFiles({
    name, mimeType: "text/plain", buffer: Buffer.from("wrong\ndragon\n")
  });
  await page.getByRole("button", { name: "Save to server library" }).click();
  await expect(page.locator(".wordlist-library-list")).toContainText(name);

  const panel = page.locator(".python-session-panel");
  const selector = panel.locator("#python-session-wordlist");
  await selectSavedWordlist(selector, name);
  const savedWordlistId = await selector.inputValue();
  expect(savedWordlistId).toMatch(/^[a-f0-9]{32}$/i);
  await panel.getByLabel("Brute-force character set").fill("");
  const formats = [
    { algorithm: "md5_pass_salt", digest: "md5", position: "append" },
    { algorithm: "md5_salt_pass", digest: "md5", position: "prepend" },
    { algorithm: "sha1_pass_salt", digest: "sha1", position: "append" },
    { algorithm: "sha1_salt_pass", digest: "sha1", position: "prepend" },
    { algorithm: "sha256_pass_salt", digest: "sha256", position: "append" },
    { algorithm: "sha256_salt_pass", digest: "sha256", position: "prepend" },
    { algorithm: "sha512_pass_salt", digest: "sha512", position: "append" },
    { algorithm: "sha512_salt_pass", digest: "sha512", position: "prepend" }
  ];

  for (const item of formats) {
    const input = item.position === "prepend" ? "pepperdragon" : "dragonpepper";
    const target = createHash(item.digest).update(input).digest("hex");
    await panel.getByLabel("Target hash").fill(target);
    await panel.getByLabel("Hash format").fill(item.algorithm);
    await panel.getByLabel("External salt").fill("pepper");
    await panel.getByLabel("Salt position").selectOption(item.position);
    const requestPromise = page.waitForRequest((request) =>
      request.url().includes("/api/v1/jobs") && request.method() === "POST"
    );
    const responsePromise = page.waitForResponse((response) =>
      response.url().includes("/api/v1/jobs") && response.request().method() === "POST"
    );
    await panel.getByRole("button", { name: "Start Python audit" }).click();
    const [request, response] = await Promise.all([requestPromise, responsePromise]);
    expect(request.postDataJSON()).toMatchObject({
      hash: target,
      algorithm: item.algorithm,
      wordlist_id: savedWordlistId,
      salt: "pepper",
      salt_pos: item.position
    });
    expect(response.status(), item.algorithm).toBe(202);
    await expect(response.json(), item.algorithm).resolves.toMatchObject({
      api_version: 1, backend: "python", started: true, state: "queued"
    });
    await expect(panel.locator(".success-message")).toContainText("Python audit session started.");
    await expect(panel.locator(".panel-head .tag")).toHaveText("completed", { timeout: 20_000 });
    await expect(panel.locator(".python-session-metrics")).toContainText("Yes");
  }
});

test("Astro completes real Python hashlist audits for all eight salted digest formats", async ({ page }) => {
  test.setTimeout(180_000);
  await forwardApiToBackend(page, 5001, true);
  await page.goto("/");
  await expect(page.getByText("Connected · python")).toBeVisible();

  const candidatesName = "live-python-salted-candidates-" + Date.now() + ".txt";
  await page.locator(".wordlist-dropzone input").setInputFiles({
    name: candidatesName,
    mimeType: "text/plain",
    buffer: Buffer.from("wrong\nhashcrypt\n")
  });
  await page.getByRole("button", { name: "Save to server library" }).click();
  await expect(page.locator(".wordlist-library-list")).toContainText(candidatesName);

  const panel = page.locator(".python-session-panel");
  await panel.getByLabel("Audit mode").selectOption("hashlist");
  await selectSavedWordlist(panel.locator("#python-session-hashlist-wordlist"), candidatesName);

  for (const vector of digestVectors.salted) {
    const name = "live-python-salted-target-" + vector.algorithm + "-" + Date.now() + ".txt";
    await page.locator("#hashlist-import-file").setInputFiles({
      name,
      mimeType: "text/plain",
      buffer: Buffer.from(vector.digest + "\n")
    });
    await expect(page.locator(".hashlist-import-panel .result-card")).toContainText("1");
    await page.getByRole("button", { name: "Save hashlist to backend library" }).click();
    await expect(page.locator(".hashlist-import-panel").getByRole("status"))
      .toContainText("Hashlist saved to the backend library");
    await selectSavedWordlist(panel.locator("#python-session-hashlist"), name);
    await panel.locator("#python-session-algorithm").fill(vector.algorithm);
    await panel.getByLabel("External salt").fill(vector.salt);
    await panel.getByLabel("Salt position").selectOption(
      vector.algorithm.endsWith("_salt_pass") ? "prepend" : "append"
    );
    await panel.getByRole("button", { name: "Start Python hashlist audit" }).click();
    await expect(panel.locator(".success-message"))
      .toContainText("Python hashlist audit started for 1 targets.");
    await expect(panel.locator(".panel-head .tag")).toHaveText("completed", { timeout: 45_000 });
    await expect(panel.getByText("Targets1", { exact: true })).toBeVisible();
    await expect(
      panel.locator(".python-session-metrics .detail-pair").filter({ hasText: "Matched targets" })
    ).toContainText("1");
  }
});
test("Astro completes a mixed-placement salted Rust hashlist job", async ({ page }) => {
  test.setTimeout(60_000);
  await forwardApiToBackend(page, 5002);
  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();

  const targetsName = "live-rust-salted-targets-" + Date.now() + ".txt";
  const candidatesName = "live-rust-salted-candidates-" + Date.now() + ".txt";
  const salt = "pepper";
  const appendDigest = createHash("sha256").update("dragon" + salt).digest("hex");
  const prependDigest = createHash("sha256").update(salt + "dragon").digest("hex");
  const targets = [
    "sha256_pass_salt:" + salt + ":" + appendDigest,
    "sha256_salt_pass:" + salt + ":" + prependDigest
  ].join("\n") + "\n";

  await page.locator("#hashlist-import-file").setInputFiles({
    name: targetsName,
    mimeType: "text/plain",
    buffer: Buffer.from(targets)
  });
  await expect(page.locator(".hashlist-import-panel .result-card")).toContainText("2");
  await page.getByRole("button", { name: "Save hashlist to backend library" }).click();
  await expect(page.locator(".hashlist-import-panel").getByRole("status")).toContainText("Hashlist saved to the backend library");

  await page.locator(".wordlist-dropzone input").setInputFiles({
    name: candidatesName,
    mimeType: "text/plain",
    buffer: Buffer.from("wrong\ndragon\n")
  });
  await page.getByRole("button", { name: "Save to server library" }).click();
  await expect(page.locator(".wordlist-library-list")).toContainText(candidatesName);

  const jobs = page.locator(".jobs-workspace");
  await jobs.getByLabel("Audit mode").selectOption("hashlist");
  await selectSavedWordlist(jobs.locator("#job-hashlist-file"), targetsName);
  await selectSavedWordlist(jobs.locator("#job-hashlist-candidates"), candidatesName);
  await jobs.locator("#job-algorithm").fill("sha256");
  await jobs.getByRole("button", { name: "Create hashlist job" }).click();

  await expect(jobs.locator(".success-message")).toContainText("Hashlist audit job created for 2 targets:");
  const detail = jobs.locator(".job-detail");
  await expect(detail.locator(".detail-pair").filter({ hasText: "Status" })).toContainText("completed", { timeout: 45_000 });
  await expect(jobs.getByText("Targets2", { exact: true })).toBeVisible();
  await expect(detail.locator(".detail-pair").filter({ hasText: "Matched targets" })).toContainText("2");
});

test("Astro preserves manual salt position in live Python dictionary and brute-force sessions", async ({ page }) => {
  test.setTimeout(90_000);
  await forwardApiToBackend(page, 5001, true);
  await page.goto("/");
  await expect(page.getByText("Connected · python")).toBeVisible();

  const name = "live-python-salt-position-" + Date.now() + ".txt";
  await page.locator(".wordlist-dropzone input").setInputFiles({
    name, mimeType: "text/plain", buffer: Buffer.from("dragon\n")
  });
  await page.getByRole("button", { name: "Save to server library" }).click();
  await expect(page.locator(".wordlist-library-list")).toContainText(name);

  const panel = page.locator(".python-session-panel");
  const selector = panel.locator("#python-session-wordlist");
  await selectSavedWordlist(selector, name);

  const targetFor = (
    algorithm: "md5" | "sha1" | "sha256" | "sha512",
    candidate: string,
    position: "append" | "prepend"
  ) => createHash(algorithm)
    .update(position === "prepend" ? "pepper" + candidate : candidate + "pepper")
    .digest("hex");

  const runDictionary = async (position: "append" | "prepend") => {
    await panel.getByLabel("Target hash").fill(targetFor("sha256", "dragon", position));
    await panel.getByLabel("Hash format").fill("sha256");
    await panel.getByLabel("Brute-force character set").fill("");
    await panel.getByLabel("External salt").fill("pepper");
    await panel.getByLabel("Salt position").selectOption(position);
    await panel.getByRole("button", { name: "Start Python audit" }).click();
    await expect(panel.locator(".success-message")).toContainText("Python audit session started.");
    await expect(panel.locator(".panel-head .tag")).toHaveText("completed", { timeout: 45_000 });
    await expect(panel.locator(".python-session-metrics")).toContainText("Yes");
  };

  await runDictionary("append");
  await runDictionary("prepend");

  const runBruteForce = async (
    algorithm: "md5" | "sha1" | "sha256" | "sha512",
    position: "append" | "prepend"
  ) => {
    await selector.selectOption("");
    await panel.getByLabel("Target hash").fill(targetFor(algorithm, "d", position));
    await panel.getByLabel("Hash format").fill(algorithm);
    await panel.getByLabel("Brute-force character set").fill("d");
    await panel.getByLabel("Minimum length").fill("1");
    await panel.getByLabel("Maximum length").fill("1");
    await panel.getByLabel("Candidate budget").fill("1");
    await panel.getByLabel("External salt").fill("pepper");
    await panel.getByLabel("Salt position").selectOption(position);
    await panel.getByRole("button", { name: "Start Python audit" }).click();
    await expect(panel.locator(".success-message")).toContainText("Python audit session started.");
    await expect(panel.locator(".panel-head .tag")).toHaveText("completed", { timeout: 45_000 });
    await expect(panel.locator(".python-session-metrics")).toContainText("Yes");
  };

  for (const algorithm of ["md5", "sha1", "sha256", "sha512"] as const) {
    await runBruteForce(algorithm, "append");
    await runBruteForce(algorithm, "prepend");
  } 
  const runExplicitSaltedBruteForce = async (
    algorithm: string,
    digestAlgorithm: "md5" | "sha1" | "sha256" | "sha512",
    position: "append" | "prepend"
  ) => {
    const target = createHash(digestAlgorithm)
      .update(position === "prepend" ? "pepperd" : "dpepper")
      .digest("hex");
    await selector.selectOption("");
    await panel.getByLabel("Target hash").fill(target);
    await panel.getByLabel("Hash format").fill(algorithm);
    await panel.getByLabel("Brute-force character set").fill("d");
    await panel.getByLabel("Minimum length").fill("1");
    await panel.getByLabel("Maximum length").fill("1");
    await panel.getByLabel("Candidate budget").fill("1");
    await panel.getByLabel("External salt").fill("pepper");
    await panel.getByLabel("Salt position").selectOption(position);

    const requestPromise = page.waitForRequest((request) =>
      request.url().includes("/api/v1/jobs") && request.method() === "POST"
    );
    const responsePromise = page.waitForResponse((response) =>
      response.url().includes("/api/v1/jobs") && response.request().method() === "POST"
    );
    await panel.getByRole("button", { name: "Start Python audit" }).click();
    const [request, response] = await Promise.all([requestPromise, responsePromise]);
    expect(request.postDataJSON()).toMatchObject({
      hash: target,
      algorithm,
      charset: "d",
      min_length: 1,
      max_length: 1,
      max_candidates: 1,
      salt: "pepper",
      salt_pos: position
    });
    expect(response.status(), algorithm).toBe(202);
    await expect(response.json(), algorithm).resolves.toMatchObject({
      api_version: 1, backend: "python", started: true, state: "queued"
    });
    await expect(panel.locator(".panel-head .tag")).toHaveText("completed", { timeout: 45_000 });
    await expect(panel.locator(".python-session-metrics")).toContainText("Yes");
  };

  const explicitSaltedFormats = [
    ["md5_pass_salt", "md5", "append"],
    ["md5_salt_pass", "md5", "prepend"],
    ["sha1_pass_salt", "sha1", "append"],
    ["sha1_salt_pass", "sha1", "prepend"],
    ["sha256_pass_salt", "sha256", "append"],
    ["sha256_salt_pass", "sha256", "prepend"],
    ["sha512_pass_salt", "sha512", "append"],
    ["sha512_salt_pass", "sha512", "prepend"]
  ] as const;
  for (const [algorithm, digestAlgorithm, position] of explicitSaltedFormats) {
    await runExplicitSaltedBruteForce(algorithm, digestAlgorithm, position);
  }

});
