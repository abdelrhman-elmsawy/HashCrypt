import { createHash } from "node:crypto";
import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { expect, test } from "@playwright/test";

const secret = "restart-checkpoint-secret";

async function freePort(): Promise<number> {
  const server = createServer();
  await new Promise<void>((resolveListen, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolveListen);
  });
  const address = server.address();
  if (!address || typeof address === "string") {
    server.close();
    throw new Error("could not allocate a loopback test port");
  }
  const port = address.port;
  await new Promise<void>((resolveClose, reject) => {
    server.close((error) => error ? reject(error) : resolveClose());
  });
  return port;
}

async function pause(ms: number): Promise<void> {
  await new Promise((resolvePause) => setTimeout(resolvePause, ms));
}

async function jsonRequest(
  baseUrl: string,
  route: string,
  method = "GET",
  body?: unknown,
): Promise<{ status: number; data: any }> {
  const response = await fetch(baseUrl + route, {
    method,
    headers: body === undefined ? undefined : { "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await response.text();
  let data: any = {};
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    throw new Error(route + " returned non-JSON data: " + text.slice(0, 300));
  }
  return { status: response.status, data };
}

async function waitForHealth(child: ChildProcess, baseUrl: string): Promise<void> {
  const deadline = Date.now() + 30_000;
  let lastError = "health endpoint did not become ready";
  while (Date.now() < deadline) {
    if (child.exitCode !== null) {
      throw new Error("Rust server exited during startup with code " + child.exitCode);
    }
    try {
      const result = await jsonRequest(baseUrl, "/healthz");
      if (result.status === 200 && result.data.status === "ok" && result.data.backend === "rust") return;
      lastError = "health returned HTTP " + result.status;
    } catch (error) {
      lastError = error instanceof Error ? error.message : String(error);
    }
    await pause(100);
  }
  throw new Error("Rust server did not become healthy: " + lastError);
}

async function stopProcess(child: ChildProcess): Promise<void> {
  if (child.exitCode !== null || child.signalCode !== null) return;
  const exited = new Promise<void>((resolveExit) => child.once("exit", () => resolveExit()));
  child.kill("SIGTERM");
  const forceTimer = setTimeout(() => {
    if (child.exitCode === null && child.signalCode === null) child.kill("SIGKILL");
  }, 4_000);
  await Promise.race([exited, pause(7_000)]);
  clearTimeout(forceTimer);
  if (child.exitCode === null && child.signalCode === null) {
    child.kill("SIGKILL");
    await Promise.race([exited, pause(2_000)]);
  }
  if (child.exitCode === null && child.signalCode === null) {
    throw new Error("Rust API process could not be stopped for restart verification");
  }
}

test("Rust job checkpoint survives a full process restart and resumes from the persisted snapshot", async () => {
  test.skip(process.platform !== "linux", "the live backend process-restart check uses the Linux CI binary");
  test.setTimeout(120_000);
  const binary = resolve(process.cwd(), "../rust/target/debug/hashcrypt-rs");
  expect(existsSync(binary), "Rust CI build should produce rust/target/debug/hashcrypt-rs").toBe(true);

  const dataDir = mkdtempSync(join(tmpdir(), "hashcrypt-rust-process-restart-"));
  const port = await freePort();
  const baseUrl = "http://127.0.0.1:" + port;
  const candidates = [
    ...Array.from({ length: 80 }, (_, index) => "wrong-candidate-" + String(index).padStart(3, "0")),
    secret,
  ];
  const target = execFileSync("python", [
    "-c",
    "from passlib.hash import bcrypt; print(bcrypt.using(rounds=10).hash(" + JSON.stringify(secret) + "))",
  ], { encoding: "utf8" }).trim();
  expect(target.startsWith("$2")).toBe(true);

  const start = () => spawn(binary, ["serve", "--bind", "127.0.0.1:" + port], {
    cwd: resolve(process.cwd(), ".."),
    env: { ...process.env, HASHCRYPT_DATA_DIR: dataDir },
    stdio: "ignore",
  });

  let server = start();
  try {
    await waitForHealth(server, baseUrl);
    const created = await jsonRequest(baseUrl, "/api/v1/jobs", "POST", {
      algorithm: "bcrypt",
      target,
      candidates,
    });
    expect(created.status).toBe(200);
    expect(created.data.api_version).toBe(1);
    expect(created.data.backend).toBe("rust");
    const originalJobId = created.data.id;
    expect(typeof originalJobId).toBe("string");

    const paused = await jsonRequest(baseUrl, "/api/v1/jobs/" + encodeURIComponent(originalJobId) + "/pause", "POST");
    expect(paused.status).toBe(200);
    expect(paused.data.status).toBe("paused");

    const checkpointBeforeRestart = await jsonRequest(
      baseUrl, "/api/v1/jobs/" + encodeURIComponent(originalJobId) + "/checkpoint",
    );
    expect(checkpointBeforeRestart.status).toBe(200);
    const savedCheckpoint = checkpointBeforeRestart.data.checkpoint;
    expect(savedCheckpoint.algorithm).toBe("bcrypt");
    expect(savedCheckpoint.total_candidates).toBe(candidates.length);
    expect(savedCheckpoint.candidate_fingerprint).toMatch(/^[a-f0-9]{64}$/i);
    expect(savedCheckpoint.next_index).toBeLessThan(candidates.length);

    const activeDiscard = await jsonRequest(
      baseUrl,
      "/api/v1/jobs/" + encodeURIComponent(originalJobId) + "/checkpoint/discard",
      "POST",
    );
    expect(activeDiscard.status).toBe(409);
    expect(activeDiscard.data.api_version).toBe(1);
    expect(activeDiscard.data.error).toContain("audit job is active");
    const checkpointAfterActiveDiscard = await jsonRequest(
      baseUrl, "/api/v1/jobs/" + encodeURIComponent(originalJobId) + "/checkpoint",
    );
    expect(checkpointAfterActiveDiscard.status).toBe(200);
    expect(checkpointAfterActiveDiscard.data.checkpoint).toEqual(savedCheckpoint);

    await stopProcess(server);
    server = start();
    await waitForHealth(server, baseUrl);

    const persistedJobs = await jsonRequest(baseUrl, "/api/v1/jobs");
    expect(persistedJobs.status).toBe(200);
    const interruptedJob = persistedJobs.data.jobs.find((job) => job.id === originalJobId);
    expect(interruptedJob).toBeTruthy();
    expect(interruptedJob.status).toBe("interrupted");

    for (const action of ["pause", "resume", "cancel"]) {
      const staleControl = await jsonRequest(
        baseUrl,
        "/api/v1/jobs/" + encodeURIComponent(originalJobId) + "/" + action,
        "POST",
      );
      expect(staleControl.status, action + " on a persisted-only job").toBe(409);
      expect(staleControl.data.api_version).toBe(1);
      expect(staleControl.data.error).toContain("load its checkpoint");
    }

    const persistedCheckpoint = await jsonRequest(
      baseUrl, "/api/v1/jobs/" + encodeURIComponent(originalJobId) + "/checkpoint",
    );
    expect(persistedCheckpoint.status).toBe(200);
    expect(persistedCheckpoint.data.checkpoint).toEqual(savedCheckpoint);

    const changedCandidates = [...candidates];
    changedCandidates[0] = changedCandidates[0] + "-changed";
    const changedListResume = await jsonRequest(baseUrl, "/api/v1/jobs/resume", "POST", {
      checkpoint: savedCheckpoint,
      candidates: changedCandidates,
    });
    expect(changedListResume.status).toBe(400);
    expect(changedListResume.data.api_version).toBe(1);
    expect(changedListResume.data.error).toContain("does not match the supplied ordered candidate list");

    const missingCandidateResume = await jsonRequest(baseUrl, "/api/v1/jobs/resume", "POST", {
      checkpoint: savedCheckpoint,
      candidates: candidates.slice(0, -1),
    });
    expect(missingCandidateResume.status).toBe(400);
    expect(missingCandidateResume.data.api_version).toBe(1);

    const outOfRangeCheckpoint = {
      ...savedCheckpoint,
      next_index: savedCheckpoint.total_candidates + 1,
    };
    const outOfRangeResume = await jsonRequest(baseUrl, "/api/v1/jobs/resume", "POST", {
      checkpoint: outOfRangeCheckpoint,
      candidates,
    });
    expect(outOfRangeResume.status).toBe(400);
    expect(outOfRangeResume.data.error).toContain("progress metadata is invalid");

    const inconsistentAttemptsCheckpoint = {
      ...savedCheckpoint,
      attempts: savedCheckpoint.attempts + 1,
    };
    const inconsistentAttemptsResume = await jsonRequest(baseUrl, "/api/v1/jobs/resume", "POST", {
      checkpoint: inconsistentAttemptsCheckpoint,
      candidates,
    });
    expect(inconsistentAttemptsResume.status).toBe(400);
    expect(inconsistentAttemptsResume.data.error).toContain("progress metadata is invalid");

    const checkpointAfterRejectedRequests = await jsonRequest(
      baseUrl, "/api/v1/jobs/" + encodeURIComponent(originalJobId) + "/checkpoint",
    );
    expect(checkpointAfterRejectedRequests.status).toBe(200);
    expect(checkpointAfterRejectedRequests.data.checkpoint).toEqual(savedCheckpoint);

    // Resume is intentionally snapshot-based: once a client has fetched a
    // validated checkpoint, deleting the server-side durable copy cannot revoke
    // that in-memory payload. Both operations may therefore succeed together.
    const [resumed, discardedSnapshot] = await Promise.all([
      jsonRequest(baseUrl, "/api/v1/jobs/resume", "POST", {
        checkpoint: persistedCheckpoint.data.checkpoint,
        candidates,
      }),
      jsonRequest(
        baseUrl,
        "/api/v1/jobs/" + encodeURIComponent(originalJobId) + "/checkpoint/discard",
        "POST",
      ),
    ]);
    expect(discardedSnapshot.status).toBe(200);
    expect(discardedSnapshot.data).toMatchObject({
      api_version: 1, backend: "rust", id: originalJobId, discarded: true
    });
    const discardedCheckpoint = await jsonRequest(
      baseUrl,
      "/api/v1/jobs/" + encodeURIComponent(originalJobId) + "/checkpoint",
    );
    expect(discardedCheckpoint.status).toBe(404);
    const jobsAfterSnapshotDiscard = await jsonRequest(baseUrl, "/api/v1/jobs");
    expect(jobsAfterSnapshotDiscard.status).toBe(200);
    expect(jobsAfterSnapshotDiscard.data.jobs.some((job: any) => job.id === originalJobId)).toBe(false);

    expect(resumed.status).toBe(200);
    expect(resumed.data.api_version).toBe(1);
    expect(resumed.data.backend).toBe("rust");
    const resumedJobId = resumed.data.id;
    expect(typeof resumedJobId).toBe("string");
    expect(resumedJobId).not.toBe(originalJobId);

    const deadline = Date.now() + 60_000;
    let finalStatus: any = null;
    while (Date.now() < deadline) {
      const status = await jsonRequest(baseUrl, "/api/v1/jobs/" + encodeURIComponent(resumedJobId));
      expect(status.status).toBe(200);
      finalStatus = status.data;
      if (["completed", "failed", "cancelled"].includes(finalStatus.status)) break;
      await pause(100);
    }
    expect(finalStatus?.status).toBe("completed");
    expect(finalStatus?.matched).toBe(true);
    expect(finalStatus?.matched_candidate).toBe(secret);
    expect(finalStatus?.next_index).toBe(candidates.length);

    const historyDeadline = Date.now() + 10_000;
    let persistedHistory: any = null;
    while (Date.now() < historyDeadline) {
      const response = await jsonRequest(baseUrl, "/api/v1/history?limit=100");
      expect(response.status).toBe(200);
      persistedHistory = response.data.history;
      if (persistedHistory.some((row: any) => row.target_hash === target)) break;
      await pause(50);
    }
    expect(persistedHistory.some((row: any) => row.target_hash === target)).toBe(true);

    const discardDeadline = Date.now() + 10_000;
    let concurrentDiscards: Array<{ status: number; data: any }> | null = null;
    while (Date.now() < discardDeadline) {
      concurrentDiscards = await Promise.all([
        jsonRequest(
          baseUrl,
          "/api/v1/jobs/" + encodeURIComponent(resumedJobId) + "/checkpoint/discard",
          "POST",
        ),
        jsonRequest(
          baseUrl,
          "/api/v1/jobs/" + encodeURIComponent(resumedJobId) + "/checkpoint/discard",
          "POST",
        ),
      ]);
      if (concurrentDiscards.every((response) => response.status === 200)) break;
      expect(concurrentDiscards.every((response) => response.status === 409)).toBe(true);
      await pause(50);
    }
    expect(concurrentDiscards).toHaveLength(2);
    expect(concurrentDiscards?.map((response) => response.status)).toEqual([200, 200]);
    for (const response of concurrentDiscards ?? []) {
      expect(response.data).toMatchObject({
        api_version: 1, backend: "rust", id: resumedJobId
      });
    }
    expect(concurrentDiscards?.map((response) => response.data.discarded).sort()).toEqual([false, true]);

    const missingCheckpoint = await jsonRequest(
      baseUrl, "/api/v1/jobs/" + encodeURIComponent(resumedJobId) + "/checkpoint",
    );
    expect(missingCheckpoint.status).toBe(404);
    const jobsAfterDiscard = await jsonRequest(baseUrl, "/api/v1/jobs");
    expect(jobsAfterDiscard.status).toBe(200);
    expect(jobsAfterDiscard.data.jobs.some((job: any) => job.id === resumedJobId)).toBe(false);
    const historyAfterDiscard = await jsonRequest(baseUrl, "/api/v1/history?limit=100");
    expect(historyAfterDiscard.status).toBe(200);
    expect(historyAfterDiscard.data.history.some((row: any) => row.target_hash === target)).toBe(true);
    const repeatedDiscard = await jsonRequest(
      baseUrl,
      "/api/v1/jobs/" + encodeURIComponent(resumedJobId) + "/checkpoint/discard",
      "POST",
    );
    expect(repeatedDiscard.status).toBe(200);
    expect(repeatedDiscard.data.discarded).toBe(false);
  } finally {
    await stopProcess(server).catch(() => undefined);
    rmSync(dataDir, { recursive: true, force: true });
  }
});


test("Rust salted mixed-hashlist checkpoint survives restart and resumes both salt placements", async () => {
  test.skip(process.platform !== "linux", "the live backend process-restart check uses the Linux CI binary");
  test.setTimeout(180_000);
  const binary = resolve(process.cwd(), "../rust/target/debug/hashcrypt-rs");
  expect(existsSync(binary), "Rust CI build should produce rust/target/debug/hashcrypt-rs").toBe(true);

  const dataDir = mkdtempSync(join(tmpdir(), "hashcrypt-rust-salted-hashlist-restart-"));
  const port = await freePort();
  const baseUrl = "http://127.0.0.1:" + port;
  const salt = "restart-salted-hashlist-pepper";
  const appendDigest = createHash("sha256").update(secret + salt).digest("hex");
  const prependDigest = createHash("sha256").update(salt + secret).digest("hex");
  const bcryptTarget = execFileSync("python", [
    "-c",
    "from passlib.hash import bcrypt; print(bcrypt.using(rounds=12).hash(" + JSON.stringify(secret) + "))",
  ], { encoding: "utf8" }).trim();
  expect(bcryptTarget.startsWith("$2")).toBe(true);
  const hashlistContent = [
    "sha256_pass_salt:" + salt + ":" + appendDigest,
    "sha256_salt_pass:" + salt + ":" + prependDigest,
    "bcrypt:" + bcryptTarget
  ].join("\n") + "\n";
  const candidates = [
    "wrong-candidate-one",
    "wrong-candidate-two",
    "wrong-candidate-three",
    secret
  ];
  const candidateContent = candidates.join("\n") + "\n";

  const start = () => spawn(binary, ["serve", "--bind", "127.0.0.1:" + port], {
    cwd: resolve(process.cwd(), ".."),
    env: { ...process.env, HASHCRYPT_DATA_DIR: dataDir },
    stdio: "ignore",
  });

  let server = start();
  try {
    await waitForHealth(server, baseUrl);

    const hashlistUpload = await jsonRequest(baseUrl, "/api/v1/wordlists", "POST", {
      name: "salted-targets.txt",
      content: hashlistContent,
    });
    expect(hashlistUpload.status).toBe(201);
    expect(hashlistUpload.data.api_version).toBe(1);
    expect(typeof hashlistUpload.data.id).toBe("string");

    const candidateUpload = await jsonRequest(baseUrl, "/api/v1/wordlists", "POST", {
      name: "salted-candidates.txt",
      content: candidateContent,
    });
    expect(candidateUpload.status).toBe(201);
    expect(candidateUpload.data.api_version).toBe(1);
    expect(candidateUpload.data.entries).toBe(candidates.length);

    const created = await jsonRequest(baseUrl, "/api/v1/jobs/hashlist", "POST", {
      hashlist_wordlist_id: hashlistUpload.data.id,
      wordlist_id: candidateUpload.data.id,
    });
    expect(created.status).toBe(200);
    expect(created.data.api_version).toBe(1);
    expect(created.data.backend).toBe("rust");
    const originalJobId = created.data.id;
    expect(typeof originalJobId).toBe("string");
    expect(created.data.target_count).toBe(3);

    // Wait until at least one candidate has been durably attempted. This
    // gives the malformed-match tests a valid in-range index to challenge.
    const progressDeadline = Date.now() + 30_000;
    let runningCheckpoint: any = null;
    while (Date.now() < progressDeadline) {
      const current = await jsonRequest(
        baseUrl,
        "/api/v1/jobs/" + encodeURIComponent(originalJobId) + "/checkpoint",
      );
      expect(current.status).toBe(200);
      runningCheckpoint = current.data.checkpoint;
      if (runningCheckpoint.next_index >= 1) break;
      const status = await jsonRequest(
        baseUrl,
        "/api/v1/jobs/" + encodeURIComponent(originalJobId),
      );
      expect(status.status).toBe(200);
      expect(status.data.status).toBe("running");
      await pause(100);
    }
    expect(runningCheckpoint?.next_index).toBeGreaterThanOrEqual(1);

    const paused = await jsonRequest(
      baseUrl,
      "/api/v1/jobs/" + encodeURIComponent(originalJobId) + "/pause",
      "POST",
    );
    expect(paused.status).toBe(200);
    expect(paused.data.status).toBe("paused");
    // The checkpoint endpoint waits for any in-flight candidate to be
    // accounted for while the job is paused, then returns the durable snapshot.
    const checkpointBeforeRestart = await jsonRequest(
      baseUrl,
      "/api/v1/jobs/" + encodeURIComponent(originalJobId) + "/checkpoint",
    );
    expect(checkpointBeforeRestart.status).toBe(200);
    const savedCheckpoint = checkpointBeforeRestart.data.checkpoint;
    expect(savedCheckpoint.algorithm).toBe("hashlist");
    expect(savedCheckpoint.total_candidates).toBe(candidates.length);
    expect(savedCheckpoint.candidate_fingerprint).toMatch(/^[a-f0-9]{64}$/i);
    expect(savedCheckpoint.next_index).toBeLessThan(candidates.length);
    expect(savedCheckpoint.hashlist.targets).toHaveLength(3);
    expect(savedCheckpoint.hashlist.targets.map((item) => item.algorithm)).toEqual([
      "sha256_pass_salt",
      "sha256_salt_pass",
      "bcrypt"
    ]);
    expect(savedCheckpoint.hashlist.matches).toEqual([]);

    await stopProcess(server);
    server = start();
    await waitForHealth(server, baseUrl);

    const persistedJobs = await jsonRequest(baseUrl, "/api/v1/jobs");
    expect(persistedJobs.status).toBe(200);
    const interruptedJob = persistedJobs.data.jobs.find((job) => job.id === originalJobId);
    expect(interruptedJob).toBeTruthy();
    expect(interruptedJob.status).toBe("interrupted");
    expect(interruptedJob.target_count).toBe(3);
    expect(interruptedJob.matched_count).toBe(0);

    const persistedCheckpoint = await jsonRequest(
      baseUrl,
      "/api/v1/jobs/" + encodeURIComponent(originalJobId) + "/checkpoint",
    );
    expect(persistedCheckpoint.status).toBe(200);
    expect(persistedCheckpoint.data.checkpoint).toEqual(savedCheckpoint);

    const duplicateTargetCheckpoint = {
      ...savedCheckpoint,
      hashlist: {
        ...savedCheckpoint.hashlist,
        targets: [
          ...savedCheckpoint.hashlist.targets,
          savedCheckpoint.hashlist.targets[0]
        ]
      }
    };
    const invalidTargetMetadata = await jsonRequest(baseUrl, "/api/v1/jobs/resume", "POST", {
      checkpoint: duplicateTargetCheckpoint,
      candidates,
    });
    expect(invalidTargetMetadata.status).toBe(400);
    expect(invalidTargetMetadata.data.api_version).toBe(1);
    expect(invalidTargetMetadata.data.error).toContain("canonical or contain duplicates");

    const invalidCheckpointVersion = {
      ...savedCheckpoint,
      version: savedCheckpoint.version + 1,
    };
    const invalidVersionResume = await jsonRequest(baseUrl, "/api/v1/jobs/resume", "POST", {
      checkpoint: invalidCheckpointVersion,
      candidates,
    });
    expect(invalidVersionResume.status).toBe(400);
    expect(invalidVersionResume.data.api_version).toBe(1);
    expect(invalidVersionResume.data.error).toContain("version or progress metadata is invalid");
 
    const partialMatchesWithFoundFlag = {
      ...savedCheckpoint,
      found: true,
      hashlist: {
        ...savedCheckpoint.hashlist,
        matches: [{
          algorithm: savedCheckpoint.hashlist.targets[0].algorithm,
          target: savedCheckpoint.hashlist.targets[0].target,
          candidate_index: candidates.length - 1,
        }],
      },
    };
    const partialFoundFlagResume = await jsonRequest(baseUrl, "/api/v1/jobs/resume", "POST", {
      checkpoint: partialMatchesWithFoundFlag,
      candidates,
    });
    expect(partialFoundFlagResume.status).toBe(400);
    expect(partialFoundFlagResume.data.api_version).toBe(1);
    expect(partialFoundFlagResume.data.error).toContain("match flag is inconsistent");

    const completeMatches = savedCheckpoint.hashlist.targets.map((item) => ({
      algorithm: item.algorithm,
      target: item.target,
      candidate_index: candidates.length - 1,
    }));
    const allMatchedButUnflagged = {
      ...savedCheckpoint,
      next_index: candidates.length,
      attempts: candidates.length,
      found: false,
      hashlist: { ...savedCheckpoint.hashlist, matches: completeMatches },
    };
    const unflaggedCompleteResume = await jsonRequest(baseUrl, "/api/v1/jobs/resume", "POST", {
      checkpoint: allMatchedButUnflagged,
      candidates,
    });
    expect(unflaggedCompleteResume.status).toBe(400);
    expect(unflaggedCompleteResume.data.api_version).toBe(1);
    expect(unflaggedCompleteResume.data.error).toContain("match count is inconsistent");

    const allMatchedFlagged = { ...allMatchedButUnflagged, found: true };
    const completeResume = await jsonRequest(baseUrl, "/api/v1/jobs/resume", "POST", {
      checkpoint: allMatchedFlagged,
      candidates,
    });
    expect(completeResume.status).toBe(409);
    expect(completeResume.data.api_version).toBe(1);
    expect(completeResume.data.error).toContain("all hashlist targets were already matched");

    const outOfRangeMatchCheckpoint = {
      ...savedCheckpoint,
      hashlist: {
        ...savedCheckpoint.hashlist,
        matches: [{
          algorithm: "sha256_pass_salt",
          target: appendDigest,
          candidate_index: savedCheckpoint.next_index,
        }],
      },
    };
    const outOfRangeMatchResume = await jsonRequest(baseUrl, "/api/v1/jobs/resume", "POST", {
      checkpoint: outOfRangeMatchCheckpoint,
      candidates,
    });
    expect(outOfRangeMatchResume.status).toBe(400);
    expect(outOfRangeMatchResume.data.api_version).toBe(1);
    expect(outOfRangeMatchResume.data.error).toContain("match metadata is inconsistent");

    const unverifiableMatchCheckpoint = {
      ...savedCheckpoint,
      hashlist: {
        ...savedCheckpoint.hashlist,
        matches: [{
          algorithm: "sha256_pass_salt",
          target: appendDigest,
          candidate_index: 0,
        }],
      },
    };
    const unverifiableMatchResume = await jsonRequest(baseUrl, "/api/v1/jobs/resume", "POST", {
      checkpoint: unverifiableMatchCheckpoint,
      candidates,
    });
    expect(unverifiableMatchResume.status).toBe(400);
    expect(unverifiableMatchResume.data.api_version).toBe(1);
    expect(unverifiableMatchResume.data.error).toContain("match metadata is inconsistent");

    const checkpointAfterRejectedRequests = await jsonRequest(
      baseUrl,
      "/api/v1/jobs/" + encodeURIComponent(originalJobId) + "/checkpoint",
    );
    expect(checkpointAfterRejectedRequests.status).toBe(200);
    expect(checkpointAfterRejectedRequests.data.checkpoint).toEqual(savedCheckpoint);

    const resumed = await jsonRequest(baseUrl, "/api/v1/jobs/resume", "POST", {
      checkpoint: persistedCheckpoint.data.checkpoint,
      candidates,
    });
    expect(resumed.status).toBe(200);
    expect(resumed.data.api_version).toBe(1);
    expect(resumed.data.backend).toBe("rust");
    const resumedJobId = resumed.data.id;
    expect(typeof resumedJobId).toBe("string");
    expect(resumedJobId).not.toBe(originalJobId);

    const deadline = Date.now() + 90_000;
    let finalStatus: any = null;
    while (Date.now() < deadline) {
      const status = await jsonRequest(
        baseUrl,
        "/api/v1/jobs/" + encodeURIComponent(resumedJobId),
      );
      expect(status.status).toBe(200);
      finalStatus = status.data;
      if (["completed", "failed", "cancelled"].includes(finalStatus.status)) break;
      await pause(100);
    }
    expect(finalStatus?.status).toBe("completed");
    expect(finalStatus?.matched).toBe(true);
    expect(finalStatus?.target_count).toBe(3);
    expect(finalStatus?.matched_count).toBe(3);
    expect(finalStatus?.next_index).toBe(candidates.length);
  } finally {
    await stopProcess(server).catch(() => undefined);
    rmSync(dataDir, { recursive: true, force: true });
  }
});
