import { createHash } from "node:crypto";
import { expect, test, type Page } from "@playwright/test";

const digest = createHash("sha256").update("dragon").digest("hex");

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
  if (includePythonEstimate) await page.route("**/estimate", forward);
}

async function selectSavedWordlist(select, name: string) {
  const option = select.locator("option").filter({ hasText: name });
  await expect(option).toHaveCount(1, { timeout: 15_000 });
  const id = await option.getAttribute("value");
  if (!id) throw new Error("Backend did not return an opaque saved wordlist ID for " + name);
  await select.selectOption(id);
}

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
  await expect(panel.locator(".python-session-metrics .detail-pair").filter({ hasText: /^Targets$/ })).toContainText("2");
  await expect(panel.locator(".python-session-metrics .detail-pair").filter({ hasText: "Matched targets" })).toContainText("1");
});

test("Astro creates and completes a real Rust multi-target hashlist job", async ({ page }) => {
  test.setTimeout(60_000);
  await forwardApiToBackend(page, 5002);
  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();

  const targetsName = "live-rust-targets-" + Date.now() + ".txt";
  const candidatesName = "live-rust-candidates-" + Date.now() + ".txt";
  const unmatchedDigest = createHash("sha256").update("not-in-candidates").digest("hex");
  await page.locator("#hashlist-import-file").setInputFiles({
    name: targetsName,
    mimeType: "text/plain",
    buffer: Buffer.from("sha256:" + digest + "\nsha256:" + unmatchedDigest + "\n")
  });
  await page.getByRole("button", { name: "Save hashlist to backend library" }).click();
  await expect(page.locator(".hashlist-import-panel").getByRole("status")).toContainText("Hashlist saved to the backend library");

  await page.locator(".wordlist-dropzone input").setInputFiles({
    name: candidatesName, mimeType: "text/plain", buffer: Buffer.from("wrong\ndragon\n")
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
  const status = jobs.locator(".job-detail .detail-pair").filter({ hasText: "Status" });
  await expect(status).toContainText("completed", { timeout: 45_000 });
  await expect(jobs.locator(".job-detail .detail-pair").filter({ hasText: /^Targets$/ })).toContainText("2");
  await expect(jobs.locator(".job-detail .detail-pair").filter({ hasText: "Matched targets" })).toContainText("1");
});
