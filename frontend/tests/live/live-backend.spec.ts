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
