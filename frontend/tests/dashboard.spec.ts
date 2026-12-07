import { expect, test } from "@playwright/test";

const formats = {
  api_version: 1, backend: "rust",
  formats: [
    { name: "sha256", label: "SHA-256", family: "sha2", mode: "digest", supports_hashing: true, candidate_search: true, supports_hashlist: true },
    { name: "md5", label: "MD5", family: "md", mode: "digest", supports_hashing: true, candidate_search: true, supports_hashlist: true }
  ]
};
const jobs = {
  api_version: 1, backend: "rust",
  capabilities: { read: true, read_detail: true, create: true, pause: true, resume: true, cancel: true, checkpoint: true },
  jobs: [
    { id: "job-demo-001", status: "running", algorithm: "sha256", progress: { completed: 25, total: 100, percent: 25 }, attempts: 25, matched: false, error: null },
    { id: "job-demo-002", status: "completed", algorithm: "md5", progress: { completed: 10, total: 10, percent: 100 }, attempts: 10, matched: true, error: null }
  ]
};

async function mockApi(page) {
  await page.route("**/api/v1/formats", (route) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(formats) }));
  await page.route("**/api/v1/jobs", (route) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(jobs) }));
}

test("renders live backend metrics and recent jobs", async ({ page }) => {
  await mockApi(page);
  await page.goto("/");
  await expect(page).toHaveTitle(/HashCrypt/);
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
  await expect(page.getByText("Connected · rust")).toBeVisible();
  await expect(page.getByText("sha256 · job-demo", { exact: true })).toBeVisible();
  await expect(page.getByText("2", { exact: true }).first()).toBeVisible();
});

test("shows backend capabilities without enabling job actions", async ({ page }) => {
  await mockApi(page);
  await page.goto("/");
  await expect(page.getByText("read detail")).toBeVisible();
  await expect(page.getByText("Read-only integration")).toBeVisible();
  await expect(page.getByText(/No job actions are triggered/)).toBeVisible();
});

test("shows a clear connection error when the backend is unavailable", async ({ page }) => {
  await page.route("**/api/v1/**", (route) => route.fulfill({ status: 503, contentType: "application/json", body: JSON.stringify({ api_version: 1, error: "Service unavailable" }) }));
  await page.goto("/");
  await expect(page.getByRole("alert")).toContainText("Service unavailable");
  await expect(page.getByText("Connection issue")).toBeVisible();
});

test("keeps the dashboard usable on a mobile viewport", async ({ page }) => {
  await mockApi(page);
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/");
  await expect(page.locator(".mobile-brand")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Backend capabilities" })).toBeVisible();
});


test("respects Python read-only job capabilities and missing job identifiers", async ({ page }) => {
  await page.route("**/api/v1/formats", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, backend: "python", formats: [
      { name: "sha256", label: "SHA-256", family: "sha2", mode: "digest", supports_hashing: true, candidate_search: true, supports_hashlist: true }
    ] })
  }));
  await page.route("**/api/v1/jobs", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({
      api_version: 1, backend: "python",
      capabilities: { read: true, read_detail: false, create: false, pause: false, resume: false, cancel: false, checkpoint: false },
      jobs: [{ id: null, status: "running", algorithm: "sha256", progress: { completed: 3, total: 8, percent: 37.5 }, attempts: 3, matched: false, error: null }]
    })
  }));
  await page.goto("/");
  await expect(page.getByText("Connected · python")).toBeVisible();
  await expect(page.getByText("3 / 8 candidates")).toBeVisible();
  await expect(page.getByText("Not supported").first()).toBeVisible();
});
