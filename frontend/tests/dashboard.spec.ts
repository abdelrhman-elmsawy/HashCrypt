import { readFileSync } from "node:fs";
import { expect, test } from "@playwright/test";

const changelogSource = readFileSync(new URL("../../CHANGELOG.md", import.meta.url), "utf8");
const latestStableRelease = changelogSource.match(/^## (\d+\.\d+\.\d+) — /m)?.[1] ?? null;

const formats = {
  api_version: 1, backend: "rust",
  formats: [
    { name: "sha256", label: "SHA-256", family: "sha2", mode: "digest", supports_hashing: true, identifiable: true, candidate_search: true, supports_hashlist: true, candidate_limit: 250000, hashlist_target_limit: 100000 },
    { name: "md5", label: "MD5", family: "md", mode: "digest", supports_hashing: true, identifiable: true, candidate_search: true, supports_hashlist: true },
    { name: "md5_pass_salt", label: "MD5 (input + salt)", family: "md", mode: "salted", supports_hashing: true, identifiable: false, candidate_search: true, supports_hashlist: true },
    { name: "md5_salt_pass", label: "MD5 (salt + input)", family: "md", mode: "salted", supports_hashing: true, identifiable: false, candidate_search: true, supports_hashlist: true },
    { name: "bcrypt", label: "bcrypt", family: "adaptive", mode: "adaptive", supports_hashing: false, identifiable: false, candidate_search: true, supports_hashlist: true, candidate_limit: 128, hashlist_target_limit: 128 },
    { name: "yescrypt", label: "yescrypt", family: "encoded", mode: "identify", supports_hashing: false, identifiable: true, candidate_search: false, supports_hashlist: false }
  ]
};
const jobs = {
  api_version: 1, backend: "rust",
  capabilities: { read: true, read_detail: true, create: true, pause: true, resume: true, cancel: true, checkpoint: true, discard_checkpoint: true },
  jobs: [
    { id: "job-demo-001", status: "running", algorithm: "sha256", progress: { completed: 25, total: 100, percent: 25 }, attempts: 25, matched: false, error: null },
    { id: "job-demo-002", status: "completed", algorithm: "md5", progress: { completed: 10, total: 10, percent: 100 }, attempts: 10, matched: true, error: null }
  ]
};

async function mockApi(page) {
  await page.route("**/api/v1/formats", (route) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(formats) }));
  await page.route("**/api/v1/jobs", (route) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(jobs) }));
  await page.route("**/api/v1/session", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, backend: "python", session: {
      status: "idle", algorithm: null, mode: null,
      progress: { completed: 0, total: 0, percent: 0 }, attempts: 0,
      elapsed_seconds: 0, rate_per_second: 0, eta_seconds: null,
      workers: null, found: false, error: null
    } })
  }));
  await page.route("**/api/v1/session/checkpoint", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, backend: "python", checkpoint: { available: false } })
  }));
  await page.route("**/api/v1/reports**", (route) => {
    const url = new URL(route.request().url());
    const days = Number(url.searchParams.get("days") || 30);
    const start = new Date("2026-12-09T00:00:00Z");
    const daily = Array.from({ length: days }, (_, index) => {
      const date = new Date(start);
      date.setUTCDate(date.getUTCDate() - (days - index - 1));
      return {
        day: date.toISOString().slice(0, 10), passes: index === days - 1 ? 2 : 0,
        recovered: index === days - 1 ? 1 : 0, failed: index === days - 1 ? 1 : 0,
        attempts: index === days - 1 ? 12 : 0
      };
    });
    return route.fulfill({
      status: 200, contentType: "application/json",
      body: JSON.stringify({
        api_version: 1, backend: "rust",
        report: {
          days, from: daily[0].day, to: daily[daily.length - 1].day,
          algorithms: [{ algorithm: "sha256", passes: 2, recovered: 1, failed: 1,
            attempts: 12, success_rate: 50, average_elapsed: 0.5,
            average_rate: 12, peak_rate: 20 }],
          daily
        }
      })
    });
  });

  await page.route("**/estimate", async (route) => {
    const values = new URLSearchParams(route.request().postData() || "");
    const charset = values.get("charset") || "";
    const min = Number(values.get("minlen") || 1);
    const max = Number(values.get("maxlen") || 6);
    const perAlgorithm = charset ? Array.from({ length: max - min + 1 }, (_, index) =>
      Math.pow(Array.from(charset).length, min + index)).reduce((sum, value) => sum + value, 0) : 0;
    const algorithms = values.get("algo") ? [values.get("algo")] : ["md5", "ntlm", "md4"];
    const total = perAlgorithm * algorithms.length;
    const budget = Number(values.get("candidate_budget") || 1000000);
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({
      enabled: Boolean(charset), algorithms, algorithm_count: algorithms.length,
      charset_size: Array.from(charset).length, min_length: min, max_length: max,
      candidates_per_algorithm: perAlgorithm, total_candidates: total,
      candidate_budget: budget, within_budget: total <= budget,
      warning_level: total > budget ? "high" : total > 1000000 ? "warning" : "none",
      warning: total > budget ? "Candidate budget exceeded." : "",
      note: "Estimate covers the brute-force fallback only; dictionary phase is not included."
    }) });
  });
  await page.route("**/api/v1/wordlists", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, backend: "rust", wordlists: [] })
  }));
  await page.route("**/api/v1/wordlists/**", async (route) => {
    if (route.request().method() === "DELETE") {
      await route.fulfill({ status: 204, body: "" });
      return;
    }
    await route.fulfill({
      status: 404, contentType: "application/json",
      body: JSON.stringify({ api_version: 1, error: "Saved wordlist not found" })
    });
  });
  await page.route("**/api/v1/history**", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, backend: "rust", limit: 25, offset: 0, stats: { sessions: 0, recovered: 0, attempts: 0, average_elapsed: 0, best_rate: 0, wordlists_tracked: 0 }, history: [] })
  }));
}

test("persists the selected theme across reloads with an accessible toggle", async ({ page }) => {
  await mockApi(page);
  await page.goto("/");
  const root = page.locator("html");
  await expect(root).toHaveAttribute("data-theme", "dark");
  const lightToggle = page.getByRole("button", { name: "Switch to light theme" });
  await expect(lightToggle).toBeVisible();
  await expect(lightToggle).toHaveAttribute("aria-pressed", "false");
  await lightToggle.click();
  await expect(root).toHaveAttribute("data-theme", "light");
  const darkToggle = page.getByRole("button", { name: "Switch to dark theme" });
  await expect(darkToggle).toHaveAttribute("aria-pressed", "true");
  await page.reload();
  await expect(root).toHaveAttribute("data-theme", "light");
  await expect(page.getByRole("button", { name: "Switch to dark theme" })).toHaveAttribute("aria-pressed", "true");
});

test("expands mutation candidates through the shared API and loads them into an audit job", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/v1/mutate", async (route) => {
    expect(route.request().method()).toBe("POST");
    expect(route.request().postDataJSON()).toEqual({
      words: ["alpha", "beta"], rules: ["capitalize"], max_candidates: 10000
    });
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({
      api_version: 1, rules: ["capitalize"], candidate_count: 4,
      candidates: ["alpha", "Alpha", "beta", "Beta"]
    }) });
  });
  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();
  const mutation = page.locator(".mutation-workspace");
  await expect(mutation.getByRole("heading", { name: "Mutation" })).toBeVisible();
  await mutation.getByLabel("Input words").fill("alpha\nbeta");
  await mutation.getByRole("button", { name: "Expand candidates" }).click();
  await expect(mutation.getByRole("status")).toContainText("Generated 4 unique candidates");
  await expect(mutation.getByText("Alpha", { exact: true })).toBeVisible();
  await mutation.getByRole("button", { name: "Use generated candidates in audit job" }).click();
  await expect(page.locator("#job-candidates")).toHaveValue("alpha\nAlpha\nbeta\nBeta");
  await expect(page.locator(".jobs-workspace").getByRole("status")).toContainText("Loaded 4 generated candidates from Mutation");
});

test("announces mutation API validation errors without losing the input list", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/v1/mutate", (route) => route.fulfill({
    status: 400, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, error: "mutation expansion exceeds the 100-candidate safety limit" })
  }));
  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();
  const mutation = page.locator(".mutation-workspace");
  await mutation.getByLabel("Input words").fill("alpha\nbeta");
  await mutation.getByRole("button", { name: "Expand candidates" }).click();
  await expect(mutation.getByRole("alert")).toContainText("mutation expansion exceeds the 100-candidate safety limit");
  await expect(mutation.getByLabel("Input words")).toHaveValue("alpha\nbeta");
});

test("loads audit analytics and switches reporting periods", async ({ page }) => {
  await mockApi(page);
  await page.goto("/");
  const analytics = page.locator(".analytics-workspace");
  await expect(analytics.getByRole("heading", { name: "Audit analytics" })).toBeVisible();
  await expect(analytics.getByRole("heading", { name: "Daily audit activity" })).toBeVisible();
  await expect(analytics.getByRole("heading", { name: "Algorithm comparison" })).toBeVisible();
  await expect(analytics.getByText("sha256", { exact: true })).toBeVisible();
  await analytics.getByLabel("Reporting period").selectOption("7");
  await expect(analytics.getByText("Across 7 days")).toBeVisible();
  await expect(analytics.getByRole("table", { name: "Daily totals (accessible data table)" }).locator("tbody tr")).toHaveCount(7);
});

test("renders empty analytics reports without inventing activity", async ({ page }) => {
  await mockApi(page);
  const start = new Date("2026-11-13T00:00:00.000Z");
  const daily = Array.from({ length: 30 }, (_, index) => {
    const day = new Date(start);
    day.setUTCDate(day.getUTCDate() + index);
    return {
      day: day.toISOString().slice(0, 10),
      passes: 0, recovered: 0, failed: 0, attempts: 0
    };
  });
  await page.route("**/api/v1/reports**", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({
      api_version: 1, backend: "rust",
      report: {
        days: 30, from: daily[0].day, to: daily[daily.length - 1].day,
        algorithms: [], daily
      }
    })
  }));

  await page.goto("/");
  const analytics = page.locator(".analytics-workspace");
  await expect(analytics.locator(".metric-value")).toHaveText(["0", "0", "0"]);
  await expect(analytics.getByText("No audit activity was recorded during this period.")).toBeVisible();
  await expect(analytics.getByText("No algorithm audit records have been collected yet.")).toBeVisible();
  await expect(analytics.getByRole("table", { name: "Daily totals (accessible data table)" }).locator("tbody tr")).toHaveCount(30);
});

test("shows an accessible analytics error when the reports backend is unavailable", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/v1/reports**", (route) => route.fulfill({
    status: 503, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, error: "audit reports are temporarily unavailable" })
  }));

  await page.goto("/");
  const analytics = page.locator(".analytics-workspace");
  await expect(analytics.getByRole("alert")).toContainText("audit reports are temporarily unavailable");
  await expect(analytics.getByText("Analytics are unavailable until the reports API is reachable.")).toBeVisible();
  await expect(analytics.getByRole("heading", { name: "Daily audit activity" })).toHaveCount(0);
});

test("shows an accessible analytics error when the reports API returns an invalid date range", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/v1/reports**", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({
      api_version: 1, backend: "rust",
      report: {
        days: 30, from: "2026-12-01", to: "2026-12-31",
        algorithms: [],
        daily: Array.from({ length: 30 }, (_, index) => ({
          day: "2026-12-" + String(index + 1).padStart(2, "0"),
          passes: 0, recovered: 0, failed: 0, attempts: 0
        }))
      }
    })
  }));
  await page.goto("/");
  const analytics = page.locator(".analytics-workspace");
  await expect(analytics.getByRole("alert")).toContainText(
    "HashCrypt audit reports response has an invalid shape"
  );
  await expect(analytics.getByText(
    "Analytics are unavailable until the reports API is reachable."
  )).toBeVisible();
  await expect(analytics.getByRole("heading", { name: "Daily audit activity" })).toHaveCount(0);
});

test("renders live backend metrics and recent jobs", async ({ page }) => {
  await mockApi(page);
  await page.goto("/");
  await expect(page).toHaveTitle(/HashCrypt/);
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
  await expect(page.getByText("Connected · rust")).toBeVisible();
  await expect(page.getByText("sha256 · job-demo", { exact: true })).toBeVisible();
  await expect(page.getByText("Candidate-search formats")).toBeVisible();
  await expect(page.locator(".metric").nth(1).locator(".metric-value")).toHaveText(String(formats.formats.filter((format) => format.candidate_search).length));
  await expect(page.getByText("2", { exact: true }).first()).toBeVisible();
});

test("renders and controls the Python legacy live session in Astro", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/v1/formats", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ ...formats, backend: "python" })
  }));
  await page.route("**/api/v1/jobs", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({
      api_version: 1, backend: "python",
      capabilities: { read: true, read_detail: false, create: false, pause: false, resume: false, cancel: false, checkpoint: false, discard_checkpoint: false },
      jobs: []
    })
  }));
  let sessionStatus = "running";
  await page.route("**/api/v1/session", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({
      api_version: 1, backend: "python",
      session: {
        status: sessionStatus, algorithm: "sha256", mode: "dictionary",
        progress: { completed: 5, total: 20, percent: 25 },
        attempts: 5, elapsed_seconds: 2.5, rate_per_second: 2,
        eta_seconds: 7, workers: 1, found: false, error: null
      }
    })
  }));
  await page.route("**/api/v1/session/checkpoint", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({
      api_version: 1, backend: "python",
      checkpoint: { available: true, phase: "dictionary", next_index: 5, algorithm: "sha256" }
    })
  }));
  await page.route("**/pause", async (route) => {
    sessionStatus = "paused";
    await route.fulfill({
      status: 200, contentType: "application/json",
      body: JSON.stringify({ ok: true, state: "paused" })
    });
  });
  await page.route("**/resume", async (route) => {
    sessionStatus = "running";
    await route.fulfill({
      status: 200, contentType: "application/json",
      body: JSON.stringify({ ok: true, state: "running" })
    });
  });
  await page.goto("/");
  const panel = page.locator(".python-session-panel");
  await expect(panel.getByRole("heading", { name: "Python live session" })).toBeVisible();
  await expect(panel.getByText("5 / 20 (25.0%)", { exact: true })).toBeVisible();
  await expect(panel.getByText("2 candidates/s", { exact: true })).toBeVisible();
  await expect(panel.getByText("7s", { exact: true })).toBeVisible();
  await expect(panel.getByText(/5 candidates completed/)).toBeVisible();
  await panel.getByRole("button", { name: "Pause" }).click();
  await expect(panel.getByText("paused", { exact: true })).toBeVisible();
  await panel.getByRole("button", { name: "Resume" }).click();
  await expect(panel.getByText("running", { exact: true })).toBeVisible();
});

test("keeps Python session controls unavailable during queued and cancelling transitions", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/v1/formats", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ ...formats, backend: "python" })
  }));
  await page.route("**/api/v1/jobs", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({
      api_version: 1, backend: "python",
      capabilities: { read: true, read_detail: false, create: false, pause: false, resume: false, cancel: false, checkpoint: false, discard_checkpoint: false },
      jobs: []
    })
  }));
  let sessionStatus = "queued";
  await page.route("**/api/v1/session", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({
      api_version: 1, backend: "python",
      session: {
        status: sessionStatus, algorithm: "sha256", mode: "dictionary",
        progress: { completed: 0, total: 20, percent: 0 },
        attempts: 0, elapsed_seconds: 0, rate_per_second: 0,
        eta_seconds: null, workers: 1, found: false, error: null
      }
    })
  }));
  await page.route("**/api/v1/session/checkpoint", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({
      api_version: 1, backend: "python",
      checkpoint: { available: true, phase: "dictionary", next_index: 5, algorithm: "sha256" }
    })
  }));
  await page.goto("/");
  const panel = page.locator(".python-session-panel");
  await expect(panel.getByText("queued", { exact: true })).toBeVisible();
  await expect(panel.getByRole("button", { name: "Start Python audit" })).toHaveCount(0);
  await expect(panel.getByRole("button", { name: "Discard checkpoint" })).toHaveCount(0);
  await expect(panel.getByRole("button", { name: "Resume from checkpoint" })).toHaveCount(0);

  sessionStatus = "cancelling";
  await page.reload();
  await expect(panel.getByText("cancelling", { exact: true })).toBeVisible();
  await expect(panel.getByRole("button", { name: "Start Python audit" })).toHaveCount(0);
  await expect(panel.getByRole("button", { name: "Discard checkpoint" })).toHaveCount(0);
  await expect(panel.getByRole("button", { name: "Resume from checkpoint" })).toHaveCount(0);

  sessionStatus = "cancelled";
  await page.reload();
  await expect(panel.getByText("cancelled", { exact: true })).toBeVisible();
  await expect(panel.getByRole("button", { name: "Start Python audit" })).toBeVisible();
  await expect(panel.getByRole("button", { name: "Resume from checkpoint" })).toBeVisible();
  await expect(panel.getByRole("button", { name: "Discard checkpoint" })).toBeVisible();
});

test("discards a saved Python checkpoint only after confirmation in Astro", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/v1/formats", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ ...formats, backend: "python" })
  }));
  await page.route("**/api/v1/jobs", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({
      api_version: 1, backend: "python",
      capabilities: { read: true, read_detail: false, create: false, pause: false, resume: false, cancel: false, checkpoint: false, discard_checkpoint: false },
      jobs: []
    })
  }));
  await page.route("**/api/v1/session", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({
      api_version: 1, backend: "python",
      session: {
        status: "idle", algorithm: null, mode: null,
        progress: { completed: 0, total: 0, percent: 0 },
        attempts: 0, elapsed_seconds: 0, rate_per_second: 0,
        eta_seconds: null, workers: 1, found: false, error: null
      }
    })
  }));
  let checkpointAvailable = true;
  await page.route("**/api/v1/session/checkpoint", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({
      api_version: 1, backend: "python",
      checkpoint: checkpointAvailable
        ? { available: true, phase: "dictionary", next_index: 5, algorithm: "sha256" }
        : { available: false }
    })
  }));
  let discardCalls = 0;
  await page.route("**/api/v1/session/checkpoint/discard", async (route) => {
    expect(route.request().method()).toBe("POST");
    discardCalls += 1;
    checkpointAvailable = false;
    await route.fulfill({
      status: 200, contentType: "application/json",
      headers: { "cache-control": "no-store", "x-content-type-options": "nosniff" },
      body: JSON.stringify({ api_version: 1, backend: "python", discarded: true })
    });
  });
  await page.goto("/");
  const panel = page.locator(".python-session-panel");
  await expect(panel.getByText(/5 candidates completed/)).toBeVisible();
  const discardButton = panel.getByRole("button", { name: "Discard checkpoint" });
  await expect(discardButton).toBeVisible();
  await discardButton.click();
  const confirmDialog = panel.getByRole("alertdialog");
  await expect(confirmDialog).toContainText("Discard the saved Python checkpoint");
  await confirmDialog.getByRole("button", { name: "Cancel" }).click();
  expect(discardCalls).toBe(0);
  await expect(confirmDialog).toHaveCount(0);
  await expect(discardButton).toBeVisible();
  await discardButton.click();
  await panel.getByRole("alertdialog").getByRole("button", { name: "Confirm discard" }).click();
  await expect(panel.getByText("Saved checkpoint discarded.")).toBeVisible();
  await expect(panel.getByText("No validated checkpoint is currently available.")).toBeVisible();
  expect(discardCalls).toBe(1);
});

test("reports a checkpoint discard conflict without claiming the checkpoint was removed", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/v1/formats", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ ...formats, backend: "python" })
  }));
  await page.route("**/api/v1/jobs", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({
      api_version: 1, backend: "python",
      capabilities: { read: true, read_detail: false, create: false, pause: false, resume: false, cancel: false, checkpoint: false, discard_checkpoint: false },
      jobs: []
    })
  }));
  await page.route("**/api/v1/session", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({
      api_version: 1, backend: "python",
      session: {
        status: "idle", algorithm: null, mode: null,
        progress: { completed: 0, total: 0, percent: 0 },
        attempts: 0, elapsed_seconds: 0, rate_per_second: 0,
        eta_seconds: null, workers: 1, found: false, error: null
      }
    })
  }));
  await page.route("**/api/v1/session/checkpoint", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({
      api_version: 1, backend: "python",
      checkpoint: { available: true, phase: "dictionary", next_index: 5, algorithm: "sha256" }
    })
  }));
  let discardCalls = 0;
  await page.route("**/api/v1/session/checkpoint/discard", async (route) => {
    discardCalls += 1;
    await route.fulfill({
      status: 409, contentType: "application/json",
      body: JSON.stringify({
        api_version: 1, error: "cannot discard a checkpoint while an audit is active"
      })
    });
  });
  await page.goto("/");
  const panel = page.locator(".python-session-panel");
  const discardButton = panel.getByRole("button", { name: "Discard checkpoint" });
  await expect(discardButton).toBeVisible();
  await discardButton.click();
  await panel.getByRole("alertdialog").getByRole("button", { name: "Confirm discard" }).click();
  await expect(panel.getByRole("alert")).toContainText("cannot discard a checkpoint while an audit is active");
  await expect(discardButton).toBeVisible();
  await expect(panel.getByText("Saved checkpoint discarded.")).toHaveCount(0);
  expect(discardCalls).toBe(1);
});

test("uses the Python backend estimate for auto-detected hash formats", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/v1/formats", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ ...formats, backend: "python" })
  }));
  await page.route("**/api/v1/jobs", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, backend: "python",
      capabilities: { read: true, read_detail: false, create: false, pause: false, resume: false, cancel: false, checkpoint: false, discard_checkpoint: false }, jobs: [] })
  }));
  let estimatePayload = null;
  await page.route("**/estimate", async (route) => {
    estimatePayload = new URLSearchParams(route.request().postData() || "");
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({
      enabled: true, algorithms: ["md5", "ntlm", "md4"], algorithm_count: 3,
      charset_size: 2, min_length: 1, max_length: 3,
      candidates_per_algorithm: 14, total_candidates: 42,
      candidate_budget: 100, within_budget: true, warning_level: "none",
      warning: "", note: "Estimate covers the brute-force fallback only."
    }) });
  });
  await page.goto("/");
  await expect(page.getByText("Connected · python")).toBeVisible();
  const panel = page.locator(".python-session-panel");
  await panel.getByLabel("Target hash").fill("a".repeat(32));
  await panel.getByLabel("Hash format").fill("");
  await panel.getByLabel("Brute-force character set").fill("ab");
  await panel.getByLabel("Minimum length").fill("1");
  await panel.getByLabel("Maximum length").fill("3");
  await panel.getByLabel("Candidate budget").fill("100");
  await expect(panel.locator(".python-keyspace-preview")).toContainText("42 candidates");
  await expect(panel.locator(".python-keyspace-preview")).toContainText("3 possible algorithms");
  expect(estimatePayload && Object.fromEntries(estimatePayload.entries())).toEqual({
    hash: "a".repeat(32), algo: "", charset: "ab", minlen: "1", maxlen: "3", candidate_budget: "100"
  });
});

test("keeps the Python estimate error visible without clearing the audit inputs", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/v1/formats", (route) => route.fulfill({
    status: 200, contentType: "application/json", body: JSON.stringify({ ...formats, backend: "python" })
  }));
  await page.route("**/api/v1/jobs", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, backend: "python",
      capabilities: { read: true, read_detail: false, create: false, pause: false, resume: false, cancel: false, checkpoint: false, discard_checkpoint: false }, jobs: [] })
  }));
  await page.route("**/estimate", (route) => route.fulfill({
    status: 400, contentType: "application/json",
    body: JSON.stringify({ error: "could not infer a supported digest algorithm; select one explicitly" })
  }));
  await page.goto("/");
  const panel = page.locator(".python-session-panel");
  await panel.getByLabel("Target hash").fill("not-a-supported-hash");
  await panel.getByLabel("Hash format").fill("");
  await expect(panel.getByRole("alert")).toContainText("could not infer a supported digest algorithm");
  await expect(panel.getByLabel("Target hash")).toHaveValue("not-a-supported-hash");
});

test("guards Python auto-fit for adaptive formats and candidate budgets that cannot fit one length", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/v1/formats", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ ...formats, backend: "python" })
  }));
  await page.route("**/api/v1/jobs", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, backend: "python",
      capabilities: { read: true, read_detail: false, create: false, pause: false, resume: false, cancel: false, checkpoint: false, discard_checkpoint: false }, jobs: [] })
  }));
  await page.route("**/api/v1/wordlists", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, backend: "python", wordlists: [] })
  }));
  await page.route("**/api/v1/reports**", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, backend: "python", report: { days: 30, from: "2026-11-15", to: "2026-12-14", algorithms: [], daily: [] } })
  }));
  await page.route("**/api/v1/history**", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, backend: "python", limit: 25, offset: 0,
      stats: { sessions: 0, recovered: 0, attempts: 0, average_elapsed: 0, best_rate: 0, wordlists_tracked: 0 }, history: [] })
  }));
  await page.goto("/");
  await expect(page.getByText("Connected · python")).toBeVisible();

  const panel = page.locator(".python-session-panel");
  await panel.getByLabel("Target hash").fill("a".repeat(32));
  await panel.getByLabel("Hash format").fill("bcrypt");
  await panel.getByLabel("Brute-force character set").fill("ab");
  await expect(panel.locator(".python-keyspace-preview")).toContainText("ESTIMATE READY");
  await panel.getByRole("button", { name: "Auto-fit lengths" }).click();
  await expect(panel.getByRole("alert")).toContainText("Auto-fit is not offered for adaptive or LM formats");

  await panel.getByLabel("Hash format").fill("sha256");
  await panel.getByLabel("Candidate budget").fill("1");
  await expect(panel.locator(".python-keyspace-preview")).toContainText("OVER BUDGET");
  await panel.getByRole("button", { name: "Auto-fit lengths" }).click();
  await expect(panel.getByRole("alert")).toContainText("The selected charset is too large for the configured candidate budget");
  await expect(panel.getByLabel("Maximum length")).toHaveValue("6");

  await panel.getByLabel("Brute-force character set").fill("abcdefghij");
  await panel.getByLabel("Candidate budget").fill("10000000");
  await expect(panel.locator(".python-keyspace-preview")).toContainText("LARGE SPACE");
  await expect(panel.locator(".python-keyspace-preview")).toContainText(
    "Estimate covers the brute-force fallback only; dictionary phase is not included."
  );
});

test("starts a Python audit from a saved wordlist in the Astro workspace", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/v1/formats", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ ...formats, backend: "python" })
  }));
  const pythonCapabilities = {
    read: true, read_detail: true, create: true, pause: true,
    resume: true, cancel: true, checkpoint: true, discard_checkpoint: true
  };
  const pythonJobId = "c".repeat(32);
  let submittedSessionPayload = null;
  let sessionStatus = "idle";
  const pythonJob = () => ({
    id: pythonJobId, status: sessionStatus, algorithm: "sha256", mode: "dictionary",
    progress: { completed: 0, total: 6, percent: 0 }, next_index: 0,
    total_candidates: 6, attempts: 0, elapsed_seconds: 0,
    rate_per_second: 0, eta_seconds: null, workers: 2,
    matched: false, target_count: 1, matched_count: 0, error: null
  });
  await page.route("**/api/v1/jobs", async (route) => {
    if (route.request().method() === "POST") {
      submittedSessionPayload = route.request().postDataJSON();
      sessionStatus = "running";
      await route.fulfill({
        status: 202, contentType: "application/json",
        body: JSON.stringify({
          api_version: 1, backend: "python", started: true,
          id: pythonJobId, status: "queued", state: "queued", total_candidates: 6
        })
      });
      return;
    }
    await route.fulfill({
      status: 200, contentType: "application/json",
      body: JSON.stringify({
        api_version: 1, backend: "python", capabilities: pythonCapabilities,
        jobs: sessionStatus === "idle" ? [] : [pythonJob()]
      })
    });
  });
  await page.route("**/api/v1/wordlists", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({
      api_version: 1, backend: "python",
      wordlists: [{ id: "0123456789abcdef0123456789abcdef", name: "team.txt", bytes: 11, entries: 2 }]
    })
  }));
  await page.route("**/api/v1/jobs/" + pythonJobId + "/checkpoint", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, backend: "python", checkpoint: { available: false } })
  }));
  await page.goto("/");
  const panel = page.locator(".python-session-panel");
  await panel.getByLabel("Target hash").fill("a".repeat(32));
  await panel.getByLabel("Saved candidate wordlist").selectOption("0123456789abcdef0123456789abcdef");
  await panel.getByLabel("Brute-force character set").fill("ab");
  await panel.getByLabel("Maximum length").fill("3");
  await panel.getByLabel("Candidate budget").fill("6");
  await panel.getByLabel("Worker limit").fill("2");
  await panel.getByLabel("Salt position").selectOption("prepend");
  await panel.getByLabel("Dictionary mutation rules").selectOption(["capitalize", "append-digits"]);
  await panel.getByRole("button", { name: "Auto-fit lengths" }).click();
  await expect(panel.getByLabel("Maximum length")).toHaveValue("2");
  await expect(panel.getByText("6 candidates", { exact: true })).toBeVisible();
  await panel.getByRole("button", { name: "Start Python audit" }).click();
  await expect(panel.getByText("Python audit session started.")).toBeVisible();
  expect(submittedSessionPayload).toEqual({
    hash: "a".repeat(32), algorithm: "sha256", charset: "ab",
    threads: 2, min_length: 1, max_length: 2,
    max_candidates: 6, rules: ["capitalize", "append-digits"],
    salt_pos: "prepend",
    wordlist_id: "0123456789abcdef0123456789abcdef"
  });
  await expect(panel.getByText("Python audit session started.")).toBeVisible();
  await expect(panel.getByText("running", { exact: true })).toBeVisible();
});

test("imports a local wordlist into the Python form and saves it before starting the audit", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/v1/formats", (route) => route.fulfill({
    status: 200, contentType: "application/json", body: JSON.stringify({ ...formats, backend: "python" })
  }));
  await page.route("**/api/v1/jobs", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, backend: "python", capabilities: {
      read: true, read_detail: false, create: false, pause: false,
      resume: false, cancel: false, checkpoint: false, discard_checkpoint: false
    }, jobs: [] })
  }));
  let sessionStatus = "idle";
  const sessionPayload = () => ({ api_version: 1, backend: "python", session: {
    status: sessionStatus, algorithm: null, mode: null,
    progress: { completed: 0, total: 0, percent: 0 }, attempts: 0,
    elapsed_seconds: 0, rate_per_second: 0, eta_seconds: null,
    workers: 1, found: false, error: null
  } });
  await page.route("**/api/v1/session", (route) => route.fulfill({
    status: 200, contentType: "application/json", body: JSON.stringify(sessionPayload())
  }));
  await page.route("**/api/v1/session/checkpoint", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, backend: "python", checkpoint: { available: false } })
  }));
  const savedId = "abcdef0123456789abcdef0123456789";
  let stored = false;
  let uploadedPayload = null;
  await page.route("**/api/v1/wordlists", async (route) => {
    if (route.request().method() === "POST") {
      uploadedPayload = route.request().postDataJSON();
      stored = true;
      await route.fulfill({ status: 201, contentType: "application/json", body: JSON.stringify({
        api_version: 1, id: savedId, name: "original-list.txt", bytes: 19, entries: 3
      }) });
      return;
    }
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({
      api_version: 1, backend: "python", wordlists: stored
        ? [{ id: savedId, name: "original-list.txt", bytes: 19, entries: 3 }] : []
    }) });
  });
  let submittedSessionPayload = null;
  const requests = [];
  await page.route("**/api/v1/session/start", async (route) => {
    requests.push("session");
    expect(stored).toBe(true);
    submittedSessionPayload = route.request().postDataJSON();
    sessionStatus = "running";
    await route.fulfill({ status: 202, contentType: "application/json", body: JSON.stringify({
      api_version: 1, backend: "python", started: true, state: "queued"
    }) });
  });
  page.on("request", (request) => {
    if (request.url().endsWith("/api/v1/wordlists") && request.method() === "POST") requests.push("wordlist");
  });

  await page.goto("/");
  await expect(page.getByText("Connected · python")).toBeVisible();
  await page.locator(".wordlist-dropzone input").setInputFiles({
    name: "original-list.txt", mimeType: "text/plain", buffer: Buffer.from("first\nsecond\nthird\n")
  });
  await expect(page.locator(".wordlist-loaded").getByText("original-list.txt", { exact: true })).toBeVisible();
  const panel = page.locator(".python-session-panel");
  await expect(panel.getByLabel("Saved candidate wordlist")).toHaveValue("__local_imported_wordlist__");
  await panel.getByLabel("Saved candidate wordlist").selectOption("");
  await expect(panel.getByLabel("Saved candidate wordlist")).toHaveValue("");
  await panel.getByLabel("Saved candidate wordlist").selectOption("__local_imported_wordlist__");
  await panel.getByLabel("Target hash").fill("a".repeat(32));
  await panel.getByRole("button", { name: "Start Python audit" }).click();
  await expect(panel.getByText("Imported wordlist saved to the backend library and Python audit session started.")).toBeVisible();
  expect(uploadedPayload).toEqual({ name: "original-list.txt", content: "first\nsecond\nthird\n" });
  expect(requests).toEqual(["wordlist", "session"]);
  expect(submittedSessionPayload).toMatchObject({ hash: "a".repeat(32), wordlist_id: savedId });
  await expect(page.locator(".wordlist-library-item").getByText("original-list.txt", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Save to server library" })).toHaveCount(0);
});


test("uses an imported local wordlist as a Python hashlist candidate", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/v1/formats", (route) => route.fulfill({
    status: 200, contentType: "application/json", body: JSON.stringify({ ...formats, backend: "python" })
  }));
  await page.route("**/api/v1/jobs", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, backend: "python",
      capabilities: { read: true, read_detail: false, create: false, pause: false, resume: false, cancel: false, checkpoint: false, discard_checkpoint: false }, jobs: [] })
  }));
  await page.route("**/api/v1/session", (route) => route.fulfill({ status: 200, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, backend: "python", session: {
      status: "idle", algorithm: null, mode: null, progress: { completed: 0, total: 0, percent: 0 },
      attempts: 0, elapsed_seconds: 0, rate_per_second: 0, eta_seconds: null,
      workers: null, found: false, error: null
    } }) }));
  await page.route("**/api/v1/session/checkpoint", (route) => route.fulfill({ status: 200, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, backend: "python", checkpoint: { available: false } }) }));

  const hashlistId = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
  const candidateId = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
  let candidatesSaved = false;
  await page.route("**/api/v1/wordlists", async (route) => {
    if (route.request().method() === "POST") {
      expect(route.request().postDataJSON()).toEqual({ name: "candidates.txt", content: "first\nsecond\n" });
      candidatesSaved = true;
      await route.fulfill({ status: 201, contentType: "application/json", body: JSON.stringify({
        api_version: 1, id: candidateId, name: "candidates.txt", bytes: 13, entries: 2
      }) });
      return;
    }
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({
      api_version: 1, backend: "python", wordlists: [
        { id: hashlistId, name: "targets.txt", bytes: 24, entries: 2 },
        ...(candidatesSaved ? [{ id: candidateId, name: "candidates.txt", bytes: 13, entries: 2 }] : [])
      ]
    }) });
  });
  await page.route("**/api/v1/session/hashlist/start", async (route) => {
    expect(candidatesSaved).toBe(true);
    expect(route.request().postDataJSON()).toEqual({
      hashlist_wordlist_id: hashlistId, wordlist_id: candidateId,
      algorithm: "sha256", salt: "", salt_pos: "append", rules: []
    });
    await route.fulfill({ status: 202, contentType: "application/json", body: JSON.stringify({
      api_version: 1, backend: "python", started: true, state: "queued", target_count: 2, algorithms: ["sha256"]
    }) });
  });

  await page.goto("/");
  await expect(page.getByText("Connected · python")).toBeVisible();
  await page.locator(".wordlist-dropzone input").setInputFiles({
    name: "candidates.txt", mimeType: "text/plain", buffer: Buffer.from("first\nsecond\n")
  });
  const panel = page.locator(".python-session-panel");
  await panel.getByLabel("Audit mode").selectOption("hashlist");
  await panel.getByLabel("Saved hashlist file").selectOption(hashlistId);
  await panel.getByLabel("Saved candidate wordlist").selectOption("__local_imported_wordlist__");
  await panel.getByRole("button", { name: "Start Python hashlist audit" }).click();
  await expect(panel.getByText("Imported candidate wordlist saved to the backend library and Python hashlist audit started for 2 targets.")).toBeVisible();
  await expect(page.locator(".wordlist-library-item").getByText("candidates.txt", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Save to server library" })).toHaveCount(0);
});


test("starts a Python mixed-format hashlist audit from saved inputs in the Astro workspace", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/v1/formats", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ ...formats, backend: "python" })
  }));
  await page.route("**/api/v1/jobs", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({
      api_version: 1, backend: "python",
      capabilities: { read: true, read_detail: false, create: false, pause: false, resume: false, cancel: false, checkpoint: false, discard_checkpoint: false },
      jobs: []
    })
  }));
  let sessionStatus = "idle";
  const sessionPayload = () => ({
    api_version: 1, backend: "python",
    session: {
      status: sessionStatus, algorithm: sessionStatus === "idle" ? null : "mixed",
      mode: sessionStatus === "idle" ? null : "hashlist",
      progress: { completed: sessionStatus === "completed" ? 2 : 0, total: 2, percent: sessionStatus === "completed" ? 100 : 0 },
      attempts: sessionStatus === "completed" ? 2 : 0,
      elapsed_seconds: 0.1, rate_per_second: 20, eta_seconds: null,
      workers: 1, found: sessionStatus === "completed", error: null, hashlist_targets: 2, match_count: 1
    }
  });
  await page.route("**/api/v1/session", (route) => route.fulfill({
    status: 200, contentType: "application/json", body: JSON.stringify(sessionPayload())
  }));
  await page.route("**/api/v1/session/checkpoint", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, backend: "python", checkpoint: { available: false } })
  }));
  await page.route("**/api/v1/wordlists", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({
      api_version: 1, backend: "python",
      wordlists: [
        { id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", name: "targets.txt", bytes: 80, entries: 2 },
        { id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", name: "candidates.txt", bytes: 11, entries: 2 }
      ]
    })
  }));
  await page.route("**/api/v1/session/hashlist/start", async (route) => {
    expect(route.request().method()).toBe("POST");
    expect(route.request().postDataJSON()).toEqual({
      hashlist_wordlist_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      wordlist_id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      algorithm: "sha256", salt: "", salt_pos: "append", rules: []
    });
    sessionStatus = "running";
    await route.fulfill({
      status: 202, contentType: "application/json",
      body: JSON.stringify({
        api_version: 1, backend: "python", started: true, state: "queued",
        target_count: 2, algorithms: ["md5", "sha256"]
      })
    });
  });
  await page.goto("/");
  const panel = page.locator(".python-session-panel");
  await panel.getByLabel("Audit mode").selectOption("hashlist");
  await panel.getByLabel("Saved hashlist file").selectOption("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
  await panel.getByLabel("Saved candidate wordlist").selectOption("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
  await panel.getByRole("button", { name: "Start Python hashlist audit" }).click();
  await expect(panel.getByText("Python hashlist audit started for 2 targets.")).toBeVisible();
  await expect(panel.getByText("hashlist", { exact: true })).toBeVisible();
});


test("runs a synthetic benchmark in the Astro workspace with the Python backend", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/v1/formats", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, backend: "python", formats: [
      { name: "sha256", label: "SHA-256", mode: "digest", supports_hashing: true, candidate_search: true },
      { name: "md5", label: "MD5", mode: "digest", supports_hashing: true, candidate_search: true }
    ] })
  }));
  await page.route("**/api/v1/jobs", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, backend: "python",
      capabilities: { read: true, read_detail: false, create: false, pause: false, resume: false, cancel: false, checkpoint: false, discard_checkpoint: false },
      jobs: [] })
  }));
  await page.route("**/api/v1/session", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, backend: "python", session: {
      status: "idle", algorithm: null, mode: null,
      progress: { completed: 0, total: 0, percent: 0 }, attempts: 0,
      elapsed_seconds: 0, rate_per_second: 0, eta_seconds: null,
      workers: null, found: false, error: null
    } })
  }));
  await page.route("**/api/v1/session/checkpoint", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, backend: "python", checkpoint: { available: false } })
  }));
  await page.route("**/benchmark", async (route) => {
    expect(route.request().method()).toBe("POST");
    expect(route.request().postDataJSON()).toEqual({ algorithms: ["sha256", "md5"], seconds: 0.25 });
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({
      results: [
        { algorithm: "sha256", name: "SHA-256", candidates: 1000, elapsed: 0.25, rate: 4000 },
        { algorithm: "md5", name: "MD5", candidates: 2000, elapsed: 0.25, rate: 8000 }
      ],
      count: 2, seconds: 0.25, audit_saved: false
    }) });
  });

  await page.goto("/");
  await expect(page.getByText("Connected · python")).toBeVisible();
  const benchmark = page.locator(".benchmark-workspace");
  await expect(benchmark.getByRole("heading", { name: "Local benchmark" })).toBeVisible();
  await benchmark.getByRole("button", { name: "Run benchmark" }).click();
  await expect(benchmark.getByRole("status")).toContainText("not saved to audit history");
  await expect(benchmark.getByRole("table").locator("tbody tr")).toHaveCount(2);
  await expect(benchmark.getByText("8,000 H/s")).toBeVisible();
});

test("runs a bounded Rust digest benchmark and excludes salted formats", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/v1/formats", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ ...formats, formats: [
      ...formats.formats,
      { name: "sha256_pass_salt", label: "SHA-256(pass + salt)", mode: "salted",
        supports_hashing: true, identifiable: false, candidate_search: true, supports_hashlist: true }
    ] })
  }));
  await page.route("**/api/v1/benchmark", async (route) => {
    expect(route.request().method()).toBe("POST");
    expect(route.request().postDataJSON()).toEqual({ algorithms: ["sha256", "md5"], seconds: 0.25 });
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({
      api_version: 1, backend: "rust",
      results: [
        { algorithm: "sha256", name: "SHA-256", candidates: 1200, elapsed: 0.25, rate: 4800 },
        { algorithm: "md5", name: "MD5", candidates: 2400, elapsed: 0.25, rate: 9600 }
      ],
      count: 2, seconds: 0.25, audit_saved: false
    }) });
  });

  await page.goto("/");
  const benchmark = page.locator(".benchmark-workspace");
  await expect(benchmark.getByRole("heading", { name: "Local benchmark" })).toBeVisible();
  await expect(benchmark.getByLabel("SHA-256(pass + salt)")).toHaveCount(0);
  await expect(benchmark.getByLabel("SHA-256")).toBeChecked();
  await benchmark.getByRole("button", { name: "Run benchmark" }).click();
  await expect(benchmark.getByRole("status")).toContainText("not saved to audit history");
  await expect(benchmark.getByRole("table").locator("tbody tr")).toHaveCount(2);
  await expect(benchmark.getByText("9,600 H/s")).toBeVisible();
});

test("describes Rust job API capabilities accurately", async ({ page }) => {
  await mockApi(page);
  await page.goto("/");
  const capabilities = page.getByRole("heading", { name: "Job API capabilities" });
  await expect(capabilities).toBeVisible();
  await expect(page.getByText(/Rust exposes asynchronous multi-job lifecycle operations/)).toBeVisible();
  await expect(page.getByText(/managed in the Audit Jobs workspace/)).toBeVisible();
  await expect(page.getByText("Not exposed by this API")).toHaveCount(0);
});

test("exposes the Python Jobs API lifecycle while retaining bounded Python session creation", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/v1/formats", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ ...formats, backend: "python" })
  }));
  await page.route("**/api/v1/jobs", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({
      api_version: 1, backend: "python",
      capabilities: {
        read: true, read_detail: true, create: true, pause: true,
        resume: true, cancel: true, checkpoint: true, discard_checkpoint: true
      },
      jobs: []
    })
  }));
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Job API capabilities" })).toBeVisible();
  await expect(page.getByText("Not exposed by this API")).toHaveCount(0);
  await expect(page.getByText("Python exposes the versioned Jobs lifecycle for one current worker per process: create, list, detail, pause, resume, cancel, and server-owned checkpoint inspect/discard. Completed audit records remain in Audit History.")).toBeVisible();
  const session = page.locator(".python-session-panel");
  await expect(session.getByRole("heading", { name: "Python live session" })).toBeVisible();
  await expect(session.getByRole("button", { name: "Start Python audit" })).toBeVisible();
  await expect(page.locator(".jobs-workspace")).toHaveCount(0);
});

test("keeps Python Live Session responsive when checkpoint validation fails", async ({ page }) => {
  await mockApi(page);
  const id = "d".repeat(32);
  const capabilities = {
    read: true, read_detail: true, create: true, pause: true,
    resume: true, cancel: true, checkpoint: true, discard_checkpoint: true
  };
  let jobReads = 0;
  let checkpointReads = 0;
  let detailsReads = 0;
  let discarded = false;
  const job = {
    id, status: "interrupted", algorithm: "sha256", mode: "dictionary",
    progress: { completed: 1, total: 2, percent: 50 }, attempts: 1,
    matched: false, target_count: 1, matched_count: 0,
    elapsed_seconds: 1, rate_per_second: 0, eta_seconds: null,
    workers: 1, error: null
  };
  await page.route("**/api/v1/formats", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ ...formats, backend: "python" })
  }));
  await page.route("**/api/v1/jobs", (route) => {
    jobReads += 1;
    return route.fulfill({
      status: 200, contentType: "application/json",
      body: JSON.stringify({ api_version: 1, backend: "python", capabilities, jobs: [job] })
    });
  });
  await page.route("**/api/v1/jobs/" + id, (route) => {
    detailsReads += 1;
    return route.fulfill({
      status: 200, contentType: "application/json",
      body: JSON.stringify({ api_version: 1, backend: "python", ...job, next_index: 1, total_candidates: 2 })
    });
  });
  await page.route("**/api/v1/jobs/" + id + "/checkpoint", (route) => {
    checkpointReads += 1;
    if (discarded) {
      return route.fulfill({
        status: 200, contentType: "application/json",
        body: JSON.stringify({ api_version: 1, backend: "python", checkpoint: { available: false } })
      });
    }
    return route.fulfill({
      status: 409, contentType: "application/json",
      body: JSON.stringify({ api_version: 1, backend: "python", error: "wordlist is missing or has changed since the checkpoint" })
    });
  });
  await page.route("**/api/v1/jobs/" + id + "/checkpoint/discard", (route) => {
    discarded = true;
    return route.fulfill({
      status: 200, contentType: "application/json",
      body: JSON.stringify({ api_version: 1, backend: "python", id, discarded: true })
    });
  });
  await page.goto("/");
  const panel = page.locator(".python-session-panel");
  const card = panel.locator(".checkpoint-card");
  await expect(card).toContainText("wordlist is missing or has changed since the checkpoint");
  await expect(panel.getByRole("button", { name: "Discard unavailable checkpoint" })).toBeVisible();
  await expect(panel.getByText("1 / 2 (50.0%)")).toBeVisible();
  await page.waitForTimeout(1250);
  expect(jobReads).toBeGreaterThan(1);
  expect(checkpointReads).toBe(1);

  await panel.getByRole("button", { name: "Read job details" }).click();
  await expect(panel.locator(".success-message")).toContainText("Latest Python job details retrieved");
  expect(detailsReads).toBe(1);

  await panel.getByRole("button", { name: "Discard unavailable checkpoint" }).click();
  await panel.getByRole("alertdialog").getByRole("button", { name: "Confirm discard" }).click();
  await expect(card).toContainText("No validated checkpoint is currently available.");
  await expect(card).not.toContainText("wordlist is missing or has changed");
  await expect(panel.getByText("Saved checkpoint discarded.")).toBeVisible();
});

test("shows a clear connection error when the backend is unavailable", async ({ page }) => {
  await page.route("**/api/v1/**", (route) => route.fulfill({ status: 503, contentType: "application/json", body: JSON.stringify({ api_version: 1, error: "Service unavailable" }) }));
  await page.goto("/");
  await expect(page.locator(".error-banner")).toContainText("Service unavailable");
  await expect(page.getByText("Connection issue")).toBeVisible();
});

test("keeps the dashboard usable on a mobile viewport", async ({ page }) => {
  await mockApi(page);
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/");
  await expect(page.locator(".mobile-brand")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Job API capabilities" })).toBeVisible();

  for (const width of [320, 390, 640, 768]) {
    await page.setViewportSize({ width, height: 844 });
    const overflow = await page.evaluate(() => ({
      document: document.documentElement.scrollWidth > document.documentElement.clientWidth,
      body: document.body.scrollWidth > document.body.clientWidth
    }));
    expect(overflow, `unexpected horizontal page overflow at ${width}px`).toEqual({ document: false, body: false });
  }
});

test("supports keyboard-operable mobile navigation and Escape dismissal", async ({ page }) => {
  await mockApi(page);
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/");
  // Wait for the client-side React island and its backend bootstrap to finish.
  await expect(page.getByText("Connected · rust")).toBeVisible();

  const toggle = page.getByRole("button", { name: "Toggle navigation" });
  const sidebar = page.locator("#primary-sidebar");
  await expect(toggle).toHaveAttribute("aria-expanded", "false");
  await toggle.focus();
  await page.keyboard.press("Enter");
  await expect(toggle).toHaveAttribute("aria-expanded", "true");
  await expect(sidebar).toHaveClass(/mobile-open/);
  await expect(sidebar).toBeVisible();

  await page.getByRole("link", { name: "Hash analysis" }).focus();
  await page.keyboard.press("Escape");
  await expect(toggle).toHaveAttribute("aria-expanded", "false");
  await expect(sidebar).toBeHidden();
  await expect(toggle).toBeFocused();

  await toggle.focus();
  await page.keyboard.press("Space");
  await expect(toggle).toHaveAttribute("aria-expanded", "true");
  await page.getByRole("link", { name: "Hash analysis" }).focus();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/#hash-analysis$/);
  await expect(toggle).toHaveAttribute("aria-expanded", "false");
  await expect(sidebar).toBeHidden();
});


test("keeps the legacy Python session bridge when the Jobs API is list-only", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/v1/formats", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ ...formats, backend: "python" })
  }));
  await page.route("**/api/v1/jobs", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({
      api_version: 1, backend: "python",
      capabilities: { read: true, read_detail: false, create: false, pause: false, resume: false, cancel: false, checkpoint: false, discard_checkpoint: false },
      jobs: [{ id: null, status: "running", algorithm: "sha256", progress: { completed: 3, total: 8, percent: 37.5 }, attempts: 3, matched: false, error: null }]
    })
  }));
  await page.route("**/api/v1/session", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({
      api_version: 1, backend: "python",
      session: {
        status: "running", algorithm: "sha256", mode: "dictionary",
        progress: { completed: 3, total: 8, percent: 37.5 }, attempts: 3,
        elapsed_seconds: 2, rate_per_second: 1, eta_seconds: 5,
        workers: 1, found: false, error: null
      }
    })
  }));
  await page.goto("/");
  await expect(page.getByText("Connected · python")).toBeVisible();
  await expect(page.getByText("This older Python API exposes read-only Job snapshots. Python Live Session remains available through compatibility session endpoints until the backend is upgraded.")).toBeVisible();
  const session = page.locator(".python-session-panel");
  await expect(session.getByRole("heading", { name: "Python live session" })).toBeVisible();
  await expect(session.getByText("No stable job ID from this backend")).toBeVisible();
  await expect(session.getByText("3 / 8 (37.5%)")).toBeVisible();
  await expect(page.locator(".jobs-workspace")).toHaveCount(0);
});


test("identifies a supplied digest through the v1 adapter", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/v1/identify", async (route) => {
    const request = route.request();
    expect(request.method()).toBe("POST");
    expect(request.postDataJSON()).toEqual({ hash: "5d41402abc4b2a76b9719d911017c592" });
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({
      input: "5d41402abc4b2a76b9719d911017c592", candidates: ["md5"], ambiguous: false
    }) });
  });
  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();
  await page.getByLabel("Hash value").fill("5d41402abc4b2a76b9719d911017c592");
  await page.getByRole("button", { name: "Identify format" }).click();
  await expect(page.getByText("Possible formats")).toBeVisible();
  await expect(page.locator(".result-card li").getByText("md5", { exact: true })).toBeVisible();
  await expect(page.locator(".result-card").getByText("Candidate search supported")).toBeVisible();
});

test("labels recognition-only formats using backend capabilities", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/v1/identify", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ input: "abc123", candidates: ["yescrypt"], ambiguous: false })
  }));
  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();
  await page.getByLabel("Hash value").fill("abc123");
  await page.getByRole("button", { name: "Identify format" }).click();
  const result = page.locator(".result-card");
  await expect(result.getByText("yescrypt", { exact: true })).toBeVisible();
  await expect(result.getByText("Identification only")).toBeVisible();
  await expect(result).toContainText("cannot run candidate search for it");
});

test("announces ambiguous hash identification candidates", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/v1/identify", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ input: "abc123", candidates: ["md5", "sha256"], ambiguous: true })
  }));
  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();
  await page.getByLabel("Hash value").fill("abc123");
  await page.getByRole("button", { name: "Identify format" }).click();
  const result = page.locator(".result-card");
  await expect(result.getByText("Ambiguous")).toBeVisible();
  await expect(result.locator("li").getByText("md5", { exact: true })).toBeVisible();
  await expect(result.locator("li").getByText("sha256", { exact: true })).toBeVisible();
});

test("shows an explicit no-match state when identification returns no candidates", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/v1/identify", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ input: "abc123", candidates: [], ambiguous: false })
  }));
  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();
  await page.getByLabel("Hash value").fill("abc123");
  await page.getByRole("button", { name: "Identify format" }).click();
  await expect(page.locator(".result-card")).toContainText("No matching format found");
});

test("calculates a digest with the selected backend algorithm", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/v1/hash", async (route) => {
    expect(route.request().postDataJSON()).toEqual({ algorithm: "sha256", value: "hello" });
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({
      api_version: 1, algorithm: "sha256", digest: "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    }) });
  });
  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();
  await expect(page.locator("#hash-salt")).toHaveCount(0);
  await page.getByLabel("Input value").fill("hello");
  await page.getByRole("button", { name: "Calculate digest" }).click();
  await expect(page.getByText("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")).toBeVisible();
});

test("calculates a known salted digest and requires salt for salted formats", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/v1/hash", async (route) => {
    expect(route.request().postDataJSON()).toEqual({
      algorithm: "md5_pass_salt", value: "alpha", salt: "pepper"
    });
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({
      api_version: 1, algorithm: "md5_pass_salt", digest: "b5545f27f02c5b79782fe062970d457b"
    }) });
  });
  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();
  await page.locator("#hash-algorithm").selectOption("md5_pass_salt");
  const saltInput = page.locator("#hash-salt");
  await expect(saltInput).toBeVisible();
  await expect(saltInput).toHaveAttribute("required", "");
  await expect(page.locator(".salt-hint")).toContainText("Salt is combined after the input");
  await page.getByLabel("Input value").fill("alpha");
  await expect(page.getByRole("button", { name: "Calculate digest" })).toBeDisabled();
  await saltInput.fill("pepper");
  await page.getByRole("button", { name: "Calculate digest" }).click();
  await expect(page.getByText("b5545f27f02c5b79782fe062970d457b", { exact: true })).toBeVisible();
});

test("recovers the dashboard connection after a temporary backend outage", async ({ page }) => {
  await mockApi(page);
  let backendAvailable = false;
  const unavailable = {
    status: 503, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, error: "The backend is temporarily unavailable." })
  };
  await page.route("**/api/v1/formats", async (route) => {
    if (!backendAvailable) return route.fulfill(unavailable);
    return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(formats) });
  });
  await page.route("**/api/v1/jobs", async (route) => {
    if (!backendAvailable) return route.fulfill(unavailable);
    return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(jobs) });
  });

  await page.goto("/");
  await expect(page.getByText("Connection issue")).toBeVisible();
  await expect(page.getByRole("alert")).toContainText("The backend is temporarily unavailable.");
  const retry = page.getByRole("button", { name: "Retry connection" });
  await expect(retry).toBeEnabled();

  backendAvailable = true;
  await retry.click();
  await expect(page.getByText("Connected · rust")).toBeVisible();
  await expect(page.getByRole("alert")).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Job API capabilities" })).toBeVisible();
});

test("surfaces API validation errors in hash analysis", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/v1/identify", (route) => route.fulfill({
    status: 400, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, error: "Hash must contain hexadecimal characters only" })
  }));
  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();
  await page.getByLabel("Hash value").fill("not-a-hash");
  await page.getByRole("button", { name: "Identify format" }).click();
  await expect(page.getByText("Hash must contain hexadecimal characters only", { exact: true })).toBeVisible();
});


test("shows and enforces format-specific Rust candidate limits before creating a job", async ({ page }) => {
  await mockApi(page);
  let createCalls = 0;
  await page.route("**/api/v1/jobs", async (route) => {
    if (route.request().method() !== "POST") {
      await route.fallback();
      return;
    }
    createCalls += 1;
    const payload = route.request().postDataJSON();
    await route.fulfill({
      status: 200, contentType: "application/json",
      body: JSON.stringify({
        api_version: 1, backend: "rust", id: "job-bcrypt-boundary",
        status: "queued", total_candidates: payload.candidates.length
      })
    });
  });

  await page.goto("/");
  const form = page.locator(".create-job-panel");
  await form.getByLabel("Hash format").fill("bcrypt");
  await expect(form.locator(".candidate-limit")).toContainText("128 candidates");
  await form.getByLabel("Target digest").fill("$2b$04$test-target");
  await form.getByLabel("Candidate values").fill(
    Array.from({ length: 129 }, (_, index) => "candidate-" + index).join("\n")
  );
  await form.getByRole("button", { name: "Create job" }).click();
  await expect(page.locator(".jobs-workspace").getByRole("alert")).toContainText("bcrypt supports at most 128 candidates per job");
  expect(createCalls).toBe(0);

  await form.getByLabel("Candidate values").fill(
    Array.from({ length: 128 }, (_, index) => "candidate-" + index).join("\n")
  );
  await form.getByRole("button", { name: "Create job" }).click();
  await expect(page.locator(".jobs-workspace").getByRole("status")).toContainText("Audit job created: job-bcrypt-boundary");
  expect(createCalls).toBe(1);
  await form.getByLabel("Hash format").fill("sha256");
  await expect(form.locator(".candidate-limit")).toContainText("250,000 candidates");
});

test("creates an audit job through the Rust lifecycle API", async ({ page }) => {
  await page.route("**/api/v1/formats", (route) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(formats) }));
  await page.route("**/api/v1/jobs", async (route) => {
    if (route.request().method() === "POST") {
      expect(route.request().postDataJSON()).toEqual({
        algorithm: "sha256", target: "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
        candidates: ["hello", "world"]
      });
      await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ api_version: 1, backend: "rust", id: "job-new-001", status: "running", total_candidates: 2 }) });
    } else {
      await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(jobs) });
    }
  });
  await page.goto("/");
  await page.getByLabel("Target digest").fill("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824");
  await page.getByLabel(/Candidate values/).fill("hello\nworld");
  await page.getByRole("button", { name: "Create job" }).click();
  await expect(page.getByRole("status")).toContainText("Audit job created: job-new-001");
});

test("displays Rust hashlist target and candidate safety limits before job creation", async ({ page }) => {
  await mockApi(page);
  await page.goto("/");
  const jobs = page.locator(".jobs-workspace");
  await jobs.getByLabel("Audit mode").selectOption("hashlist");
  await expect(jobs).toContainText("Rust enforces 100,000 ordinary targets, 128 salted targets, and 128 targets/candidates for adaptive or encoded formats.");
});

test("creates a Rust hashlist audit job from two saved library inputs", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/v1/wordlists", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({
      api_version: 1, backend: "rust",
      wordlists: [
        { id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", name: "targets.txt", bytes: 120, entries: 2 },
        { id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", name: "candidates.txt", bytes: 20, entries: 3 }
      ]
    })
  }));
  await page.route("**/api/v1/jobs/hashlist", async (route) => {
    expect(route.request().method()).toBe("POST");
    expect(route.request().postDataJSON()).toEqual({
      hashlist_wordlist_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      wordlist_id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      default_algorithm: "sha256"
    });
    await route.fulfill({
      status: 200, contentType: "application/json",
      body: JSON.stringify({
        api_version: 1, backend: "rust", id: "job-hashlist-001", status: "queued",
        total_candidates: 3, target_count: 2
      })
    });
  });
  await page.goto("/");
  await page.getByLabel("Audit mode").selectOption("hashlist");
  await page.getByLabel("Saved hashlist file").selectOption("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
  await page.getByLabel("Saved candidate wordlist").selectOption("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
  await page.getByRole("button", { name: "Create hashlist job" }).click();
  await expect(page.getByRole("status")).toContainText("Hashlist audit job created for 2 targets: job-hashlist-001");
  const detail = page.locator(".job-detail");
  await expect(detail.getByText("2", { exact: true })).toBeVisible();
});


test("loads a job detail and pauses it only when the backend allows it", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/v1/jobs/job-demo-001", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, backend: "rust", id: "job-demo-001", status: "running", algorithm: "sha256", next_index: 25, total_candidates: 100, attempts: 25, matched: false, matched_candidate: null, elapsed_seconds: 4.5, rate_per_second: 2, eta_seconds: 38, error: null })
  }));
  await page.route("**/api/v1/jobs/job-demo-001/pause", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, backend: "rust", id: "job-demo-001", status: "paused", algorithm: "sha256", next_index: 25, total_candidates: 100, attempts: 25, matched: false, matched_candidate: null, elapsed_seconds: 4.5, rate_per_second: 2, eta_seconds: null, error: null })
  }));
  await page.goto("/");
  await page.getByRole("button", { name: /sha256.*job-demo-001/ }).click();
  const detail = page.locator(".job-detail");
  await expect(detail.getByText("25 / 100", { exact: true })).toBeVisible();
  await expect(detail.getByText("5s", { exact: true })).toBeVisible();
  await expect(detail.getByText("2 candidates/s", { exact: true })).toBeVisible();
  await expect(detail.getByText("38s", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Pause" }).click();
  await expect(page.getByRole("status")).toContainText("Job pause request completed: paused.");
});

test("automatically refreshes selected live job progress and estimates speed and ETA", async ({ page }) => {
  await mockApi(page);
  let detailReads = 0;
  await page.route("**/api/v1/jobs/job-demo-001", async (route) => {
    detailReads += 1;
    const nextIndex = detailReads < 3 ? 25 : 45;
    await route.fulfill({
      status: 200, contentType: "application/json",
      body: JSON.stringify({
        id: "job-demo-001", status: "running", algorithm: "sha256",
        next_index: nextIndex, total_candidates: 100, attempts: nextIndex,
        matched: false, matched_candidate: null, error: null
      })
    });
  });
  await page.goto("/");
  await page.getByRole("button", { name: /sha256.*job-demo-001/ }).click();
  await expect(page.getByText("45 / 100", { exact: true })).toBeVisible({ timeout: 6000 });
  await expect(page.getByText("Speed", { exact: true })).toBeVisible();
  await expect(page.getByText("ETA", { exact: true })).toBeVisible();
  expect(detailReads).toBeGreaterThanOrEqual(3);
});

test("keeps lifecycle controls on the compatibility Python session for older servers", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/v1/formats", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ ...formats, backend: "python" })
  }));
  await page.route("**/api/v1/jobs", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({
      api_version: 1, backend: "python",
      capabilities: { read: true, read_detail: false, create: false, pause: false, resume: false, cancel: false, checkpoint: false, discard_checkpoint: false },
      jobs: []
    })
  }));
  let status = "running";
  const sessionPayload = () => ({
    api_version: 1, backend: "python",
    session: {
      status, algorithm: "sha256", mode: "dictionary",
      progress: { completed: 1, total: 4, percent: 25 }, attempts: 1,
      elapsed_seconds: 1, rate_per_second: 1, eta_seconds: 3,
      workers: 1, found: false, error: null
    }
  });
  await page.route("**/api/v1/session", (route) => route.fulfill({
    status: 200, contentType: "application/json", body: JSON.stringify(sessionPayload())
  }));
  await page.route("**/pause", (route) => {
    status = "paused";
    return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ ok: true }) });
  });
  await page.goto("/");
  const session = page.locator(".python-session-panel");
  await expect(session.getByRole("heading", { name: "Python live session" })).toBeVisible();
  await expect(session.getByText("No stable job ID from this backend")).toBeVisible();
  await expect(session.getByRole("button", { name: "Pause" })).toBeVisible();
  await expect(page.locator(".jobs-workspace")).toHaveCount(0);
  await session.getByRole("button", { name: "Pause" }).click();
  await expect(session.getByText("paused", { exact: true })).toBeVisible();
  await expect(session.getByRole("status")).toContainText("Python job paused.");
});


test("resumes an interrupted job only after the exact candidate list is re-supplied", async ({ page }) => {
  await page.route("**/api/v1/formats", (route) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(formats) }));
  await page.route("**/api/v1/jobs", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ ...jobs, jobs: [{ id: "job-interrupted", status: "interrupted", algorithm: "sha256",
      progress: { completed: 4, total: 8, percent: 50 }, attempts: 4, matched: false, error: null }] })
  }));
  await page.route("**/api/v1/history**", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, backend: "rust", limit: 25, offset: 0, stats: { sessions: 0, recovered: 0, attempts: 0, average_elapsed: 0, best_rate: 0, wordlists_tracked: 0 }, history: [] })
  }));
  let interruptedJobDetailReads = 0;
  await page.route("**/api/v1/jobs/job-interrupted", (route) => {
    interruptedJobDetailReads += 1;
    return route.fulfill({
      status: 404, contentType: "application/json", body: JSON.stringify({ api_version: 1, error: "job not found" })
    });
  });
  await page.route("**/api/v1/jobs/job-interrupted/checkpoint", (route) => route.fulfill({
    status: 200, contentType: "application/json", body: JSON.stringify({
      api_version: 1, backend: "rust", checkpoint: {
        version: 1, algorithm: "sha256", target: "abc", salt: null, next_index: 4,
        total_candidates: 8, attempts: 4, candidate_fingerprint: "fingerprint", found: false, matched: null
      }
    })
  }));
  await page.route("**/api/v1/jobs/resume", async (route) => {
    const payload = route.request().postDataJSON();
    expect(payload.candidates).toEqual(["one", "two", "three", "four", "five", "six", "seven", "eight"]);
    expect(payload.checkpoint.candidate_fingerprint).toBe("fingerprint");
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({
      api_version: 1, backend: "rust", id: "job-resumed", status: "queued", total_candidates: 8
    }) });
  });
  await page.goto("/");
  await page.getByRole("button", { name: /sha256.*job-interrupted/ }).click();
  expect(interruptedJobDetailReads).toBe(0);
  await expect(page.getByRole("button", { name: "Load checkpoint" })).toBeVisible();
  await page.getByRole("button", { name: "Load checkpoint" }).click();
  await expect(page.getByRole("heading", { name: "Resume from checkpoint" })).toBeVisible();
  await page.getByLabel(/Original candidate list/).fill("one\ntwo\nthree\nfour\nfive\nsix\nseven\neight");
  await page.getByRole("button", { name: "Resume as new job" }).click();
  await expect(page.getByRole("status")).toContainText("Resumed as a new job: job-resumed");
});


test("reuses an imported wordlist to prepare an interrupted-job resume", async ({ page }) => {
  await mockApi(page);
  // Register the scenario-specific handlers after the shared mocks so they take precedence.
  await page.route("**/api/v1/jobs", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ ...jobs, jobs: [{ id: "job-interrupted", status: "interrupted", algorithm: "sha256",
      progress: { completed: 2, total: 3, percent: 66.7 }, attempts: 2, matched: false, error: null }] })
  }));
  await page.route("**/api/v1/jobs/job-interrupted/checkpoint", (route) => route.fulfill({
    status: 200, contentType: "application/json", body: JSON.stringify({
      api_version: 1, backend: "rust", checkpoint: {
        version: 1, algorithm: "sha256", target: "abc", salt: null, next_index: 2,
        total_candidates: 3, attempts: 2, candidate_fingerprint: "ordered-list-fingerprint", found: false, matched: null
      }
    })
  }));
  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();
  await page.locator(".wordlist-dropzone input").setInputFiles({
    name: "original-list.txt",
    mimeType: "text/plain",
    buffer: Buffer.from("first\nsecond\nthird\n")
  });
  await expect(page.locator(".wordlist-loaded").getByText("original-list.txt", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: /sha256.*job-interrupted/ }).click();
  await page.getByRole("button", { name: "Load checkpoint" }).click();
  await expect(page.getByRole("heading", { name: "Resume from checkpoint" })).toBeVisible();
  await page.getByRole("button", { name: "Use imported wordlist for resume" }).click();
  await expect(page.getByLabel(/Original candidate list/)).toHaveValue("first\nsecond\nthird");
  await expect(page.getByRole("status")).toContainText("backend will verify its exact order and contents");
});

test("discards a Rust job checkpoint only after confirmation and retains its Audit History", async ({ page }) => {
  await mockApi(page);
  let currentJobs = jobs.jobs;
  let discardCalls = 0;
  await page.route("**/api/v1/jobs", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ ...jobs, jobs: currentJobs })
  }));
  await page.route("**/api/v1/jobs/job-demo-002", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ id: "job-demo-002", status: "completed", algorithm: "md5",
      next_index: 10, total_candidates: 10, attempts: 10, matched: true,
      matched_candidate: null, error: null })
  }));
  await page.route("**/api/v1/jobs/job-demo-002/checkpoint", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, backend: "rust", checkpoint: {
      version: 1, algorithm: "md5", target: "abc", next_index: 10,
      total_candidates: 10, attempts: 10, candidate_fingerprint: "fingerprint",
      found: true, matched: null
    } })
  }));
  await page.route("**/api/v1/jobs/job-demo-002/checkpoint/discard", async (route) => {
    expect(route.request().method()).toBe("POST");
    discardCalls += 1;
    currentJobs = currentJobs.filter((job) => job.id !== "job-demo-002");
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({
      api_version: 1, backend: "rust", id: "job-demo-002", discarded: true
    }) });
  });

  await page.goto("/");
  await page.getByRole("button", { name: /md5.*job-demo-002/ }).click();
  await page.getByRole("button", { name: "Load checkpoint" }).click();
  const discardButton = page.getByRole("button", { name: "Discard checkpoint" });
  await expect(discardButton).toBeVisible();

  await discardButton.click();
  const confirmDialog = page.locator("#audit-jobs").getByRole("alertdialog");
  await expect(confirmDialog).toContainText("Audit History record will be retained");
  await confirmDialog.getByRole("button", { name: "Cancel" }).click();
  expect(discardCalls).toBe(0);
  await expect(confirmDialog).toHaveCount(0);
  await expect(discardButton).toBeVisible();

  await discardButton.click();
  await page.locator("#audit-jobs").getByRole("alertdialog").getByRole("button", { name: "Confirm discard" }).click();
  await expect(page.getByRole("status")).toContainText("Audit History was retained");
  expect(discardCalls).toBe(1);
  await expect(page.getByRole("button", { name: /md5.*job-demo-002/ })).toHaveCount(0);
});

test("renders and filters Rust audit history without exposing plaintext", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/v1/formats", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ ...formats, formats: [
      ...formats.formats,
      { name: "krb5tgs", label: "Kerberos 5 TGS-REP", family: "kerberos",
        mode: "encoded", supports_hashing: false, identifiable: false,
        candidate_search: true, supports_hashlist: true },
      { name: "wpa_eapol", label: "WPA EAPOL (22000)", family: "wpa",
        mode: "encoded", supports_hashing: false, identifiable: false,
        candidate_search: true, supports_hashlist: true }
    ] })
  }));
  const historyRequests = [];
  await page.route("**/api/v1/history**", async (route) => {
    historyRequests.push(new URL(route.request().url()));
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({
      api_version: 1, backend: "rust", limit: 25, offset: 0,
      stats: { sessions: 12, recovered: 5, attempts: 90, average_elapsed: 1.2, best_rate: 20, wordlists_tracked: 2 },
      history: [{ id: 11, ts_utc: "2026-12-07 10:00:00 UTC", hash_algo: "sha256", target_hash: "abc123",
        method: "async-job", found: true, attempts: 12, total_candidates: 20, elapsed_sec: 1.5,
        rate_hps: 8, workers: 1, engine: "rust-async", plaintext_encrypted: true }]
    }) });
  });
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Audit History" })).toBeVisible();
  await expect(page.getByText(/All-time totals across saved audit records/)).toBeVisible();
  await expect(page.getByText("abc123")).toBeVisible();
  await expect(page.getByText("secret-value")).toHaveCount(0);
  const algorithmFilter = page.locator(".history-workspace").getByLabel("Algorithm");
  await expect(algorithmFilter.locator('option[value="krb5tgs"]')).toHaveCount(1);
  await expect(algorithmFilter.locator('option[value="wpa_eapol"]')).toHaveCount(1);
  await expect(algorithmFilter.locator('option[value="yescrypt"]')).toHaveCount(0);
  await algorithmFilter.selectOption("krb5tgs");
  await page.getByLabel("Result").selectOption("recovered");
  await page.getByLabel("Target hash contains").fill("abc");
  await page.getByRole("button", { name: "Apply filters" }).click();
  await expect.poll(() => historyRequests.length).toBeGreaterThan(1);
  expect(historyRequests.at(-1).searchParams.get("algo")).toBe("krb5tgs");
  expect(historyRequests.at(-1).searchParams.get("status")).toBe("recovered");
  expect(historyRequests.at(-1).searchParams.get("q")).toBe("abc");
});

test("uses the versioned Python history endpoint with the same filter contract", async ({ page }) => {
  await page.route("**/api/v1/formats", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, backend: "python", formats: formats.formats })
  }));
  await page.route("**/api/v1/jobs", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, backend: "python",
      capabilities: { read: true, read_detail: false, create: false, pause: false, resume: false, cancel: false, checkpoint: false, discard_checkpoint: false }, jobs: [] })
  }));
  await page.route("**/api/v1/wordlists", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, backend: "python", wordlists: [] })
  }));
  await page.route("**/api/v1/history**", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, backend: "python", limit: 25, offset: 0,
      stats: { sessions: 1, recovered: 0, attempts: 4, average_elapsed: 0.5, best_rate: 8, wordlists_tracked: 0 },
      history: [{ id: 3, ts_utc: "2026-12-06 09:00:00 UTC", hash_algo: "md5",
        target_hash: "fedcba", method: "dictionary", found: false, attempts: 4, total_candidates: 8,
        elapsed_sec: 0.5, rate_hps: 8, workers: 1, engine: "python", plaintext_encrypted: false }] })
  }));
  await page.goto("/");
  await expect(page.getByText("Connected · python")).toBeVisible();
  await expect(page.getByText("fedcba")).toBeVisible();
  await expect(page.getByText("python backend")).toBeVisible();
});


test("loads the next audit-history page and appends records without replacing the first page", async ({ page }) => {
  await mockApi(page);
  const requestedOffsets = [];
  await page.route("**/api/v1/history**", async (route) => {
    const url = new URL(route.request().url());
    const offset = Number(url.searchParams.get("offset") || "0");
    requestedOffsets.push(offset);
    const rows = offset === 0
      ? Array.from({ length: 25 }, (_, index) => ({
          id: 1000 - index, ts_utc: "2026-12-14 01:00:00 UTC", hash_algo: "sha256",
          target_hash: "target-page-one-" + index, method: "dictionary", found: false,
          attempts: 1, total_candidates: 1, elapsed_sec: 0.1, rate_hps: 10,
          workers: 1, engine: "rust", plaintext_encrypted: false
        }))
      : [{
          id: 900, ts_utc: "2026-12-14 00:59:00 UTC", hash_algo: "sha256",
          target_hash: "target-page-two", method: "dictionary", found: false,
          attempts: 1, total_candidates: 1, elapsed_sec: 0.1, rate_hps: 10,
          workers: 1, engine: "rust", plaintext_encrypted: false
        }];
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({
      api_version: 1, backend: "rust", limit: 25, offset,
      stats: { sessions: 26, recovered: 0, attempts: 26, average_elapsed: 0.1, best_rate: 10, wordlists_tracked: 0 },
      history: rows
    }) });
  });
  await page.goto("/");
  await expect(page.getByText("target-page-one-24")).toBeVisible();
  await page.getByRole("button", { name: "Load more records" }).click();
  await expect(page.getByText("target-page-two")).toBeVisible();
  await expect(page.getByText("target-page-one-24")).toBeVisible();
  await expect(page.getByRole("button", { name: "Load more records" })).toHaveCount(0);
  expect(requestedOffsets).toContain(0);
  expect(requestedOffsets).toContain(25);
});

test("resetting history filters reloads the unfiltered records", async ({ page }) => {
  await mockApi(page);
  const historyQueries = [];
  await page.route("**/api/v1/history**", async (route) => {
    const url = new URL(route.request().url());
    historyQueries.push(url.searchParams.get("q") || "");
    const target = url.searchParams.get("q") ? "filtered-target" : "default-target";
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({
      api_version: 1, backend: "rust", limit: 25, offset: 0,
      stats: { sessions: 2, recovered: 1, attempts: 8, average_elapsed: 1, best_rate: 8, wordlists_tracked: 0 },
      history: [{ id: 31, ts_utc: "2026-12-14 01:00:00 UTC", hash_algo: "sha256", target_hash: target,
        method: "dictionary", found: true, attempts: 4, total_candidates: 8, elapsed_sec: 1,
        rate_hps: 8, workers: 1, engine: "rust", plaintext_encrypted: false }]
    }) });
  });
  await page.goto("/");
  await expect(page.getByText("default-target")).toBeVisible();
  await page.getByLabel("Target hash contains").fill("filtered");
  await page.getByRole("button", { name: "Apply filters" }).click();
  await expect(page.getByText("filtered-target")).toBeVisible();
  await expect(page.getByText("default-target")).toHaveCount(0);
  await page.getByRole("button", { name: "Reset filters" }).click();
  await expect(page.getByLabel("Target hash contains")).toHaveValue("");
  await expect(page.getByText("default-target")).toBeVisible();
  await expect(page.getByText("filtered-target")).toHaveCount(0);
  expect(historyQueries).toContain("filtered");
  expect(historyQueries.at(-1)).toBe("");
});

test("imports, replaces and clears a local wordlist in the audit job form", async ({ page }) => {
  await mockApi(page);
  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();
  await page.locator(".wordlist-dropzone input").setInputFiles({
    name: "team-audit.txt",
    mimeType: "text/plain",
    buffer: Buffer.from("# approved test list\nalpha\nbeta\n\n")
  });
  await expect(page.locator(".wordlist-loaded").getByText("team-audit.txt", { exact: true })).toBeVisible();
  await expect(page.locator(".wordlist-preview").getByText("alpha", { exact: true })).toBeVisible();
  await expect(page.locator("#job-candidates")).toHaveValue("alpha\nbeta");
  await page.getByRole("button", { name: "Use imported wordlist" }).click();
  await expect(page.locator("#job-candidates")).toHaveValue("alpha\nbeta");
  await page.locator(".wordlist-dropzone input").setInputFiles({
    name: "replacement.txt", mimeType: "text/plain", buffer: Buffer.from("gamma\nomega\n")
  });
  await expect(page.locator("#job-candidates")).toHaveValue("gamma\nomega");
  await page.getByRole("button", { name: "Remove from form" }).click();
  await expect(page.locator("#job-candidates")).toHaveValue("");
});

test("saves, lists, loads and deletes a persistent server wordlist", async ({ page }) => {
  let saved = null;
  const wordlistId = "0123456789abcdef0123456789abcdef";
  let failLibraryRefresh = false;
  await page.route("**/api/v1/**", async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    const method = request.method();
    if (path === "/api/v1/formats" && method === "GET") {
      await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(formats) }); return;
    }
    if (path === "/api/v1/jobs" && method === "GET") {
      await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(jobs) }); return;
    }
    if (path === "/api/v1/history" && method === "GET") {
      await route.fulfill({ status: 200, contentType: "application/json",
        body: JSON.stringify({ api_version: 1, backend: "rust", limit: 25, offset: 0, stats: { sessions: 0, recovered: 0, attempts: 0, average_elapsed: 0, best_rate: 0, wordlists_tracked: 0 }, history: [] }) }); return;
    }
    if (path === "/api/v1/wordlists" && method === "GET") {
      if (failLibraryRefresh) {
        await route.fulfill({ status: 503, contentType: "application/json", body: JSON.stringify({ api_version: 1, error: "Library temporarily unavailable" }) }); return;
      }
      await route.fulfill({ status: 200, contentType: "application/json",
        body: JSON.stringify({ api_version: 1, backend: "rust", wordlists: saved ? [saved] : [] }) }); return;
    }
    if (path === "/api/v1/wordlists" && method === "POST") {
      const payload = request.postDataJSON();
      expect(payload.name).toBe("team-audit.txt");
      expect(payload.content).toContain("alpha\nbeta");
      saved = { id: wordlistId, name: "team-audit.txt", bytes: 11, entries: 2 };
      await route.fulfill({ status: 201, contentType: "application/json", body: JSON.stringify({ api_version: 1, ...saved }) }); return;
    }
    if (path === "/api/v1/wordlists/" + wordlistId && method === "GET") {
      await route.fulfill({ status: 200, contentType: "application/json",
        body: JSON.stringify({ api_version: 1, ...saved, content: "alpha\nbeta\n" }) }); return;
    }
    if (path === "/api/v1/wordlists/" + wordlistId && method === "DELETE") {
      saved = null; await route.fulfill({ status: 204, body: "" }); return;
    }
    await route.fulfill({ status: 404, contentType: "application/json",
      body: JSON.stringify({ api_version: 1, error: "Unmocked API route: " + method + " " + path }) });
  });
  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Wordlists" })).toBeVisible();
  await expect(page.locator(".wordlist-dropzone input")).toBeVisible();
  await page.locator(".wordlist-dropzone input").setInputFiles({
    name: "team-audit.txt", mimeType: "text/plain", buffer: Buffer.from("alpha\nbeta\n")
  });
  await expect(page.locator(".wordlist-loaded").getByText("team-audit.txt", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Save to server library" })).toBeVisible();
  await page.getByRole("button", { name: "Save to server library" }).click();
  await expect(page.getByText("Saved team-audit.txt to the server library.")).toBeVisible();
  await expect(page.locator(".wordlist-library-list").getByText("team-audit.txt", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Use in audit" })).toBeVisible();
  await page.getByRole("button", { name: "Use in audit" }).click();
  await expect(page.locator("#job-candidates")).toHaveValue("alpha\nbeta");
  await page.locator("#job-mode").selectOption("hashlist");
  await expect(page.locator("#job-hashlist-file option", { hasText: "team-audit.txt" })).toHaveCount(1);
  await page.locator("#job-hashlist-file").selectOption(wordlistId);
  failLibraryRefresh = true;
  await page.getByRole("button", { name: "Refresh library" }).click();
  await expect(page.locator("#job-hashlist-file")).toHaveValue(wordlistId);
  await expect(page.locator(".jobs-workspace")).toContainText("Current selections are retained");
  failLibraryRefresh = false;
  await page.getByRole("button", { name: "Refresh library" }).click();
  await page.getByRole("button", { name: "Delete" }).click();
  await page.locator("#wordlists").getByRole("alertdialog").getByRole("button", { name: "Confirm delete" }).click();
  await expect(page.getByText("Deleted team-audit.txt.", { exact: true })).toBeVisible();
  await expect(page.getByText("No saved wordlists in this backend yet.")).toBeVisible();
  await expect(page.locator("#job-hashlist-file")).toHaveValue("");
  await expect(page.locator("#job-hashlist-file option", { hasText: "team-audit.txt" })).toHaveCount(0);
});

test("refreshes the Python session wordlist choices after saving a list", async ({ page }) => {
  await mockApi(page);
  await page.unroute("**/api/v1/wordlists");
  await page.route("**/api/v1/formats", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ ...formats, backend: "python" })
  }));
  await page.route("**/api/v1/jobs", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, backend: "python",
      capabilities: { read: true, read_detail: false, create: false, pause: false, resume: false, cancel: false, checkpoint: false, discard_checkpoint: false }, jobs: [] })
  }));
  const saved = { id: "0123456789abcdef0123456789abcdef", name: "hashes.txt", bytes: 13, entries: 2 };
  let inLibrary = false;
  let failLibraryRefresh = false;
  await page.route("**/api/v1/wordlists**", async (route) => {
    if (route.request().method() === "DELETE") {
      inLibrary = false;
      await route.fulfill({ status: 204, body: "" });
      return;
    }
    if (failLibraryRefresh && route.request().method() === "GET") {
      await route.fulfill({ status: 503, contentType: "application/json", body: JSON.stringify({ api_version: 1, error: "Library temporarily unavailable" }) });
      return;
    }
    if (route.request().method() === "POST") {
      inLibrary = true;
      await route.fulfill({ status: 201, contentType: "application/json",
        body: JSON.stringify({ api_version: 1, ...saved }) });
      return;
    }
    await route.fulfill({ status: 200, contentType: "application/json",
      body: JSON.stringify({ api_version: 1, backend: "python", wordlists: inLibrary ? [saved] : [] }) });
  });
  await page.route("**/api/v1/session", (route) => route.fulfill({ status: 200, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, backend: "python", session: {
      status: "idle", algorithm: null, mode: null, progress: { completed: 0, total: 0, percent: 0 },
      attempts: 0, elapsed_seconds: 0, rate_per_second: 0, eta_seconds: null,
      workers: null, found: false, error: null
    } }) }));
  await page.route("**/api/v1/session/checkpoint", (route) => route.fulfill({ status: 200, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, backend: "python", checkpoint: { available: false } }) }));
  await page.goto("/");
  await expect(page.getByText("Connected · python")).toBeVisible();
  const input = page.locator(".wordlist-dropzone input");
  await input.setInputFiles({ name: "hashes.txt", mimeType: "text/plain", buffer: Buffer.from("hash-a\nhash-b\n") });
  await expect(page.locator(".wordlist-loaded")).toContainText("hashes.txt");
  await page.getByRole("button", { name: "Save to server library" }).click();
  await expect(page.locator("#python-session-wordlist option", { hasText: "hashes.txt" })).toHaveCount(1);
  await expect(page.locator("#python-session-wordlist")).toHaveValue(saved.id);

  await page.getByRole("button", { name: "Remove from form" }).click();
  await expect(page.locator("#python-session-wordlist")).toHaveValue("");
  await expect(page.locator(".wordlist-loaded")).toHaveCount(0);

  await input.setInputFiles({ name: "hashes.txt", mimeType: "text/plain", buffer: Buffer.from("hash-a\nhash-b\n") });
  await page.getByRole("button", { name: "Save to server library" }).click();
  await expect(page.locator("#python-session-wordlist")).toHaveValue(saved.id);

  failLibraryRefresh = true;
  await page.getByRole("button", { name: "Refresh library" }).click();
  await expect(page.locator("#python-session-wordlist")).toHaveValue(saved.id);
  await expect(page.locator(".python-session-panel")).toContainText("Current choices are retained");
  failLibraryRefresh = false;
  await page.getByRole("button", { name: "Refresh library" }).click();
  await page.locator("#python-session-mode").selectOption("hashlist");
  await expect(page.locator("#python-session-hashlist option", { hasText: "hashes.txt" })).toHaveCount(1);
  await page.locator("#python-session-mode").selectOption("single");
  await page.getByRole("button", { name: "Delete" }).click();
  await page.locator("#wordlists").getByRole("alertdialog").getByRole("button", { name: "Confirm delete" }).click();
  await expect(page.locator("#python-session-wordlist")).toHaveValue("");
});

test("ignores an older Python wordlist response after a newer library refresh", async ({ page }) => {
  await mockApi(page);
  await page.unroute("**/api/v1/wordlists");
  await page.route("**/api/v1/formats", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ ...formats, backend: "python" })
  }));
  await page.route("**/api/v1/jobs", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, backend: "python",
      capabilities: { read: true, read_detail: false, create: false, pause: false, resume: false, cancel: false, checkpoint: false, discard_checkpoint: false }, jobs: [] })
  }));
  await page.route("**/api/v1/session", (route) => route.fulfill({ status: 200, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, backend: "python", session: {
      status: "idle", algorithm: null, mode: null, progress: { completed: 0, total: 0, percent: 0 },
      attempts: 0, elapsed_seconds: 0, rate_per_second: 0, eta_seconds: null,
      workers: null, found: false, error: null
    } }) }));
  await page.route("**/api/v1/session/checkpoint", (route) => route.fulfill({ status: 200, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, backend: "python", checkpoint: { available: false } }) }));

  const saved = { id: "fedcba9876543210fedcba9876543210", name: "fresh.txt", bytes: 11, entries: 2 };
  let stored = false;
  let reads = 0;
  let releaseStaleRead;
  let markStaleReadStarted;
  const staleReadStarted = new Promise((resolve) => { markStaleReadStarted = resolve; });
  await page.route("**/api/v1/wordlists", async (route) => {
    const method = route.request().method();
    if (method === "POST") {
      stored = true;
      await route.fulfill({ status: 201, contentType: "application/json", body: JSON.stringify({ api_version: 1, ...saved }) });
      return;
    }
    const snapshot = stored ? [saved] : [];
    reads += 1;
    if (reads === 2) {
      markStaleReadStarted();
      await new Promise((resolve) => { releaseStaleRead = resolve; });
    }
    await route.fulfill({ status: 200, contentType: "application/json",
      body: JSON.stringify({ api_version: 1, backend: "python", wordlists: snapshot }) });
  });

  await page.goto("/");
  await expect(page.getByText("Connected · python")).toBeVisible();
  await staleReadStarted;
  await expect(page.locator(".wordlist-library-panel")).toContainText("No saved wordlists in this backend yet.");
  await page.locator(".wordlist-dropzone input").setInputFiles({
    name: "fresh.txt", mimeType: "text/plain", buffer: Buffer.from("first\nsecond\n")
  });
  await page.getByRole("button", { name: "Save to server library" }).click();
  await expect(page.locator("#python-session-wordlist")).toHaveValue(saved.id);
  expect(reads).toBeGreaterThanOrEqual(4);

  releaseStaleRead();
  await expect(page.locator("#python-session-wordlist")).toHaveValue(saved.id);
  await expect(page.locator("#python-session-wordlist option", { hasText: "fresh.txt" })).toHaveCount(1);
  await expect(page.locator(".wordlist-library-panel .wordlist-library-item").getByText("fresh.txt", { exact: true })).toHaveCount(1);
});

test("rejects a wordlist containing binary NUL data", async ({ page }) => {
  await mockApi(page);
  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();
  await page.locator(".wordlist-dropzone input").setInputFiles({
    name: "invalid.txt", mimeType: "text/plain", buffer: Buffer.from([0x61, 0x00, 0x62])
  });
  await expect(page.getByText("Binary or NUL-containing files are not supported.", { exact: true })).toBeVisible();
});

test("keeps recovered values hidden until history is explicitly unlocked", async ({ page }) => {
  await mockApi(page);
  await page.unroute("**/api/v1/history**");
  await page.route("**/api/v1/history**", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({
      api_version: 1, backend: "rust", limit: 25, offset: 0, stats: { sessions: 0, recovered: 0, attempts: 0, average_elapsed: 0, best_rate: 0, wordlists_tracked: 0 },
      history: [{ id: 21, ts_utc: "2026-12-08 05:00:00 UTC", hash_algo: "sha256",
        target_hash: "secret-target", method: "async-job", found: true, attempts: 3,
        total_candidates: 5, elapsed_sec: 0.2, rate_hps: 15, workers: 1,
        engine: "rust-async", plaintext_encrypted: true,
        plaintext: "must-not-be-shown-while-locked" }]
    })
  }));
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Audit History" })).toBeVisible();
  await expect(page.getByLabel("Encryption passphrase")).toBeVisible();
  await expect(page.getByRole("button", { name: "Unlock history" })).toBeVisible();
  await expect(page.getByText("must-not-be-shown-while-locked")).toHaveCount(0);
});

test("unlocks, reveals and locks encrypted audit history through the session token", async ({ page }) => {
  await mockApi(page);
  const token = "test-history-unlock-session-token-000000000000";
  await page.route("**/api/v1/history/unlock", async (route) => {
    expect(route.request().method()).toBe("POST");
    expect(route.request().postDataJSON().passphrase).toBe("correct-history-passphrase");
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({
      api_version: 1, backend: "rust", unlocked: true, session_token: token,
      expires_in_seconds: 900
    }) });
  });
  await page.route("**/api/v1/history/lock", async (route) => {
    expect(route.request().method()).toBe("POST");
    expect(route.request().headers()["x-hashcrypt-unlock-token"]).toBe(token);
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({
      api_version: 1, backend: "rust", locked: true
    }) });
  });
  let plaintextExportCalls = 0;
  await page.route("**/api/v1/history/export**", async (route) => {
    const url = new URL(route.request().url());
    expect(url.searchParams.get("include_plaintext")).toBe("true");
    expect(route.request().headers()["x-hashcrypt-unlock-token"]).toBe(token);
    plaintextExportCalls += 1;
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({
      api_version: 1, backend: "rust", exported_at: "2026-12-10T12:00:00Z", count: 1,
      filters: {}, history: [{
        id: 22, ts_utc: "2026-12-09 05:00:00 UTC", hash_algo: "sha256",
        target_hash: "protected-target", method: "async-job", found: true, attempts: 3,
        total_candidates: 5, elapsed_sec: 0.2, rate_hps: 15, workers: 1,
        engine: "rust-async", plaintext_encrypted: true, plaintext: "revealed-session-value"
      }]
    }) });
  });
  await page.route("**/api/v1/history**", async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname !== "/api/v1/history") return route.fallback();
    const revealing = url.searchParams.get("include_plaintext") === "true";
    if (revealing) {
      expect(route.request().headers()["x-hashcrypt-unlock-token"]).toBe(token);
    }
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({
      api_version: 1, backend: "rust", limit: 25, offset: 0, stats: { sessions: 0, recovered: 0, attempts: 0, average_elapsed: 0, best_rate: 0, wordlists_tracked: 0 },
      history: [{ id: 22, ts_utc: "2026-12-09 05:00:00 UTC", hash_algo: "sha256",
        target_hash: "protected-target", method: "async-job", found: true, attempts: 3,
        total_candidates: 5, elapsed_sec: 0.2, rate_hps: 15, workers: 1,
        engine: "rust-async", plaintext_encrypted: true,
        ...(revealing ? { plaintext: "revealed-session-value" } : {}) }]
    }) });
  });

  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Audit History" })).toBeVisible();
  await page.getByLabel("Encryption passphrase").fill("correct-history-passphrase");
  await expect(page.getByRole("button", { name: "Unlock history" })).toBeEnabled();
  await page.getByRole("button", { name: "Unlock history" }).click();
  const reveal = page.getByLabel("Reveal recovered values and include them in CSV and JSON exports");
  await expect(reveal).toBeVisible();
  await reveal.check();
  await expect(page.getByText("revealed-session-value")).toBeVisible();
  const plaintextDownloadPromise = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export JSON" }).click();
  const plaintextDownload = await plaintextDownloadPromise;
  const plaintextStream = await plaintextDownload.createReadStream();
  let plaintextJson = "";
  for await (const chunk of plaintextStream) plaintextJson += chunk.toString("utf8");
  const plaintextPayload = JSON.parse(plaintextJson);
  expect(plaintextPayload.history[0].plaintext).toBe("revealed-session-value");
  expect(plaintextExportCalls).toBe(1);
  await page.getByRole("button", { name: "Lock history" }).click();
  await expect(page.getByLabel("Encryption passphrase")).toBeVisible();
  await expect(page.getByText("revealed-session-value")).toHaveCount(0);
});

test("ignores stale history responses when plaintext visibility changes quickly", async ({ page }) => {
  await mockApi(page);
  const token = "history-race-session-token-00000000000000000000";
  await page.route("**/api/v1/history/unlock", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, backend: "rust", unlocked: true, session_token: token, expires_in_seconds: 900 })
  }));

  let releaseStaleResponse;
  let markStaleRequestStarted;
  const staleResponseGate = new Promise((resolve) => { releaseStaleResponse = resolve; });
  const staleRequestStarted = new Promise((resolve) => { markStaleRequestStarted = resolve; });
  let historyRead = 0;
  await page.route("**/api/v1/history**", async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname !== "/api/v1/history") return route.fallback();
    const revealing = url.searchParams.get("include_plaintext") === "true";
    historyRead += 1;
    if (historyRead === 1) {
      await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({
        api_version: 1, backend: "rust", limit: 25, offset: 0,
        stats: { sessions: 1, recovered: 1, attempts: 2, average_elapsed: 1, best_rate: 2, wordlists_tracked: 0 },
        history: [{ id: 1, ts_utc: "2026-12-12 10:00:00 UTC", hash_algo: "sha256", target_hash: "initial-safe-target",
          method: "async-job", found: true, attempts: 2, total_candidates: 2, elapsed_sec: 1, rate_hps: 2, workers: 1, engine: "rust" }]
      }) });
      return;
    }
    if (revealing) {
      markStaleRequestStarted();
      await staleResponseGate;
      await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({
        api_version: 1, backend: "rust", limit: 25, offset: 0,
        stats: { sessions: 1, recovered: 1, attempts: 2, average_elapsed: 1, best_rate: 2, wordlists_tracked: 0 },
        history: [{ id: 2, ts_utc: "2026-12-12 10:01:00 UTC", hash_algo: "sha256", target_hash: "stale-revealed-target",
          method: "async-job", found: true, attempts: 2, total_candidates: 2, elapsed_sec: 1, rate_hps: 2, workers: 1, engine: "rust",
          plaintext: "stale-plaintext-value" }]
      }) });
      return;
    }
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({
      api_version: 1, backend: "rust", limit: 25, offset: 0,
      stats: { sessions: 1, recovered: 1, attempts: 3, average_elapsed: 1, best_rate: 3, wordlists_tracked: 0 },
      history: [{ id: 3, ts_utc: "2026-12-12 10:02:00 UTC", hash_algo: "sha256", target_hash: "latest-hidden-target",
        method: "async-job", found: true, attempts: 3, total_candidates: 3, elapsed_sec: 1, rate_hps: 3, workers: 1, engine: "rust" }]
    }) });
  });

  await page.goto("/");
  await expect(page.getByText("initial-safe-target")).toBeVisible();
  await page.getByLabel("Encryption passphrase").fill("correct-history-passphrase");
  await page.getByRole("button", { name: "Unlock history" }).click();
  const reveal = page.getByLabel("Reveal recovered values and include them in CSV and JSON exports");
  await expect(reveal).toBeVisible();
  await reveal.check();
  await staleRequestStarted;
  await reveal.uncheck();
  await expect(page.getByText("latest-hidden-target")).toBeVisible();
  releaseStaleResponse();
  await expect(page.getByText("latest-hidden-target")).toBeVisible();
  await expect(page.getByText("stale-revealed-target")).toHaveCount(0);
  await expect(page.getByText("stale-plaintext-value")).toHaveCount(0);
});

test("re-locks history when JSON or CSV export reports an expired unlock session", async ({ page }) => {
  await mockApi(page);
  const token = "test-history-export-expired-session-token-000000000000";
  await page.route("**/api/v1/history/unlock", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({
      api_version: 1, backend: "rust", unlocked: true,
      session_token: token, expires_in_seconds: 900
    })
  }));
  await page.route("**/api/v1/history/export**", (route) => route.fulfill({
    status: 401, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, error: "history unlock session is missing or expired" })
  }));
  await page.route("**/api/v1/history**", async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname !== "/api/v1/history") return route.fallback();
    const revealing = url.searchParams.get("include_plaintext") === "true";
    if (revealing) {
      expect(route.request().headers()["x-hashcrypt-unlock-token"]).toBe(token);
    }
    await route.fulfill({
      status: 200, contentType: "application/json",
      body: JSON.stringify({
        api_version: 1, backend: "rust", limit: 25, offset: 0,
        stats: { sessions: 1, recovered: 1, attempts: 2, average_elapsed: 0.1, best_rate: 20, wordlists_tracked: 0 },
        history: [{
          id: 31, ts_utc: "2026-12-10 08:00:00 UTC", hash_algo: "sha256",
          target_hash: "expired-export-target", method: "async-job", found: true,
          attempts: 2, total_candidates: 2, elapsed_sec: 0.1, rate_hps: 20,
          workers: 1, engine: "rust-async", plaintext_encrypted: true,
          ...(revealing ? { plaintext: "must-hide-after-export-expiry" } : {})
        }]
      })
    });
  });

  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();
  const unlock = async () => {
    await page.getByLabel("Encryption passphrase").fill("correct-history-passphrase");
    await page.getByRole("button", { name: "Unlock history" }).click();
    const reveal = page.getByLabel("Reveal recovered values and include them in CSV and JSON exports");
    await expect(reveal).toBeVisible();
    await reveal.check();
    await expect(page.getByText("must-hide-after-export-expiry")).toBeVisible();
  };
  const expectRelocked = async () => {
    await expect(page.getByRole("alert")).toContainText("history unlock session is missing or expired");
    await expect(page.getByLabel("Encryption passphrase")).toBeVisible();
    await expect(page.getByLabel("Reveal recovered values and include them in CSV and JSON exports")).toHaveCount(0);
    await expect(page.getByText("must-hide-after-export-expiry")).toHaveCount(0);
    await expect(page.getByText("Locked", { exact: true })).toBeVisible();
  };

  await unlock();
  await page.getByRole("button", { name: "Export JSON" }).click();
  await expectRelocked();

  await unlock();
  await page.getByRole("button", { name: "Export CSV" }).click();
  await expectRelocked();
});

test("keeps audit history locked when the backend rejects a passphrase", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/v1/history/unlock", (route) => route.fulfill({
    status: 401, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, error: "history passphrase is incorrect" })
  }));
  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();
  const passphrase = page.getByLabel("Encryption passphrase");
  await passphrase.fill("incorrect-history-passphrase");
  await page.getByRole("button", { name: "Unlock history" }).click();
  await expect(page.getByRole("alert")).toContainText("history passphrase is incorrect");
  await expect(passphrase).toHaveValue("incorrect-history-passphrase");
  await expect(page.getByLabel("Reveal recovered values and include them in CSV and JSON exports")).toHaveCount(0);
  await expect(page.getByText("Unlocked", { exact: true })).toHaveCount(0);
});

test("revokes the in-memory history token on page exit", async ({ page }) => {
  await mockApi(page);
  const token = "test-page-exit-history-token-00000000000000000000";
  let lockCalls = 0;
  await page.route("**/api/v1/history/unlock", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({
      api_version: 1, backend: "rust", unlocked: true,
      session_token: token, expires_in_seconds: 900
    })
  }));
  await page.route("**/api/v1/history/lock", async (route) => {
    expect(route.request().method()).toBe("POST");
    expect(route.request().headers()["x-hashcrypt-unlock-token"]).toBe(token);
    lockCalls += 1;
    await route.fulfill({
      status: 200, contentType: "application/json",
      body: JSON.stringify({ api_version: 1, backend: "rust", locked: true })
    });
  });
  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();
  await page.getByLabel("Encryption passphrase").fill("correct-history-passphrase");
  await page.getByRole("button", { name: "Unlock history" }).click();
  await expect(page.getByText("Unlocked", { exact: true })).toBeVisible();
  await page.evaluate(() => window.dispatchEvent(new PageTransitionEvent("pagehide", { persisted: false })));
  await expect.poll(() => lockCalls).toBe(1);
});

test("re-locks the history UI when the backend expires an unlock session", async ({ page }) => {
  await mockApi(page);
  const token = "test-expired-history-session-token-000000000000";
  await page.route("**/api/v1/history/unlock", (route) => route.fulfill({
    status: 200, contentType: "application/json", body: JSON.stringify({
      api_version: 1, backend: "rust", unlocked: true, session_token: token,
      expires_in_seconds: 900
    })
  }));
  await page.route("**/api/v1/history**", async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname !== "/api/v1/history") return route.fallback();
    if (url.searchParams.get("include_plaintext") === "true") {
      expect(route.request().headers()["x-hashcrypt-unlock-token"]).toBe(token);
      await route.fulfill({ status: 401, contentType: "application/json",
        body: JSON.stringify({ api_version: 1, error: "history unlock session is missing or expired" }) });
      return;
    }
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({
      api_version: 1, backend: "rust", limit: 25, offset: 0, stats: { sessions: 0, recovered: 0, attempts: 0, average_elapsed: 0, best_rate: 0, wordlists_tracked: 0 }, history: []
    }) });
  });

  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();
  await page.getByLabel("Encryption passphrase").fill("correct-history-passphrase");
  await expect(page.getByRole("button", { name: "Unlock history" })).toBeEnabled();
  await page.getByRole("button", { name: "Unlock history" }).click();
  const reveal = page.getByLabel("Reveal recovered values and include them in CSV and JSON exports");
  await expect(reveal).toBeVisible();
  await reveal.evaluate((checkbox) => checkbox.click());
  await expect(page.getByLabel("Encryption passphrase")).toBeVisible();
  await expect(reveal).toHaveCount(0);
});

test("clears audit history only after explicit confirmation", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/v1/jobs", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ ...jobs, jobs: [] })
  }));
  let clearCalls = 0;
  await page.route("**/api/v1/history/clear", async (route) => {
    expect(route.request().method()).toBe("POST");
    clearCalls += 1;
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({
      api_version: 1, backend: "rust", sessions_deleted: 2, wordlists_deleted: 1
    }) });
  });
  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();
  const clearButton = page.getByRole("button", { name: "Clear history" });
  await expect(clearButton).toBeEnabled();

  await clearButton.click();
  const confirmDialog = page.locator("#audit-history").getByRole("alertdialog");
  await expect(confirmDialog).toContainText("cannot be undone");
  await confirmDialog.getByRole("button", { name: "Cancel" }).click();
  expect(clearCalls).toBe(0);
  await expect(confirmDialog).toHaveCount(0);

  await clearButton.click();
  await page.locator("#audit-history").getByRole("alertdialog").getByRole("button", { name: "Confirm clear" }).click();
  await expect(page.getByRole("status").filter({ hasText: "Cleared 2 audit records and 1 cached wordlist statistics." })).toBeVisible();
  expect(clearCalls).toBe(1);
});

test("shows a server conflict when history clearing races with a newly active job", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/v1/jobs", (route) => route.fulfill({
    status: 200, contentType: "application/json", body: JSON.stringify({ ...jobs, jobs: [] })
  }));
  let clearCalls = 0;
  await page.route("**/api/v1/history/clear", async (route) => {
    clearCalls += 1;
    await route.fulfill({
      status: 409, contentType: "application/json",
      body: JSON.stringify({
        api_version: 1,
        error: "History cannot be cleared while audit jobs are active."
      })
    });
  });

  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();
  const clearButton = page.getByRole("button", { name: "Clear history" });
  await expect(clearButton).toBeEnabled();
  await clearButton.click();
  await page.locator("#audit-history").getByRole("alertdialog").getByRole("button", { name: "Confirm clear" }).click();

  await expect(page.getByRole("alert")).toContainText("History cannot be cleared while audit jobs are active.");
  await expect(page.getByRole("status").filter({ hasText: "Cleared " })).toHaveCount(0);
  await expect(clearButton).toBeEnabled();
  expect(clearCalls).toBe(1);
});

test("exports the currently filtered audit history as safe JSON", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/v1/history/export**", async (route) => {
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({
      api_version: 1, backend: "rust", exported_at: "2026-12-07T14:00:00Z",
      count: 1, filters: { status: "recovered" },
      history: [{ id: 1, ts_utc: "2026-12-07 10:00:00 UTC", hash_algo: "sha256",
        target_hash: "abc", method: "async-job", found: true, attempts: 2,
        total_candidates: 4, elapsed_sec: 1, rate_hps: 2, workers: 1, engine: "rust-async" }]
    }) });
  });
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Audit History" })).toBeVisible();
  const downloadPromise = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export JSON" }).click();
  const download = await downloadPromise;
  expect(download.suggestedFilename()).toMatch(/^hashcrypt-audit-\d{4}-\d{2}-\d{2}\.json$/);
});

test("dashboard has keyboard skip navigation, named controls, and valid landmarks", async ({ page }) => {
  await mockApi(page);
  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();
  await expect(page.locator(".status-pill")).toHaveAttribute("aria-live", "polite");
  await expect(page.locator(".status-pill")).toHaveAttribute("aria-atomic", "true");

  await page.keyboard.press("Tab");
  const skipLink = page.getByRole("link", { name: "Skip to main content" });
  await expect(skipLink).toBeFocused();
  await expect(skipLink).toBeVisible();
  await page.keyboard.press("Enter");
  await expect(page.locator("#overview")).toBeFocused();

  const issues = await page.evaluate(() => {
    const problems = [];
    const elements = [...document.querySelectorAll(
      'a[href], button, input:not([type="hidden"]), select, textarea, [role="button"], [role="link"]'
    )];
    const textOf = (element) => (element?.textContent || "").replace(/\s+/g, " ").trim();
    const hasName = (element) => {
      if ((element.getAttribute("aria-label") || "").trim()) return true;
      const labelledBy = (element.getAttribute("aria-labelledby") || "").split(/\s+/).filter(Boolean);
      if (labelledBy.length && labelledBy.every((id) => textOf(document.getElementById(id)))) return true;
      if (element.labels && [...element.labels].some((label) => textOf(label))) return true;
      if (element.tagName === "A" || element.tagName === "BUTTON") return Boolean(textOf(element));
      if (["button", "submit", "reset"].includes(element.getAttribute("type"))) return Boolean(element.value);
      return Boolean((element.getAttribute("title") || "").trim());
    };

    elements.forEach((element) => {
      if (!hasName(element)) {
        problems.push("unnamed " + element.tagName.toLowerCase() + (element.id ? "#" + element.id : ""));
      }
    });

    [...document.querySelectorAll("input:not([type='hidden']), select, textarea")].forEach((element) => {
      const labelled = (element.labels && element.labels.length > 0) ||
        Boolean(element.getAttribute("aria-label")) ||
        Boolean(element.getAttribute("aria-labelledby"));
      if (!labelled) problems.push("unlabelled form control " + (element.id || element.tagName));
    });

    [...document.querySelectorAll("a[href^='#']")].forEach((link) => {
      const id = link.getAttribute("href").slice(1);
      if (id && !document.getElementById(id)) problems.push("broken fragment link #" + id);
    });

    [...document.querySelectorAll("nav")].forEach((nav, index) => {
      if (!(nav.getAttribute("aria-label") || "").trim() &&
          !(nav.getAttribute("aria-labelledby") || "").trim()) {
        problems.push("unnamed navigation landmark " + index);
      }
    });

    const ids = [...document.querySelectorAll("[id]")].map((element) => element.id);
    const duplicates = ids.filter((id, index) => ids.indexOf(id) !== index);
    duplicates.forEach((id) => problems.push("duplicate id #" + id));

    [...document.querySelectorAll("img")].forEach((image) => {
      if (!image.hasAttribute("alt")) problems.push("image missing alt text");
    });

    if (document.querySelectorAll("main").length !== 1) problems.push("expected exactly one main landmark");
    if (document.querySelectorAll("h1").length !== 1) problems.push("expected exactly one page heading");
    return problems;
  });

  expect(issues).toEqual([]);
});

test("opens the canonical project changelog from the Astro dashboard", async ({ page }) => {
  await mockApi(page);
  await page.goto("/");
  await expect(page.locator(".app-shell")).toHaveAttribute("data-hydrated", "true");
  const mobileMenu = page.getByRole("button", { name: "Toggle navigation" });
  if (await mobileMenu.isVisible()) {
    await expect(mobileMenu).toHaveAttribute("aria-expanded", "false");
    await mobileMenu.click();
    await expect(mobileMenu).toHaveAttribute("aria-expanded", "true");
    await expect(page.locator("#primary-sidebar")).toBeVisible();
  }
  const changelogLink = page.getByRole("link", { name: "Changelog", exact: true });
  await expect(changelogLink).toBeVisible();
  await expect(changelogLink).toBeEnabled();
  await changelogLink.click();
  await expect(page).toHaveURL(/\/changelog\/?$/);
  await expect(page).toHaveTitle(/Changelog/);
  await expect(page.getByRole("heading", { name: "Changelog" })).toBeVisible();
  expect(latestStableRelease).not.toBeNull();
  await expect(page.locator(".changelog-content")).toContainText(latestStableRelease ?? "");
  await expect(page.getByRole("link", { name: "Back to dashboard" })).toHaveAttribute("href", "/");
});

test("changelog preserves the saved light theme preference", async ({ page }) => {
  await mockApi(page);
  await page.goto("/");
  await expect(page.locator(".app-shell")).toHaveAttribute("data-hydrated", "true");
  await page.getByRole("button", { name: "Switch to light theme" }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  await page.goto("/changelog");
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
});

test("exports filtered audit history as spreadsheet-safe CSV", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/v1/history/export**", async (route) => {
    expect(route.request().method()).toBe("GET");
    expect(route.request().url()).toContain("limit=1000");
    await route.fulfill({
      status: 200, contentType: "application/json",
      body: JSON.stringify({
        api_version: 1, backend: "rust", exported_at: "2026-12-09T00:00:00Z",
        count: 1, filters: {},
        history: [{
          id: 7, ts_utc: "2026-12-09T00:00:00Z", hash_algo: "sha256",
          target_hash: "=1+1", method: "dictionary", found: false,
          attempts: 2, total_candidates: 2, elapsed_sec: 0.1,
          rate_hps: 20, workers: 1, engine: "sequential"
        }]
      })
    });
  });
  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();
  await expect(page.locator(".history-workspace")).toContainText("latest 1,000 records matching");
  const downloadPromise = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export CSV" }).click();
  const download = await downloadPromise;
  expect(download.suggestedFilename()).toMatch(/^hashcrypt-audit-.*\.csv$/);
  const stream = await download.createReadStream();
  let csv = "";
  for await (const chunk of stream) csv += chunk.toString("utf8");
  expect(csv.charCodeAt(0)).toBe(0xFEFF);
  expect(csv).toContain('"id","ts_utc","hash_algo","target_hash"');
  expect(csv.split("\r\n")).toHaveLength(2);
  expect(csv).toContain('"\'=1+1"');
  expect(csv).not.toContain('"=1+1"');
});


test("exports empty audit history as valid JSON and header-only CSV", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/v1/history/export**", async (route) => {
    await route.fulfill({
      status: 200, contentType: "application/json",
      body: JSON.stringify({
        api_version: 1, backend: "rust", exported_at: "2026-12-10T00:00:00Z",
        count: 0, filters: {}, history: []
      })
    });
  });
  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();

  const jsonDownloadPromise = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export JSON" }).click();
  const jsonDownload = await jsonDownloadPromise;
  const jsonStream = await jsonDownload.createReadStream();
  let jsonText = "";
  for await (const chunk of jsonStream) jsonText += chunk.toString("utf8");
  const jsonPayload = JSON.parse(jsonText);
  expect(jsonPayload.count).toBe(0);
  expect(jsonPayload.history).toEqual([]);

  const csvDownloadPromise = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export CSV" }).click();
  const csvDownload = await csvDownloadPromise;
  const csvStream = await csvDownload.createReadStream();
  let csvText = "";
  for await (const chunk of csvStream) csvText += chunk.toString("utf8");
  expect(csvText.charCodeAt(0)).toBe(0xFEFF);
  expect(csvText.split("\r\n")).toHaveLength(1);
  expect(csvText).toContain('"id","ts_utc","hash_algo","target_hash"');
});

test("surfaces backend export errors for both JSON and CSV without pretending a download succeeded", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/v1/history/export**", async (route) => {
    await route.fulfill({
      status: 503, contentType: "application/json",
      body: JSON.stringify({
        api_version: 1, error: "Audit export service is temporarily unavailable."
      })
    });
  });
  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();

  await page.getByRole("button", { name: "Export JSON" }).click();
  await expect(page.getByRole("alert")).toContainText("Audit export service is temporarily unavailable.");
  await page.getByRole("button", { name: "Export CSV" }).click();
  await expect(page.getByRole("alert")).toContainText("Audit export service is temporarily unavailable.");
});

test("rejects oversized wordlists and oversized individual candidates accessibly", async ({ page }) => {
  await mockApi(page);
  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();
  const fileInput = page.locator(".wordlist-dropzone input");

  await fileInput.setInputFiles({
    name: "too-large.txt",
    mimeType: "text/plain",
    buffer: Buffer.alloc(10 * 1024 * 1024 + 1, 0x61)
  });
  await expect(page.getByRole("alert")).toContainText("Wordlists are limited to 10 MiB.");

  await fileInput.setInputFiles({
    name: "oversized-entry.txt",
    mimeType: "text/plain",
    buffer: Buffer.from("a".repeat(4097), "utf8")
  });
  await expect(page.getByRole("alert")).toContainText("Each candidate must be 4 KiB or smaller.");
  await expect(page.locator(".wordlist-loaded")).toHaveCount(0);
});

test("rejects malformed UTF-8 wordlists without importing partial text", async ({ page }) => {
  await mockApi(page);
  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();
  await page.locator(".wordlist-dropzone input").setInputFiles({
    name: "invalid-utf8.txt",
    mimeType: "text/plain",
    buffer: Buffer.from([0x61, 0xC3, 0x28, 0x62])
  });
  await expect(page.getByRole("alert")).toContainText("The wordlist could not be read.");
  await expect(page.locator(".wordlist-loaded")).toHaveCount(0);
});


test("tracks every Astro workspace navigation section and browser history state", async ({ page }) => {
  await mockApi(page);
  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();

  const overview = page.locator('nav[aria-label="Main navigation"] a[href="#overview"]');
  const mainNavigation = [
    ["#hash-analysis", "Hash analysis"],
    ["#mutation", "Mutation"],
    ["#audit-jobs", "Audit jobs"],
    ["#wordlists", "Wordlists"],
    ["#hashlist-import", "Hashlist import"],
    ["#audit-history", "Audit history"],
    ["#analytics", "Analytics"],
    ["#benchmark", "Benchmark"]
  ] as const;
  const security = page.locator('nav[aria-label="Security navigation"] a[href="#security"]');
  const mobileMenu = page.getByRole("button", { name: "Toggle navigation" });
  const openNavigation = async () => {
    if (await mobileMenu.isVisible() && await mobileMenu.getAttribute("aria-expanded") === "false") {
      await mobileMenu.click();
    }
  };

  await expect(overview).toHaveAttribute("aria-current", "page");
  for (const [href, label] of mainNavigation) {
    const link = page.locator('nav[aria-label="Main navigation"] a[href="' + href + '"]');
    await openNavigation();
    await link.click();
    await expect(page).toHaveURL(new RegExp(href.replace("#", "\\#") + "$"));
    await expect(link, label).toHaveAttribute("aria-current", "page");
    await expect(overview).not.toHaveAttribute("aria-current", "page");
  }

  await openNavigation();
  await security.click();
  await expect(page).toHaveURL(/#security$/);
  await expect(security).toHaveAttribute("aria-current", "page");
  await page.goBack();
  const benchmark = page.locator('nav[aria-label="Main navigation"] a[href="#benchmark"]');
  await expect(benchmark).toHaveAttribute("aria-current", "page");
  await page.goForward();
  await expect(security).toHaveAttribute("aria-current", "page");

  // At tablet widths the sidebar is compact and visually icon-only. Every
  // navigation link must still expose its name to keyboard and screen-reader users.
  await page.setViewportSize({ width: 768, height: 1024 });
  const tabletOverview = page.getByRole("link", { name: "Overview" });
  await expect(tabletOverview).toBeVisible();
  await expect(tabletOverview).toHaveAttribute("aria-label", "Overview");
  for (const [href, label] of mainNavigation) {
    const link = page.getByRole("link", { name: label });
    await expect(link, label).toBeVisible();
    await expect(link, label).toHaveAttribute("aria-label", label);
    await link.click();
    await expect(page).toHaveURL(new RegExp(href.replace("#", "\\#") + "$"));
    await expect(link, label).toHaveAttribute("aria-current", "page");
  }
  await page.getByRole("link", { name: "Security & access" }).click();
  await expect(page).toHaveURL(/#security$/);
});



test("previews and saves a dedicated hashlist into the shared backend library", async ({ page }) => {
  await mockApi(page);
  await page.unroute("**/api/v1/wordlists");
  await page.unroute("**/api/v1/wordlists/**");
  let saved = null;
  const id = "abcdef0123456789abcdef0123456789";
  await page.route("**/api/v1/wordlists**", async (route) => {
    const request = route.request();
    if (request.method() === "POST") {
      const payload = request.postDataJSON();
      expect(payload.name).toBe("targets.txt");
      expect(payload.content).toBe("sha256:aaaaaaaa\nsha256:aaaaaaaa\n");
      saved = { id, name: payload.name, bytes: payload.content.length, entries: 1 };
      await route.fulfill({ status: 201, contentType: "application/json",
        body: JSON.stringify({ api_version: 1, backend: "rust", ...saved }) });
      return;
    }
    if (request.method() === "GET") {
      await route.fulfill({ status: 200, contentType: "application/json",
        body: JSON.stringify({ api_version: 1, backend: "rust", wordlists: saved ? [saved] : [] }) });
      return;
    }
    await route.fulfill({ status: 404, contentType: "application/json",
      body: JSON.stringify({ api_version: 1, error: "Unexpected wordlist request" }) });
  });

  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Import a hashlist" })).toBeVisible();
  await page.locator("#hashlist-import-file").setInputFiles({
    name: "targets.txt",
    mimeType: "text/plain",
    buffer: Buffer.from("sha256:aaaaaaaa\nsha256:aaaaaaaa\n")
  });
  await expect(page.locator("#hashlist-import")).toContainText("Unique targets");
  await expect(page.locator("#hashlist-import")).toContainText("1");
  await expect(page.locator("#hashlist-import")).toContainText("Duplicate lines ignored in preview");
  await page.getByRole("button", { name: "Save hashlist to backend library" }).click();
  await expect(page.getByRole("status")).toContainText("Hashlist saved to the backend library");
  await expect(page.locator(".wordlist-library-list")).toContainText("targets.txt");
});

test("rejects malformed UTF-8 and oversized hashlist files before import", async ({ page }) => {
  await mockApi(page);
  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();
  const input = page.locator("#hashlist-import-file");
  await input.setInputFiles({
    name: "invalid-utf8.txt",
    mimeType: "text/plain",
    buffer: Buffer.from([0x61, 0xC3, 0x28])
  });
  await expect(page.getByRole("alert")).toContainText("valid UTF-8 text");
  await input.setInputFiles({
    name: "oversized.txt",
    mimeType: "text/plain",
    buffer: Buffer.alloc(10 * 1024 * 1024 + 1, 0x61)
  });
  await expect(page.getByRole("alert")).toContainText("Hashlists are limited to 10 MiB");
});

test("blocks hashlist imports with malformed target rows before saving", async ({ page }) => {
  await mockApi(page);
  let uploadRequests = 0;
  await page.route("**/api/v1/wordlists", async (route) => {
    if (route.request().method() === "POST") uploadRequests += 1;
    await route.fulfill({ status: 200, contentType: "application/json",
      body: JSON.stringify({ api_version: 1, backend: "rust", wordlists: [] }) });
  });
  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();
  const input = page.locator("#hashlist-import-file");
  await input.setInputFiles({
    name: "malformed-targets.txt",
    mimeType: "text/plain",
    buffer: Buffer.from("sha256:\n:deadbeef\nsha256:bad digest\n")
  });
  await expect(page.locator("#hashlist-import")).toContainText("Malformed lines");
  await expect(page.locator("#hashlist-import")).toContainText("3");
  await expect(page.locator("#hashlist-import")).toContainText("Fix malformed lines before starting an audit");
  await expect(page.getByRole("button", { name: "Save hashlist to backend library" })).toBeDisabled();
  expect(uploadRequests).toBe(0);
});

test("keeps a hashlist preview available after a backend save failure and allows retry", async ({ page }) => {
  await mockApi(page);
  await page.unroute("**/api/v1/wordlists");
  const id = "fedcba9876543210fedcba9876543210";
  let saveAttempts = 0;
  await page.route("**/api/v1/wordlists", async (route) => {
    const request = route.request();
    if (request.method() === "GET") {
      await route.fulfill({
        status: 200, contentType: "application/json",
        body: JSON.stringify({ api_version: 1, backend: "rust", wordlists: [] })
      });
      return;
    }
    if (request.method() === "POST") {
      saveAttempts += 1;
      expect(request.postDataJSON()).toEqual({
        name: "retry-targets.txt",
        content: "sha256:aaaaaaaa\n"
      });
      if (saveAttempts === 1) {
        await route.fulfill({
          status: 503, contentType: "application/json",
          body: JSON.stringify({ api_version: 1, backend: "rust", error: "Wordlist storage is temporarily unavailable." })
        });
        return;
      }
      await route.fulfill({
        status: 201, contentType: "application/json",
        body: JSON.stringify({ api_version: 1, backend: "rust", id, name: "retry-targets.txt", bytes: 15, entries: 1 })
      });
      return;
    }
    await route.fulfill({ status: 405, body: "" });
  });

  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();
  await page.locator("#hashlist-import-file").setInputFiles({
    name: "retry-targets.txt",
    mimeType: "text/plain",
    buffer: Buffer.from("sha256:aaaaaaaa\n")
  });
  const importer = page.locator("#hashlist-import");
  await expect(importer.getByText("Unique targets")).toBeVisible();
  const saveButton = importer.getByRole("button", { name: "Save hashlist to backend library" });
  await saveButton.click();
  await expect(importer.getByRole("alert")).toContainText("Wordlist storage is temporarily unavailable.");
  await expect(importer.getByText("Unique targets")).toBeVisible();
  await expect(saveButton).toBeEnabled();
  await saveButton.click();
  await expect(importer.getByRole("status")).toContainText("Hashlist saved to the backend library");
  expect(saveAttempts).toBe(2);
});

test("rejects empty and comment-only hashlists without uploading them", async ({ page }) => {
  await mockApi(page);
  let uploadRequests = 0;
  await page.route("**/api/v1/wordlists", async (route) => {
    if (route.request().method() === "POST") uploadRequests += 1;
    await route.fulfill({
      status: 200, contentType: "application/json",
      body: JSON.stringify({ api_version: 1, backend: "rust", wordlists: [] })
    });
  });
  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();
  const input = page.locator("#hashlist-import-file");
  await input.setInputFiles({
    name: "empty.txt",
    mimeType: "text/plain",
    buffer: Buffer.alloc(0)
  });
  await expect(page.getByRole("alert")).toContainText("selected hashlist is empty");
  await input.setInputFiles({
    name: "comments-only.txt",
    mimeType: "text/plain",
    buffer: Buffer.from("\n  # generated targets\n# no hashes here\n  \n")
  });
  await expect(page.getByRole("alert")).toContainText("No usable hash targets were found.");
  await expect(page.locator("#hashlist-import .result-card")).toHaveCount(0);
  expect(uploadRequests).toBe(0);
});

test("surfaces Python hashlist validation errors without reporting a started session", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/v1/formats", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ ...formats, backend: "python" })
  }));
  await page.route("**/api/v1/jobs", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({
      api_version: 1, backend: "python",
      capabilities: { read: true, read_detail: false, create: false, pause: false, resume: false, cancel: false, checkpoint: false, discard_checkpoint: false },
      jobs: []
    })
  }));
  await page.route("**/api/v1/session", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({
      api_version: 1, backend: "python",
      session: { status: "idle", algorithm: null, mode: null, progress: { completed: 0, total: 0, percent: 0 },
        attempts: 0, elapsed_seconds: 0, rate_per_second: 0, eta_seconds: null, workers: 1, found: false, error: null }
    })
  }));
  await page.route("**/api/v1/session/checkpoint", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, backend: "python", checkpoint: { available: false } })
  }));
  await page.route("**/api/v1/wordlists", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({
      api_version: 1, backend: "python",
      wordlists: [
        { id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", name: "targets.txt", bytes: 80, entries: 2 },
        { id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", name: "candidates.txt", bytes: 11, entries: 2 }
      ]
    })
  }));
  await page.route("**/api/v1/session/hashlist/start", (route) => route.fulfill({
    status: 400, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, backend: "python", error: "Python adaptive hashlist mode is not supported." })
  }));

  await page.goto("/");
  const panel = page.locator(".python-session-panel");
  await panel.getByLabel("Audit mode").selectOption("hashlist");
  await panel.getByLabel("Saved hashlist file").selectOption("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
  await panel.getByLabel("Saved candidate wordlist").selectOption("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
  await panel.getByRole("button", { name: "Start Python hashlist audit" }).click();
  await expect(panel.getByRole("alert")).toContainText("Python adaptive hashlist mode is not supported.");
  await expect(panel.locator(".success-message")).toHaveCount(0);
  await expect(panel.getByLabel("Saved hashlist file")).toHaveValue("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
});

test("surfaces Rust hashlist target-limit errors without creating a job", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/v1/wordlists", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({
      api_version: 1, backend: "rust",
      wordlists: [
        { id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", name: "salted-targets.txt", bytes: 120, entries: 130 },
        { id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", name: "candidates.txt", bytes: 20, entries: 3 }
      ]
    })
  }));
  await page.route("**/api/v1/jobs/hashlist", (route) => route.fulfill({
    status: 400, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, backend: "rust", error: "Salted hashlists are limited to 128 targets." })
  }));
  await page.goto("/");
  const workspace = page.locator(".jobs-workspace");
  await workspace.getByLabel("Audit mode").selectOption("hashlist");
  await workspace.getByLabel("Saved hashlist file").selectOption("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
  await workspace.getByLabel("Saved candidate wordlist").selectOption("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
  await workspace.getByRole("button", { name: "Create hashlist job" }).click();
  await expect(workspace.getByRole("alert")).toContainText("Salted hashlists are limited to 128 targets.");
  await expect(workspace.locator(".success-message")).toHaveCount(0);
  await expect(workspace.getByLabel("Saved hashlist file")).toHaveValue("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
});

test("InlineConfirm focuses Cancel on open so Escape dismisses immediately, and mobile has zero horizontal overflow", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/v1/jobs", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ ...jobs, jobs: [] })
  }));
  await page.goto("/");
  await expect(page.getByText("Connected · rust")).toBeVisible();
  const history = page.locator("#audit-history");
  const clearButton = history.getByRole("button", { name: "Clear history" });
  await expect(clearButton).toBeEnabled();
  await clearButton.click();
  const dialog = history.getByRole("alertdialog");
  await expect(dialog).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(dialog).toHaveCount(0);

  const overflow = await page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    innerWidth: window.innerWidth
  }));
  expect(overflow.scrollWidth).toBeLessThanOrEqual(overflow.innerWidth);
});

test("Rust v2 checkpoints load cleanly through AuditJobs UI", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/v1/jobs", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({
      ...jobs,
      jobs: [{
        id: "hc-v2-checkpoint-001", status: "interrupted", algorithm: "sha256",
        progress: { completed: 1, total: 2, percent: 50 }, attempts: 1,
        matched: false, error: null
      }]
    })
  }));
  await page.route("**/api/v1/jobs/hc-v2-checkpoint-001/checkpoint", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({
      api_version: 1, backend: "rust",
      checkpoint: {
        version: 2, algorithm: "sha256", target: "a".repeat(64), salt: null,
        next_index: 1, total_candidates: 2, attempts: 1,
        candidate_fingerprint: "b".repeat(64), found: false, matched: null
      }
    })
  }));
  await page.goto("/");
  await page.getByRole("button", { name: /sha256.*hc-v2-checkpoint-001/ }).click();
  await page.getByRole("button", { name: "Load checkpoint" }).click();
  await expect(page.getByRole("heading", { name: "Resume from checkpoint" })).toBeVisible();
});

test("Python live session syncs active-to-terminal state with Overview and Audit History Clear button", async ({ page }) => {
  await mockApi(page);
  let jobStatus = "running";
  let jobPolls = 0;
  await page.route("**/api/v1/formats", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ ...formats, backend: "python" })
  }));
  await page.route("**/api/v1/jobs", (route) => {
    jobPolls += 1;
    if (jobPolls >= 3) jobStatus = "completed";
    return route.fulfill({
      status: 200, contentType: "application/json",
      body: JSON.stringify({
        api_version: 1, backend: "python",
        capabilities: { read: true, read_detail: true, create: true, pause: true, resume: true, cancel: true, checkpoint: true, discard_checkpoint: true },
        jobs: [{
          id: "11111111111111111111111111111111",
          status: jobStatus,
          algorithm: "md5",
          mode: "dictionary",
          progress: { completed: jobStatus === "completed" ? 2 : 1, total: 2, percent: jobStatus === "completed" ? 100 : 50 },
          attempts: jobStatus === "completed" ? 2 : 1,
          elapsed_seconds: 0.2,
          rate_per_second: 10,
          eta_seconds: jobStatus === "completed" ? 0 : 1,
          workers: 1,
          matched: jobStatus === "completed",
          error: null
        }]
      })
    });
  });
  await page.route("**/api/v1/jobs/*/checkpoint", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, backend: "python", checkpoint: { available: false } })
  }));
  await page.route("**/api/v1/history**", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({
      api_version: 1, backend: "python", offset: 0, limit: 25,
      stats: { sessions: 1, recovered: 1, attempts: 2 },
      history: [{
        id: 1, ts_utc: "2026-12-29T00:00:00Z", hash_algo: "md5",
        target_hash: "8621ffdbc5698829397d97767ac13db3", method: "dictionary",
        found: true, attempts: 2, total_candidates: 2, elapsed_sec: 0.01,
        rate_hps: 200, workers: 1, engine: "sequential", plaintext_encrypted: false
      }]
    })
  }));
  await page.route("**/api/v1/reports**", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({
      api_version: 1, backend: "python",
      report: { days: 30, from: "2026-12-01", to: "2026-12-29", algorithms: [], daily: [] }
    })
  }));
  await page.route("**/api/v1/wordlists", (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ api_version: 1, backend: "python", wordlists: [] })
  }));

  await page.goto("/");
  await expect(page.getByText("Connected · python")).toBeVisible();
  const clearButton = page.locator("#audit-history").getByRole("button", { name: "Clear history" });
  await expect(clearButton).toBeEnabled({ timeout: 5_000 });
  await expect(page.locator(".metric-grid .metric").first().locator(".metric-value")).toHaveText("0");
});
