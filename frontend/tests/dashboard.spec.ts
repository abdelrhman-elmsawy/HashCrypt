import { expect, test } from "@playwright/test";

test("renders the HashCrypt workspace overview", async ({ page }) => {
  await page.goto("/");
  await expect(page).toHaveTitle(/HashCrypt/);
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
  await expect(page.getByText("Your hash auditing workspace at a glance.")).toBeVisible();
  await expect(page.getByText("Backend connection not configured")).toBeVisible();
});

test("shows the primary navigation on desktop", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/");
  await expect(page.getByRole("navigation", { name: "Main navigation" })).toBeVisible();
  await expect(page.getByRole("link", { name: /Hash analysis/ })).toBeVisible();
  await expect(page.getByRole("link", { name: /Audit history/ })).toBeVisible();
});

test("keeps the dashboard usable on a mobile viewport", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/");
  await expect(page.getByText("HashCrypt", { exact: true }).first()).toBeVisible();
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
  await expect(page.getByText("Integration status")).toBeVisible();
});
