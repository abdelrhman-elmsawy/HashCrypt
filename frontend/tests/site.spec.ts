import { readFile } from "node:fs/promises";
import { test, expect } from "@playwright/test";

const siteRoot = new URL("../../docs/site/", import.meta.url);
const releasesUrl = "https://github.com/abdelrhman-elmsawy/HashCrypt/releases/latest";

test("public website keeps navigation and release links usable", async ({ page }) => {
  const [sourceHtml, css, js] = await Promise.all([
    readFile(new URL("index.html", siteRoot), "utf8"),
    readFile(new URL("site.css", siteRoot), "utf8"),
    readFile(new URL("site.js", siteRoot), "utf8"),
  ]);

  const html = sourceHtml
    .replace(/<link rel="stylesheet" href="\.\/site\.css[^"]*"[^>]*>\s*/, "")
    .replace(/<script defer src="\.\/site\.js"><\/script>\s*/, "");

  await page.route(
    "https://api.github.com/repos/abdelrhman-elmsawy/HashCrypt/releases/latest",
    (route) => route.abort(),
  );
  await page.setContent(html);
  await page.addStyleTag({ content: css });
  await page.addScriptTag({ content: js });

  await expect(page.locator("#release-meta")).toContainText(
    "Release lookup unavailable",
  );
  for (const id of ["windows-download", "linux-download"]) {
    const link = page.locator(`#${id}`);
    await expect(link).toHaveAttribute("href", releasesUrl);
    await expect(link).toContainText("View latest release");
    await expect(link).not.toHaveAttribute("aria-disabled", "true");
  }

  const mobileNav = page.locator("#mobile-nav");
  const toggle = page.locator(".menu-toggle");
  const width = page.viewportSize()?.width ?? 1280;

  if (width <= 700) {
    await expect(mobileNav).toBeHidden();
    await expect(toggle).toBeVisible();
    await toggle.click();
    await expect(mobileNav).toBeVisible();
    await expect(toggle).toHaveAttribute("aria-expanded", "true");

    await page.keyboard.press("Escape");
    await expect(mobileNav).toBeHidden();
    await expect(toggle).toHaveAttribute("aria-expanded", "false");
    await expect(toggle).toBeFocused();

    await toggle.click();
    await mobileNav.locator('a[href="#capabilities"]').click();
    await expect(mobileNav).toBeHidden();
    await expect(toggle).toHaveAttribute("aria-expanded", "false");
  } else {
    await expect(page.locator(".main-nav")).toBeVisible();
    await expect(toggle).toBeHidden();
  }
});
