import { readFile } from "node:fs/promises";
import { test, expect } from "@playwright/test";

const siteRoot = new URL("../../docs/site/", import.meta.url);
const siteOrigin = "https://hashcrypt-site.local";
const releasesUrl = "https://github.com/abdelrhman-elmsawy/HashCrypt/releases/latest";

async function loadSitePage(page, filename) {
  const [html, css, js] = await Promise.all([
    readFile(new URL(filename, siteRoot), "utf8"),
    readFile(new URL("site.css", siteRoot), "utf8"),
    readFile(new URL("site.js", siteRoot), "utf8"),
  ]);

  await page.route(`${siteOrigin}/**`, (route) => {
    const pathname = new URL(route.request().url()).pathname;
    if (pathname === `/${filename}`) {
      return route.fulfill({ status: 200, contentType: "text/html; charset=utf-8", body: html });
    }
    if (pathname === "/site.css") {
      return route.fulfill({ status: 200, contentType: "text/css; charset=utf-8", body: css });
    }
    if (pathname === "/site.js") {
      return route.fulfill({ status: 200, contentType: "application/javascript; charset=utf-8", body: js });
    }
    return route.abort();
  });
  await page.route("https://fonts.googleapis.com/**", (route) => route.abort());
  await page.route("https://fonts.gstatic.com/**", (route) => route.abort());

  await page.goto(`${siteOrigin}/${filename}`, { waitUntil: "load" });
}

test("public website keeps navigation and release links usable", async ({ page }) => {
  await page.route(
    "https://api.github.com/repos/abdelrhman-elmsawy/HashCrypt/releases/latest",
    (route) => route.abort(),
  );
  await loadSitePage(page, "index.html");

  await expect(page.locator("#release-meta")).toContainText(
    "Release lookup unavailable",
  );
  for (const id of ["windows-download", "linux-download"]) {
    const link = page.locator(`#${id}`);
    await expect(link).toHaveAttribute("href", releasesUrl);
    await expect(link).toContainText("View latest release");
    await expect(link).not.toHaveAttribute("aria-disabled", "true");
  }

  // Verify zero horizontal overflow across desktop and mobile viewports.
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(overflow).toBeLessThanOrEqual(1);

  // Verify the source-install Copy button stays pinned inside the viewport (never scrolled offscreen).
  const copyRect = await page.locator(".source-install-strip .copy-btn").boundingBox();
  const viewportWidth = page.viewportSize()?.width ?? 1280;
  expect(copyRect).not.toBeNull();
  expect((copyRect?.x ?? 0) + (copyRect?.width ?? 0)).toBeLessThanOrEqual(viewportWidth);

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

test("public website renders dynamic GitHub release assets and checksums", async ({ page }) => {
  await page.route(
    "https://api.github.com/repos/abdelrhman-elmsawy/HashCrypt/releases/latest",
    (route) => route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        tag_name: "v2.6.1",
        published_at: "2026-12-29T02:45:00Z",
        assets: [
          {
            name: "hashcrypt-2.6.1-windows-x64.zip",
            size: 18 * 1048576,
            browser_download_url: "https://example.invalid/hashcrypt-2.6.1-windows-x64.zip",
          },
          {
            name: "hashcrypt-2.6.1-linux-x86_64.tar.gz",
            size: 17 * 1048576,
            browser_download_url: "https://example.invalid/hashcrypt-2.6.1-linux-x86_64.tar.gz",
          },
          {
            name: "SHA256SUMS.txt",
            size: 512,
            browser_download_url: "https://example.invalid/SHA256SUMS.txt",
          },
          {
            name: "BUILD-PROVENANCE.txt",
            size: 512,
            browser_download_url: "https://example.invalid/BUILD-PROVENANCE.txt",
          },
        ],
      }),
    }),
  );
  await loadSitePage(page, "index.html");

  await expect(page.locator("#release-meta")).toContainText("v2.6.1");
  await expect(page.locator("#windows-download")).toHaveAttribute(
    "href",
    "https://example.invalid/hashcrypt-2.6.1-windows-x64.zip",
  );
  await expect(page.locator("#linux-download")).toHaveAttribute(
    "href",
    "https://example.invalid/hashcrypt-2.6.1-linux-x86_64.tar.gz",
  );
  await expect(page.locator("#checksums-link")).toHaveAttribute(
    "href",
    "https://example.invalid/SHA256SUMS.txt",
  );
  await expect(page.locator("#provenance-link")).toHaveAttribute(
    "href",
    "https://example.invalid/BUILD-PROVENANCE.txt",
  );
});

test("documentation page supports keyboard search, empty state, and safe external links", async ({ page }) => {
  await page.route(
    "https://api.github.com/repos/abdelrhman-elmsawy/HashCrypt/releases/latest",
    (route) => route.abort(),
  );
  await loadSitePage(page, "docs.html");

  const search = page.locator("#docs-search");
  const emptyState = page.locator("#docs-search-empty");
  await expect(emptyState).toBeHidden();

  // Keyboard shortcut '/' focuses docs search.
  await page.keyboard.press("/");
  await expect(search).toBeFocused();

  await search.fill("kerberos");
  await expect(page.locator("#format-coverage")).toBeVisible();
  await expect(page.locator("#requirements")).toBeHidden();
  await expect(emptyState).toBeHidden();

  // Unmatched query reveals accessible empty state + reset button.
  await search.fill("xyznonexistentterm999");
  await expect(emptyState).toBeVisible();
  await page.locator("#docs-search-reset").click();
  await expect(search).toHaveValue("");
  await expect(emptyState).toBeHidden();
  await expect(page.locator("#requirements")).toBeVisible();

  // Escape clears and blurs search.
  await search.fill("argon2");
  await page.keyboard.press("Escape");
  await expect(search).toHaveValue("");

  // External GitHub links carry safe rel attributes.
  const externalUnsafe = await page.evaluate(() => {
    const links = [...document.querySelectorAll('a[href^="https://"]')];
    return links
      .filter((a) => !a.getAttribute("rel")?.includes("noopener"))
      .map((a) => a.getAttribute("href"));
  });
  expect(externalUnsafe).toEqual([]);

  // Zero horizontal overflow on docs page.
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(overflow).toBeLessThanOrEqual(1);
});
