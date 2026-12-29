(() => {
  "use strict";

  const owner = "abdelrhman-elmsawy";
  const repo = "HashCrypt";
  const releaseUrl = `https://api.github.com/repos/${owner}/${repo}/releases/latest`;
  const releasePage = `https://github.com/${owner}/${repo}/releases/latest`;
  const $ = (id) => document.getElementById(id);

  document.querySelectorAll("[data-year]").forEach((el) => {
    el.textContent = String(new Date().getFullYear());
  });

  // Mobile navigation drawer with Escape dismissal & focus restoration
  const menu = document.querySelector(".menu-toggle");
  const mobileNav = $("mobile-nav");
  if (menu && mobileNav) {
    const close = () => {
      menu.setAttribute("aria-expanded", "false");
      menu.setAttribute("aria-label", "Open menu");
      mobileNav.classList.remove("open");
    };
    menu.addEventListener("click", () => {
      const open = menu.getAttribute("aria-expanded") !== "true";
      menu.setAttribute("aria-expanded", String(open));
      menu.setAttribute("aria-label", open ? "Close menu" : "Open menu");
      mobileNav.classList.toggle("open", open);
    });
    mobileNav.addEventListener("click", (event) => {
      if (event.target.closest("a")) close();
    });
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && mobileNav.classList.contains("open")) {
        close();
        menu.focus();
      }
    });
  }

  // Latest GitHub Release metadata & portable download links
  const versionNodes = [...document.querySelectorAll("[data-version]")];
  const meta = $("release-meta");
  const win = $("windows-download");
  const linux = $("linux-download");
  const winFile = $("windows-file");
  const linuxFile = $("linux-file");
  const checksumLink = $("checksums-link");
  const provenanceLink = $("provenance-link");

  const fallback = () => {
    if (meta) {
      meta.textContent = "Release lookup unavailable · use the official GitHub Releases page.";
    }
    for (const button of [win, linux]) {
      if (button) {
        button.href = releasePage;
        button.textContent = "View latest release ↗";
      }
    }
    if (winFile) winFile.textContent = "Choose the Windows x64 ZIP asset on GitHub.";
    if (linuxFile) linuxFile.textContent = "Choose the Linux x86_64 TAR.GZ asset on GitHub.";
  };

  fetch(releaseUrl, { headers: { Accept: "application/vnd.github+json" } })
    .then((response) => {
      if (!response.ok) throw new Error("Release unavailable");
      return response.json();
    })
    .then((release) => {
      const tag = release.tag_name || release.name || "Latest release";
      const displayVersion = tag.startsWith("v") ? tag : `v${tag}`;
      versionNodes.forEach((node) => {
        node.textContent = displayVersion;
      });
      if (meta) {
        const published = release.published_at
          ? new Date(release.published_at).toLocaleDateString()
          : "date unavailable";
        meta.textContent = `${displayVersion} · published ${published}`;
      }
      const assets = Array.isArray(release.assets) ? release.assets : [];
      const windows = assets.find((asset) => /windows-x64\.zip$/i.test(asset.name));
      const linuxAsset = assets.find((asset) => /linux-x86_64\.tar\.gz$/i.test(asset.name));
      const checksums = assets.find((asset) => /^SHA256SUMS\.txt$/i.test(asset.name));
      const provenance = assets.find((asset) => /^BUILD-PROVENANCE\.txt$/i.test(asset.name));

      if (windows && win) {
        win.href = windows.browser_download_url;
        win.textContent = "Download Windows x64 ↓";
        if (winFile) {
          winFile.textContent = `${windows.name} · ${(windows.size / 1048576).toFixed(1)} MB`;
        }
      } else if (winFile) {
        winFile.textContent = "No Windows archive is attached to this release.";
      }

      if (linuxAsset && linux) {
        linux.href = linuxAsset.browser_download_url;
        linux.textContent = "Download Linux x86_64 ↓";
        if (linuxFile) {
          linuxFile.textContent = `${linuxAsset.name} · ${(linuxAsset.size / 1048576).toFixed(1)} MB`;
        }
      } else if (linuxFile) {
        linuxFile.textContent = "No Linux archive is attached to this release.";
      }

      if (checksums && checksumLink) {
        checksumLink.href = checksums.browser_download_url;
      }
      if (provenance && provenanceLink) {
        provenanceLink.href = provenance.browser_download_url;
      }
    })
    .catch(fallback);

  // Copy-to-clipboard controls for commands and code blocks
  document.querySelectorAll("[data-copy-text]").forEach((button) => {
    const defaultLabel = button.textContent || "Copy";
    let timer = null;
    button.addEventListener("click", async () => {
      const value = button.getAttribute("data-copy-text") || "";
      if (!value) return;
      try {
        if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
          throw new Error("Clipboard unavailable");
        }
        await navigator.clipboard.writeText(value);
        button.textContent = "Copied";
        button.setAttribute("data-copied", "true");
      } catch (_) {
        button.textContent = "Copy unavailable";
        button.removeAttribute("data-copied");
      }
      if (timer) window.clearTimeout(timer);
      timer = window.setTimeout(() => {
        button.textContent = defaultLabel;
        button.removeAttribute("data-copied");
      }, 1800);
    });
  });

  // Documentation live search & scroll spy
  const search = $("docs-search");
  if (search) {
    const navLinks = [...document.querySelectorAll(".docs-nav a")];
    const sections = [...document.querySelectorAll(".doc-section.searchable, .docs-hero.searchable")];
    const emptyState = $("docs-search-empty");
    const resetButton = $("docs-search-reset");
    const statusNode = $("docs-search-status");

    const filter = () => {
      const q = search.value.trim().toLowerCase();
      let visibleSections = 0;

      navLinks.forEach((link) => {
        const href = link.getAttribute("href");
        const target = href ? document.querySelector(href) : null;
        const visible = !q || Boolean(target && target.textContent.toLowerCase().includes(q));
        link.classList.toggle("search-hidden", !visible);
      });

      const navGroupLabels = [...document.querySelectorAll(".docs-nav > span")];
      navGroupLabels.forEach((label) => {
        let next = label.nextElementSibling;
        let hasVisibleLink = false;
        while (next && next.tagName === "A") {
          if (!next.classList.contains("search-hidden")) {
            hasVisibleLink = true;
            break;
          }
          next = next.nextElementSibling;
        }
        label.classList.toggle("search-hidden", Boolean(q && !hasVisibleLink));
      });

      sections.forEach((section) => {
        const hidden = Boolean(q && !section.textContent.toLowerCase().includes(q));
        section.classList.toggle("search-hidden", hidden);
        if (!hidden) visibleSections += 1;
      });

      if (emptyState) {
        emptyState.hidden = !q || visibleSections > 0;
      }
      if (statusNode) {
        statusNode.textContent = q
          ? `${visibleSections} documentation ${visibleSections === 1 ? "section" : "sections"} matching "${search.value.trim()}".`
          : "";
      }
    };

    search.addEventListener("input", filter);
    if (resetButton) {
      resetButton.addEventListener("click", () => {
        search.value = "";
        filter();
        search.focus();
      });
    }

    document.addEventListener("keydown", (event) => {
      const activeTag = document.activeElement ? document.activeElement.tagName : "";
      if (event.key === "/" && !["INPUT", "TEXTAREA"].includes(activeTag)) {
        event.preventDefault();
        search.focus();
      }
      if (event.key === "Escape" && document.activeElement === search) {
        search.value = "";
        filter();
        search.blur();
      }
    });

    const setActive = (id) => {
      navLinks.forEach((link) => {
        link.classList.toggle("selected", link.getAttribute("href") === `#${id}`);
      });
    };

    if ("IntersectionObserver" in window) {
      const observer = new IntersectionObserver(
        (entries) => {
          entries.forEach((entry) => {
            if (entry.isIntersecting) setActive(entry.target.id);
          });
        },
        { rootMargin: "-18% 0px -70% 0px" }
      );
      sections.forEach((section) => observer.observe(section));
    }

    navLinks.forEach((link) => {
      link.addEventListener("click", () => setActive(link.hash.slice(1)));
    });
  }
})();
