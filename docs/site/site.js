(() => {
  "use strict";
  const owner = "abdelrhman-elmsawy", repo = "HashCrypt";
  const releaseUrl = `https://api.github.com/repos/${owner}/${repo}/releases/latest`;
  const releasePage = `https://github.com/${owner}/${repo}/releases/latest`;
  const $ = (id) => document.getElementById(id);
  document.querySelectorAll("[data-year]").forEach((el) => { el.textContent = String(new Date().getFullYear()); });
  const menu = document.querySelector(".menu-toggle"), mobileNav = $("mobile-nav");
  if (menu && mobileNav) {
    const close = () => { menu.setAttribute("aria-expanded", "false"); menu.setAttribute("aria-label", "Open menu"); mobileNav.classList.remove("open"); };
    menu.addEventListener("click", () => { const open = menu.getAttribute("aria-expanded") !== "true"; menu.setAttribute("aria-expanded", String(open)); menu.setAttribute("aria-label", open ? "Close menu" : "Open menu"); mobileNav.classList.toggle("open", open); });
    mobileNav.addEventListener("click", (event) => { if (event.target.closest("a")) close(); });
    document.addEventListener("keydown", (event) => { if (event.key === "Escape" && mobileNav.classList.contains("open")) { close(); menu.focus(); } });
  }
  const versionNodes = [...document.querySelectorAll("[data-version]")];
  const meta = $("release-meta"), win = $("windows-download"), linux = $("linux-download"), winFile = $("windows-file"), linuxFile = $("linux-file");
  const fallback = () => {
    if (meta) meta.textContent = "Release lookup unavailable · use the official GitHub Releases page.";
    for (const button of [win, linux]) if (button) { button.href = releasePage; button.textContent = "View latest release ↗"; }
    if (winFile) winFile.textContent = "Choose the Windows x64 ZIP asset on GitHub.";
    if (linuxFile) linuxFile.textContent = "Choose the Linux x86_64 TAR.GZ asset on GitHub.";
  };
  fetch(releaseUrl, { headers: { Accept: "application/vnd.github+json" } }).then((response) => {
    if (!response.ok) throw new Error("Release unavailable");
    return response.json();
  }).then((release) => {
    const tag = release.tag_name || release.name || "Latest release";
    versionNodes.forEach((node) => { node.textContent = tag.startsWith("v") ? tag : `v${tag}`; });
    if (meta) meta.textContent = `${tag} · published ${release.published_at ? new Date(release.published_at).toLocaleDateString() : "date unavailable"}`;
    const assets = Array.isArray(release.assets) ? release.assets : [];
    const windows = assets.find((asset) => /windows-x64\.zip$/i.test(asset.name));
    const linuxAsset = assets.find((asset) => /linux-x86_64\.tar\.gz$/i.test(asset.name));
    if (windows && win) { win.href = windows.browser_download_url; win.textContent = "Download Windows x64 ↓"; if (winFile) winFile.textContent = `${windows.name} · ${(windows.size / 1048576).toFixed(1)} MB`; }
    else if (winFile) winFile.textContent = "No Windows archive is attached to this release.";
    if (linuxAsset && linux) { linux.href = linuxAsset.browser_download_url; linux.textContent = "Download Linux x86_64 ↓"; if (linuxFile) linuxFile.textContent = `${linuxAsset.name} · ${(linuxAsset.size / 1048576).toFixed(1)} MB`; }
    else if (linuxFile) linuxFile.textContent = "No Linux archive is attached to this release.";
  }).catch(fallback);

  const search = $("docs-search");
  if (search) {
    const navLinks = [...document.querySelectorAll(".docs-nav a")];
    const sections = [...document.querySelectorAll(".doc-section.searchable, .docs-hero.searchable")];
    const filter = () => {
      const q = search.value.trim().toLowerCase();
      navLinks.forEach((link) => {
        const target = document.querySelector(link.getAttribute("href"));
        const visible = !q || (target && target.textContent.toLowerCase().includes(q));
        link.classList.toggle("search-hidden", !visible);
      });
      sections.forEach((section) => section.classList.toggle("search-hidden", !!q && !section.textContent.toLowerCase().includes(q)));
    };
    search.addEventListener("input", filter);
    document.addEventListener("keydown", (event) => { if (event.key === "/" && !["INPUT","TEXTAREA"].includes(document.activeElement.tagName)) { event.preventDefault(); search.focus(); } if (event.key === "Escape" && document.activeElement === search) { search.value = ""; filter(); search.blur(); } });
    const links = [...document.querySelectorAll(".docs-nav a")];
    const setActive = (id) => links.forEach((link) => link.classList.toggle("selected", link.getAttribute("href") === `#${id}`));
    if ("IntersectionObserver" in window) {
      const observer = new IntersectionObserver((entries) => entries.forEach((entry) => { if (entry.isIntersecting) setActive(entry.target.id); }), { rootMargin: "-18% 0px -70% 0px" });
      sections.forEach((section) => observer.observe(section));
    }
    links.forEach((link) => link.addEventListener("click", () => setActive(link.hash.slice(1))));
  }
})();