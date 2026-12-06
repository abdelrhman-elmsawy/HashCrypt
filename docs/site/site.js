(() => {
  const owner = "abdelrhman-elmsawy";
  const repo = "HashCrypt";
  const releasesUrl = `https://github.com/${owner}/${repo}/releases`;
  const apiUrl = `https://api.github.com/repos/${owner}/${repo}/releases/latest`;
  const status = document.getElementById("release-status");
  const windowsButton = document.getElementById("windows-download");
  const linuxButton = document.getElementById("linux-download");
  const windowsFile = document.getElementById("windows-file");
  const linuxFile = document.getElementById("linux-file");
  const checksumLink = document.getElementById("checksum-link");

  const fallback = (message) => {
    status.innerHTML = '<span class="status-dot"></span><span></span>';
    status.querySelector("span:last-child").textContent = message;
    for (const button of [windowsButton, linuxButton]) {
      button.removeAttribute("href");
      button.classList.remove("ready");
      button.classList.add("disabled");
      button.setAttribute("aria-disabled", "true");
      button.removeAttribute("target");
      button.removeAttribute("rel");
    }
    windowsButton.textContent = "Release pending";
    linuxButton.textContent = "Release pending";
    windowsFile.textContent = "Downloads activate when v2.2.2 is published";
    linuxFile.textContent = "Downloads activate when v2.2.2 is published";
    checksumLink.href = releasesUrl;
    checksumLink.textContent = "Release page ↗";
  };

  fetch(apiUrl, { headers: { Accept: "application/vnd.github+json" } })
    .then((response) => {
      if (!response.ok) throw new Error("No published release");
      return response.json();
    })
    .then((release) => {
      const assets = Array.isArray(release.assets) ? release.assets : [];
      const windows = assets.find((asset) => /windows-x64\.zip$/i.test(asset.name));
      const linux = assets.find((asset) => /linux-x86_64\.tar\.gz$/i.test(asset.name));
      const checksums = assets.find((asset) => /^SHA256SUMS\.txt$/i.test(asset.name));
      const label = release.tag_name || release.name || "Latest release";

      status.classList.add("live");
      status.innerHTML = '<span class="status-dot"></span><span></span>';
      status.querySelector("span:last-child").textContent = `${label} · published ${new Date(release.published_at).toLocaleDateString()}`;

      if (windows) {
        windowsButton.href = windows.browser_download_url;
        windowsButton.classList.add("ready");
        windowsButton.innerHTML = 'Download for Windows <span>↓</span>';
        windowsFile.textContent = `${windows.name} · ${(windows.size / 1048576).toFixed(1)} MB`;
      } else {
        windowsFile.textContent = "Windows package is not attached to this release yet";
      }

      if (linux) {
        linuxButton.href = linux.browser_download_url;
        linuxButton.classList.add("ready");
        linuxButton.innerHTML = 'Download for Linux <span>↓</span>';
        linuxFile.textContent = `${linux.name} · ${(linux.size / 1048576).toFixed(1)} MB`;
      } else {
        linuxFile.textContent = "Linux package is not attached to this release yet";
      }

      if (checksums) {
        checksumLink.href = checksums.browser_download_url;
        checksumLink.textContent = "Download SHA-256 ↗";
      }
    })
    .catch(() => fallback("No published release yet · release assets will appear here automatically"));
})();