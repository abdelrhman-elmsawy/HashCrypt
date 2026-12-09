"""Verify that Python wheel and source distributions contain the built Astro application."""

from __future__ import annotations

import sys
import tarfile
import zipfile
from pathlib import Path


def main() -> int:
    dist = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("dist")
    wheels = list(dist.glob("*.whl"))
    sdists = list(dist.glob("*.tar.gz"))
    if len(wheels) != 1 or len(sdists) != 1:
        raise SystemExit("expected exactly one wheel and one source distribution")

    required = (
        "hashcrypt/static/astro/index.html",
        "hashcrypt/static/astro/changelog/index.html",
        "hashcrypt/static/astro/backend-adapter.js",
        "hashcrypt/data/common_passwords.txt",
    )
    with zipfile.ZipFile(wheels[0]) as archive:
        wheel_names = archive.namelist()
    with tarfile.open(sdists[0]) as archive:
        sdist_names = archive.getnames()

    for item in required:
        if not any(name.endswith(item) for name in wheel_names):
            raise SystemExit(f"wheel is missing {item}")
        if not any(name.endswith(item) for name in sdist_names):
            raise SystemExit(f"source distribution is missing {item}")

    for suffix in (".css", ".js"):
        if not any("/static/astro/_assets/" in name and name.endswith(suffix) for name in wheel_names):
            raise SystemExit(f"wheel is missing Astro {suffix} build assets")
        if not any("/static/astro/_assets/" in name and name.endswith(suffix) for name in sdist_names):
            raise SystemExit(f"source distribution is missing Astro {suffix} build assets")

    print("Python wheel and source distribution both contain the complete Astro application.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
