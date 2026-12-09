"""Stage a production Astro build inside the Python package for distribution."""

from __future__ import annotations

import shutil
import sys
from pathlib import Path


def main() -> int:
    repository = Path(__file__).resolve().parents[1]
    source = repository / "frontend" / "dist"
    destination = repository / "hashcrypt" / "static" / "astro"

    required = (source / "index.html", source / "changelog" / "index.html", source / "backend-adapter.js")
    missing = [str(path.relative_to(source)) for path in required if not path.is_file()]
    if missing:
        print("Astro build is incomplete; missing: " + ", ".join(missing), file=sys.stderr)
        return 1

    if destination.exists():
        shutil.rmtree(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(source, destination)
    print(f"Staged Astro dashboard: {destination}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
