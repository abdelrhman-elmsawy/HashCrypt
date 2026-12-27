"""Validate release-facing version metadata without conflating component versions.

Python package and release archives are versioned together. The experimental Rust
crate and the separate Astro frontend have independent version lifecycles.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SEMVER = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")


def read(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def require_match(pattern: str, content: str, label: str) -> str:
    match = re.search(pattern, content, re.MULTILINE)
    if match is None:
        raise SystemExit(f"release metadata check failed: could not read {label}")
    return match.group(1)


def validate_version(version: str, label: str) -> str:
    if not SEMVER.fullmatch(version):
        raise SystemExit(
            f"release metadata check failed: {label} is not a supported "
            f"three-part version: {version!r}"
        )
    return version


def main() -> int:
    pyproject = read("pyproject.toml")
    project_section = re.search(
        r"(?ms)^\[project\]\s*(.*?)(?=^\[|\Z)", pyproject
    )
    if project_section is None:
        raise SystemExit("release metadata check failed: missing [project] section")

    package_version = validate_version(
        require_match(
            r'^version\s*=\s*"([^"]+)"',
            project_section.group(1),
            "pyproject [project].version",
        ),
        "Python package version",
    )
    module_version = require_match(
        r"""^__version__\s*=\s*["']([^"']+)["']\s*$""",
        read("hashcrypt/__init__.py"),
        "hashcrypt.__version__",
    )
    readme_version = require_match(
        r"^\*\*Current version:\s*([^*]+)\*\*",
        read("README.md"),
        "README current version",
    ).strip()
    release_guide_version = require_match(
        r"^# HashCrypt ([0-9]+\.[0-9]+\.[0-9]+) — Portable Builds$",
        read("README-RELEASE.md"),
        "README-RELEASE heading",
    )
    release_notes_version = require_match(
        r"^# HashCrypt ([0-9]+\.[0-9]+\.[0-9]+)$",
        read("RELEASE-NOTES.md"),
        "RELEASE-NOTES heading",
    )
    changelog_version = require_match(
        r"^## ([0-9]+\.[0-9]+\.[0-9]+) — ",
        read("CHANGELOG.md"),
        "latest stable CHANGELOG heading",
    )
    security_text = read("SECURITY.md")
    security_table_version = require_match(
        r"current release:\s*([0-9]+\.[0-9]+\.[0-9]+)\)",
        security_text,
        "SECURITY.md supported versions table",
    )
    security_footer_version = require_match(
        r"^\*\*Current stable release:\*\*\s*([0-9]+\.[0-9]+\.[0-9]+)\s*$",
        security_text,
        "SECURITY.md current stable release footer",
    )

    release_versions = {
        "pyproject.toml": package_version,
        "hashcrypt/__init__.py": module_version,
        "README.md": readme_version,
        "README-RELEASE.md": release_guide_version,
        "RELEASE-NOTES.md": release_notes_version,
        "CHANGELOG.md": changelog_version,
        "SECURITY.md (table)": security_table_version,
        "SECURITY.md (footer)": security_footer_version,
    }
    mismatches = {
        label: version
        for label, version in release_versions.items()
        if version != package_version
    }
    if mismatches:
        details = ", ".join(f"{label}={version}" for label, version in mismatches.items())
        raise SystemExit(
            f"release metadata version mismatch; expected {package_version}: {details}"
        )

    cargo = read("rust/Cargo.toml")
    cargo_package = re.search(r"(?ms)^\[package\]\s*(.*?)(?=^\[|\Z)", cargo)
    if cargo_package is None:
        raise SystemExit("release metadata check failed: missing Rust [package] section")
    rust_version = validate_version(
        require_match(r'^version\s*=\s*"([^"]+)"', cargo_package.group(1), "Rust package version"),
        "Rust crate version",
    )

    frontend = json.loads(read("frontend/package.json"))
    frontend_version = validate_version(
        str(frontend.get("version", "")), "frontend package version"
    )
    if frontend.get("name") != "hashcrypt-frontend":
        raise SystemExit("release metadata check failed: unexpected frontend package name")

    print(
        "Release metadata is consistent: "
        f"Python/archive={package_version}; "
        f"independent Rust crate={rust_version}; "
        f"independent frontend={frontend_version}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
