"""Smoke-test a PyInstaller one-file bundle, including the packaged Flask dashboard."""

from __future__ import annotations

import hashlib
import json
from contextlib import closing
import os
import re
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import urllib.parse
from pathlib import Path


def fail(message: str, process: subprocess.Popen | None = None) -> None:
    details = ""
    if process is not None:
        try:
            output, _ = process.communicate(timeout=3)
        except subprocess.TimeoutExpired:
            output = ""
        if output:
            details = "\nBundled application output:\n" + output[-6000:]
    raise SystemExit(message + details)


def main() -> int:
    if len(sys.argv) != 2:
        raise SystemExit("usage: smoke_test_bundle.py PATH_TO_EXECUTABLE")

    executable = Path(sys.argv[1]).resolve()
    if not executable.is_file():
        raise SystemExit(f"bundled executable was not created: {executable}")

    launcher = Path(__file__).resolve().parents[1] / "Start-HashCrypt.bat"
    if not launcher.is_file():
        raise SystemExit("Start-HashCrypt.bat is missing from the repository root")
    launcher_text = launcher.read_text(encoding="utf-8").lower()
    required_launcher_tokens = (
        "hashcrypt.exe",
        "127.0.0.1",
        "/healthz",
        "invoke-restmethod",
        "$r.status -eq 'ok'",
    )
    missing_launcher_tokens = [
        token for token in required_launcher_tokens if token not in launcher_text
    ]
    if missing_launcher_tokens:
        raise SystemExit(
            "Start-HashCrypt.bat is missing expected local-dashboard checks: "
            + ", ".join(missing_launcher_tokens)
        )

    version_source = Path(__file__).resolve().parents[1] / "hashcrypt" / "__init__.py"
    version_match = re.search(
        r"""(?m)^__version__\s*=\s*["']([^"']+)["']\s*$""",
        version_source.read_text(encoding="utf-8"),
    )
    if version_match is None:
        raise SystemExit("could not read the package version from hashcrypt/__init__.py")
    expected_version = version_match.group(1)

    child_env = os.environ.copy()
    # The CLI banner includes Unicode symbols. Keep the redirected Windows
    # subprocess streams UTF-8 instead of inheriting a legacy console code page.
    child_env["PYTHONIOENCODING"] = "utf-8"
    child_env["PYTHONUTF8"] = "1"

    version = subprocess.run(
        [str(executable), "--version"],
        check=False, capture_output=True, text=True, encoding="utf-8",
        errors="replace", timeout=30, env=child_env,
    )
    expected_banner = f"HashCrypt v{expected_version}"
    if version.returncode != 0 or expected_banner not in version.stdout + version.stderr:
        raise SystemExit(
            "bundled --version check failed:\n"
            + version.stdout + version.stderr
        )

    known_plaintext = "hashcrypt-release-smoke-test"
    target = hashlib.md5(known_plaintext.encode("utf-8")).hexdigest()
    identify = subprocess.run(
        [str(executable), "--no-color", "identify", target],
        check=False, capture_output=True, text=True, encoding="utf-8",
        errors="replace", timeout=30, env=child_env,
    )
    if identify.returncode != 0 or "MD5" not in identify.stdout.upper():
        raise SystemExit(
            "bundled identify command failed:\n"
            + identify.stdout + identify.stderr
        )

    with tempfile.TemporaryDirectory(prefix="hashcrypt-process-smoke-") as work_dir:
        wordlist = Path(work_dir) / "smoke-wordlist.txt"
        wordlist.write_text(known_plaintext + "\n", encoding="utf-8")
        crack = subprocess.run(
            [
                str(executable), "--no-color", "crack", target,
                "--algo", "md5", "--wordlist", str(wordlist),
                "--threads", "2", "--processes", "--no-log",
            ],
            check=False, capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=60, env=child_env,
        )
        if crack.returncode != 0 or known_plaintext not in crack.stdout:
            raise SystemExit(
                "bundled multiprocessing dictionary search failed:\n"
                + crack.stdout + crack.stderr
            )

    try:
        from passlib.hash import bcrypt as bcrypt_handler
    except ImportError as exc:
        raise SystemExit(f"Passlib adaptive dependency is missing from build environment: {exc}")
    bcrypt_target = bcrypt_handler.using(rounds=4).hash(known_plaintext)
    with tempfile.TemporaryDirectory(prefix="hashcrypt-adaptive-smoke-") as adaptive_dir:
        adaptive_wordlist = Path(adaptive_dir) / "adaptive-wordlist.txt"
        adaptive_wordlist.write_text(known_plaintext + "\n", encoding="utf-8")
        adaptive = subprocess.run(
            [
                str(executable), "--no-color", "crack", bcrypt_target,
                "--algo", "bcrypt", "--wordlist", str(adaptive_wordlist),
                "--threads", "1", "--no-log",
            ],
            check=False, capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=60, env=child_env,
        )
        if adaptive.returncode != 0 or known_plaintext not in adaptive.stdout:
            raise SystemExit(
                "bundled adaptive bcrypt verification failed:\n"
                + adaptive.stdout + adaptive.stderr
            )

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]

    with tempfile.TemporaryDirectory(prefix="hashcrypt-bundle-smoke-") as data_dir:
        env = child_env.copy()
        env["HASHCRYPT_DATA_DIR"] = data_dir
        env["HASHCRYPT_PUBLIC_ACCESS"] = "0"
        env.pop("HASHCRYPT_WEB_USERNAME", None)
        env.pop("HASHCRYPT_WEB_PASSWORD", None)
        env.pop("HASHCRYPT_WEB_ALLOWED_HOSTS", None)

        process = subprocess.Popen(
            [str(executable), "web", "--host", "127.0.0.1", "--port", str(port)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
        )
        url = f"http://127.0.0.1:{port}/"
        deadline = time.monotonic() + 40
        page = None
        try:
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    fail("bundled dashboard process exited before becoming ready", process)
                try:
                    with urllib.request.urlopen(url, timeout=2) as response:
                        page = response.read()
                        if response.status != 200:
                            fail(f"bundled dashboard returned HTTP {response.status}", process)
                        break
                except (urllib.error.URLError, TimeoutError, ConnectionError):
                    time.sleep(0.25)

            if page is None:
                fail("bundled dashboard did not become ready within 40 seconds", process)
            if b"<title>HashCrypt" not in page or b"Security Operations" not in page:
                fail("bundled dashboard did not serve the packaged Astro application", process)

            with urllib.request.urlopen(url + "backend-adapter.js", timeout=5) as response:
                adapter = response.read()
                if response.status != 200 or b"createBackendAdapter" not in adapter:
                    fail("packaged Astro backend adapter is unavailable", process)

            with urllib.request.urlopen(url + "changelog", timeout=5) as response:
                changelog_page = response.read()
                if response.status != 200 or b"PROJECT RELEASE NOTES" not in changelog_page:
                    fail("packaged Astro changelog is unavailable", process)

            css_paths = re.findall(rb'''href=["']([^"']+/_assets/[^"']+[.]css)["']''', page)
            module_paths = re.findall(
                rb'''(?:component-url|renderer-url)=["']([^"']+/_assets/[^"']+[.]js)["']''',
                page,
            )
            if not css_paths or not module_paths:
                fail("packaged Astro page did not reference built CSS and hydrated component modules", process)
            for asset_path in css_paths + module_paths:
                asset_url = urllib.parse.urljoin(url, asset_path.decode("utf-8"))
                with urllib.request.urlopen(asset_url, timeout=5) as response:
                    if response.status != 200 or not response.read():
                        fail("packaged Astro build asset is unavailable: " + asset_url, process)

            with urllib.request.urlopen(url + "healthz", timeout=5) as response:
                health_payload = json.loads(response.read().decode("utf-8"))
                if response.status != 200 or health_payload.get("status") != "ok":
                    fail("bundled dashboard health endpoint returned an unexpected response", process)

            for asset_path in ("static/dashboard.css", "static/dashboard.js"):
                with urllib.request.urlopen(url + asset_path, timeout=5) as response:
                    asset = response.read()
                    if response.status != 200 or not asset:
                        fail(f"bundled dashboard asset is unavailable: {asset_path}", process)

            # A first-run dashboard history request must create its audit store
            # in the configured per-user data directory, not beside the bundle.
            with urllib.request.urlopen(url + "history", timeout=5) as response:
                history_payload = json.loads(response.read().decode("utf-8"))
                if response.status != 200 or history_payload.get("history") != []:
                    fail("first-run audit history did not return an empty history", process)

            audit_db = Path(data_dir) / "audit_log.db"
            if not audit_db.is_file() or audit_db.parent == executable.parent:
                fail("first-run audit database was not created in the external data directory", process)
            with closing(sqlite3.connect(audit_db)) as connection:
                tables = {
                    row[0] for row in connection.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    )
                }
                if not {"crack_sessions", "wordlist_stats"}.issubset(tables):
                    fail("first-run audit database schema is incomplete", process)
        finally:
            if process.poll() is None:
                if os.name == "nt":
                    subprocess.run(
                        ["taskkill", "/PID", str(process.pid), "/T", "/F"],
                        check=False, capture_output=True, text=True, timeout=10,
                    )
                else:
                    process.terminate()
                try:
                    process.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.communicate(timeout=5)

        # Stopping the portable server must not remove user data. The same
        # database remains readable after the application process exits.
        if not audit_db.is_file():
            raise SystemExit("audit database disappeared when the dashboard stopped")
        with closing(sqlite3.connect(audit_db)) as connection:
            session_count = connection.execute(
                "SELECT COUNT(*) FROM crack_sessions"
            ).fetchone()[0]
            if session_count != 0:
                raise SystemExit("fresh-run audit database unexpectedly contains sessions")

    print("Portable bundle smoke tests passed: version, identify, multiprocessing, adaptive bcrypt, launcher checks, Astro dashboard/assets/changelog, and first-run persistent audit storage.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
