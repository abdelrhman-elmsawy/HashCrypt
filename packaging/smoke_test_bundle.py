"""Smoke-test a PyInstaller one-file bundle, including the packaged Flask dashboard."""

from __future__ import annotations

import hashlib
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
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
    if version.returncode != 0 or "2.2.1" not in version.stdout + version.stderr:
        raise SystemExit(
            "bundled --version check failed:\n"
            + version.stdout + version.stderr
        )

    target = hashlib.md5(b"hashcrypt-release-smoke-test").hexdigest()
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
            if b"HashCrypt" not in page:
                fail("bundled dashboard returned HTML without the HashCrypt page title", process)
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

    print("Portable bundle smoke tests passed: version, identify, and local Flask dashboard.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
