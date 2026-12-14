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
        saved_wordlist_id = None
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

            css_paths = re.findall(rb'''href=["']([^"']*/_assets/[^"']+[.]css)["']''', page)
            module_paths = re.findall(
                rb'''(?:component-url|renderer-url)=["']([^"']*/_assets/[^"']+[.]js)["']''',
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

            # A first-run dashboard history request creates the SQLite schema in
            # the configured per-user data directory. Allow extra time for cold
            # Windows runners, where first-use filesystem/antivirus scanning can
            # make this initialization slower than ordinary warmed-up API reads.
            with urllib.request.urlopen(url + "history", timeout=30) as response:
                history_payload = json.loads(response.read().decode("utf-8"))
                if response.status != 200 or history_payload.get("history") != []:
                    fail("first-run audit history did not return an empty history", process)

            # Exercise the real persistent wordlist API, not only static assets.
            wordlist_content = "portable-alpha\nportable-beta\n"
            upload_request = urllib.request.Request(
                url + "api/v1/wordlists",
                data=json.dumps({
                    "name": "portable-smoke.txt",
                    "content": wordlist_content,
                }).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(upload_request, timeout=5) as response:
                uploaded = json.loads(response.read().decode("utf-8"))
                if response.status != 201 or uploaded.get("api_version") != 1:
                    fail("packaged wordlist upload returned an unexpected response", process)
            saved_wordlist_id = uploaded.get("id")
            if not isinstance(saved_wordlist_id, str) or not re.fullmatch(r"[0-9a-f]{32}", saved_wordlist_id):
                fail("packaged wordlist upload did not return a valid opaque ID", process)
            if uploaded.get("entries") != 2 or uploaded.get("name") != "portable-smoke.txt":
                fail("packaged wordlist upload metadata is inconsistent", process)

            with urllib.request.urlopen(url + "api/v1/wordlists", timeout=5) as response:
                wordlists_payload = json.loads(response.read().decode("utf-8"))
                records = wordlists_payload.get("wordlists", [])
                if response.status != 200 or wordlists_payload.get("backend") != "python":
                    fail("packaged wordlist listing returned an unexpected response", process)
                if not any(item.get("id") == saved_wordlist_id for item in records):
                    fail("uploaded wordlist is missing from the packaged library", process)

            with urllib.request.urlopen(url + f"api/v1/wordlists/{saved_wordlist_id}", timeout=5) as response:
                detail = json.loads(response.read().decode("utf-8"))
                if response.status != 200 or detail.get("content") != wordlist_content:
                    fail("packaged wordlist detail did not preserve the uploaded content", process)

            wordlist_root = Path(data_dir) / "dashboard_uploads"
            if not (wordlist_root / f"wordlist-{saved_wordlist_id}.txt").is_file():
                fail("uploaded wordlist was not stored in the external data directory", process)
            if not (wordlist_root / f"wordlist-{saved_wordlist_id}.json").is_file():
                fail("uploaded wordlist metadata was not stored beside its content", process)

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

        # Write one real audit record through the packaged CLI into the same
        # external database, then verify the dashboard can read it after restart.
        audit_wordlist = Path(data_dir) / "portable-audit-wordlist.txt"
        audit_wordlist.write_text(known_plaintext + "\n", encoding="utf-8")
        audit_run = subprocess.run(
            [
                str(executable), "--no-color", "crack", target,
                "--algo", "md5", "--wordlist", str(audit_wordlist),
                "--threads", "1", "--db", str(audit_db),
                "--note", "portable-smoke",
            ],
            check=False, capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=60, env=env,
        )
        if audit_run.returncode != 0 or known_plaintext not in audit_run.stdout:
            raise SystemExit(
                "packaged CLI could not persist a successful audit record:\\n"
                + audit_run.stdout + audit_run.stderr
            )

        # Seed one encrypted audit value so the packaged API's unlock/lock
        # lifecycle can be exercised after a full process restart.
        repo_root = Path(__file__).resolve().parents[1]
        if str(repo_root) not in sys.path:
            sys.path.insert(0, str(repo_root))
        from hashcrypt import storage

        from hashcrypt import checkpoint

        # Use a dedicated trusted upload-root input containing the known candidate.
        # The earlier uploaded-library fixture intentionally contains unrelated
        # words, so it must not be reused for a successful restart-resume check.
        checkpoint_wordlist = Path(data_dir) / "dashboard_uploads" / "checkpoint-resume-wordlist.txt"
        checkpoint_wordlist.write_text(known_plaintext + "\n", encoding="utf-8")
        if os.name == "posix":
            os.chmod(checkpoint_wordlist, 0o600)
        checkpoint_stat = checkpoint_wordlist.stat()
        checkpoint_path = Path(data_dir) / "dashboard_checkpoint.json"
        checkpoint_seed_payload = {
            "config": {
                "hash": target,
                "algo": "md5",
                "threads": 1,
                "minlen": 1,
                "maxlen": 2,
                "max_candidates": 10,
                "charset": "",
                "salt": "",
                "salt_pos": "append",
                "rules": [],
                "wordlist": os.path.abspath(str(checkpoint_wordlist)),
            },
            "phase": "dictionary",
            "algorithm_index": 0,
            "candidate_index": 0,
            "wordlist_signature": {
                "path": os.path.abspath(str(checkpoint_wordlist)),
                "size": checkpoint_stat.st_size,
                "mtime_ns": checkpoint_stat.st_mtime_ns,
            },
        }
        checkpoint.save_checkpoint(str(checkpoint_path), checkpoint_seed_payload)

        history_passphrase = "portable-smoke-passphrase-2026"
        encrypted_plaintext = "portable-encrypted-secret"
        encrypted_target = hashlib.md5(b"portable-encrypted-target").hexdigest()
        encrypted_db = storage.AuditDB(
            str(audit_db),
            encryption_passphrase=history_passphrase,
            use_env_passphrase=False,
        )
        try:
            encrypted_db.log_session(storage.AuditRecord(
                algorithm="md5",
                target_hash=encrypted_target,
                method="dictionary",
                found=True,
                plaintext=encrypted_plaintext,
                attempts=1,
                total_candidates=1,
                elapsed_sec=0.01,
                rate_hps=100.0,
                workers=1,
                engine="sequential",
                user_note="portable-encrypted-smoke",
            ))
        finally:
            encrypted_db.close()

        # Restart the packaged application against the same external data directory
        # and verify both wordlist and audit-history continuity.
        if saved_wordlist_id is None:
            raise SystemExit("portable wordlist persistence test did not create an ID")
        restarted = subprocess.Popen(
            [str(executable), "web", "--host", "127.0.0.1", "--port", str(port)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
        )
        try:
            deadline = time.monotonic() + 40
            while time.monotonic() < deadline:
                if restarted.poll() is not None:
                    fail("packaged dashboard exited during persistence restart", restarted)
                try:
                    with urllib.request.urlopen(url + "healthz", timeout=2) as response:
                        if response.status == 200:
                            break
                except (urllib.error.URLError, TimeoutError, ConnectionError):
                    time.sleep(0.25)
            else:
                fail("packaged dashboard did not restart within 40 seconds", restarted)

            with urllib.request.urlopen(url + "api/v1/wordlists", timeout=5) as response:
                persisted = json.loads(response.read().decode("utf-8"))
                if response.status != 200 or not any(
                    item.get("id") == saved_wordlist_id
                    for item in persisted.get("wordlists", [])
                ):
                    fail("saved wordlist did not survive a packaged application restart", restarted)

            with urllib.request.urlopen(url + "api/v1/session/checkpoint", timeout=10) as response:
                checkpoint_status_payload = json.loads(response.read().decode("utf-8"))
                checkpoint_state = checkpoint_status_payload.get("checkpoint", {})
                if (response.status != 200 or checkpoint_status_payload.get("backend") != "python"
                        or checkpoint_state.get("available") is not True
                        or checkpoint_state.get("phase") != "dictionary"
                        or checkpoint_state.get("next_index") != 0
                        or checkpoint_state.get("algorithm") != "md5"):
                    fail("saved Python checkpoint did not survive packaged restart validation", restarted)

            def expect_checkpoint_rejected(request, expected_reason: str, label: str) -> None:
                try:
                    with urllib.request.urlopen(request, timeout=10) as response:
                        fail(f"{label} unexpectedly returned HTTP {response.status}", restarted)
                except urllib.error.HTTPError as error:
                    try:
                        payload = json.loads(error.read().decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        fail(f"{label} returned a non-JSON rejection", restarted)
                    if error.code != 409 or expected_reason not in payload.get("error", ""):
                        fail(
                            f"{label} returned HTTP {error.code} with unexpected body {payload!r}",
                            restarted,
                        )

            checkpoint_status_url = url + "api/v1/session/checkpoint"
            checkpoint_resume_request = urllib.request.Request(
                url + "resume-checkpoint", data=b"", method="POST",
            )

            # A missing original candidate source must make the checkpoint
            # unavailable and must never start a replacement search.
            missing_wordlist = checkpoint_wordlist.with_name(
                checkpoint_wordlist.name + ".temporarily-missing"
            )
            checkpoint_wordlist.rename(missing_wordlist)
            try:
                expect_checkpoint_rejected(
                    checkpoint_status_url,
                    "wordlist is missing or has changed since the checkpoint",
                    "missing-wordlist checkpoint inspection",
                )
                expect_checkpoint_rejected(
                    checkpoint_resume_request,
                    "wordlist is missing or has changed since the checkpoint",
                    "missing-wordlist checkpoint resume",
                )
            finally:
                missing_wordlist.rename(checkpoint_wordlist)

            # A normal content edit changes the saved file signature. Restore
            # the original bytes and mtime so the same checkpoint can be
            # validated and resumed after this negative test.
            original_wordlist_bytes = checkpoint_wordlist.read_bytes()
            checkpoint_wordlist.write_bytes(b"changed-candidate-input\n")
            try:
                expect_checkpoint_rejected(
                    checkpoint_status_url,
                    "wordlist is missing or has changed since the checkpoint",
                    "changed-wordlist checkpoint inspection",
                )
                expect_checkpoint_rejected(
                    checkpoint_resume_request,
                    "wordlist is missing or has changed since the checkpoint",
                    "changed-wordlist checkpoint resume",
                )
            finally:
                checkpoint_wordlist.write_bytes(original_wordlist_bytes)
                restored_stat = checkpoint_wordlist.stat()
                os.utime(
                    checkpoint_wordlist,
                    ns=(restored_stat.st_atime_ns, checkpoint_stat.st_mtime_ns),
                )

            with urllib.request.urlopen(checkpoint_status_url, timeout=10) as response:
                restored_status = json.loads(response.read().decode("utf-8"))
                if response.status != 200 or restored_status.get("checkpoint", {}).get("available") is not True:
                    fail("restoring the original wordlist did not restore checkpoint availability", restarted)

            # Malformed progress metadata is rejected without consuming the
            # persisted checkpoint; re-seed the valid snapshot afterwards.
            invalid_metadata_payload = dict(checkpoint_seed_payload)
            invalid_metadata_payload["candidate_index"] = 2
            checkpoint.save_checkpoint(str(checkpoint_path), invalid_metadata_payload)
            expect_checkpoint_rejected(
                checkpoint_status_url,
                "checkpoint candidate offset is outside the wordlist",
                "invalid candidate-offset checkpoint inspection",
            )
            expect_checkpoint_rejected(
                checkpoint_resume_request,
                "checkpoint candidate offset is outside the wordlist",
                "invalid candidate-offset checkpoint resume",
            )
            checkpoint.save_checkpoint(str(checkpoint_path), checkpoint_seed_payload)
            with urllib.request.urlopen(checkpoint_status_url, timeout=10) as response:
                restored_metadata = json.loads(response.read().decode("utf-8"))
                if response.status != 200 or restored_metadata.get("checkpoint", {}).get("available") is not True:
                    fail("restoring valid checkpoint metadata did not restore checkpoint availability", restarted)

            resume_checkpoint = urllib.request.Request(
                url + "resume-checkpoint",
                data=b"",
                method="POST",
            )
            with urllib.request.urlopen(resume_checkpoint, timeout=15) as response:
                resume_started = json.loads(response.read().decode("utf-8"))
                if response.status != 200 or resume_started.get("error"):
                    fail("packaged Python checkpoint could not resume after process restart", restarted)
            resume_deadline = time.monotonic() + 30
            resumed_state = {}
            while time.monotonic() < resume_deadline:
                with urllib.request.urlopen(url + "status", timeout=5) as response:
                    resumed_state = json.loads(response.read().decode("utf-8"))
                if resumed_state.get("state") in ("done", "error", "aborted"):
                    break
                time.sleep(0.1)
            if (resumed_state.get("state") != "done"
                    or resumed_state.get("found") is not True
                    or resumed_state.get("plaintext") != known_plaintext):
                fail(
                    "Python checkpoint did not complete the original audit after process restart: "
                    f"resume={resume_started!r}; final_status={resumed_state!r}",
                    restarted,
                )
            with urllib.request.urlopen(url + "api/v1/session/checkpoint", timeout=10) as response:
                resumed_checkpoint = json.loads(response.read().decode("utf-8"))
                if (response.status != 200
                        or resumed_checkpoint.get("checkpoint", {}).get("available") is not False):
                    fail("completed restart-resumed Python audit did not clear its checkpoint", restarted)
            if checkpoint_path.exists():
                fail("completed restart-resumed Python checkpoint file remains on disk", restarted)

            # Re-seed a validated snapshot to independently verify the
            # explicit discard endpoint on the restarted process.
            checkpoint.save_checkpoint(str(checkpoint_path), checkpoint_seed_payload)
            discard_checkpoint = urllib.request.Request(
                url + "api/v1/session/checkpoint/discard",
                data=b"",
                method="POST",
            )
            with urllib.request.urlopen(discard_checkpoint, timeout=10) as response:
                discarded = json.loads(response.read().decode("utf-8"))
                if response.status != 200 or discarded.get("discarded") is not True:
                    fail("packaged Python checkpoint discard returned an unexpected response", restarted)
            with urllib.request.urlopen(url + "api/v1/session/checkpoint", timeout=10) as response:
                remaining_checkpoint = json.loads(response.read().decode("utf-8"))
                if (response.status != 200
                        or remaining_checkpoint.get("checkpoint", {}).get("available") is not False):
                    fail("discarded Python checkpoint remains available after restart", restarted)
            if checkpoint_path.exists():
                fail("discarded Python checkpoint file remains on disk", restarted)

            with urllib.request.urlopen(url + "api/v1/history?limit=10", timeout=5) as response:
                history_payload = json.loads(response.read().decode("utf-8"))
                history_rows = history_payload.get("history", [])
                if response.status != 200 or history_payload.get("backend") != "python":
                    fail("packaged audit history returned an unexpected response after restart", restarted)
                if not any(
                    row.get("target_hash") == target
                    and row.get("hash_algo") == "md5"
                    and bool(row.get("found"))
                    for row in history_rows
                ):
                    fail("successful CLI audit record did not survive or appear after restart", restarted)
                if any("plaintext" in row for row in history_rows):
                    fail("packaged audit history exposed plaintext without explicit unlock", restarted)
                if not any(
                    row.get("target_hash") == encrypted_target
                    and row.get("plaintext_encrypted") is True
                    for row in history_rows
                ):
                    fail("encrypted audit record did not survive the packaged restart", restarted)

            wrong_unlock = urllib.request.Request(
                url + "api/v1/history/unlock",
                data=json.dumps({"passphrase": "incorrect-portable-passphrase"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                urllib.request.urlopen(wrong_unlock, timeout=10)
            except urllib.error.HTTPError as error:
                if error.code != 401:
                    fail(f"wrong history passphrase returned HTTP {error.code}, expected 401", restarted)
            else:
                fail("packaged history API accepted an incorrect encryption passphrase", restarted)

            unlock_request = urllib.request.Request(
                url + "api/v1/history/unlock",
                data=json.dumps({"passphrase": history_passphrase}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(unlock_request, timeout=20) as response:
                unlock_payload = json.loads(response.read().decode("utf-8"))
                if response.status != 200 or unlock_payload.get("unlocked") is not True:
                    fail("packaged encrypted-history unlock returned an unexpected response", restarted)
            unlock_token = unlock_payload.get("session_token")
            if not isinstance(unlock_token, str) or not unlock_token:
                fail("packaged history unlock did not return a session token", restarted)

            reveal_request = urllib.request.Request(
                url + "api/v1/history?limit=10&include_plaintext=true",
                headers={"X-HashCrypt-Unlock-Token": unlock_token},
            )
            with urllib.request.urlopen(reveal_request, timeout=20) as response:
                revealed = json.loads(response.read().decode("utf-8"))
                encrypted_row = next(
                    (row for row in revealed.get("history", [])
                     if row.get("target_hash") == encrypted_target),
                    None,
                )
                if response.status != 200 or encrypted_row is None:
                    fail("unlocked packaged history did not return the encrypted audit record", restarted)
                if encrypted_row.get("plaintext") != encrypted_plaintext:
                    fail("packaged history unlock did not decrypt the expected plaintext", restarted)

            lock_request = urllib.request.Request(
                url + "api/v1/history/lock",
                data=b"",
                headers={"X-HashCrypt-Unlock-Token": unlock_token},
                method="POST",
            )
            with urllib.request.urlopen(lock_request, timeout=10) as response:
                locked = json.loads(response.read().decode("utf-8"))
                if response.status != 200 or locked.get("locked") is not True:
                    fail("packaged history lock returned an unexpected response", restarted)

            try:
                urllib.request.urlopen(reveal_request, timeout=10)
            except urllib.error.HTTPError as error:
                if error.code != 401:
                    fail(f"locked history returned HTTP {error.code}, expected 401", restarted)
            else:
                fail("packaged history continued revealing plaintext after lock", restarted)

            delete_request = urllib.request.Request(
                url + f"api/v1/wordlists/{saved_wordlist_id}", method="DELETE"
            )
            with urllib.request.urlopen(delete_request, timeout=5) as response:
                if response.status != 204:
                    fail("packaged wordlist deletion returned an unexpected status", restarted)
            with urllib.request.urlopen(url + "api/v1/wordlists", timeout=5) as response:
                remaining = json.loads(response.read().decode("utf-8"))
                if any(item.get("id") == saved_wordlist_id for item in remaining.get("wordlists", [])):
                    fail("deleted wordlist remains visible in the packaged library", restarted)
            if (Path(data_dir) / "dashboard_uploads" / f"wordlist-{saved_wordlist_id}.txt").exists():
                fail("deleted wordlist content remains on disk", restarted)
            if (Path(data_dir) / "dashboard_uploads" / f"wordlist-{saved_wordlist_id}.json").exists():
                fail("deleted wordlist metadata remains on disk", restarted)
        finally:
            if restarted.poll() is None:
                if os.name == "nt":
                    subprocess.run(
                        ["taskkill", "/PID", str(restarted.pid), "/T", "/F"],
                        check=False, capture_output=True, text=True, timeout=10,
                    )
                else:
                    restarted.terminate()
                try:
                    restarted.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    restarted.kill()
                    restarted.communicate(timeout=5)

        # Stopping the portable server must not remove user data. The same
        # database remains readable after the application process exits.
        if not audit_db.is_file():
            raise SystemExit("audit database disappeared when the dashboard stopped")
        with closing(sqlite3.connect(audit_db)) as connection:
            session_count = connection.execute(
                "SELECT COUNT(*) FROM crack_sessions"
            ).fetchone()[0]
            if session_count != 3:
                raise SystemExit(
                    f"portable audit database should retain the CLI, resumed-dashboard, and encrypted smoke records; found {session_count}"
                )
            stored = connection.execute(
                "SELECT found, plaintext, user_note FROM crack_sessions "
                "WHERE target_hash = ? AND user_note = ?",
                (target, "portable-smoke"),
            ).fetchone()
            if stored is None or stored[0] != 1 or stored[1] is not None or stored[2] != "portable-smoke":
                raise SystemExit("portable CLI audit record persistence or default plaintext redaction failed")
            resumed_stored = connection.execute(
                "SELECT found, plaintext, method, wordlist FROM crack_sessions "
                "WHERE target_hash = ? AND user_note IS NULL",
                (target,),
            ).fetchone()
            try:
                resumed_wordlist_matches = (
                    resumed_stored is not None
                    and isinstance(resumed_stored[3], str)
                    and os.path.samefile(resumed_stored[3], checkpoint_wordlist)
                )
            except OSError:
                resumed_wordlist_matches = False
            if (resumed_stored is None or resumed_stored[0] != 1
                    or resumed_stored[1] is not None or resumed_stored[2] != "dictionary"
                    or not resumed_wordlist_matches):
                raise SystemExit(
                    "restart-resumed dashboard audit record was not safely persisted: "
                    f"{resumed_stored!r}"
                )
            encrypted_stored = connection.execute(
                "SELECT found, plaintext, plaintext_encrypted, user_note "
                "FROM crack_sessions WHERE target_hash = ?",
                (encrypted_target,),
            ).fetchone()
            if (encrypted_stored is None or encrypted_stored[0] != 1
                    or encrypted_stored[1] is not None or not encrypted_stored[2]
                    or encrypted_stored[3] != "portable-encrypted-smoke"):
                raise SystemExit("encrypted portable audit record was not safely retained")

    print("Portable bundle smoke tests passed: version, identify, multiprocessing, adaptive bcrypt, launcher checks, Astro dashboard/assets/changelog, persistent wordlists, Python checkpoint resume and discard after process restart, audit-history continuity, encrypted-history unlock/lock after restart, and safe default plaintext redaction.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
