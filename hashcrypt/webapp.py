"""
HashCrypt web dashboard (optional — requires Flask).

Run with:  python cli.py web        (or)  python -m hashcrypt web
Provides: hash submission, live progress polling, stop button, brute-force
options, algorithm identification preview, and the SQLite audit history.
"""

from __future__ import annotations

import csv
import io
import json
import os
import re
import hmac
import secrets
import threading
import time
import math
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    from flask import Flask, jsonify, render_template, request, send_from_directory
    from werkzeug.exceptions import NotFound, RequestEntityTooLarge
except ImportError:  # Flask is optional — CLI works without it
    Flask = None

if Flask is None:
    def run(host: str = "127.0.0.1", port: int = 5000):
        raise SystemExit("Flask is not installed — run:  pip install flask "
                         "(or install HashCrypt with: pip install hashcrypt[web])")
else:
    from . import __version__
    from . import checkpoint, cracker, hashlist, identifier, mutations, storage

    app = Flask(__name__)
    _ASTRO_DIST_DIR = Path(__file__).resolve().parent / "static" / "astro"
    # Bound request parsing before JSON or multipart bodies are buffered.
    # This leaves room for JSON-escaped 10 MiB wordlists and multipart overhead.
    app.config["MAX_CONTENT_LENGTH"] = 32 * 1024 * 1024
    # Extended encoded captures (for example Kerberos AS-REP) exceed the old 512-char cap.
    MAX_HASH_TARGET_CHARS = 16_384

    @app.errorhandler(RequestEntityTooLarge)
    def _request_too_large(_error):
        message = "request body exceeds the 32 MiB limit"
        if request.path.startswith("/api/v1/"):
            return jsonify(api_version=1, error=message), 413
        return jsonify(error=message), 413

    # ---- in-memory job state (single job at a time keeps the demo simple) ----
    _job_lock = threading.Lock()
    # Serialize resume with both legacy and versioned checkpoint discard routes.
    _checkpoint_lifecycle_lock = threading.Lock()
    # Serialize upload storage quota checks and file writes across threads.
    _upload_lock = threading.Lock()
    _benchmark_lock = threading.Lock()
    _job: dict[str, Any] = {"state": "idle"}

    _REAL_AUDIT_DB = storage.AuditDB

    def _open_readonly_audit_db():
        """Open AuditDB without reading HASHCRYPT_ENCRYPTION_PASSPHRASE from env.

        Preserves zero-argument test doubles patched onto storage.AuditDB.
        """
        if storage.AuditDB is _REAL_AUDIT_DB:
            return storage.AuditDB(use_env_passphrase=False)
        return storage.AuditDB()

    _HISTORY_UNLOCK_TTL_SECONDS = 15 * 60
    _HISTORY_UNLOCK_MAX_SESSIONS = 16
    _history_unlock_lock = threading.Lock()
    _history_unlock_sessions: dict[str, dict[str, Any]] = {}

    def _purge_history_unlock_sessions(now: float | None = None) -> None:
        current = time.monotonic() if now is None else now
        expired = [
            token for token, session in _history_unlock_sessions.items()
            if session["expires_at"] <= current
        ]
        for token in expired:
            session = _history_unlock_sessions.pop(token)
            secret = session.get("passphrase")
            if isinstance(secret, bytearray):
                secret[:] = b"\x00" * len(secret)

    def _create_history_unlock_session(passphrase: str) -> str | None:
        now = time.monotonic()
        with _history_unlock_lock:
            _purge_history_unlock_sessions(now)
            while len(_history_unlock_sessions) >= _HISTORY_UNLOCK_MAX_SESSIONS:
                oldest_token = min(
                    _history_unlock_sessions,
                    key=lambda key: _history_unlock_sessions[key]["expires_at"],
                )
                evicted = _history_unlock_sessions.pop(oldest_token)
                secret = evicted.get("passphrase")
                if isinstance(secret, bytearray):
                    secret[:] = b"\x00" * len(secret)
            token = secrets.token_urlsafe(32)
            _history_unlock_sessions[token] = {
                "passphrase": bytearray(passphrase.encode("utf-8")),
                "expires_at": now + _HISTORY_UNLOCK_TTL_SECONDS,
            }
            return token

    def _get_history_unlock_passphrase(token: str | None) -> str | None:
        if not isinstance(token, str) or not token or len(token) > 128:
            return None
        now = time.monotonic()
        with _history_unlock_lock:
            _purge_history_unlock_sessions(now)
            session = _history_unlock_sessions.get(token)
            if session is None:
                return None
            session["expires_at"] = now + _HISTORY_UNLOCK_TTL_SECONDS
            try:
                return bytes(session["passphrase"]).decode("utf-8")
            except (KeyError, UnicodeDecodeError):
                return None

    def _revoke_history_unlock_session(token: str | None) -> bool:
        if not isinstance(token, str) or not token or len(token) > 128:
            return False
        with _history_unlock_lock:
            session = _history_unlock_sessions.pop(token, None)
            if session is None:
                return False
            secret = session.get("passphrase")
            if isinstance(secret, bytearray):
                secret[:] = b"\x00" * len(secret)
            return True

    def _history_passphrase_for_request(include_plaintext: bool) -> tuple[str | None, str | None]:
        if not include_plaintext:
            return None, None
        token = request.headers.get("X-HashCrypt-Unlock-Token")
        if token:
            passphrase = _get_history_unlock_passphrase(token)
            if passphrase is None:
                return None, "history unlock session is missing or expired"
            return passphrase, None
        configured = os.environ.get("HASHCRYPT_ENCRYPTION_PASSPHRASE")
        if configured:
            try:
                storage._validate_encryption_passphrase(configured)
            except storage.AuditEncryptionError:
                return None, "configured history encryption passphrase is invalid"
            return configured, None
        return None, "unlock history before requesting plaintext"

    _CHECKPOINT_PATH = os.path.join(storage._default_data_dir(), "dashboard_checkpoint.json")

    def _wordlist_signature(path):
        if not path:
            return None
        try:
            stat = os.stat(path)
        except OSError:
            return None
        return {"path": os.path.abspath(path), "size": stat.st_size,
                "mtime_ns": getattr(stat, "st_mtime_ns", int(stat.st_mtime * 1e9))}

    def _save_dashboard_checkpoint(config, phase, algorithm_index, candidate_index):
        # Serialize checkpoint writes with terminal-state transitions and discard.
        # Holding the job lock through the atomic replace prevents a stale runner
        # snapshot from recreating a checkpoint after it has been discarded.
        with _job_lock:
            if _job.get("state") in ("done", "aborted", "error", "idle"):
                return False
            payload = {
                "job_id": _job.get("id"),
                "config": dict(config), "phase": phase,
                "algorithm_index": int(algorithm_index),
                "candidate_index": int(candidate_index),
                "total_candidates": max(0, int(_job.get("total") or 0)),
                "attempts": max(0, int(_job.get("attempts") or candidate_index)),
                "wordlist_signature": _wordlist_signature(config.get("wordlist")),
            }
            checkpoint.save_checkpoint(_CHECKPOINT_PATH, payload)
        return True

    def _valid_dashboard_hashlist_checkpoint(payload):
        """Validate a saved hashlist offset without storing or trusting plaintext."""
        if (not isinstance(payload, dict) or payload.get("mode") != "hashlist"
                or payload.get("phase") != "hashlist"
                or not isinstance(payload.get("config"), dict)):
            return False, "hashlist checkpoint configuration is invalid"
        config = payload["config"]
        hashlist_path = config.get("hashlist_path")
        wordlist_path = config.get("wordlist")
        if (not isinstance(hashlist_path, str) or not hashlist_path
                or not isinstance(wordlist_path, str) or not wordlist_path):
            return False, "hashlist checkpoint paths are invalid"
        resolved_hashlist = _resolve_wordlist(hashlist_path)
        resolved_wordlist = _resolve_wordlist(wordlist_path)
        if (not resolved_hashlist or not resolved_wordlist
                or os.path.normcase(os.path.realpath(resolved_hashlist)) != os.path.normcase(os.path.realpath(hashlist_path))
                or os.path.normcase(os.path.realpath(resolved_wordlist)) != os.path.normcase(os.path.realpath(wordlist_path))):
            return False, "checkpoint inputs are no longer in trusted directories"
        hashlist_sig = payload.get("hashlist_signature")
        if hashlist_sig is None or hashlist_sig not in (
                _wordlist_signature(hashlist_path), _wordlist_signature(resolved_hashlist)):
            return False, "hashlist is missing or has changed since the checkpoint"
        wordlist_sig = payload.get("wordlist_signature")
        if wordlist_sig is None or wordlist_sig not in (
                _wordlist_signature(wordlist_path), _wordlist_signature(resolved_wordlist)):
            return False, "wordlist is missing or has changed since the checkpoint"

        algo_input = config.get("algo", "")
        if not isinstance(algo_input, str):
            return False, "hashlist checkpoint algorithm is invalid"
        try:
            fallback = cracker.resolve_algorithm(algo_input) if algo_input else None
        except (ValueError, KeyError):
            return False, "hashlist checkpoint algorithm is unsupported"

        salt = config.get("salt", "")
        salt_pos = config.get("salt_pos", "append")
        legacy_salted = config.get("legacy_salted")
        rules = config.get("rules", [])
        if (not isinstance(salt, str) or len(salt) > 256
                or salt_pos not in ("append", "prepend")
                or not isinstance(legacy_salted, bool)
                or not isinstance(rules, list)
                or any(not isinstance(rule, str) or rule not in mutations.RULES
                       for rule in rules)):
            return False, "hashlist checkpoint options are invalid"
        if legacy_salted:
            if fallback is None or fallback in cracker.ADAPTIVE_ALGOS:
                return False, "hashlist checkpoint salted algorithm is invalid"
            if fallback in cracker.SALTED_ALGORITHMS and not salt:
                return False, "hashlist checkpoint salt is missing"
            if fallback in cracker.SLOW_ALGOS and salt:
                return False, "hashlist checkpoint algorithm cannot use an external salt"
            try:
                legacy_targets = hashlist.load_hashlist(
                    hashlist_path, fallback, max_bytes=10 * 1024 * 1024,
                    max_entries=100_000)
                targets = [(fallback, item) for item in legacy_targets]
            except (OSError, ValueError, RuntimeError):
                return False, "saved hashlist cannot be loaded safely"
        else:
            try:
                targets = hashlist.load_mixed_hashlist(
                    hashlist_path, default_algorithm=fallback,
                    max_bytes=10 * 1024 * 1024, max_entries=100_000)
            except (OSError, ValueError, RuntimeError):
                return False, "saved mixed hashlist cannot be loaded safely"

        try:
            if os.path.getsize(wordlist_path) > 10 * 1024 * 1024:
                return False, "checkpoint wordlist exceeds the supported size limit"
            words = cracker.load_wordlist(
                wordlist_path, max_bytes=10 * 1024 * 1024, max_entries=250_000)
            if rules:
                words = mutations.mutate_candidates(words, rules)
        except (OSError, ValueError, RuntimeError):
            return False, "saved wordlist cannot be loaded safely"
        if any(algorithm in cracker.SLOW_ALGOS for algorithm, _ in targets):
            if len(words) > cracker.MAX_ADAPTIVE_CANDIDATES:
                return False, "saved LM hashlist exceeds the supported candidate limit"

        candidate_index = payload.get("candidate_index")
        if (isinstance(candidate_index, bool) or not isinstance(candidate_index, int)
                or not 0 <= candidate_index <= len(words)):
            return False, "hashlist checkpoint candidate offset is invalid"
        if payload.get("algorithm_index") != 0:
            return False, "hashlist checkpoint algorithm offset is invalid"

        allowed_targets = set(targets)
        saved_matches = payload.get("matches", [])
        if not isinstance(saved_matches, list) or len(saved_matches) > len(targets):
            return False, "hashlist checkpoint matches are invalid"
        seen = set()
        for record in saved_matches:
            if not isinstance(record, dict):
                return False, "hashlist checkpoint match record is invalid"
            algorithm = record.get("algorithm")
            target = record.get("target")
            index = record.get("candidate_index")
            if (not isinstance(algorithm, str) or not isinstance(target, str)
                    or len(target) > 256):
                return False, "hashlist checkpoint match metadata is invalid"
            key = (algorithm, target)
            if (key not in allowed_targets or key in seen
                    or isinstance(index, bool) or not isinstance(index, int)
                    or not 0 <= index < candidate_index):
                return False, "hashlist checkpoint match metadata is invalid"
            word = words[index]
            selected_salt = salt if legacy_salted else ""
            selected_position = (
                cracker.salt_position_for_algorithm(fallback) or salt_pos
                if legacy_salted else "append"
            )
            candidate = (
                selected_salt + word if selected_salt and selected_position == "prepend"
                else word + selected_salt
            )
            try:
                digest = cracker.compute_digest(candidate, algorithm)
            except (RuntimeError, ValueError):
                return False, "hashlist checkpoint algorithm is unavailable"
            valid_match = digest.startswith(target) if algorithm == "lm" else digest == target
            if not valid_match:
                return False, "hashlist checkpoint match does not verify"
            seen.add(key)
        return True, None


    def _valid_dashboard_checkpoint(payload):
        """Validate persisted state before exposing it or starting resumed work."""
        if not isinstance(payload, dict) or not isinstance(payload.get("config"), dict):
            return False, "checkpoint configuration is invalid"

        config = payload["config"]
        target = config.get("hash")
        if (not isinstance(target, str) or not target or len(target) > MAX_HASH_TARGET_CHARS
                or not target.isprintable()):
            return False, "checkpoint target hash is invalid"

        algo = config.get("algo", "")
        if not isinstance(algo, str):
            return False, "checkpoint algorithm is invalid"
        if algo:
            try:
                algo = cracker.resolve_algorithm(algo)
            except (ValueError, KeyError):
                return False, "checkpoint algorithm is unsupported"

        threads = config.get("threads")
        min_len = config.get("minlen")
        max_len = config.get("maxlen")
        max_candidates = config.get("max_candidates", 10_000_000)
        if (isinstance(max_candidates, bool) or not isinstance(max_candidates, int)
                or not 1 <= max_candidates <= 10_000_000):
            return False, "checkpoint candidate budget is invalid"
        for name, value in (("threads", threads), ("minimum length", min_len),
                            ("maximum length", max_len)):
            if isinstance(value, bool) or not isinstance(value, int):
                return False, f"checkpoint {name} is invalid"
        if not 1 <= threads <= 16 or not 1 <= min_len <= max_len <= 8:
            return False, "checkpoint search limits are invalid"

        charset = config.get("charset", "")
        if (not isinstance(charset, str) or len(charset) > 32
                or len(set(charset)) != len(charset)):
            return False, "checkpoint character set is invalid"

        salt = config.get("salt", "")
        salt_pos = config.get("salt_pos", "append")
        rules = config.get("rules", [])
        if not isinstance(salt, str) or len(salt) > 256:
            return False, "checkpoint salt is invalid"
        if salt_pos not in ("append", "prepend"):
            return False, "checkpoint salt position is invalid"
        if not isinstance(rules, list) or any(rule not in mutations.RULES for rule in rules):
            return False, "checkpoint mutation rules are invalid"
        if algo in cracker.SALTED_ALGORITHMS and (
                not salt or cracker.salt_position_for_algorithm(algo) != salt_pos):
            return False, "checkpoint salted algorithm configuration is invalid"
        if algo in cracker.SLOW_ALGOS and salt:
            return False, "checkpoint slow format cannot use an external salt"

        wordlist = config.get("wordlist")
        if wordlist is not None and (not isinstance(wordlist, str) or not wordlist):
            return False, "checkpoint wordlist path is invalid"
        resolved_wordlist = None
        if wordlist is not None:
            resolved_wordlist = _resolve_wordlist(wordlist)
            if resolved_wordlist is None:
                return False, "wordlist is missing or has changed since the checkpoint"
            try:
                if (os.path.normcase(os.path.realpath(wordlist))
                        != os.path.normcase(os.path.realpath(resolved_wordlist))):
                    return False, "wordlist is missing or has changed since the checkpoint"
            except OSError:
                return False, "wordlist is missing or has changed since the checkpoint"
        signature = payload.get("wordlist_signature")
        if wordlist is None:
            if signature is not None:
                return False, "wordlist is missing or has changed since the checkpoint"
        else:
            valid_signatures = (
                _wordlist_signature(wordlist),
                _wordlist_signature(resolved_wordlist),
            )
            if signature is None or signature not in valid_signatures:
                return False, "wordlist is missing or has changed since the checkpoint"
            wordlist = resolved_wordlist

        phase = payload.get("phase")
        if phase not in ("dictionary", "bruteforce"):
            return False, "checkpoint search phase is invalid"
        if phase == "dictionary":
            if wordlist is None:
                return False, "dictionary checkpoint has no wordlist"
            try:
                wordlist_size = os.path.getsize(wordlist)
                if wordlist_size > 10 * 1024 * 1024:
                    return False, "checkpoint wordlist exceeds the supported size limit"
                words = cracker.load_wordlist(
                    wordlist, max_bytes=10 * 1024 * 1024, max_entries=250_000)
                if rules:
                    words = mutations.mutate_candidates(words, rules)
            except (OSError, ValueError):
                return False, "checkpoint wordlist cannot be loaded safely"
        if phase == "bruteforce" and not charset:
            return False, "brute-force checkpoint has no character set"

        algorithm_index = payload.get("algorithm_index")
        candidate_index = payload.get("candidate_index")
        if (isinstance(algorithm_index, bool)
                or not isinstance(algorithm_index, int) or algorithm_index < 0):
            return False, "checkpoint algorithm offset is invalid"
        if (isinstance(candidate_index, bool)
                or not isinstance(candidate_index, int) or candidate_index < 0):
            return False, "checkpoint candidate offset is invalid"

        analysis = identifier.analyze_hash(target)
        if not algo and analysis.crackable is None:
            return False, "checkpoint target has no supported automatic algorithm"
        algorithms = _algorithm_candidates(target, algo or None, analysis)
        if any(selected_algo in cracker.SLOW_ALGOS for selected_algo in algorithms) and salt:
            return False, "checkpoint slow format cannot use an external salt"
        for selected_algo in algorithms:
            try:
                if not cracker.validate_hash_target(target, selected_algo):
                    return False, "checkpoint target does not match the selected algorithm"
            except (RuntimeError, ValueError):
                return False, "checkpoint algorithm is unavailable on this installation"
        if algorithm_index >= len(algorithms):
            return False, "checkpoint algorithm offset is outside the search"
        if phase == "dictionary" and candidate_index > len(words):
            return False, "checkpoint candidate offset is outside the wordlist"
        if phase == "bruteforce":
            keyspace = cracker._keyspace_size(len(charset), min_len, max_len)
            if keyspace * len(algorithms) > max_candidates:
                return False, "checkpoint search exceeds its candidate budget"
            if candidate_index > keyspace:
                return False, "checkpoint candidate offset is outside the keyspace"
        return True, None

    def _public_access_enabled() -> bool:
        """Whether the dashboard is running in its explicitly protected web mode."""
        return os.environ.get("HASHCRYPT_PUBLIC_ACCESS", "").strip().lower() in {
            "1", "true", "yes",
        }

    def _public_allowed_hosts() -> set[str]:
        """Return exact hostnames accepted by public mode (never wildcard hosts)."""
        configured = os.environ.get("HASHCRYPT_WEB_ALLOWED_HOSTS", "")
        hosts = {
            item.strip().lower().rstrip(".")
            for item in configured.split(",") if item.strip()
        }
        render_host = os.environ.get("RENDER_EXTERNAL_HOSTNAME", "").strip()
        if render_host:
            hosts.add(render_host.lower().rstrip("."))
        return hosts

    def _public_auth_configured() -> bool:
        username = os.environ.get("HASHCRYPT_WEB_USERNAME", "")
        password = os.environ.get("HASHCRYPT_WEB_PASSWORD", "")
        return (
            bool(username)
            and ":" not in username
            and len(username) <= 128
            and len(password) >= 24
            and bool(_public_allowed_hosts())
        )

    def _public_host_is_allowed() -> bool:
        from urllib.parse import urlsplit
        try:
            hostname = urlsplit("//" + request.host).hostname
        except ValueError:
            return False
        return bool(hostname and hostname.lower().rstrip(".") in _public_allowed_hosts())

    def _public_auth_is_valid() -> bool:
        credentials = request.authorization
        if not credentials or credentials.type.lower() != "basic":
            return False
        expected_user = os.environ.get("HASHCRYPT_WEB_USERNAME", "")
        expected_password = os.environ.get("HASHCRYPT_WEB_PASSWORD", "")
        supplied_user = credentials.username or ""
        supplied_password = credentials.password or ""
        return (
            hmac.compare_digest(supplied_user.encode("utf-8"),
                                expected_user.encode("utf-8"))
            and hmac.compare_digest(supplied_password.encode("utf-8"),
                                    expected_password.encode("utf-8"))
        )

    def _request_host_is_loopback() -> bool:
        """Accept local-mode requests only when Host names a loopback host."""
        from urllib.parse import urlsplit
        try:
            hostname = urlsplit("//" + request.host).hostname
        except ValueError:
            return False
        return hostname in {"127.0.0.1", "localhost", "::1"}

    def _same_origin_request() -> bool:
        """Reject cross-origin browser mutations in local and protected web modes."""
        origin = request.headers.get("Origin")
        public_mode = _public_access_enabled()
        if not origin:
            return not public_mode
        from urllib.parse import urlsplit
        try:
            parsed = urlsplit(origin)
            request_host = urlsplit("//" + request.host)
        except ValueError:
            return False

        if public_mode:
            return (
                request.scheme == "https"
                and parsed.scheme == "https"
                and parsed.hostname is not None
                and parsed.hostname.lower().rstrip(".") in _public_allowed_hosts()
                and parsed.netloc.lower() == request.host.lower()
                and parsed.username is None
                and parsed.password is None
            )

        return (
            request_host.hostname in {"127.0.0.1", "localhost", "::1"}
            and parsed.hostname in {"127.0.0.1", "localhost", "::1"}
            and parsed.scheme == request.scheme
            and parsed.netloc.lower() == request.host.lower()
            and parsed.username is None
            and parsed.password is None
        )

    @app.before_request
    def _protect_dashboard():
        if _public_access_enabled():
            if not _public_host_is_allowed():
                return jsonify(error="request Host is not on the dashboard allowlist"), 403
            if not _public_auth_configured():
                app.logger.error("Protected web mode is enabled but its credentials or host allowlist are incomplete.")
                return jsonify(error="protected web access is not configured"), 503
            if request.endpoint == "healthz":
                return None
            if not request.is_secure:
                return jsonify(error="HTTPS is required"), 403
            if not _public_auth_is_valid():
                response = jsonify(error="authentication required")
                response.headers["WWW-Authenticate"] = (
                    'Basic realm="HashCrypt Private Dashboard", charset="UTF-8"'
                )
                return response, 401
            if request.method not in {"GET", "HEAD", "OPTIONS"} and not _same_origin_request():
                return jsonify(error="same-origin HTTPS requests are required"), 403
            return None

        if not _request_host_is_loopback():
            return jsonify(error="dashboard requests must use a loopback Host"), 403
        if request.method not in {"GET", "HEAD", "OPTIONS"} and not _same_origin_request():
            return jsonify(error="cross-origin requests are not allowed"), 403
        return None

    @app.after_request
    def _security_response_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        response.headers.setdefault(
            "Content-Security-Policy",
            "frame-ancestors 'none'; base-uri 'self'; object-src 'none'; form-action 'self'",
        )
        if _public_access_enabled():
            # Audit results and exports must not be cached by shared proxies.
            response.headers["Cache-Control"] = "private, no-store"
            if request.is_secure:
                response.headers["Strict-Transport-Security"] = "max-age=31536000"
        return response

    MAX_DASHBOARD_UPLOAD_BYTES = 10 * 1024 * 1024
    MAX_DASHBOARD_UPLOAD_TOTAL_BYTES = 100 * 1024 * 1024

    def _dashboard_upload_root() -> Path:
        """Return the private per-user directory for uploaded audit inputs."""
        return Path(storage._default_data_dir()) / "dashboard_uploads"


    def _wordlist_root_specs() -> tuple[Path, ...]:
        """Return server-configured wordlist roots before canonicalization."""
        roots = [
            Path(__file__).resolve().parent / "data",
            _dashboard_upload_root(),
        ]
        if not _public_access_enabled():
            # A local operator can select files from their home or working tree.
            # Remote mode deliberately excludes these broad host directories.
            roots.extend((Path.home(), Path.cwd()))

        configured = os.environ.get("HASHCRYPT_WEB_WORDLIST_DIRS", "")
        roots.extend(
            Path(item.strip()).expanduser()
            for item in configured.split(os.pathsep) if item.strip()
        )
        return tuple(roots)


    def _wordlist_allowed_roots() -> tuple[Path, ...]:
        """Return canonical directories trusted for dashboard wordlist reads."""
        allowed = []
        for root in _wordlist_root_specs():
            try:
                canonical = root.resolve(strict=True)
            except (OSError, RuntimeError):
                continue
            if canonical.is_dir() and canonical not in allowed:
                allowed.append(canonical)
        return tuple(allowed)


    def _wordlist_lookup_key(value: str) -> str:
        """Normalize a display string for dictionary comparison, not path resolution."""
        key = value.strip().replace("\\", "/")
        while "//" in key:
            key = key.replace("//", "/")
        while key.startswith("./"):
            key = key[2:]
        return key.casefold() if os.name == "nt" else key


    def _trusted_wordlist_lookup() -> dict[str, str]:
        """Index regular files discovered inside trusted roots.

        Paths used for filesystem operations come only from directory entries
        under server-configured roots. Request data is used solely as a lookup
        key and is never passed to Path, open, stat, or another filesystem API.
        """
        matches: dict[str, set[str]] = {}
        root_specs = _wordlist_root_specs()
        root_aliases: dict[Path, set[str]] = {}
        for root_spec in root_specs:
            try:
                canonical_root = root_spec.resolve(strict=True)
            except (OSError, RuntimeError):
                continue
            root_aliases.setdefault(canonical_root, set()).add(str(root_spec))
            try:
                root_aliases[canonical_root].add(str(root_spec.absolute()))
            except (OSError, RuntimeError):
                pass

        for root in _wordlist_allowed_roots():
            aliases_for_root = root_aliases.get(root, {str(root)})
            try:
                with os.scandir(root) as entries:
                    for index, entry in enumerate(entries):
                        if index >= 5000:
                            break
                        try:
                            # Do not expose hidden/internal files or follow symlinks.
                            if (entry.name.startswith(".")
                                    or entry.name.startswith("audit_log.db")
                                    or entry.name == "dashboard_checkpoint.json"):
                                continue
                            if not entry.is_file(follow_symlinks=False):
                                continue
                            # The entry is a direct child returned by scandir
                            # on a canonical trusted root. Do not follow links.
                            trusted_path = os.path.abspath(entry.path)
                        except OSError:
                            continue
                        aliases = {
                            entry.path,
                            trusted_path,
                            os.path.relpath(trusted_path, str(root)),
                            entry.name,
                        }
                        # Preserve the configured spelling of trusted roots as
                        # lookup aliases. This matters on Windows where a path
                        # may use a short 8.3 name while resolve() returns the
                        # canonical long path. These aliases never touch disk.
                        aliases.update(
                            os.path.join(root_alias, entry.name)
                            for root_alias in aliases_for_root
                        )
                        for alias in aliases:
                            key = _wordlist_lookup_key(alias)
                            matches.setdefault(key, set()).add(trusted_path)
            except OSError:
                continue

        # A basename/relative alias is accepted only when it names one file.
        return {
            key: next(iter(paths))
            for key, paths in matches.items()
            if len(paths) == 1
        }


    def _resolve_wordlist(path: str | None) -> str | None:
        """Resolve a dashboard wordlist from the server-built trusted-file index."""
        bundled = Path(__file__).resolve().parent / "data" / "common_passwords.txt"
        if not path:
            try:
                resolved_bundled = bundled.resolve(strict=True)
            except (OSError, RuntimeError):
                return None
            return str(resolved_bundled) if resolved_bundled.is_file() else None

        if not isinstance(path, str) or not path.strip() or len(path) > 4096:
            return None
        try:
            # The submitted value is only compared with pre-discovered aliases.
            # The returned path is created from a trusted directory entry.
            return _trusted_wordlist_lookup().get(_wordlist_lookup_key(path))
        except (OSError, RuntimeError, ValueError):
            return None


    def _store_dashboard_upload(kind: str):
        if request.content_length and request.content_length > MAX_DASHBOARD_UPLOAD_BYTES + 64 * 1024:
            return jsonify(error="uploaded file exceeds the 10 MiB size limit"), 413
        uploaded = request.files.get("file")
        if uploaded is None or not uploaded.filename:
            return jsonify(error="select a file to upload"), 400

        raw = uploaded.stream.read(MAX_DASHBOARD_UPLOAD_BYTES + 1)
        if len(raw) > MAX_DASHBOARD_UPLOAD_BYTES:
            return jsonify(error="uploaded file exceeds the 10 MiB size limit"), 413
        try:
            decoded = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            return jsonify(error="uploaded file must be valid UTF-8 text"), 400
        if not decoded.strip() or "\x00" in decoded:
            return jsonify(error="uploaded file is empty or contains binary data"), 400

        entries = [line for line in decoded.splitlines() if line.strip()
                   and not line.lstrip().startswith("#")]
        entry_limit = 250_000 if kind == "wordlist" else hashlist.MAX_HASHES
        if len(entries) > entry_limit:
            return jsonify(error=(
                f"uploaded {kind} exceeds the {entry_limit:,}-entry limit"
            )), 400
        if not entries:
            return jsonify(error="uploaded file contains no usable entries"), 400

        data_root = Path(storage._default_data_dir())
        upload_root = _dashboard_upload_root()
        try:
            with _upload_lock:
                data_root.mkdir(parents=True, exist_ok=True)
                if upload_root.is_symlink():
                    return jsonify(error="upload storage is not available"), 503
                upload_root.mkdir(mode=0o700, parents=True, exist_ok=True)
                canonical_data = data_root.resolve(strict=True)
                canonical_upload = upload_root.resolve(strict=True)
                if os.path.commonpath((str(canonical_data), str(canonical_upload))) != str(canonical_data):
                    return jsonify(error="upload storage is not available"), 503

                total_bytes = 0
                file_count = 0
                with os.scandir(canonical_upload) as existing:
                    for entry in existing:
                        try:
                            if not entry.is_file(follow_symlinks=False):
                                continue
                            info = entry.stat(follow_symlinks=False)
                        except OSError:
                            continue
                        total_bytes += info.st_size
                        file_count += 1
                if file_count >= 1000 or total_bytes + len(raw) > MAX_DASHBOARD_UPLOAD_TOTAL_BYTES:
                    return jsonify(error="dashboard upload storage is full; remove older uploaded files"), 507

                filename = f"{kind}_{uuid.uuid4().hex}.txt"
                destination = canonical_upload / filename
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
                fd = os.open(str(destination), flags, 0o600)
                try:
                    stream = os.fdopen(fd, "wb")
                    fd = None
                    with stream:
                        stream.write(raw)
                except BaseException:
                    if fd is not None:
                        try:
                            os.close(fd)
                        except OSError:
                            pass
                    try:
                        destination.unlink()
                    except OSError:
                        pass
                    raise

                if os.name == "posix":
                    os.chmod(destination, 0o600)
                if kind == "wordlist":
                    # Validate encoding, line parsing, and the same resource caps
                    # that the worker will enforce before exposing this upload.
                    cracker.load_wordlist(
                        str(destination), max_bytes=MAX_DASHBOARD_UPLOAD_BYTES,
                        max_entries=250_000)
            return jsonify(
                ok=True, kind=kind, filename=filename, bytes=len(raw),
                entries=len(entries),
            )
        except (OSError, RuntimeError, ValueError):
            app.logger.exception("Dashboard input upload failed")
            try:
                if "destination" in locals():
                    destination.unlink(missing_ok=True)
            except OSError:
                pass
            return jsonify(error="uploaded input could not be stored or validated"), 503


    @app.route("/upload/<kind>", methods=["POST"])
    def upload_dashboard_input(kind):
        """Store bounded UTF-8 wordlists or hashlists in private app data."""
        if kind not in {"wordlist", "hashlist"}:
            return jsonify(error="unsupported upload type"), 404
        return _store_dashboard_upload(kind)


    def _wordlist_library_name(value: str) -> str:
        basename = Path(value.replace("\\", "/")).name
        safe = re.sub(r"[^A-Za-z0-9._-]", "-", basename[:100]).lstrip(".").rstrip(".-")
        return safe or "imported-wordlist.txt"


    def _wordlist_library_entries(content: str) -> list[str]:
        if len(content.encode("utf-8")) > MAX_DASHBOARD_UPLOAD_BYTES:
            raise ValueError("wordlist exceeds the 10 MiB size limit")
        if "\x00" in content:
            raise ValueError("wordlist contains binary NUL data")
        entries = [line for line in content.splitlines()
                   if line.strip() and not line.lstrip().startswith("#")]
        if not entries:
            raise ValueError("wordlist contains no usable entries")
        if len(entries) > 250_000:
            raise ValueError("wordlist exceeds the 250,000-entry limit")
        if any(len(entry.encode("utf-8")) > 4096 for entry in entries):
            raise ValueError("each wordlist entry must be 4 KiB or smaller")
        return entries


    def _wordlist_library_path(identifier: str) -> str | None:
        """Resolve a saved wordlist ID to a regular file inside private upload storage."""
        if not re.fullmatch(r"[0-9a-fA-F]{32}", identifier):
            return None
        root = _dashboard_upload_root()
        try:
            if root.is_symlink():
                return None
            canonical_root = root.resolve(strict=True)
            with os.scandir(canonical_root) as entries:
                for entry in entries:
                    current = re.fullmatch(r"wordlist-([0-9a-f]{32})\.txt", entry.name)
                    legacy = re.fullmatch(
                        r"wordlist-([0-9a-f]{32})-[A-Za-z0-9._-]{1,100}", entry.name)
                    match = current or legacy
                    if match and match.group(1) == identifier.lower():
                        if not entry.is_file(follow_symlinks=False):
                            return None
                        info = entry.stat(follow_symlinks=False)
                        if info.st_size > MAX_DASHBOARD_UPLOAD_BYTES:
                            return None
                        return str(Path(entry.path))
        except (OSError, RuntimeError):
            return None
        return None


    def _wordlist_library_records():
        root = _dashboard_upload_root()
        data_root = Path(storage._default_data_dir())
        try:
            data_root.mkdir(parents=True, exist_ok=True)
            if root.is_symlink():
                raise OSError("unsafe wordlist storage")
            root.mkdir(mode=0o700, parents=True, exist_ok=True)
            canonical_data = data_root.resolve(strict=True)
            canonical_root = root.resolve(strict=True)
            if os.path.commonpath((str(canonical_data), str(canonical_root))) != str(canonical_data):
                raise OSError("unsafe wordlist storage")
            if os.name == "posix":
                os.chmod(canonical_root, 0o700)
            records = []
            with os.scandir(canonical_root) as entries:
                for entry in entries:
                    match = re.fullmatch(r"wordlist-([0-9a-f]{32})\.txt", entry.name)
                    legacy = None if match else re.fullmatch(
                        r"wordlist-([0-9a-f]{32})-([A-Za-z0-9._-]{1,100})", entry.name)
                    if not match and not legacy:
                        continue
                    identifier = match.group(1) if match else legacy.group(1)
                    try:
                        if not entry.is_file(follow_symlinks=False):
                            continue
                        info = entry.stat(follow_symlinks=False)
                        if info.st_size > MAX_DASHBOARD_UPLOAD_BYTES:
                            continue
                        with open(entry.path, "r", encoding="utf-8") as stream:
                            content = stream.read(MAX_DASHBOARD_UPLOAD_BYTES + 1)
                        usable = _wordlist_library_entries(content)
                        if legacy:
                            display_name = _wordlist_library_name(legacy.group(2))
                        else:
                            metadata_path = canonical_root / f"wordlist-{identifier}.json"
                            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
                            stored_name = metadata.get("name") if isinstance(metadata, dict) else None
                            if not isinstance(stored_name, str):
                                continue
                            display_name = _wordlist_library_name(stored_name)
                    except (OSError, UnicodeError, ValueError, TypeError, json.JSONDecodeError):
                        continue
                    records.append({
                        "id": identifier, "name": display_name,
                        "bytes": info.st_size, "entries": len(usable),
                    })
            records.sort(key=lambda item: item["name"].casefold())
            return records
        except (OSError, RuntimeError, ValueError):
            app.logger.exception("Wordlist library listing failed")
            return None


    @app.route("/api/v1/mutate", methods=["POST"])
    def api_v1_mutate():
        """Expand bounded dictionary mutations using the shared v1 contract."""
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify(api_version=1, error="JSON object required"), 400

        words = payload.get("words")
        rules = payload.get("rules")
        if not isinstance(words, list) or not 1 <= len(words) <= 10_000:
            return jsonify(api_version=1, error="words must contain between 1 and 10000 entries"), 400
        if any(not isinstance(word, str) for word in words):
            return jsonify(api_version=1, error="each word must be a string"), 400
        input_bytes = 0
        for word in words:
            word_bytes = len(word.encode("utf-8"))
            if word_bytes > 256:
                return jsonify(api_version=1, error="each word must not exceed 256 UTF-8 bytes"), 400
            input_bytes += word_bytes
        if input_bytes > 1 * 1024 * 1024:
            return jsonify(api_version=1, error="total word data must not exceed 1048576 bytes"), 413
        if not isinstance(rules, list) or any(not isinstance(rule, str) for rule in rules):
            return jsonify(api_version=1, error="rules must be an array of strings"), 400

        max_candidates = payload.get("max_candidates", 50_000)
        if (isinstance(max_candidates, bool) or not isinstance(max_candidates, int)
                or not 1 <= max_candidates <= 50_000):
            return jsonify(api_version=1, error="max_candidates must be between 1 and 50000"), 400
        try:
            candidates = mutations.mutate_candidates(
                words, rules, max_candidates=max_candidates,
            )
        except (ValueError, TypeError):
            return jsonify(api_version=1, error="mutation rules are invalid or expansion exceeds the candidate limit"), 400

        output_bytes = sum(len(candidate.encode("utf-8")) for candidate in candidates)
        if output_bytes > 8 * 1024 * 1024:
            return jsonify(api_version=1, error="expanded candidates exceed the 8388608-byte response limit; select fewer rules or a smaller input"), 413
        return jsonify(
            api_version=1,
            rules=rules,
            candidate_count=len(candidates),
            candidates=candidates,
        )


    @app.route("/api/v1/wordlists", methods=["GET", "POST"])
    def api_v1_wordlists():
        if request.method == "GET":
            records = _wordlist_library_records()
            if records is None:
                return jsonify(api_version=1, error="wordlist storage is temporarily unavailable"), 503
            return jsonify(api_version=1, backend="python", wordlists=records)

        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify(api_version=1, error="JSON object required"), 400
        name, content = payload.get("name"), payload.get("content")
        if not isinstance(name, str) or not name.strip() or len(name) > 512:
            return jsonify(api_version=1, error="wordlist name must contain 1 to 512 characters"), 400
        if not isinstance(content, str):
            return jsonify(api_version=1, error="wordlist content must be a UTF-8 string"), 400
        try:
            entries = _wordlist_library_entries(content)
        except ValueError:
            return jsonify(api_version=1, error="wordlist content failed validation"), 400
        raw = content.encode("utf-8")
        root = _dashboard_upload_root()
        data_root = Path(storage._default_data_dir())
        try:
            with _upload_lock:
                data_root.mkdir(parents=True, exist_ok=True)
                if root.is_symlink():
                    return jsonify(api_version=1, error="wordlist storage is unavailable"), 503
                root.mkdir(mode=0o700, parents=True, exist_ok=True)
                canonical_data = data_root.resolve(strict=True)
                canonical_root = root.resolve(strict=True)
                if os.path.commonpath((str(canonical_data), str(canonical_root))) != str(canonical_data):
                    return jsonify(api_version=1, error="wordlist storage is unavailable"), 503
                if os.name == "posix":
                    os.chmod(canonical_root, 0o700)
                total_bytes = 0
                file_count = 0
                with os.scandir(canonical_root) as existing:
                    for entry in existing:
                        try:
                            if not entry.is_file(follow_symlinks=False):
                                continue
                            total_bytes += entry.stat(follow_symlinks=False).st_size
                            file_count += 1
                        except OSError:
                            continue
                if file_count >= 1000 or total_bytes + len(raw) > MAX_DASHBOARD_UPLOAD_TOTAL_BYTES:
                    return jsonify(api_version=1, error="wordlist storage is full; remove older wordlists"), 507
                identifier = uuid.uuid4().hex
                safe_name = _wordlist_library_name(name)
                # Disk paths are derived only from a server-generated opaque ID.
                # The user-visible filename is stored as data, never in a path.
                destination = canonical_root / f"wordlist-{identifier}.txt"
                metadata_destination = canonical_root / f"wordlist-{identifier}.json"
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
                fd = os.open(str(destination), flags, 0o600)
                metadata_fd = None
                try:
                    stream = os.fdopen(fd, "wb")
                    fd = None
                    with stream:
                        stream.write(raw)
                    metadata_fd = os.open(str(metadata_destination), flags, 0o600)
                    meta_stream = os.fdopen(metadata_fd, "w", encoding="utf-8")
                    metadata_fd = None
                    with meta_stream:
                        json.dump({"name": safe_name}, meta_stream)
                except BaseException:
                    for stray_fd in (fd, metadata_fd):
                        if stray_fd is not None:
                            try:
                                os.close(stray_fd)
                            except OSError:
                                pass
                    destination.unlink(missing_ok=True)
                    metadata_destination.unlink(missing_ok=True)
                    raise
                if os.name == "posix":
                    os.chmod(destination, 0o600)
                    os.chmod(metadata_destination, 0o600)
            return jsonify(api_version=1, id=identifier, name=safe_name,
                           bytes=len(raw), entries=len(entries)), 201
        except (OSError, RuntimeError, ValueError):
            app.logger.exception("Wordlist library upload failed")
            return jsonify(api_version=1, error="wordlist could not be stored safely"), 503


    @app.route("/api/v1/wordlists/<wordlist_id>", methods=["GET"])
    def api_v1_get_wordlist(wordlist_id):
        if not re.fullmatch(r"[0-9a-fA-F]{32}", wordlist_id):
            return jsonify(api_version=1, error="invalid wordlist id"), 400
        root = _dashboard_upload_root()
        try:
            if root.is_symlink():
                return jsonify(api_version=1, error="wordlist storage is unavailable"), 503
            canonical_root = root.resolve(strict=True)
            identifier = wordlist_id.lower()
            stored_path = None
            metadata_path = None
            legacy_name = None
            # Enumerate only fixed, server-defined filename patterns. Never
            # interpolate a request value into a filesystem path or regex.
            with os.scandir(canonical_root) as entries:
                for entry in entries:
                    current = re.fullmatch(r"wordlist-([0-9a-f]{32})\.txt", entry.name)
                    legacy = re.fullmatch(
                        r"wordlist-([0-9a-f]{32})-([A-Za-z0-9._-]{1,100})", entry.name)
                    metadata = re.fullmatch(r"wordlist-([0-9a-f]{32})\.json", entry.name)
                    if current and current.group(1) == identifier and entry.is_file(follow_symlinks=False):
                        stored_path = Path(entry.path)
                    elif legacy and legacy.group(1) == identifier and entry.is_file(follow_symlinks=False):
                        stored_path = Path(entry.path)
                        legacy_name = _wordlist_library_name(legacy.group(2))
                    if metadata and metadata.group(1) == identifier and entry.is_file(follow_symlinks=False):
                        metadata_path = Path(entry.path)
            if stored_path is None:
                return jsonify(api_version=1, error="wordlist was not found"), 404
            info = stored_path.stat()
            if info.st_size > MAX_DASHBOARD_UPLOAD_BYTES:
                return jsonify(api_version=1, error="wordlist exceeds the 10 MiB size limit"), 413
            with stored_path.open("r", encoding="utf-8") as stream:
                content = stream.read(MAX_DASHBOARD_UPLOAD_BYTES + 1)
            try:
                usable = _wordlist_library_entries(content)
                if legacy_name is not None:
                    display_name = legacy_name
                else:
                    if metadata_path is None:
                        raise ValueError("stored wordlist metadata is missing")
                    metadata_value = json.loads(metadata_path.read_text(encoding="utf-8"))
                    stored_name = metadata_value.get("name") if isinstance(metadata_value, dict) else None
                    if not isinstance(stored_name, str):
                        raise ValueError("stored wordlist metadata is invalid")
                    display_name = _wordlist_library_name(stored_name)
            except (OSError, ValueError, TypeError, json.JSONDecodeError):
                return jsonify(api_version=1, error="stored wordlist failed validation"), 503
            return jsonify(api_version=1, id=identifier, name=display_name,
                           bytes=info.st_size, entries=len(usable), content=content)
        except (OSError, RuntimeError):
            app.logger.exception("Wordlist library read failed")
            return jsonify(api_version=1, error="wordlist could not be read safely"), 503


    @app.route("/api/v1/wordlists/<wordlist_id>", methods=["DELETE"])
    def api_v1_delete_wordlist(wordlist_id):
        if not re.fullmatch(r"[0-9a-fA-F]{32}", wordlist_id):
            return jsonify(api_version=1, error="invalid wordlist id"), 400
        root = _dashboard_upload_root()
        try:
            if root.is_symlink():
                return jsonify(api_version=1, error="wordlist storage is unavailable"), 503
            canonical_root = root.resolve(strict=True)
            identifier = wordlist_id.lower()
            stored_path = None
            metadata_path = None
            # Match request IDs against captures from static filename patterns.
            with os.scandir(canonical_root) as entries:
                for entry in entries:
                    current = re.fullmatch(r"wordlist-([0-9a-f]{32})\.txt", entry.name)
                    legacy = re.fullmatch(
                        r"wordlist-([0-9a-f]{32})-[A-Za-z0-9._-]{1,100}", entry.name)
                    metadata = re.fullmatch(r"wordlist-([0-9a-f]{32})\.json", entry.name)
                    if ((current and current.group(1) == identifier)
                            or (legacy and legacy.group(1) == identifier)):
                        if entry.is_file(follow_symlinks=False):
                            stored_path = Path(entry.path)
                    if metadata and metadata.group(1) == identifier and entry.is_file(follow_symlinks=False):
                        metadata_path = Path(entry.path)
            if stored_path is None:
                return jsonify(api_version=1, error="wordlist was not found"), 404
            stored_path.unlink()
            if metadata_path is not None:
                metadata_path.unlink()
            return "", 204
        except (OSError, RuntimeError):
            app.logger.exception("Wordlist library delete failed")
            return jsonify(api_version=1, error="wordlist could not be removed safely"), 503


    @app.route("/healthz")
    def healthz():
        """Minimal unauthenticated health check for the hosting platform."""
        return jsonify(status="ok"), 200


    @app.route("/")
    def index():
        """Serve the built Astro application, retaining a build-less source fallback."""
        if (_ASTRO_DIST_DIR / "index.html").is_file():
            return send_from_directory(_ASTRO_DIST_DIR, "index.html")
        return render_template(
            "index.html", version=__version__,
            public_access=_public_access_enabled(),
        )


    @app.route("/changelog")
    def changelog():
        """Serve Astro's static changelog when the frontend build is installed."""
        astro_changelog = _ASTRO_DIST_DIR / "changelog" / "index.html"
        if astro_changelog.is_file():
            return send_from_directory(_ASTRO_DIST_DIR / "changelog", "index.html")

        changelog_path = Path(__file__).resolve().parent / "data" / "changelog.md"
        try:
            raw = changelog_path.read_text(encoding="utf-8")
        except OSError:
            fallback = Path(__file__).resolve().parent.parent / "CHANGELOG.md"
            try:
                raw = fallback.read_text(encoding="utf-8")
            except OSError:
                raw = ""

        entries = []
        release = None
        section = None
        for raw_line in raw.splitlines():
            line = raw_line.strip()
            if line.startswith("# "):
                continue
            if line.startswith("## "):
                release = {
                    "title": line[3:].strip(),
                    "intro": [],
                    "sections": [],
                }
                entries.append(release)
                section = None
            elif line.startswith("### "):
                if release is None:
                    release = {"title": "Project history", "intro": [], "sections": []}
                    entries.append(release)
                section = {"title": line[4:].strip(), "items": []}
                release["sections"].append(section)
            elif line.startswith("- "):
                if release is None:
                    release = {"title": "Project history", "intro": [], "sections": []}
                    entries.append(release)
                if section is None:
                    release["intro"].append(line[2:].strip())
                else:
                    section["items"].append(line[2:].strip())
            elif line and release is not None:
                if section is None:
                    release["intro"].append(line)
                else:
                    section["items"].append(line)

        return render_template(
            "changelog.html", version=__version__, entries=entries,
        )


    @app.route(
        "/<path:asset_path>",
        methods=["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"],
    )
    def astro_asset(asset_path: str):
        """Serve Astro files on reads without changing unknown-route error semantics."""
        if request.method not in {"GET", "HEAD"}:
            return jsonify(error="not found"), 404
        try:
            # send_from_directory applies Werkzeug's safe_join before opening the asset.
            return send_from_directory(_ASTRO_DIST_DIR, asset_path)
        except NotFound:
            return jsonify(error="not found"), 404


    def _algorithm_candidates(h: str, algo_input: str | None, analysis) -> list[str]:
        """Return the ordered algorithms used by auto mode or an explicit choice."""
        if algo_input:
            return [algo_input]
        if len(h) == 32:
            # Keep automatic mode on fast raw digests. LM remains explicitly selectable.
            return ["md5", "ntlm", "md4"]
        return [analysis.crackable]


    @app.route("/estimate", methods=["POST"])
    def estimate():
        """Estimate brute-force keyspace without loading a wordlist or starting work."""
        h = (request.form.get("hash") or "").strip()
        if not h:
            return jsonify(error="no hash supplied"), 400
        if len(h) > MAX_HASH_TARGET_CHARS or not h.isprintable():
            return jsonify(error=f"hash must be printable and no longer than {MAX_HASH_TARGET_CHARS} characters"), 400
        if len(h) > 512 and re.fullmatch(r"[0-9a-fA-F]+", h):
            return jsonify(error="raw hexadecimal hash input exceeds 512 characters"), 400
        try:
            min_len = int(request.form.get("minlen", 1) or 1)
            max_len = int(request.form.get("maxlen", 6) or 6)
        except (TypeError, ValueError):
            return jsonify(error="candidate lengths must be integers"), 400
        if not 1 <= min_len <= max_len <= 8:
            return jsonify(error="candidate lengths must satisfy 1 <= min <= max <= 8"), 400

        try:
            candidate_budget = int(request.form.get("candidate_budget", 1_000_000))
        except (TypeError, ValueError):
            return jsonify(error="candidate budget must be an integer"), 400
        if not 1 <= candidate_budget <= 10_000_000:
            return jsonify(error="candidate budget must be between 1 and 10,000,000"), 400

        algo_input = (request.form.get("algo") or "").strip() or None
        if algo_input:
            try:
                algo_input = cracker.resolve_algorithm(algo_input)
            except (ValueError, KeyError):
                return jsonify(error="unsupported algorithm"), 400
        analysis = identifier.analyze_hash(h)
        if algo_input is None and analysis.crackable is None:
            return jsonify(
                error=("could not infer a supported digest algorithm; "
                       "select one explicitly or use a supported raw digest")
            ), 400

        charset = (request.form.get("charset") or "").strip()
        if len(charset) > 32:
            return jsonify(error="charset must contain at most 32 characters"), 400
        if len(set(charset)) != len(charset):
            return jsonify(error="charset must not contain duplicate characters"), 400

        algorithms = _algorithm_candidates(h, algo_input, analysis)
        per_algorithm = (cracker._keyspace_size(len(charset), min_len, max_len)
                         if charset else 0)
        total_candidates = per_algorithm * len(algorithms)
        within_budget = total_candidates <= candidate_budget
        if not within_budget:
            warning_level = "high"
            warning = (
                f"Planned brute-force work ({total_candidates:,}) exceeds the "
                f"selected {candidate_budget:,}-candidate budget. This large "
                "keyspace can take a long time; narrow the charset or length "
                "range, or raise the budget up to 10,000,000."
            )
        elif total_candidates >= 100_000_000:
            warning_level = "high"
            warning = ("Very large keyspace. This can take a long time; "
                       "consider narrowing the charset or length range.")
        elif total_candidates > 1_000_000:
            warning_level = "warning"
            warning = ("Large keyspace. Consider narrowing the charset or "
                       "candidate length range.")
        else:
            warning_level = "none"
            warning = ""

        return jsonify(
            enabled=bool(charset),
            algorithms=algorithms,
            algorithm_count=len(algorithms),
            charset_size=len(charset),
            min_length=min_len,
            max_length=max_len,
            candidates_per_algorithm=per_algorithm,
            total_candidates=total_candidates,
            candidate_budget=candidate_budget,
            within_budget=within_budget,
            warning_level=warning_level,
            warning=warning,
            note=("Estimate covers the brute-force fallback only. "
                  "The dictionary phase runs first and is not included.")
        )


    @app.route("/identify", methods=["POST"])
    def identify():
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            payload = {}
        h = (request.form.get("hash") or payload.get("hash") or "").strip()
        if not h:
            return jsonify(error="no hash supplied"), 400
        if len(h) > MAX_HASH_TARGET_CHARS or not h.isprintable():
            return jsonify(error=f"hash must be printable and no longer than {MAX_HASH_TARGET_CHARS} characters"), 400
        if len(h) > 512 and re.fullmatch(r"[0-9a-fA-F]+", h):
            return jsonify(error="raw hexadecimal hash input exceeds 512 characters"), 400
        analysis = identifier.analyze_hash(h)
        return jsonify(length=analysis.length, charset=analysis.charset,
                       best=analysis.best, crackable=analysis.crackable,
                       candidates=[{"name": n, "confidence": c}
                                   for n, c in analysis.candidates])

    @app.route("/api/v1/hash", methods=["POST"])
    def api_v1_hash():
        """Compute a raw or explicitly salted digest with the shared v1 contract."""
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify(api_version=1, error="JSON object required"), 400
        algorithm_input = payload.get("algorithm")
        value = payload.get("value")
        salt = payload.get("salt")
        if not isinstance(algorithm_input, str) or not algorithm_input.strip():
            return jsonify(api_version=1, error="algorithm must be a non-empty string"), 400
        if not isinstance(value, str):
            return jsonify(api_version=1, error="value must be a string"), 400
        try:
            value_bytes = value.encode("utf-8")
            salt_bytes = salt.encode("utf-8") if isinstance(salt, str) else None
        except UnicodeEncodeError:
            return jsonify(api_version=1, error="value and salt must contain valid UTF-8 text"), 400
        if len(value_bytes) > 65536:
            return jsonify(api_version=1, error="value must not exceed 65,536 UTF-8 bytes"), 400
        try:
            algorithm = cracker.resolve_algorithm(algorithm_input)
        except (ValueError, KeyError):
            return jsonify(api_version=1, error="unsupported hash algorithm"), 400
        if algorithm in cracker.ADAPTIVE_ALGOS or algorithm == "lm":
            return jsonify(api_version=1, error="v1 hash supports raw digest and salted digest formats only"), 400
        if algorithm in cracker.SALTED_ALGORITHMS:
            if salt_bytes is None or not salt_bytes or len(salt_bytes) > 1024:
                return jsonify(api_version=1, error="salt must contain between 1 and 1,024 UTF-8 bytes for this format"), 400
            base_algorithm, position = cracker.SALTED_ALGORITHMS[algorithm]
            combined = value + salt if position == "append" else salt + value
            digest = cracker.compute_digest(combined, base_algorithm)
        else:
            if salt is not None:
                return jsonify(api_version=1, error="salt is only valid for salted digest formats"), 400
            try:
                digest = cracker.compute_digest(value, algorithm)
            except (ValueError, KeyError):
                return jsonify(api_version=1, error="unsupported hash algorithm"), 400
        return jsonify(api_version=1, algorithm=algorithm, digest=digest)


    def _python_job_snapshot(snap, status_override=None, error_override=None):
        """Build a secret-free normalized view of the single Python worker."""
        raw_state = str(snap.get("state") or "idle").lower()
        status_map = {
            "idle": "idle", "starting": "queued", "running": "running",
            "paused": "paused", "stopping": "cancelling", "done": "completed",
            "aborted": "cancelled", "failed": "failed", "error": "failed",
            "interrupted": "interrupted",
        }
        total = max(0, int(snap.get("total") or snap.get("total_candidates") or 0))
        completed = max(0, int(snap.get("progress") or snap.get("candidate_index") or 0))
        if raw_state == "done":
            percent = 100.0
        elif total:
            percent = min(100.0, max(0.0, completed / total * 100.0))
        else:
            percent = 0.0
        started_at = snap.get("started_at")
        elapsed = snap.get("elapsed")
        if isinstance(started_at, (int, float)) and raw_state in {
            "starting", "running", "paused", "stopping",
        }:
            elapsed = max(0.0, time.time() - started_at)
        if not isinstance(elapsed, (int, float)) or not math.isfinite(float(elapsed)):
            elapsed = 0.0
        rate = snap.get("rate")
        if not isinstance(rate, (int, float)) or not math.isfinite(float(rate)) or rate < 0:
            rate = 0.0
        remaining = max(0, total - completed)
        eta = (max(0, int(remaining / rate))
               if raw_state in {"starting", "running"} and rate > 0 and remaining
               else None)
        attempts = snap.get("attempts")
        if isinstance(attempts, bool) or not isinstance(attempts, int) or attempts < 0:
            attempts = completed
        target_count = snap.get("target_count")
        if isinstance(target_count, bool) or not isinstance(target_count, int) or target_count < 0:
            target_count = max(0, int(snap.get("hashlist_targets") or
                                      (1 if snap.get("has_target") else 0)))
        matched_count = snap.get("match_count")
        if isinstance(matched_count, bool) or not isinstance(matched_count, int) or matched_count < 0:
            matched_count = 1 if snap.get("found") and target_count == 1 else 0
        matched_count = min(matched_count, target_count)
        return {
            "id": snap.get("id"),
            "status": status_override or status_map.get(raw_state, "failed"),
            "algorithm": snap.get("algorithm") or snap.get("algo") or "auto",
            "mode": snap.get("mode") or snap.get("method"),
            "progress": {
                "completed": completed, "total": total, "percent": round(percent, 1),
            },
            "next_index": completed,
            "total_candidates": total,
            "attempts": attempts,
            "elapsed_seconds": round(float(elapsed), 3),
            "rate_per_second": round(float(rate), 2),
            "eta_seconds": eta,
            "matched": bool(snap.get("found")),
            "target_count": target_count,
            "matched_count": matched_count,
            "workers": snap.get("workers") if isinstance(snap.get("workers"), int) else None,
            "error": error_override or (snap.get("error") if isinstance(snap.get("error"), str) else None),
        }


    def _python_checkpoint_job_id(payload):
        candidate = payload.get("job_id") if isinstance(payload, dict) else None
        return candidate if isinstance(candidate, str) and re.fullmatch(r"[0-9a-f]{32}", candidate) else "python-checkpoint"


    def _python_job_safe_copy(source):
        """Allowlist public lifecycle metadata; never serialize worker configuration."""
        public_fields = {
            "id", "state", "algorithm", "algo", "mode", "progress", "total",
            "percent", "rate", "started_at", "elapsed", "attempts", "workers",
            "found", "error", "method", "hashlist_targets", "match_count",
            "target_count", "total_candidates", "candidate_index",
        }
        snap = {key: value for key, value in source.items() if key in public_fields}
        # Reveal only whether a target exists; never return the target itself.
        snap["has_target"] = bool(source.get("hash") or source.get("target"))
        return snap


    @app.route("/api/v1/jobs", methods=["GET"])
    def api_v1_jobs():
        """List the one current Python job or a resumable checkpoint after restart."""
        with _job_lock:
            snap = _python_job_safe_copy(_job)
            raw_state = str(_job.get("state") or "idle").lower()
            live_job_id = _job.get("id")
        jobs = []
        if raw_state != "idle" and isinstance(live_job_id, str):
            jobs = [_python_job_snapshot(snap)]
        elif raw_state == "idle":
            try:
                saved = checkpoint.load_checkpoint(_CHECKPOINT_PATH)
            except checkpoint.CheckpointError:
                app.logger.exception("Unable to read Python job checkpoint while listing jobs")
                saved = None
            if isinstance(saved, dict):
                candidate_index = saved.get("candidate_index", 0)
                if isinstance(candidate_index, bool) or not isinstance(candidate_index, int) or candidate_index < 0:
                    candidate_index = 0
                total_candidates = saved.get("total_candidates", candidate_index)
                if isinstance(total_candidates, bool) or not isinstance(total_candidates, int) or total_candidates < candidate_index:
                    total_candidates = candidate_index
                config = saved.get("config") if isinstance(saved.get("config"), dict) else {}
                matches = saved.get("matches") if isinstance(saved.get("matches"), list) else []
                jobs = [_python_job_snapshot({
                    "id": _python_checkpoint_job_id(saved),
                    "state": "interrupted",
                    "algorithm": config.get("algo") or ("mixed" if saved.get("mode") == "hashlist" else "auto"),
                    "mode": saved.get("mode") or saved.get("phase"),
                    "progress": candidate_index,
                    "total": total_candidates,
                    "attempts": saved.get("attempts", candidate_index),
                    "found": bool(matches),
                    "target_count": saved.get("target_count", 1 if saved.get("mode") != "hashlist" else 0),
                    "match_count": len(matches),
                }, status_override="interrupted")]
        response = jsonify(
            api_version=1,
            backend="python",
            capabilities={
                "read": True, "read_detail": True, "create": True,
                "pause": True, "resume": True, "cancel": True,
                "checkpoint": True, "discard_checkpoint": True,
            },
            jobs=jobs,
        )
        response.cache_control.no_store = True
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response


    @app.route("/api/v1/identify", methods=["POST"])
    def api_v1_identify():
        """Identify raw digests and structurally recognized Python hash signatures."""
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify(api_version=1, error="JSON object required"), 400
        value = payload.get("hash")
        if not isinstance(value, str):
            return jsonify(api_version=1, error="hash must be a string"), 400
        value = value.strip()
        if not value or len(value) > MAX_HASH_TARGET_CHARS or not value.isprintable():
            return jsonify(api_version=1, error=f"hash must be printable and contain 1 to {MAX_HASH_TARGET_CHARS} characters"), 400
        if len(value) > 512 and re.fullmatch(r"[0-9a-fA-F]+", value):
            return jsonify(api_version=1, error="raw hexadecimal hash input exceeds 512 characters"), 400
        if re.fullmatch(r"[0-9a-fA-F]+", value):
            # Keep raw-digest candidate ordering identical to Rust's identify_hash().
            candidates_by_length = {
                32: ["md5", "ntlm", "md4"],
                40: ["sha1", "ripemd160"],
                56: ["sha224", "sha512_224", "sha3_224"],
                64: ["sha256", "sha512_256", "sha3_256", "blake2s"],
                96: ["sha384", "sha3_384"],
                128: ["sha512", "sha3_512", "blake2b"],
            }
            candidates = candidates_by_length.get(len(value), [])
        else:
            # Preserve the legacy Flask identifier's high-confidence structured
            # signatures in Astro without treating weak length/charset heuristics
            # as a format match. Each result maps to a format exposed by the
            # Python catalog; Rust intentionally remains raw-hex-only for now.
            structured_formats = {
                "bcrypt": "bcrypt",
                "phpass": "phpass",
                "MD5 crypt (md5crypt, Unix $1$)": "md5crypt",
                "SHA-256 crypt (Unix $5$)": "sha256crypt",
                "SHA-512 crypt (Unix $6$)": "sha512crypt",
                "MD5 crypt (APR1, Apache)": "apr1",
                "yescrypt": "yescrypt",
                "PBKDF2-SHA1": "pbkdf2_sha1",
                "PBKDF2-SHA256": "pbkdf2_sha256",
                "PBKDF2-SHA512": "pbkdf2_sha512",
                "PBKDF2": ("pbkdf2_sha1", "pbkdf2_sha256", "pbkdf2_sha512"),
                "Django PBKDF2-SHA256": "django_pbkdf2_sha256",
                "Django PBKDF2-SHA1": "django_pbkdf2_sha1",
                "Django SHA-1": "django_sha1",
                "Joomla salted MD5": "joomla_md5",
                "scrypt": "scrypt",
                "Argon2 (id|i|d)": "argon2",
                "Drupal 7": "drupal7",
                "ASP.NET Identity V3": "aspnet_identity_v3",
                "NetNTLMv1": "netntlmv1",
                "NetNTLMv2": "netntlmv2",
                "WPA PMKID (22000)": "wpa_pmkid",
                "WPA EAPOL (22000)": "wpa_eapol",
                "Kerberos 5 TGS-REP": "krb5tgs",
                "Kerberos 5 AS-REP": "krb5asrep",
                "MySQL 4.1+": "mysql41",
                "MS Cache 2 (DCC2)": "ms_cache2",
                "SCRAM-SHA-256": "scram_sha256",
                "NTLM hash pair (32-hex:32-hex)": "ntlm_hash_pair",
                "NTLM (hashcat $NT$ form)": "ntlm",
                "LAN Manager (LM)": "lm",
            }
            # A 32-hex:32-hex pair is structurally compatible with both
            # Joomla salted-MD5 and an NTLM hash pair. Return both candidates
            # instead of allowing the legacy marker order to imply certainty.
            if re.fullmatch(r"[0-9a-fA-F]{32}:[0-9a-fA-F]{32}", value):
                candidates = ["joomla_md5", "ntlm_hash_pair"]
            else:
                analysis = identifier.analyze_hash(value)
                matched_formats = structured_formats.get(analysis.best)
                if matched_formats is None:
                    return jsonify(
                        api_version=1,
                        error="hash does not match a supported raw digest or recognized Python signature",
                    ), 400
                candidates = (
                    [matched_formats]
                    if isinstance(matched_formats, str)
                    else list(matched_formats)
                )
        return jsonify(
            input=value,
            candidates=candidates,
            ambiguous=len(candidates) > 1,
        )


    def _start_crack(form, resume_payload=None):
        h = (form.get("hash") or "").strip()
        if not h:
            return jsonify(error="no hash supplied"), 400
        if len(h) > MAX_HASH_TARGET_CHARS or not h.isprintable():
            return jsonify(error=f"hash must be printable and no longer than {MAX_HASH_TARGET_CHARS} characters"), 400
        try:
            threads = int(form.get("threads", 4) or 4)
            min_len = int(form.get("minlen", 1) or 1)
            max_len = int(form.get("maxlen", 6) or 6)
            budget_default = (
                10_000_000 if resume_payload and "max_candidates" not in form
                else 1_000_000
            )
            candidate_budget = int(form.get("max_candidates", budget_default))
        except (TypeError, ValueError):
            return jsonify(error="threads, candidate lengths, and candidate budget must be integers"), 400
        if not 1 <= candidate_budget <= 10_000_000:
            return jsonify(error="candidate budget must be between 1 and 10,000,000"), 400
        if not 1 <= threads <= 16:
            return jsonify(error="threads must be between 1 and 16"), 400
        if not 1 <= min_len <= max_len <= 8:
            return jsonify(error="candidate lengths must satisfy 1 <= min <= max <= 8"), 400
        algo_input = (form.get("algo") or "").strip() or None
        if algo_input:
            try:
                algo_input = cracker.resolve_algorithm(algo_input)
            except (ValueError, KeyError):
                return jsonify(error="unsupported algorithm"), 400
        analysis = identifier.analyze_hash(h)
        if algo_input is None and analysis.crackable is None:
            return jsonify(
                error=("could not infer a supported digest algorithm; "
                       "select one explicitly or use a supported raw digest")
            ), 400
        algorithms = _algorithm_candidates(h, algo_input, analysis)
        wordlist_in = (form.get("wordlist") or "").strip()
        charset_in = (form.get("charset") or "").strip()
        salt_in = (form.get("salt") or "").strip()
        salt_pos_in = (form.get("salt_pos") or "append").strip().lower()
        if salt_pos_in not in ("append", "prepend"):
            return jsonify(error="salt position must be append or prepend"), 400

        if isinstance(form.get("rules"), list):
            rules_in = form.get("rules")
        elif hasattr(form, "getlist"):
            rules_in = form.getlist("rules")
        else:
            rules_in = [form.get("rules", "")]
        if len(rules_in) == 1 and isinstance(rules_in[0], str) and "," in rules_in[0]:
            rules_in = [item.strip() for item in rules_in[0].split(",") if item.strip()]
        rules_in = list(dict.fromkeys(rule for rule in rules_in if rule))
        unknown_rules = [rule for rule in rules_in if rule not in mutations.RULES]
        if unknown_rules:
            return jsonify(error="unsupported mutation rule(s): " + ", ".join(unknown_rules)), 400
        if algo_input in cracker.SALTED_ALGORITHMS:
            expected_position = cracker.salt_position_for_algorithm(algo_input)
            if not salt_in:
                return jsonify(error="the selected salted format requires a salt value"), 400
            salt_pos_in = expected_position
        if any(selected_algo in cracker.SLOW_ALGOS for selected_algo in algorithms) and salt_in:
            return jsonify(error="LM and adaptive formats do not accept an external salt"), 400
        for selected_algo in algorithms:
            try:
                valid_target = cracker.validate_hash_target(h, selected_algo)
            except (RuntimeError, ValueError):
                return jsonify(error="selected format is unavailable or invalid on this installation"), 400
            if not valid_target:
                return jsonify(error="target hash does not match the selected algorithm format"), 400

        if len(charset_in) > 32:
            return jsonify(error="charset must contain at most 32 characters"), 400
        if len(set(charset_in)) != len(charset_in):
            return jsonify(error="charset must not contain duplicate characters"), 400
        brute_keyspace = (
            cracker._keyspace_size(len(charset_in), min_len, max_len)
            if charset_in else 0
        )
        planned_bruteforce = brute_keyspace * len(algorithms)
        if planned_bruteforce > candidate_budget:
            return jsonify(error=(
                f"planned brute-force work ({planned_bruteforce:,}) exceeds the "
                f"{candidate_budget:,}-candidate budget"
            )), 400
        if charset_in and any(algo in cracker.SLOW_ALGOS for algo in algorithms) and brute_keyspace > cracker.MAX_ADAPTIVE_CANDIDATES:
            return jsonify(error=(
                f"Adaptive formats are capped at {cracker.MAX_ADAPTIVE_CANDIDATES:,} "
                "brute-force candidates per run"
            )), 400

        resume_phase = (resume_payload or {}).get("phase", "dictionary")
        resume_algo_index = int((resume_payload or {}).get("algorithm_index", 0))
        resume_candidate_index = int((resume_payload or {}).get("candidate_index", 0))
        use_bundled_wordlist = bool(form.get("use_bundled_wordlist", True))
        if wordlist_in:
            wordlist_path = _resolve_wordlist(wordlist_in)
        elif use_bundled_wordlist:
            wordlist_path = _resolve_wordlist(None)
        else:
            wordlist_path = None
        if wordlist_path is None and not charset_in:
            return jsonify(error="wordlist path not found and no brute-force charset provided"), 404

        # Validate and materialize the bounded candidate input before registering
        # a live session. API callers must receive a synchronous 4xx response
        # for adaptive candidate-limit violations instead of a queued job that
        # fails later inside its worker thread.
        candidate_words = []
        if wordlist_path and resume_phase != "bruteforce":
            try:
                candidate_words = cracker.load_wordlist(
                    wordlist_path, max_bytes=10 * 1024 * 1024, max_entries=250_000)
            except (OSError, ValueError):
                return jsonify(error="wordlist could not be loaded or exceeds configured resource limits"), 400
            if rules_in:
                try:
                    candidate_words = mutations.mutate_candidates(candidate_words, rules_in)
                except ValueError:
                    return jsonify(error="wordlist mutation rules are invalid"), 400
            if any(algo in cracker.SLOW_ALGOS for algo in algorithms) and len(candidate_words) > cracker.MAX_ADAPTIVE_CANDIDATES:
                return jsonify(error=(
                    f"Adaptive formats are capped at {cracker.MAX_ADAPTIVE_CANDIDATES:,} "
                    "dictionary candidates per run"
                )), 400

        job_id = (resume_payload or {}).get("job_id")
        if not isinstance(job_id, str) or not re.fullmatch(r"[0-9a-f]{32}", job_id):
            job_id = secrets.token_hex(16)
        initial_total = (
            len(candidate_words)
            if (wordlist_path and resume_phase != "bruteforce")
            else brute_keyspace
        )
        with _job_lock:
            if _job.get("state") in ("starting", "running", "stopping", "paused"):
                return jsonify(error="a crack job is already active — stop it first"), 409
            _job.clear()
            _job.update({
                "id": job_id,
                "state": "starting", "target": h, "hash": h,
                "algorithm": algo_input or "auto",
                "progress": 0, "total": initial_total, "percent": 0.0, "rate": 0.0,
                "started_at": time.time(), "threads": threads,
                "wordlist": wordlist_path,
                "charset": charset_in, "minlen": min_len, "maxlen": max_len,
                "max_candidates": candidate_budget,
                "salt": salt_in, "salt_pos": salt_pos_in, "rules": rules_in,
                "found": False, "plaintext": None, "attempts": 0,
                "elapsed": 0.0, "method": None, "engine": None,
                "workers": threads, "stop_event": threading.Event(), "pause_event": threading.Event(),
                "resume_payload": resume_payload,
            })
        stop_event = _job["stop_event"]
        config = {"hash": h, "algo": algo_input or "", "threads": threads,
                  "wordlist": _job["wordlist"], "charset": charset_in,
                  "minlen": min_len, "maxlen": max_len,
                  "max_candidates": candidate_budget,
                  "salt": salt_in, "salt_pos": salt_pos_in, "rules": rules_in}
        def runner():
            try:
                cursor = {"phase": resume_phase, "algorithm_index": resume_algo_index,
                          "candidate_index": resume_candidate_index}
                last_checkpoint = [0.0]
                def persist(force=False):
                    now = time.time()
                    if force or now - last_checkpoint[0] >= 1.0:
                        _save_dashboard_checkpoint(config, cursor["phase"],
                                                  cursor["algorithm_index"],
                                                  cursor["candidate_index"])
                        last_checkpoint[0] = now
                def cb(count, total):
                    base = cursor.get("base_index", 0)
                    cumulative_progress = base + count
                    full_total = base + total
                    with _job_lock:
                        _job["progress"], _job["total"] = cumulative_progress, full_total
                        dt = max(time.time() - _job["started_at"], 1e-9)
                        _job["rate"] = count / dt
                    cursor["candidate_index"] = cumulative_progress
                    persist()

                with _job_lock:
                    # A stop request can arrive after the job is registered but
                    # before this worker thread starts. Preserve that state.
                    if _job.get("state") != "stopping":
                        _job["state"] = "running"
                    wl = _job["wordlist"]
                    charset = _job.get("charset") or None
                    salt = _job.get("salt") or ""
                    salt_pos = _job.get("salt_pos") or "append"
                    rules = list(_job.get("rules") or [])
                    lo, hi = _job["minlen"], _job["maxlen"]

                result = None
                pass_results = []
                # ---- dictionary phase first (if a wordlist is available) ----
                if wl and resume_phase != "bruteforce":
                    words = candidate_words
                    with _job_lock:
                        _job["total"] = len(words)
                    start_dict_index = resume_algo_index if resume_phase == "dictionary" else 0
                    for algo_index, algo in enumerate(algorithms):
                        if resume_phase == "dictionary" and algo_index < start_dict_index:
                            continue
                        cursor.update({"phase": "dictionary", "algorithm_index": algo_index,
                                       "base_index": resume_candidate_index if resume_phase == "dictionary" and algo_index == start_dict_index else 0,
                                       "candidate_index": resume_candidate_index if resume_phase == "dictionary" and algo_index == start_dict_index else 0})
                        persist(force=True)
                        with _job_lock:
                            _job["algorithm"] = algo
                        result = cracker.crack_dictionary(
                            h, algo, words, workers=threads, start_index=cursor["base_index"],
                            salt=salt,
                            position=cracker.salt_position_for_algorithm(algo) or salt_pos,
                            progress_callback=cb, stop=stop_event,
                            pause_event=_job["pause_event"])
                        result["algorithm"] = algo
                        result["method"] = "dictionary"
                        pass_results.append(dict(result))
                        cursor["candidate_index"] = result.get("candidate_offset", cursor["candidate_index"])
                        persist(force=True)
                        if result["found"] or result.get("aborted"):
                            break
                    if resume_phase == "bruteforce":
                        result = None

                # ---- brute-force phase (charset given, no dictionary hit) ----
                if charset and not (result and (result["found"] or
                                                result.get("aborted"))):
                    start_brute_index = resume_algo_index if resume_phase == "bruteforce" else 0
                    for algo_index, algo in enumerate(algorithms):
                        if resume_phase == "bruteforce" and algo_index < start_brute_index:
                            continue
                        cursor.update({"phase": "bruteforce", "algorithm_index": algo_index,
                                       "base_index": resume_candidate_index if resume_phase == "bruteforce" and algo_index == start_brute_index else 0,
                                       "candidate_index": resume_candidate_index if resume_phase == "bruteforce" and algo_index == start_brute_index else 0})
                        persist(force=True)
                        with _job_lock:
                            _job["algorithm"] = algo
                            _job["total"] = cracker._keyspace_size(len(charset), lo, hi)
                        result = cracker.crack_bruteforce(
                            h, algo, charset, lo, hi, workers=1, start_index=cursor["base_index"],
                            salt=salt,
                            position=cracker.salt_position_for_algorithm(algo) or salt_pos,
                            progress_callback=cb, stop=stop_event,
                            pause_event=_job["pause_event"])
                        result["algorithm"] = algo
                        result["method"] = "bruteforce"
                        pass_results.append(dict(result))
                        cursor["candidate_index"] = result.get("candidate_offset", cursor["candidate_index"])
                        persist(force=True)
                        if result["found"] or result.get("aborted"):
                            break

                result = result or {"found": False, "attempts": 0, "elapsed": 0.0}
                session_attempts = sum(int(r.get("attempts", 0) or 0)
                                        for r in pass_results)
                session_candidates = sum(int(r.get("total_candidates", 0) or 0)
                                          for r in pass_results)
                session_elapsed = sum(float(r.get("elapsed", 0.0) or 0.0)
                                      for r in pass_results)
                session_rate = session_attempts / max(session_elapsed, 1e-9)

                # ---- audit log --------------------------------------------------
                if not result.get("aborted"):
                    db = storage.AuditDB()
                    try:
                        # Keep one audit row per attempted algorithm so every
                        # pass remains independently attributable.
                        for pass_result in pass_results:
                            db.log_session(storage.AuditRecord(
                                algorithm=pass_result.get("algorithm") or
                                          algo_input or "unknown",
                                target_hash=h,
                                method=pass_result.get("method", "dictionary"),
                                found=bool(pass_result.get("found")),
                                plaintext=pass_result.get("plaintext"),
                                attempts=pass_result.get("attempts", 0),
                                total_candidates=pass_result.get("total_candidates", 0),
                                elapsed_sec=pass_result.get("elapsed", 0.0),
                                rate_hps=pass_result.get("rate", 0.0),
                                workers=pass_result.get("workers", threads),
                                engine=pass_result.get("engine", "threading"),
                                wordlist=wl,
                                salt_used=salt or None))
                    finally:
                        db.close()

                if result.get("aborted"):
                    persist(force=True)
                with _job_lock:
                    _job["state"] = ("aborted" if result.get("aborted") else "done")
                    if not result.get("aborted"):
                        checkpoint.clear_checkpoint(_CHECKPOINT_PATH)
                    _job["found"] = bool(result.get("found"))
                    _job["plaintext"] = result.get("plaintext")
                    # Final counters represent every algorithm pass, not only
                    # the last MD5/NTLM/MD4 attempt in an ambiguous-hash run.
                    _job["attempts"] = session_attempts
                    _job["progress"] = session_attempts
                    _job["total"] = session_candidates
                    _job["elapsed"] = session_elapsed or _job.get("elapsed", 0)
                    _job["rate"] = session_rate
                    _job["pass_count"] = len(pass_results)
                    _job["method"] = result.get("method")
                    _job["engine"] = result.get("engine")
                    _job["algorithm"] = result.get("algorithm") or (algo_input or "auto")
            except Exception:
                app.logger.exception("Dashboard crack job failed")
                with _job_lock:
                    _job["state"] = "error"
                    _job["error"] = (
                        "The crack job failed. Check the server logs for details."
                    )

        worker = threading.Thread(target=runner, daemon=True)
        try:
            worker.start()
        except RuntimeError:
            app.logger.exception("Dashboard crack worker failed to start")
            with _job_lock:
                _job["state"] = "error"
                _job["error"] = (
                    "Could not start the crack worker. Check the server logs for details."
                )
            return jsonify(error="could not start the crack worker"), 503
        return jsonify(state="running")



    @app.route("/crack", methods=["POST"])
    def crack():
        return _start_crack(request.form)


    def _save_hashlist_checkpoint_from_job():
        """Persist a paused hashlist offset and candidate indexes, never plaintext."""
        with _job_lock:
            if _job.get("state") != "paused":
                return False
            config = _job.get("checkpoint_config")
            if not isinstance(config, dict):
                return False
            offset = int(_job.get("candidate_offset", 0))
            saved_matches = [
                {"algorithm": algorithm, "target": target,
                 "candidate_index": index}
                for (algorithm, target), index in _job.get("checkpoint_matches", {}).items()
                if index < offset
            ]
            checkpoint.save_checkpoint(_CHECKPOINT_PATH, {
                "job_id": _job.get("id"),
                "mode": "hashlist", "config": config,
                "phase": "hashlist", "algorithm_index": 0,
                "candidate_index": offset,
                "total_candidates": max(0, int(_job.get("total") or 0)),
                "target_count": max(0, int(_job.get("hashlist_targets") or 0)),
                "attempts": max(0, int(_job.get("attempts") or offset)),
                "wordlist_signature": _wordlist_signature(config.get("wordlist")),
                "hashlist_signature": _wordlist_signature(config.get("hashlist_path")),
                "matches": saved_matches,
            })
        return True


    def _start_hashlist_job(form, resume_payload=None):
        """Start or resume a single-pass hashlist audit."""
        algo_input = (form.get("algo") or "").strip()
        try:
            fallback = cracker.resolve_algorithm(algo_input) if algo_input else None
        except (ValueError, KeyError):
            return jsonify(error="unsupported default hash algorithm"), 400

        hashlist_input = (form.get("hashlist") or "").strip()
        wordlist_input = (form.get("wordlist") or "").strip()
        if not hashlist_input:
            return jsonify(error="select a hashlist file path"), 400
        hashlist_path = _resolve_wordlist(hashlist_input)
        wordlist_path = _resolve_wordlist(wordlist_input)
        if hashlist_path is None:
            return jsonify(error="hashlist file is outside the trusted directories or does not exist"), 404
        if wordlist_path is None:
            return jsonify(error="wordlist file is outside the trusted directories or does not exist"), 404

        salt = (form.get("salt") or "").strip()
        salt_pos = (form.get("salt_pos") or "append").strip().lower()
        if salt_pos not in ("append", "prepend"):
            return jsonify(error="salt position must be append or prepend"), 400

        if isinstance(form.get("rules"), list):
            raw_rules = form.get("rules")
        elif hasattr(form, "getlist"):
            raw_rules = form.getlist("rules")
        else:
            raw_rules = [form.get("rules", "")]
        if len(raw_rules) == 1 and isinstance(raw_rules[0], str) and "," in raw_rules[0]:
            raw_rules = [item.strip() for item in raw_rules[0].split(",") if item.strip()]
        rules = list(dict.fromkeys(rule for rule in raw_rules if rule))
        unknown_rules = [rule for rule in rules if rule not in mutations.RULES]
        if unknown_rules:
            return jsonify(error="unsupported mutation rule(s): " + ", ".join(unknown_rules)), 400

        legacy_salted = bool(salt or (fallback in cracker.SALTED_ALGORITHMS if fallback else False))
        try:
            if legacy_salted:
                if fallback is None:
                    raise ValueError("select --algo when using an external salt")
                if fallback in cracker.ADAPTIVE_ALGOS:
                    raise ValueError("adaptive hashes must be audited one target at a time")
                if fallback in cracker.SALTED_ALGORITHMS and not salt:
                    raise ValueError("the selected salted format requires a salt value")
                if fallback in cracker.SLOW_ALGOS and salt:
                    raise ValueError("LM and adaptive formats do not accept an external salt")
                legacy_targets = hashlist.load_hashlist(
                    hashlist_path, fallback, max_bytes=10 * 1024 * 1024,
                    max_entries=100_000)
                targets = [(fallback, target) for target in legacy_targets]
            else:
                targets = hashlist.load_mixed_hashlist(
                    hashlist_path, default_algorithm=fallback,
                    max_bytes=10 * 1024 * 1024, max_entries=100_000)

            words = cracker.load_wordlist(
                wordlist_path, max_bytes=10 * 1024 * 1024, max_entries=250_000)
            if rules:
                words = mutations.mutate_candidates(words, rules)
            if any(algo in cracker.SLOW_ALGOS for algo, _ in targets):
                if len(words) > cracker.MAX_ADAPTIVE_CANDIDATES:
                    raise ValueError(
                        f"LM hashlist searches are capped at {cracker.MAX_ADAPTIVE_CANDIDATES:,} candidates per run"
                    )
        except (OSError, ValueError, RuntimeError):
            app.logger.exception("Hashlist request rejected during input loading")
            return jsonify(error="hashlist input could not be processed; check the selected format and input files"), 400

        algorithms = sorted({algorithm for algorithm, _ in targets})
        algorithm_label = algorithms[0] if len(algorithms) == 1 else "mixed"
        start_index = int((resume_payload or {}).get("candidate_index", 0))
        if not 0 <= start_index <= len(words):
            return jsonify(error="saved hashlist offset is outside the wordlist"), 409

        checkpoint_matches = {}
        for record in (resume_payload or {}).get("matches", []):
            key = (record["algorithm"], record["target"])
            checkpoint_matches[key] = record["candidate_index"]
        matched_plaintext = {key: words[index] for key, index in checkpoint_matches.items()}
        pending_targets = [item for item in targets if item not in matched_plaintext]
        checkpoint_config = {
            "mode": "hashlist", "algo": algo_input,
            "hashlist_path": hashlist_path, "hashlist": hashlist_path,
            "wordlist": wordlist_path,
            "salt": salt, "salt_pos": salt_pos, "rules": rules,
            "legacy_salted": legacy_salted,
        }
        job_id = (resume_payload or {}).get("job_id")
        if not isinstance(job_id, str) or not re.fullmatch(r"[0-9a-f]{32}", job_id):
            job_id = secrets.token_hex(16)
        with _job_lock:
            if _job.get("state") in ("starting", "running", "stopping", "paused"):
                return jsonify(error="a crack job is already active — stop it first"), 409
            _job.clear()
            _job.update({
                "id": job_id,
                "state": "starting", "mode": "hashlist", "algorithm": algorithm_label,
                "progress": start_index, "candidate_offset": start_index,
                "total": len(words), "percent": 0.0, "rate": 0.0,
                "started_at": time.time(), "threads": 1,
                "wordlist": wordlist_path, "hashlist_path": hashlist_path,
                "hashlist_targets": len(targets), "rules": rules,
                "found": bool(matched_plaintext), "plaintext": None, "matches": [],
                "match_count": len(matched_plaintext), "attempts": start_index, "elapsed": 0.0,
                "method": "hashlist", "engine": "sequential", "workers": 1,
                "checkpoint_config": checkpoint_config,
                "checkpoint_matches": dict(checkpoint_matches),
                "stop_event": threading.Event(), "pause_event": threading.Event(),
            })
        stop_event = _job["stop_event"]
        pause_event = _job["pause_event"]

        def save_checkpoint(candidate_offset=None):
            with _job_lock:
                if _job.get("state") in ("done", "aborted", "error", "idle"):
                    return False
                offset = (_job.get("candidate_offset", start_index)
                          if candidate_offset is None else candidate_offset)
                saved_matches = [
                    {"algorithm": algorithm, "target": target,
                     "candidate_index": index}
                    for (algorithm, target), index in _job.get("checkpoint_matches", {}).items()
                    if index < offset
                ]
                checkpoint.save_checkpoint(_CHECKPOINT_PATH, {
                    "job_id": _job.get("id"),
                    "mode": "hashlist", "config": checkpoint_config,
                    "phase": "hashlist", "algorithm_index": 0,
                    "candidate_index": int(offset),
                    "total_candidates": len(words),
                    "target_count": len(targets),
                    "attempts": max(0, int(_job.get("attempts") or offset)),
                    "wordlist_signature": _wordlist_signature(wordlist_path),
                    "hashlist_signature": _wordlist_signature(hashlist_path),
                    "matches": saved_matches,
                })
            return True

        def match_found(algorithm, target, word, candidate_index):
            with _job_lock:
                _job.setdefault("checkpoint_matches", {})[(algorithm, target)] = candidate_index

        save_checkpoint(start_index)

        def runner():
            try:
                with _job_lock:
                    if _job.get("state") != "stopping":
                        _job["state"] = "running"

                last_checkpoint = [time.time()]

                def progress(count, total):
                    with _job_lock:
                        _job["progress"] = count
                        _job["candidate_offset"] = count
                        _job["total"] = total
                        elapsed = max(time.time() - _job["started_at"], 1e-9)
                        _job["rate"] = count / elapsed
                    if time.time() - last_checkpoint[0] >= 1.0 or count >= total:
                        save_checkpoint(count)
                        last_checkpoint[0] = time.time()

                if legacy_salted:
                    if pending_targets:
                        legacy_result = hashlist.search_hashlist(
                            [target for _, target in pending_targets], fallback, words,
                            salt=salt, position=cracker.salt_position_for_algorithm(fallback) or salt_pos,
                            stop=stop_event, progress_callback=progress,
                            pause_event=pause_event, start_index=start_index,
                            match_callback=match_found)
                    else:
                        legacy_result = {
                            "matches": {}, "unmatched": set(), "attempts": 0,
                            "total_candidates": len(words), "candidate_offset": start_index,
                            "elapsed": 0.0, "rate": 0.0, "aborted": False,
                            "workers": 1, "engine": "sequential",
                        }
                    result = {
                        **legacy_result,
                        "matches": {(fallback, target): plaintext
                                    for target, plaintext in legacy_result["matches"].items()},
                        "unmatched": {(fallback, target)
                                      for target in legacy_result["unmatched"]},
                    }
                else:
                    if pending_targets:
                        result = hashlist.search_mixed_hashlist(
                            pending_targets, words, stop=stop_event,
                            progress_callback=progress, pause_event=pause_event,
                            start_index=start_index, match_callback=match_found)
                    else:
                        result = {
                            "matches": {}, "unmatched": set(), "attempts": 0,
                            "total_candidates": len(words), "candidate_offset": start_index,
                            "elapsed": 0.0, "rate": 0.0, "aborted": False,
                            "workers": 1, "engine": "sequential",
                        }

                result["matches"] = {**matched_plaintext, **result["matches"]}
                candidate_offset = result.get(
                    "candidate_offset", start_index + result.get("attempts", 0))
                cumulative_attempts = candidate_offset
                matches = [
                    {"algorithm": algorithm, "hash": target,
                     "plaintext": result["matches"][(algorithm, target)]}
                    for algorithm, target in targets
                    if (algorithm, target) in result["matches"]
                ]

                if not result["aborted"]:
                    db = storage.AuditDB()
                    try:
                        records = []
                        for algorithm, target in targets:
                            plaintext = result["matches"].get((algorithm, target))
                            records.append(storage.AuditRecord(
                                algorithm=algorithm, target_hash=target, method="hashlist",
                                found=plaintext is not None, plaintext=plaintext,
                                attempts=cumulative_attempts,
                                total_candidates=result["total_candidates"],
                                elapsed_sec=result["elapsed"], rate_hps=result["rate"],
                                workers=1, engine="sequential", wordlist=wordlist_path,
                                salt_used=salt or None,
                            ))
                        db.log_sessions(records)
                    finally:
                        db.close()

                if result["aborted"]:
                    save_checkpoint(candidate_offset)
                with _job_lock:
                    _job["state"] = "aborted" if result["aborted"] else "done"
                    if not result["aborted"]:
                        checkpoint.clear_checkpoint(_CHECKPOINT_PATH)
                    _job["attempts"] = cumulative_attempts
                    _job["progress"] = candidate_offset
                    _job["candidate_offset"] = candidate_offset
                    _job["total"] = result["total_candidates"]
                    _job["elapsed"] = result["elapsed"]
                    _job["rate"] = result["rate"]
                    _job["matches"] = matches
                    _job["match_count"] = len(matches)
                    _job["found"] = bool(matches)
                    _job["unmatched_count"] = max(0, len(targets) - len(matches))
                    _job["method"] = "hashlist"
            except Exception:
                app.logger.exception("Dashboard hashlist job failed")
                with _job_lock:
                    _job["state"] = "error"
                    _job["error"] = "The hashlist audit failed. Check the server logs for details."

        worker = threading.Thread(target=runner, daemon=True)
        try:
            worker.start()
        except RuntimeError:
            app.logger.exception("Dashboard hashlist worker failed to start")
            with _job_lock:
                _job["state"] = "error"
                _job["error"] = "Could not start the hashlist worker. Check the server logs for details."
            return jsonify(error="could not start the hashlist worker"), 503
        return jsonify(state="running", target_count=len(targets), algorithms=algorithms)

    @app.route("/hashlist", methods=["POST"])
    def crack_hashlist():
        """Run one shared candidate pass against single- or mixed-format targets."""
        return _start_hashlist_job(request.form)


    @app.route("/checkpoint")
    def checkpoint_status():
        try:
            payload = checkpoint.load_checkpoint(_CHECKPOINT_PATH)
        except checkpoint.CheckpointError:
            app.logger.exception("Unable to read dashboard checkpoint")
            return jsonify(
                available=False, error="saved checkpoint is unavailable"
            ), 503
        if payload is None:
            return jsonify(available=False)
        if payload.get("mode") == "hashlist":
            valid, reason = _valid_dashboard_hashlist_checkpoint(payload)
            if not valid:
                return jsonify(available=False, error=reason), 409
            return jsonify(
                available=True, phase="hashlist",
                candidate_index=payload.get("candidate_index", 0),
                algorithm_index=0,
                algorithm=payload.get("config", {}).get("algo") or "mixed",
            )
        valid, reason = _valid_dashboard_checkpoint(payload)
        if not valid:
            return jsonify(available=False, error=reason), 409
        return jsonify(available=True, phase=payload.get("phase"),
                       candidate_index=payload.get("candidate_index", 0),
                       algorithm_index=payload.get("algorithm_index", 0),
                       algorithm=payload.get("config", {}).get("algo") or "auto")

    @app.route("/resume-checkpoint", methods=["POST"])
    def resume_checkpoint(expected_job_id=None):
        # A concurrent discard must not remove a checkpoint after this request
        # has read it but before the corresponding job has been registered.
        with _checkpoint_lifecycle_lock:
            try:
                payload = checkpoint.load_checkpoint(_CHECKPOINT_PATH)
            except checkpoint.CheckpointError:
                app.logger.exception("Unable to load dashboard checkpoint for resume")
                return jsonify(error="saved checkpoint could not be loaded"), 503
            if payload is None:
                return jsonify(error="no saved checkpoint is available"), 404
            if (expected_job_id is not None and
                    _python_checkpoint_job_id(payload) != expected_job_id):
                return jsonify(error="Python job checkpoint does not match the requested job ID"), 404
            if payload.get("mode") == "hashlist":
                valid, reason = _valid_dashboard_hashlist_checkpoint(payload)
                if not valid:
                    return jsonify(error=reason), 409
                return _start_hashlist_job(payload["config"], payload)
            valid, reason = _valid_dashboard_checkpoint(payload)
            if not valid:
                return jsonify(error=reason), 409
            return _start_crack(payload["config"], payload)

    @app.route("/discard-checkpoint", methods=["POST"])
    def discard_checkpoint():
        with _checkpoint_lifecycle_lock:
            with _job_lock:
                if _job.get("state") in ("starting", "running", "stopping", "paused"):
                    return jsonify(error="cannot discard a checkpoint while an audit is active"), 409
                checkpoint.clear_checkpoint(_CHECKPOINT_PATH)
        return jsonify(ok=True)

    @app.route("/pause", methods=["POST"])
    def pause(expected_job_id=None):
        with _job_lock:
            if expected_job_id is not None and _job.get("id") != expected_job_id:
                return jsonify(error="Python job ID changed before pause"), 404
            if _job.get("state") != "running":
                return jsonify(error="no running job to pause"), 409
            event = _job.get("pause_event")
            if event is None:
                return jsonify(error="pause is unavailable for this job"), 409
            event.set()
            _job["state"] = "paused"
            save_hashlist = _job.get("mode") == "hashlist"
        if save_hashlist:
            try:
                _save_hashlist_checkpoint_from_job()
            except (checkpoint.CheckpointError, OSError):
                app.logger.exception("Unable to persist paused hashlist checkpoint")
                return jsonify(error="paused hashlist could not be saved"), 503
        return jsonify(ok=True, state="paused")


    @app.route("/resume", methods=["POST"])
    def resume(expected_job_id=None):
        with _job_lock:
            if expected_job_id is not None and _job.get("id") != expected_job_id:
                return jsonify(error="Python job ID changed before resume"), 404
            if _job.get("state") != "paused":
                return jsonify(error="no paused job to resume"), 409
            event = _job.get("pause_event")
            if event is None:
                return jsonify(error="resume is unavailable for this job"), 409
            event.clear()
            _job["state"] = "running"
        return jsonify(ok=True, state="running")


    @app.route("/stop", methods=["POST"])
    def stop(expected_job_id=None):
        with _job_lock:
            current_state = str(_job.get("state") or "idle").lower()
            if expected_job_id is not None and _job.get("id") != expected_job_id:
                return jsonify(error="Python job ID changed before cancel"), 404
            if expected_job_id is not None and current_state not in (
                "starting", "running", "stopping", "paused",
            ):
                return jsonify(error="Python job is not active"), 409
            ev = _job.get("stop_event")
            if ev is not None:
                ev.set()
                if _job.get("state") in ("running", "starting", "paused"):
                    _job["state"] = "stopping"
        return jsonify(ok=True)


    @app.route("/status")
    def status():
        with _job_lock:
            snap = {k: v for k, v in _job.items()
                    if k not in (
                        "stop_event", "pause_event", "wordlist",
                        "checkpoint_config", "checkpoint_matches",
                        "resume_payload", "hashlist_path",
                    )}
        state = snap.get("state")
        total = snap.get("total") or 0
        if state in ("running", "starting", "stopping", "paused") and total:
            with _job_lock:
                pct = min(_job["progress"] / total * 100, 100.0)
        elif state == "done":
            pct = 100.0
        elif state == "aborted" and total:
            with _job_lock:
                pct = min(_job["progress"] / total * 100, 100.0)
        else:
            pct = 0.0
        snap["percent"] = round(pct, 1)
        rate = float(snap.get("rate") or 0.0)
        remaining = max(0, int(total) - int(snap.get("progress") or 0))
        snap["eta_seconds"] = (
            max(0, int(remaining / rate))
            if state in ("running", "starting") and rate > 0 and remaining else None
        )
        response = jsonify(snap)
        response.cache_control.no_store = True
        return response


    @app.route("/api/v1/session")
    def api_v1_session():
        """Expose safe, live metrics for the legacy Python dashboard session."""
        with _job_lock:
            single_target_session = bool(_job.get("hash"))
            snap = _python_job_safe_copy(_job)
        raw_state = str(snap.get("state") or "idle").lower()
        status_map = {
            "idle": "idle", "starting": "queued", "running": "running",
            "paused": "paused", "stopping": "cancelling", "done": "completed",
            "aborted": "cancelled", "failed": "failed", "error": "failed",
        }
        total = max(0, int(snap.get("total") or 0))
        completed = max(0, int(snap.get("progress") or 0))
        if raw_state == "done":
            percent = 100.0
        elif total:
            percent = min(100.0, max(0.0, completed / total * 100.0))
        else:
            percent = 0.0
        now = time.time()
        started_at = snap.get("started_at")
        elapsed = snap.get("elapsed")
        if isinstance(started_at, (int, float)) and raw_state in {
            "starting", "running", "paused", "stopping",
        }:
            elapsed = max(0.0, now - started_at)
        if not isinstance(elapsed, (int, float)) or not math.isfinite(float(elapsed)):
            elapsed = 0.0
        rate = snap.get("rate")
        if not isinstance(rate, (int, float)) or not math.isfinite(float(rate)):
            rate = 0.0
        remaining = max(0, total - completed)
        eta = (max(0, int(remaining / rate))
               if raw_state in {"starting", "running"} and rate > 0 and remaining
               else None)
        payload = {
            "api_version": 1,
            "backend": "python",
            "session": {
                "id": snap.get("id"),
                "status": status_map.get(raw_state, "failed"),
                "algorithm": snap.get("algorithm") or snap.get("algo") or None,
                "mode": snap.get("mode") or snap.get("method") or None,
                "progress": {
                    "completed": completed, "total": total,
                    "percent": round(percent, 1),
                },
                "attempts": max(0, int(snap.get("attempts") or 0)),
                "elapsed_seconds": round(float(elapsed), 3),
                "rate_per_second": round(float(rate), 2),
                "eta_seconds": eta,
                "workers": snap.get("workers") if isinstance(snap.get("workers"), int) else None,
                "found": bool(snap.get("found")),
                "target_count": max(0, int(snap.get("hashlist_targets") or (1 if single_target_session else 0))),
                "match_count": max(0, int(snap.get("match_count") if snap.get("match_count") is not None
                                           else (1 if snap.get("found") else 0))),
                "error": snap.get("error") if isinstance(snap.get("error"), str) else None,
            },
        }
        response = jsonify(payload)
        response.cache_control.no_store = True
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    @app.route("/api/v1/session/start", methods=["POST"])
    @app.route("/api/v1/jobs", methods=["POST"])
    def api_v1_start_session():
        """Start a bounded single-target Python audit from trusted saved inputs."""
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify(api_version=1, backend="python",
                           error="JSON object required"), 400

        target = payload.get("hash")
        algorithm = payload.get("algorithm", "")
        wordlist_id = payload.get("wordlist_id")
        charset = payload.get("charset", "")
        if not isinstance(target, str) or not target.strip():
            return jsonify(api_version=1, backend="python",
                           error="hash must be a non-empty string"), 400
        if not isinstance(algorithm, str) or not isinstance(charset, str):
            return jsonify(api_version=1, backend="python",
                           error="algorithm and charset must be strings"), 400
        salt = payload.get("salt", "")
        if not isinstance(salt, str) or len(salt) > 256:
            return jsonify(api_version=1, backend="python",
                           error="salt must be a string of at most 256 characters"), 400
        salt_pos = payload.get("salt_pos", "append")
        if not isinstance(salt_pos, str) or salt_pos not in ("append", "prepend"):
            return jsonify(api_version=1, backend="python",
                           error="salt_pos must be append or prepend"), 400
        if len(charset) > 32 or len(set(charset)) != len(charset):
            return jsonify(api_version=1, backend="python",
                           error="charset must contain at most 32 unique characters"), 400
        if wordlist_id is not None and not isinstance(wordlist_id, str):
            return jsonify(api_version=1, backend="python",
                           error="wordlist_id must be a saved wordlist identifier"), 400
        wordlist_path = None
        if wordlist_id:
            wordlist_path = _wordlist_library_path(wordlist_id)
            if wordlist_path is None:
                return jsonify(api_version=1, backend="python",
                               error="saved wordlist was not found in trusted storage"), 404
        if not wordlist_path and not charset:
            return jsonify(api_version=1, backend="python",
                           error="select a saved wordlist or provide a brute-force character set"), 400

        integer_options = {
            "threads": (payload.get("threads", 4), 1, 16),
            "minlen": (payload.get("min_length", 1), 1, 8),
            "maxlen": (payload.get("max_length", 6), 1, 8),
            "max_candidates": (payload.get("max_candidates", 1_000_000), 1, 10_000_000),
        }
        options = {}
        for name, (value, minimum, maximum) in integer_options.items():
            if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
                return jsonify(api_version=1, backend="python",
                               error=f"{name} must be an integer between {minimum} and {maximum}"), 400
            options[name] = value
        if options["minlen"] > options["maxlen"]:
            return jsonify(api_version=1, backend="python",
                           error="minimum length must not exceed maximum length"), 400
        rules = payload.get("rules", [])
        if not isinstance(rules, list) or any(not isinstance(rule, str) for rule in rules):
            return jsonify(api_version=1, backend="python",
                           error="rules must be an array of strings"), 400

        form = {
            "hash": target, "algo": algorithm, "wordlist": wordlist_path or "",
            "use_bundled_wordlist": bool(wordlist_path),
            "charset": charset, "threads": options["threads"],
            "minlen": options["minlen"], "maxlen": options["maxlen"],
            "max_candidates": options["max_candidates"], "salt": salt,
            "salt_pos": salt_pos, "rules": rules,
        }
        start_result = _start_crack(form)
        if isinstance(start_result, tuple):
            legacy_response, status_code = start_result
        else:
            legacy_response = start_result
            status_code = legacy_response.status_code
        if status_code != 200:
            details = legacy_response.get_json(silent=True) or {}
            return jsonify(api_version=1, backend="python",
                           error=details.get("error", "Python session could not be started")), status_code
        with _job_lock:
            job_id = _job.get("id")
            total_candidates = max(0, int(_job.get("total") or 0))
        response = jsonify(
            api_version=1, backend="python", started=True, id=job_id,
            status="queued", state="queued", total_candidates=total_candidates,
        )
        response.status_code = 202
        response.cache_control.no_store = True
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response


    @app.route("/api/v1/session/hashlist/start", methods=["POST"])
    @app.route("/api/v1/jobs/hashlist", methods=["POST"])
    def api_v1_start_hashlist_session():
        """Start a bounded mixed-format Python hashlist audit from saved library inputs."""
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify(api_version=1, backend="python",
                           error="JSON object required"), 400
        hashlist_id = payload.get("hashlist_wordlist_id")
        wordlist_id = payload.get("wordlist_id")
        algorithm = payload.get("algorithm", "")
        salt = payload.get("salt", "")
        salt_pos = payload.get("salt_pos", "append")
        rules = payload.get("rules", [])
        if not isinstance(hashlist_id, str) or not re.fullmatch(r"[0-9a-fA-F]{32}", hashlist_id):
            return jsonify(api_version=1, backend="python",
                           error="hashlist_wordlist_id must be a saved wordlist identifier"), 400
        if not isinstance(wordlist_id, str) or not re.fullmatch(r"[0-9a-fA-F]{32}", wordlist_id):
            return jsonify(api_version=1, backend="python",
                           error="wordlist_id must be a saved wordlist identifier"), 400
        if hashlist_id.lower() == wordlist_id.lower():
            return jsonify(api_version=1, backend="python",
                           error="hashlist and candidate wordlist must be different saved files"), 400
        if not isinstance(algorithm, str) or len(algorithm) > 64:
            return jsonify(api_version=1, backend="python",
                           error="algorithm must be a string of at most 64 characters"), 400
        if not isinstance(salt, str) or len(salt) > 256:
            return jsonify(api_version=1, backend="python",
                           error="salt must be a string of at most 256 characters"), 400
        if not isinstance(salt_pos, str) or salt_pos not in ("append", "prepend"):
            return jsonify(api_version=1, backend="python",
                           error="salt_pos must be append or prepend"), 400
        if not isinstance(rules, list) or any(not isinstance(rule, str) for rule in rules):
            return jsonify(api_version=1, backend="python",
                           error="rules must be an array of strings"), 400
        hashlist_path = _wordlist_library_path(hashlist_id)
        wordlist_path = _wordlist_library_path(wordlist_id)
        if hashlist_path is None or wordlist_path is None:
            return jsonify(api_version=1, backend="python",
                           error="saved hashlist or candidate wordlist was not found in trusted storage"), 404

        start_result = _start_hashlist_job({
            "hashlist": hashlist_path, "wordlist": wordlist_path,
            "algo": algorithm, "salt": salt, "salt_pos": salt_pos, "rules": rules,
        })
        if isinstance(start_result, tuple):
            legacy_response, status_code = start_result
        else:
            legacy_response = start_result
            status_code = legacy_response.status_code
        if status_code != 200:
            details = legacy_response.get_json(silent=True) or {}
            return jsonify(api_version=1, backend="python",
                           error=details.get("error", "Python hashlist session could not be started")), status_code
        details = legacy_response.get_json(silent=True) or {}
        with _job_lock:
            job_id = _job.get("id")
            total_candidates = max(0, int(_job.get("total") or 0))
        response = jsonify(
            api_version=1, backend="python", started=True, id=job_id,
            status="queued", state="queued", total_candidates=total_candidates,
            target_count=details.get("target_count"),
            algorithms=details.get("algorithms", []),
        )
        response.status_code = 202
        response.cache_control.no_store = True
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response


    @app.route("/api/v1/session/checkpoint")
    @app.route("/api/v1/jobs/<job_id>/checkpoint")
    def api_v1_session_checkpoint(job_id=None):
        """Expose only validated checkpoint metadata, never its stored configuration."""
        try:
            payload = checkpoint.load_checkpoint(_CHECKPOINT_PATH)
        except checkpoint.CheckpointError:
            app.logger.exception("Unable to read Python session checkpoint")
            return jsonify(api_version=1, backend="python",
                           error="saved checkpoint is unavailable"), 503
        if job_id is not None:
            with _job_lock:
                current_id = _job.get("id")
            saved_id = _python_checkpoint_job_id(payload) if isinstance(payload, dict) else None
            if payload is None and current_id != job_id:
                return jsonify(api_version=1, backend="python",
                               error="Python job was not found"), 404
            if payload is not None and saved_id != job_id:
                return jsonify(api_version=1, backend="python",
                               error="Python job checkpoint was not found"), 404
        if payload is None:
            result = {"available": False}
        elif payload.get("mode") == "hashlist":
            valid, reason = _valid_dashboard_hashlist_checkpoint(payload)
            if not valid:
                return jsonify(api_version=1, backend="python",
                               available=False, error=reason), 409
            result = {
                "available": True, "phase": "hashlist",
                "job_id": _python_checkpoint_job_id(payload),
                "next_index": payload.get("candidate_index", 0),
                "total_candidates": payload.get("total_candidates", payload.get("candidate_index", 0)),
                "algorithm": payload.get("config", {}).get("algo") or "mixed",
            }
        else:
            valid, reason = _valid_dashboard_checkpoint(payload)
            if not valid:
                return jsonify(api_version=1, backend="python",
                               available=False, error=reason), 409
            result = {
                "available": True, "phase": payload.get("phase"),
                "job_id": _python_checkpoint_job_id(payload),
                "next_index": payload.get("candidate_index", 0),
                "total_candidates": payload.get("total_candidates", payload.get("candidate_index", 0)),
                "algorithm_index": payload.get("algorithm_index", 0),
                "algorithm": payload.get("config", {}).get("algo") or "auto",
            }
        response = jsonify(api_version=1, backend="python", checkpoint=result)
        response.cache_control.no_store = True
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    @app.route("/api/v1/session/checkpoint/discard", methods=["POST"])
    @app.route("/api/v1/jobs/<job_id>/checkpoint/discard", methods=["POST"])
    def api_v1_session_checkpoint_discard(job_id=None):
        """Discard a saved Python checkpoint only while the session is idle."""
        with _checkpoint_lifecycle_lock:
            with _job_lock:
                current_id = _job.get("id")
                current_state = str(_job.get("state") or "idle").lower()
                try:
                    saved = checkpoint.load_checkpoint(_CHECKPOINT_PATH)
                except checkpoint.CheckpointError:
                    saved = None
                saved_id = _python_checkpoint_job_id(saved) if isinstance(saved, dict) else None
                if current_state in ("starting", "running", "stopping", "paused"):
                    return jsonify(
                        api_version=1, backend="python",
                        error="cannot discard a checkpoint while an audit is active",
                    ), 409
                if job_id is not None:
                    if saved is not None and saved_id != job_id:
                        return jsonify(api_version=1, backend="python",
                                       error="Python job checkpoint was not found"), 404
                    if saved is None and current_id != job_id:
                        return jsonify(api_version=1, backend="python",
                                       error="Python job was not found"), 404
                try:
                    discarded = checkpoint.clear_checkpoint(_CHECKPOINT_PATH)
                except (checkpoint.CheckpointError, OSError):
                    app.logger.exception("Unable to discard Python session checkpoint")
                    return jsonify(
                        api_version=1, backend="python",
                        error="saved checkpoint could not be discarded",
                    ), 503
        response = jsonify(
            api_version=1, backend="python", discarded=bool(discarded),
            **({"id": job_id} if job_id is not None else {}),
        )
        response.cache_control.no_store = True
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response


    @app.route("/api/v1/jobs/<job_id>", methods=["GET"])
    def api_v1_job_detail(job_id):
        """Read safe detail for the current Python job or a saved interrupted checkpoint."""
        with _job_lock:
            snap = _python_job_safe_copy(_job)
            current_id = _job.get("id")
            current_state = str(_job.get("state") or "idle").lower()
        if current_id == job_id and current_state != "idle":
            result = _python_job_snapshot(snap)
        else:
            try:
                saved = checkpoint.load_checkpoint(_CHECKPOINT_PATH)
            except checkpoint.CheckpointError:
                app.logger.exception("Unable to load Python job checkpoint detail")
                return jsonify(api_version=1, backend="python",
                               error="saved checkpoint is unavailable"), 503
            if not isinstance(saved, dict) or _python_checkpoint_job_id(saved) != job_id:
                return jsonify(api_version=1, backend="python",
                               error="Python job was not found"), 404
            config = saved.get("config") if isinstance(saved.get("config"), dict) else {}
            valid, reason = (
                _valid_dashboard_hashlist_checkpoint(saved)
                if saved.get("mode") == "hashlist"
                else _valid_dashboard_checkpoint(saved)
            )
            candidate_index = saved.get("candidate_index", 0)
            if isinstance(candidate_index, bool) or not isinstance(candidate_index, int) or candidate_index < 0:
                candidate_index = 0
            total_candidates = saved.get("total_candidates", candidate_index)
            if isinstance(total_candidates, bool) or not isinstance(total_candidates, int) or total_candidates < candidate_index:
                total_candidates = candidate_index
            matches = saved.get("matches") if isinstance(saved.get("matches"), list) else []
            result = _python_job_snapshot({
                "id": job_id, "state": "interrupted",
                "algorithm": config.get("algo") or ("mixed" if saved.get("mode") == "hashlist" else "auto"),
                "mode": saved.get("mode") or saved.get("phase"),
                "progress": candidate_index, "total": total_candidates,
                "attempts": saved.get("attempts", candidate_index),
                "target_count": saved.get("target_count", 1 if saved.get("mode") != "hashlist" else 0),
                "match_count": len(matches), "found": bool(matches),
            }, status_override="interrupted", error_override=None if valid else reason)
        response = jsonify(api_version=1, backend="python", **result)
        response.cache_control.no_store = True
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response


    @app.route("/api/v1/jobs/<job_id>/<action>", methods=["POST"])
    def api_v1_job_action(job_id, action):
        """Control the singleton Python worker by its opaque job ID."""
        if action not in {"pause", "resume", "cancel"}:
            return jsonify(api_version=1, backend="python",
                           error="unsupported job action"), 400
        with _job_lock:
            current_id = _job.get("id")
            current_state = str(_job.get("state") or "idle").lower()
        if current_id != job_id:
            try:
                saved = checkpoint.load_checkpoint(_CHECKPOINT_PATH)
            except checkpoint.CheckpointError:
                app.logger.exception("Unable to load Python checkpoint for job action")
                return jsonify(api_version=1, backend="python",
                               error="saved checkpoint is unavailable"), 503
            if not isinstance(saved, dict) or _python_checkpoint_job_id(saved) != job_id:
                return jsonify(api_version=1, backend="python",
                               error="Python job was not found"), 404
            if action != "resume":
                return jsonify(api_version=1, backend="python",
                               error="Python job is not active"), 409

        if action == "pause":
            if current_id != job_id or current_state != "running":
                return jsonify(api_version=1, backend="python",
                               error="Python job is not running"), 409
            operation = pause(job_id)
        elif action == "cancel":
            # Cancellation is idempotent for the same job: a repeated request
            # may arrive after the worker has already moved from stopping to
            # aborted. Return the terminal snapshot instead of a spurious 409.
            if current_id == job_id and current_state == "aborted":
                with _job_lock:
                    updated = _python_job_safe_copy(_job)
                response = jsonify(
                    api_version=1, backend="python",
                    **_python_job_snapshot(updated),
                )
                response.cache_control.no_store = True
                response.headers["X-Content-Type-Options"] = "nosniff"
                return response
            if current_id != job_id or current_state not in ("starting", "running", "stopping", "paused"):
                return jsonify(api_version=1, backend="python",
                               error="Python job is not active"), 409
            operation = stop(job_id)
        elif current_id == job_id and current_state == "paused":
            operation = resume(job_id)
        elif current_id == job_id and current_state in ("starting", "running", "stopping"):
            return jsonify(api_version=1, backend="python",
                           error="Python job cannot be resumed in its current state"), 409
        else:
            operation = resume_checkpoint(job_id)

        if isinstance(operation, tuple):
            operation_response, status_code = operation
        else:
            operation_response = operation
            status_code = operation_response.status_code
        if status_code != 200:
            details = operation_response.get_json(silent=True) or {}
            return jsonify(api_version=1, backend="python",
                           error=details.get("error", "Python job action failed")), status_code
        with _job_lock:
            updated = _python_job_safe_copy(_job)
        result = _python_job_snapshot(updated)
        response = jsonify(api_version=1, backend="python", **result)
        response.cache_control.no_store = True
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response


    @app.route("/benchmark", methods=["POST"])
    def benchmark():
        """Run a bounded synthetic throughput benchmark without audit writes."""
        if not _public_access_enabled() and not _request_host_is_loopback():
            return jsonify(error="dashboard requests must use a loopback Host"), 403
        if not _same_origin_request():
            return jsonify(error="cross-origin requests are not allowed"), 403
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify(error="JSON object required"), 400
        algorithms = payload.get("algorithms")
        if algorithms is not None and (
                not isinstance(algorithms, list) or not 1 <= len(algorithms) <= 8
                or any(not isinstance(item, str) for item in algorithms)):
            return jsonify(error="select between 1 and 8 algorithms"), 400
        seconds = payload.get("seconds", 0.1)
        if isinstance(seconds, bool) or not isinstance(seconds, (int, float)):
            return jsonify(error="duration must be a number"), 400
        if not 0.05 <= float(seconds) <= 2.0:
            return jsonify(error="dashboard benchmark duration must be between 0.05 and 2 seconds"), 400
        if not _benchmark_lock.acquire(blocking=False):
            return jsonify(error="a benchmark is already running"), 409
        try:
            from .benchmark import run_benchmark
            selected_algos = algorithms if algorithms is not None else [
                "md5", "sha1", "sha256", "sha512", "ntlm", "blake2b", "blake2s", "sha3_256"
            ]
            results = run_benchmark(algorithms=selected_algos, seconds=float(seconds))
        except (ValueError, TypeError, KeyError):
            app.logger.exception("Dashboard benchmark request failed")
            return jsonify(error="benchmark request contains an unsupported option"), 400
        finally:
            _benchmark_lock.release()
        return jsonify(results=results, count=len(results),
                       seconds=float(seconds), audit_saved=False)


    @app.route("/api/formats")
    def api_formats():
        """Return the server-authoritative list of candidate-search formats."""
        formats = []
        for name in cracker.supported_algorithms():
            if name in cracker.ADAPTIVE_ALGOS:
                family = "adaptive"
                mode = "adaptive"
            elif name in cracker.SALTED_ALGORITHMS:
                family = "salted"
                mode = "salted"
            elif name == "lm":
                family = "legacy"
                mode = "legacy"
            else:
                family = "digest"
                mode = "digest"
            item = {
                "name": name,
                "label": cracker.FRIENDLY_NAMES.get(name, name.upper()),
                "family": family,
                "mode": mode,
                "supports_hashing": (
                    name not in cracker.ADAPTIVE_ALGOS and name != "lm"
                ),
                "identifiable": name not in cracker.SALTED_ALGORITHMS,
                "candidate_search": True,
                "supports_hashlist": name not in cracker.ADAPTIVE_ALGOS,
                "hashlist_target_limit": (
                    hashlist.MAX_HASHES if name not in cracker.ADAPTIVE_ALGOS else None
                ),
                "candidate_limit": (
                    cracker.MAX_ADAPTIVE_CANDIDATES
                    if name in cracker.SLOW_ALGOS else None
                ),
            }
            if name in cracker.SALTED_ALGORITHMS:
                base_algorithm, position = cracker.SALTED_ALGORITHMS[name]
                item["base_algorithm"] = base_algorithm
                item["salt_position"] = position
            formats.append(item)
        # Recognition-only signatures are listed explicitly so clients can
        # distinguish identification from candidate verification or hashing.
        identification_only = (
            ("yescrypt", "yescrypt", "encoded"),
            ("apr1", "Apache APR1", "encoded"),
            ("scram_sha256", "SCRAM-SHA-256", "encoded"),
            ("ms_cache2", "MS Cache 2 (DCC2)", "windows"),
            ("mysql41", "MySQL 4.1+", "mysql"),
            ("ntlm_hash_pair", "NTLM hash pair", "windows"),
        )
        for name, label, family in identification_only:
            formats.append({
                "name": name,
                "label": label,
                "family": family,
                "mode": "identify",
                "supports_hashing": False,
                "identifiable": True,
                "candidate_search": False,
                "supports_hashlist": False,
                "hashlist_target_limit": None,
                "candidate_limit": None,
            })
        return jsonify(
            version=__version__,
            backend="python",
            formats=formats,
        )


    @app.route("/api/v1/formats")
    def api_v1_formats():
        """Expose the current format catalog through the versioned API envelope."""
        legacy_payload = api_formats().get_json()
        return jsonify(
            api_version=1,
            backend="python",
            formats=legacy_payload["formats"],
        )


    @app.route("/stats")
    def stats():
        """Return all-time audit aggregates for the dashboard summary."""
        db = None
        error = None
        summary = None
        try:
            db = _open_readonly_audit_db()
            summary = db.stats()
        except Exception:
            app.logger.exception("Dashboard statistics query failed")
            error = True
        finally:
            if db is not None:
                try:
                    db.close()
                except Exception:
                    if error is None:
                        app.logger.exception("Dashboard statistics database close failed")
                        error = True
        if error is not None:
            return jsonify(error="audit statistics are temporarily unavailable"), 503

        sessions = int(summary.get("sessions") or 0)
        recovered = int(summary.get("cracked") or 0)
        attempts = int(summary.get("total_attempts") or 0)
        return jsonify(
            sessions=sessions,
            recovered=recovered,
            failed=max(0, sessions - recovered),
            success_rate=round(recovered / sessions * 100, 1) if sessions else 0.0,
            total_attempts=attempts,
            average_elapsed=round(float(summary.get("avg_elapsed") or 0.0), 3),
            best_rate=float(summary.get("best_rate") or 0.0),
            wordlists_tracked=int(summary.get("wordlists_tracked") or 0),
        )


    @app.route("/reports")
    def reports():
        """Return algorithm comparisons and a gap-filled daily audit trend."""
        try:
            days = int(request.args.get("days", "30"))
        except (TypeError, ValueError):
            return jsonify(error="report period must be 7, 30, or 90 days"), 400
        if days not in (7, 30, 90):
            return jsonify(error="report period must be 7, 30, or 90 days"), 400

        db = None
        error = None
        report = None
        try:
            db = _open_readonly_audit_db()
            report = db.reports(days=days)
        except Exception:
            app.logger.exception("Dashboard reports query failed")
            error = True
        finally:
            if db is not None:
                try:
                    db.close()
                except Exception:
                    if error is None:
                        app.logger.exception("Dashboard reports database close failed")
                        error = True
        if error is not None:
            return jsonify(error="audit reports are temporarily unavailable"), 503
        return jsonify(report)


    def _history_options() -> tuple[dict[str, Any] | None, str | None]:
        """Validate dashboard history filters before querying local audit data."""
        algo_input = (request.args.get("algo") or "").strip()
        algo = None
        if algo_input and algo_input.lower() != "all":
            try:
                algo = cracker.resolve_algorithm(algo_input)
            except (ValueError, KeyError):
                return None, "unsupported algorithm filter"

        status = (request.args.get("status") or "all").strip().lower()
        if status not in {"all", "recovered", "failed"}:
            return None, "status must be all, recovered, or failed"

        query = (request.args.get("q") or "").strip()
        if len(query) > 128:
            return None, "hash search must be 128 characters or fewer"

        date_from = (request.args.get("from") or "").strip() or None
        date_to = (request.args.get("to") or "").strip() or None
        for label, value in (("from", date_from), ("to", date_to)):
            if value is not None:
                try:
                    datetime.strptime(value, "%Y-%m-%d")
                except ValueError:
                    return None, f"{label} date must use YYYY-MM-DD"

        if date_from and date_to and date_from > date_to:
            return None, "from date must not be later than to date"

        if request.path == "/history":
            try:
                limit = int(request.args.get("limit", "25"))
            except (TypeError, ValueError):
                return None, "history limit must be an integer"
            if not 1 <= limit <= 100:
                return None, "history limit must be between 1 and 100"
        else:
            limit = None

        try:
            offset = int(request.args.get("offset", "0")) if request.path in {"/history", "/api/v1/history"} else 0
        except (TypeError, ValueError):
            return None, "history offset must be an integer"
        if not 0 <= offset <= 1_000_000:
            return None, "history offset must be between 0 and 1000000"

        return {
            "limit": limit,
            "offset": offset,
            "algo": algo,
            "status": None if status == "all" else status,
            "query": query or None,
            "date_from": date_from,
            "date_to": date_to,
        }, None


    def _history_rows(options: dict[str, Any], encryption_passphrase: str | None = None,
                      use_env_passphrase: bool = False):
        db = None
        error = None
        rows = None
        try:
            if encryption_passphrase is None and not use_env_passphrase:
                db = _open_readonly_audit_db()
            elif encryption_passphrase is None and use_env_passphrase:
                db = storage.AuditDB()
            else:
                db = storage.AuditDB(
                    encryption_passphrase=encryption_passphrase,
                    use_env_passphrase=use_env_passphrase,
                )
            rows = db.history(**options)
        except Exception:
            app.logger.exception("Dashboard history query failed")
            error = True
        finally:
            if db is not None:
                try:
                    db.close()
                except Exception:
                    if error is None:
                        app.logger.exception("Dashboard history database close failed")
                        error = True
        if error is not None:
            return None, (jsonify(error="audit history is temporarily unavailable"), 503)
        return rows, None


    def _api_v1_history_data(options: dict[str, Any], passphrase: str | None):
        db = None
        try:
            db = storage.AuditDB(
                encryption_passphrase=passphrase,
                use_env_passphrase=False,
            )
            rows = db.history(**options)
            raw_stats = db.stats()
            stats = {
                "sessions": int(raw_stats.get("sessions") or 0),
                "recovered": int(raw_stats.get("cracked") or 0),
                "attempts": int(raw_stats.get("total_attempts") or 0),
                "average_elapsed": float(raw_stats.get("avg_elapsed") or 0.0),
                "best_rate": float(raw_stats.get("best_rate") or 0.0),
                "wordlists_tracked": int(raw_stats.get("wordlists_tracked") or 0),
            }
            return rows, stats, None
        except storage.AuditEncryptionError:
            app.logger.warning("Versioned audit history could not be unlocked")
            return None, None, (jsonify(api_version=1, error="encrypted audit history could not be decrypted"), 503)
        except Exception:
            app.logger.exception("Versioned audit history query failed")
            return None, None, (jsonify(api_version=1, error="audit history is temporarily unavailable"), 503)
        finally:
            if db is not None:
                try:
                    db.close()
                except Exception:
                    app.logger.exception("Versioned audit history database close failed")


    @app.route("/history")
    def history():
        options, error = _history_options()
        if error:
            return jsonify(error=error), 400
        rows, failure = _history_rows(options)
        if failure:
            return failure
        response = jsonify(history=[dict(r) for r in rows], limit=options["limit"], offset=options["offset"])
        response.cache_control.no_store = True
        return response


    @app.route("/api/v1/history/unlock", methods=["POST"])
    def api_v1_history_unlock():
        if request.content_length is not None and request.content_length > 8 * 1024:
            return jsonify(api_version=1, error="history unlock request must not exceed 8 KiB"), 413
        payload = request.get_json(silent=True)
        passphrase = payload.get("passphrase") if isinstance(payload, dict) else None
        if not isinstance(passphrase, str) or not passphrase:
            return jsonify(api_version=1, error="passphrase is required"), 400
        if len(passphrase) < 12:
            return jsonify(api_version=1, error="history passphrase must contain at least 12 characters"), 400
        if len(passphrase) > 1024:
            return jsonify(api_version=1, error="history passphrase is too long"), 400
        db = None
        try:
            db = storage.AuditDB(
                encryption_passphrase=passphrase,
                use_env_passphrase=False,
            )
            db.verify_encryption_passphrase()
        except storage.AuditEncryptionError:
            return jsonify(api_version=1,
                           error="history passphrase is incorrect or encrypted audit data is damaged"), 401
        except Exception:
            app.logger.exception("History unlock verification failed")
            return jsonify(api_version=1, error="history could not be unlocked"), 503
        finally:
            if db is not None:
                db.close()
        token = _create_history_unlock_session(passphrase)
        if token is None:
            return jsonify(api_version=1,
                           error="too many active history unlock sessions"), 429
        response = jsonify(
            api_version=1,
            backend="python",
            unlocked=True,
            session_token=token,
            expires_in_seconds=_HISTORY_UNLOCK_TTL_SECONDS,
        )
        response.cache_control.no_store = True
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response


    @app.route("/api/v1/history/lock", methods=["POST"])
    def api_v1_history_lock():
        token = request.headers.get("X-HashCrypt-Unlock-Token")
        if not token:
            return jsonify(api_version=1, error="history unlock token header is required"), 400
        if not _revoke_history_unlock_session(token):
            return jsonify(api_version=1,
                           error="history unlock session is missing or expired"), 401
        response = jsonify(api_version=1, backend="python", locked=True)
        response.cache_control.no_store = True
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response


    def _api_v1_include_plaintext():
        raw = request.args.get("include_plaintext", "false").strip().lower()
        if raw in {"true", "1"}:
            return True, None
        if raw in {"false", "0", ""}:
            return False, None
        return False, "include_plaintext must be true or false"


    def _api_v1_history_row(row: dict[str, Any], include_plaintext: bool) -> dict[str, Any]:
        fields = (
            "id", "ts_utc", "hash_algo", "target_hash", "method", "found",
            "attempts", "total_candidates", "elapsed_sec", "rate_hps",
            "workers", "engine",
        )
        source = dict(row)
        result = {key: source.get(key) for key in fields}
        # SQLite returns INTEGER for BOOLEAN columns; normalize the public API
        # contract so every backend emits a JSON boolean for `found`.
        result["found"] = bool(source.get("found"))
        result["plaintext_encrypted"] = bool(source.get("plaintext_encrypted"))
        if include_plaintext and isinstance(source.get("plaintext"), str):
            result["plaintext"] = source["plaintext"]
        return result


    @app.route("/api/v1/reports")
    def api_v1_reports():
        try:
            days = int(request.args.get("days", "30"))
        except (TypeError, ValueError):
            return jsonify(api_version=1, error="report period must be 7, 30, or 90 days"), 400
        if days not in (7, 30, 90):
            return jsonify(api_version=1, error="report period must be 7, 30, or 90 days"), 400
        db = None
        error = False
        report = None
        try:
            db = _open_readonly_audit_db()
            report = db.reports(days=days)
        except Exception:
            app.logger.exception("Versioned audit reports query failed")
            error = True
        finally:
            if db is not None:
                try:
                    db.close()
                except Exception:
                    app.logger.exception("Versioned audit reports database close failed")
                    error = True
        if error:
            return jsonify(api_version=1, error="audit reports are temporarily unavailable"), 503
        response = jsonify(api_version=1, backend="python", report=report)
        response.cache_control.no_store = True
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response


    @app.route("/api/v1/history")
    def api_v1_history():
        options, error = _history_options()
        if error:
            return jsonify(api_version=1, error=error), 400
        try:
            limit = int(request.args.get("limit", "25"))
        except (TypeError, ValueError):
            return jsonify(api_version=1, error="history limit must be an integer"), 400
        if not 1 <= limit <= 100:
            return jsonify(api_version=1, error="history limit must be between 1 and 100"), 400
        offset = options["offset"]
        include_plaintext, error = _api_v1_include_plaintext()
        if error:
            return jsonify(api_version=1, error=error), 400
        passphrase, error = _history_passphrase_for_request(include_plaintext)
        if error:
            return jsonify(api_version=1, error=error), 401
        options["limit"] = limit
        rows, stats, failure = _api_v1_history_data(options, passphrase)
        if failure:
            response, status = failure
            return response, status
        response = jsonify(
            api_version=1,
            backend="python",
            limit=limit,
            offset=offset,
            stats=stats,
            history=[_api_v1_history_row(row, include_plaintext) for row in rows],
        )
        response.cache_control.no_store = True
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response


    @app.route("/api/v1/history/export")
    def api_v1_export_history():
        options, error = _history_options()
        if error:
            return jsonify(api_version=1, error=error), 400
        try:
            limit = int(request.args.get("limit", "1000"))
        except (TypeError, ValueError):
            return jsonify(api_version=1, error="history export limit must be an integer"), 400
        if not 1 <= limit <= 1000:
            return jsonify(api_version=1, error="history export limit must be between 1 and 1000"), 400
        include_plaintext, error = _api_v1_include_plaintext()
        if error:
            return jsonify(api_version=1, error=error), 400
        passphrase, error = _history_passphrase_for_request(include_plaintext)
        if error:
            return jsonify(api_version=1, error=error), 401
        options["limit"] = limit
        rows, _stats, failure = _api_v1_history_data(options, passphrase)
        if failure:
            return failure
        history_rows = [_api_v1_history_row(row, include_plaintext) for row in rows]
        response = jsonify(
            api_version=1,
            backend="python",
            exported_at=datetime.now(timezone.utc).isoformat(),
            count=len(history_rows),
            filters={
                "algorithm": options.get("algo"),
                "status": options.get("status") or "all",
                "query": options.get("query"),
                "from": options.get("date_from"),
                "to": options.get("date_to"),
            },
            history=history_rows,
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.cache_control.no_store = True
        return response


    @app.route("/api/v1/history/clear", methods=["POST"])
    def api_v1_clear_history():
        """Clear audit rows and cached wordlist metadata when no job is active."""
        # Keep the job lock through the database transaction. A new audit must
        # either register first (and make this request return 409) or start only
        # after the history clear has committed; checking and then unlocking
        # before deletion permits a start/clear race that can erase fresh rows.
        with _job_lock:
            if _job.get("state") in ("starting", "running", "stopping", "paused"):
                return jsonify(
                    api_version=1,
                    error="cannot clear audit history while an audit is active",
                ), 409

            db = None
            error = False
            result = None
            try:
                db = _open_readonly_audit_db()
                result = db.clear_history()
            except Exception:
                app.logger.exception("Versioned audit-history clear failed")
                error = True
            finally:
                if db is not None:
                    try:
                        db.close()
                    except Exception:
                        app.logger.exception("Versioned audit-history database close failed")
                        error = True
            if error:
                return jsonify(
                    api_version=1,
                    error="audit history could not be cleared",
                ), 503

            response = jsonify(api_version=1, backend="python", **result)
            response.cache_control.no_store = True
            response.headers["X-Content-Type-Options"] = "nosniff"
            return response


    @app.route("/history/clear", methods=["POST"])
    def clear_history():
        """Clear audit rows and cached wordlist metadata when no job is active."""
        # Serialize the complete check-and-delete operation with the same lock
        # used when an audit registers its starting state.
        with _job_lock:
            if _job.get("state") in ("starting", "running", "stopping", "paused"):
                return jsonify(error="cannot clear audit history while an audit is active"), 409

            db = None
            error = False
            result = None
            try:
                db = _open_readonly_audit_db()
                result = db.clear_history()
            except Exception:
                app.logger.exception("Dashboard audit-history clear failed")
                error = True
            finally:
                if db is not None:
                    try:
                        db.close()
                    except Exception:
                        app.logger.exception("Audit-history database close failed")
                        error = True
            if error:
                return jsonify(error="audit history could not be cleared"), 503
            return jsonify(ok=True, **result)


    @app.route("/history/export.json")
    def export_history_json():
        options, error = _history_options()
        if error:
            return jsonify(error=error), 400
        rows, failure = _history_rows(options)
        if failure:
            return failure

        payload = {
            "exported_at": datetime.now(timezone.utc).isoformat(),
            "count": len(rows),
            "filters": {
                "query": options.get("query"),
                "algorithm": options.get("algo"),
                "status": options.get("status") or "all",
                "from": options.get("date_from"),
                "to": options.get("date_to"),
            },
            "history": [dict(row) for row in rows],
        }
        response = app.response_class(
            json.dumps(payload, ensure_ascii=False, indent=2, default=str),
            mimetype="application/json",
            headers={
                "Content-Disposition": (
                    'attachment; filename="hashcrypt-audit-' +
                    datetime.now(timezone.utc).strftime("%Y%m%d") + '.json"'
                ),
                "X-Content-Type-Options": "nosniff",
            },
        )
        response.cache_control.no_store = True
        return response


    @app.route("/history/export")
    def export_history():
        options, error = _history_options()
        if error:
            return jsonify(error=error), 400
        rows, failure = _history_rows(options)
        if failure:
            return failure

        fields = [
            "id", "ts_utc", "hash_algo", "target_hash", "found", "plaintext",
            "plaintext_encrypted", "method", "attempts", "total_candidates", "elapsed_sec", "rate_hps",
            "workers", "engine", "wordlist", "salt_used", "user_note",
        ]
        output = io.StringIO(newline="")
        writer = csv.DictWriter(output, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            record = dict(row)
            record["found"] = "recovered" if record.get("found") else "failed"
            for key, value in record.items():
                if isinstance(value, str):
                    probe = value.lstrip()
                    # Some spreadsheet applications ignore leading control
                    # characters too, so skip remaining C0/DEL before checking.
                    while probe and (ord(probe[0]) < 32 or ord(probe[0]) == 127):
                        probe = probe[1:]
                    if probe[:1] in {"=", "+", "-", "@"}:
                        # Prevent spreadsheet formula execution in exported text fields.
                        record[key] = "'" + value
            writer.writerow(record)

        response = app.response_class(
            output.getvalue(),
            mimetype="text/csv",
            headers={
                "Content-Disposition": (
                    'attachment; filename="hashcrypt-audit-' +
                    datetime.now(timezone.utc).strftime("%Y%m%d") + '.csv"'
                ),
                "X-Content-Type-Options": "nosniff",
            },
        )
        response.cache_control.no_store = True
        return response


    def run(host: str = "127.0.0.1", port: int = 5000):
        # The dashboard has no authentication. Refuse non-loopback binds so
        # credentials and audit data are not exposed to the local network.
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise SystemExit("For safety, the unauthenticated dashboard can only bind to localhost.")
        if not 1 <= int(port) <= 65535:
            raise SystemExit("Port must be between 1 and 65535.")
        display_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
        print(f"Dashboard → http://{display_host}:{port}   (Ctrl+C to stop)")
        try:
            from waitress import serve as _waitress_serve
        except ImportError:
            app.run(host=host, port=port, debug=False, use_reloader=False)
        else:
            _waitress_serve(app, host=host, port=port, threads=8)
