"""
Phase 4: Result Storage & Audit Logging.

Persists every cracking session into a local SQLite database so that recovered
plaintexts, timings and attempt counts can be reviewed later for credential
policy/security reporting.

Tables
------
crack_sessions : one row per algorithm/search pass (success OR failure) — audit log
wordlist_stats : cached statistics about the wordlists used
"""

from __future__ import annotations

import hashlib
import os
import sqlite3
import struct
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

def _default_data_dir() -> str:
    """Return a writable per-user data directory for installed deployments."""
    override = os.environ.get("HASHCRYPT_DATA_DIR")
    if override:
        return os.path.abspath(os.path.expanduser(override))

    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA")
        if base:
            return os.path.join(base, "HashCrypt")
    elif sys.platform == "darwin":
        return os.path.join(os.path.expanduser("~"), "Library",
                            "Application Support", "HashCrypt")

    base = os.environ.get("XDG_DATA_HOME")
    if base:
        return os.path.join(os.path.expanduser(base), "hashcrypt")
    return os.path.join(os.path.expanduser("~"), ".local", "share", "hashcrypt")


def _default_db_path(package_file: str | None = None) -> str:
    """Honor an explicit data directory, preserve legacy data, then use user data."""
    override = os.environ.get("HASHCRYPT_DATA_DIR")
    if override:
        return os.path.join(
            os.path.abspath(os.path.expanduser(override)), "audit_log.db")

    source_file = package_file or __file__
    legacy = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(source_file))),
        "data", "audit_log.db"
    )
    if os.path.isfile(legacy):
        return legacy
    return os.path.join(_default_data_dir(), "audit_log.db")


DEFAULT_DB = _default_db_path()

_SCHEMA = """
CREATE TABLE IF NOT EXISTS crack_sessions (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_utc        TEXT    NOT NULL,
    hash_algo     TEXT    NOT NULL,
    target_hash   TEXT    NOT NULL,
    method        TEXT    NOT NULL,
    found         INTEGER NOT NULL,
    plaintext     TEXT,
    plaintext_encrypted BLOB,
    attempts      INTEGER NOT NULL,
    total_candidates INTEGER NOT NULL,
    elapsed_sec   REAL    NOT NULL,
    rate_hps      REAL    NOT NULL,
    workers       INTEGER NOT NULL,
    engine        TEXT    NOT NULL,
    wordlist      TEXT,
    salt_used     TEXT,
    user_note     TEXT
);
CREATE INDEX IF NOT EXISTS idx_sessions_target ON crack_sessions(target_hash);
CREATE INDEX IF NOT EXISTS idx_sessions_ts     ON crack_sessions(ts_utc);
CREATE INDEX IF NOT EXISTS idx_sessions_algo_found_ts
    ON crack_sessions(hash_algo, found, ts_utc);

CREATE TABLE IF NOT EXISTS wordlist_stats (
    path        TEXT PRIMARY KEY,
    entries     INTEGER NOT NULL,
    bytes       INTEGER NOT NULL,
    last_used   TEXT    NOT NULL
);
"""


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


class AuditEncryptionError(ValueError):
    """Raised when encrypted audit plaintext cannot be stored or unlocked."""


_ENCRYPTION_MAGIC = b"HCPT\x01"
_ENCRYPTION_AAD = b"HashCrypt audit plaintext v1\x00"


def _plaintext_aad(algorithm: str, target_hash: str) -> bytes:
    try:
        target_bytes = target_hash.encode("ascii", "strict")
    except UnicodeEncodeError as exc:
        raise AuditEncryptionError(
            "audit target hash must contain ASCII characters for encrypted storage"
        ) from exc
    return _ENCRYPTION_AAD + algorithm.encode("utf-8") + b"\x00" + target_bytes
_ENCRYPTION_KDF_ITERATIONS = 600_000


def _validate_encryption_passphrase(passphrase: str) -> None:
    if not isinstance(passphrase, str) or len(passphrase) < 12:
        raise AuditEncryptionError("encryption passphrase must contain at least 12 characters")


def _derive_encryption_key(passphrase: str, salt: bytes,
                           iterations: int = _ENCRYPTION_KDF_ITERATIONS) -> bytes:
    _validate_encryption_passphrase(passphrase)
    if isinstance(iterations, bool) or not isinstance(iterations, int) \
            or not 100_000 <= iterations <= 2_000_000:
        raise AuditEncryptionError("encrypted audit KDF work factor is invalid")
    return hashlib.pbkdf2_hmac(
        "sha256", passphrase.encode("utf-8"), salt, iterations, dklen=32)


def _encrypt_plaintext(value: str, passphrase: str, algorithm: str, target_hash: str) -> bytes:
    """Encrypt one audit value using a random salt, fresh nonce, and AES-GCM."""
    _validate_encryption_passphrase(passphrase)
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError as exc:
        raise AuditEncryptionError(
            "encrypted audit storage requires cryptography; install hashcrypt[secure]"
        ) from exc
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = _derive_encryption_key(passphrase, salt, _ENCRYPTION_KDF_ITERATIONS)
    ciphertext = AESGCM(key).encrypt(
        nonce, value.encode("utf-8", "surrogatepass"), _plaintext_aad(algorithm, target_hash))
    return (_ENCRYPTION_MAGIC + salt
            + struct.pack(">I", _ENCRYPTION_KDF_ITERATIONS) + nonce + ciphertext)


def _decrypt_plaintext(envelope: bytes, passphrase: str, algorithm: str, target_hash: str) -> str:
    """Authenticate and decrypt one versioned AES-GCM audit envelope."""
    _validate_encryption_passphrase(passphrase)
    if not isinstance(envelope, (bytes, bytearray)) or not envelope.startswith(_ENCRYPTION_MAGIC):
        raise AuditEncryptionError("encrypted audit value has an unknown or invalid format")
    minimum = len(_ENCRYPTION_MAGIC) + 16 + 4 + 12 + 16
    if len(envelope) < minimum:
        raise AuditEncryptionError("encrypted audit value is truncated")
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError as exc:
        raise AuditEncryptionError(
            "decrypting audit data requires cryptography; install hashcrypt[secure]"
        ) from exc
    offset = len(_ENCRYPTION_MAGIC)
    salt = bytes(envelope[offset:offset + 16])
    iterations = struct.unpack(">I", envelope[offset + 16:offset + 20])[0]
    nonce = bytes(envelope[offset + 20:offset + 32])
    ciphertext = bytes(envelope[offset + 32:])
    key = _derive_encryption_key(passphrase, salt, iterations)
    try:
        return AESGCM(key).decrypt(
            nonce, ciphertext, _plaintext_aad(algorithm, target_hash)).decode("utf-8", "surrogatepass")
    except Exception as exc:
        raise AuditEncryptionError(
            "could not decrypt audit plaintext: passphrase is incorrect or data is damaged"
        ) from exc


@dataclass
class AuditRecord:
    """One row for crack_sessions."""
    algorithm: str
    target_hash: str
    method: str                  # 'dictionary' | 'bruteforce'
    found: bool
    plaintext: str | None
    attempts: int
    total_candidates: int
    elapsed_sec: float
    rate_hps: float
    workers: int
    engine: str                  # 'threading' | 'multiprocessing'
    wordlist: str | None = None
    salt_used: str | None = None
    user_note: str | None = None


class AuditDB:
    """Thin SQLite wrapper. Databases live in the per-user data directory by default."""

    def __init__(self, path: str = DEFAULT_DB, store_plaintext: bool = False,
                 encryption_passphrase: str | None = None,
                 use_env_passphrase: bool = True):
        self.path = path
        self.store_plaintext = bool(store_plaintext)
        if self.store_plaintext and encryption_passphrase:
            raise ValueError("choose plaintext opt-in or encrypted storage, not both")
        env_passphrase = (
            os.environ.get("HASHCRYPT_ENCRYPTION_PASSPHRASE")
            if use_env_passphrase else None
        )
        self.encryption_passphrase = (
            None if self.store_plaintext else (encryption_passphrase or env_passphrase))
        if self.encryption_passphrase:
            _validate_encryption_passphrase(self.encryption_passphrase)
        d = os.path.dirname(path)
        if d:
            os.makedirs(d, exist_ok=True)
        # Pre-create new POSIX database files with 0o600 permissions before
        # SQLite opens them to avoid a brief default-umask permission window.
        if os.name == "posix" and path != ":memory:" and not path.startswith("file:"):
            try:
                fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
            except FileExistsError:
                pass
            else:
                os.close(fd)
        self._conn = sqlite3.connect(path)
        try:
            # Audit records may contain sensitive hashes, notes, and optionally
            # recovered plaintext. Restrict the database file on POSIX systems.
            if os.name == "posix" and path != ":memory:" and not path.startswith("file:"):
                os.chmod(path, 0o600)
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA busy_timeout = 5000")
            try:
                self._conn.execute("PRAGMA journal_mode = WAL")
            except sqlite3.Error:
                pass
            existing_tables = {
                row["name"] for row in self._conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            if not {"crack_sessions", "wordlist_stats"}.issubset(existing_tables):
                self._conn.executescript(_SCHEMA)
            columns = {
                row["name"] for row in self._conn.execute(
                    "PRAGMA table_info('crack_sessions')").fetchall()
            }
            if "plaintext_encrypted" not in columns:
                self._conn.execute(
                    "ALTER TABLE crack_sessions ADD COLUMN plaintext_encrypted BLOB")
                self._conn.commit()
        except BaseException:
            # Do not leak an open SQLite handle if permissions or schema setup
            # fails. Preserve the original initialization exception.
            try:
                self._conn.close()
            except sqlite3.Error:
                pass
            raise

    # -- write ---------------------------------------------------------------
    def log_session(self, rec: AuditRecord) -> int:
        plaintext = rec.plaintext if self.store_plaintext else None
        encrypted_plaintext = None
        if rec.plaintext is not None and self.encryption_passphrase:
            encrypted_plaintext = _encrypt_plaintext(
                rec.plaintext, self.encryption_passphrase,
                rec.algorithm, rec.target_hash)
        cur = self._conn.execute(
            """INSERT INTO crack_sessions
               (ts_utc, hash_algo, target_hash, method, found, plaintext,
                plaintext_encrypted, attempts, total_candidates, elapsed_sec,
                rate_hps, workers, engine, wordlist, salt_used, user_note)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (utc_now_iso(), rec.algorithm, rec.target_hash, rec.method,
             int(rec.found), plaintext, encrypted_plaintext,
             rec.attempts, rec.total_candidates, rec.elapsed_sec,
             rec.rate_hps, rec.workers, rec.engine,
             rec.wordlist, rec.salt_used, rec.user_note))
        self._conn.commit()
        return cur.lastrowid

    def log_sessions(self, records: list[AuditRecord]) -> None:
        """Persist multiple audit records in a single SQLite transaction."""
        if not records:
            return
        rows = []
        ts = utc_now_iso()
        for rec in records:
            plaintext = rec.plaintext if self.store_plaintext else None
            encrypted_plaintext = None
            if rec.plaintext is not None and self.encryption_passphrase:
                encrypted_plaintext = _encrypt_plaintext(
                    rec.plaintext, self.encryption_passphrase,
                    rec.algorithm, rec.target_hash)
            rows.append((
                ts, rec.algorithm, rec.target_hash, rec.method,
                int(rec.found), plaintext, encrypted_plaintext,
                rec.attempts, rec.total_candidates, rec.elapsed_sec,
                rec.rate_hps, rec.workers, rec.engine,
                rec.wordlist, rec.salt_used, rec.user_note,
            ))
        with self._conn:
            self._conn.executemany(
                """INSERT INTO crack_sessions
                   (ts_utc, hash_algo, target_hash, method, found, plaintext,
                    plaintext_encrypted, attempts, total_candidates, elapsed_sec,
                    rate_hps, workers, engine, wordlist, salt_used, user_note)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                rows,
            )

    def log_wordlist(self, path: str, entries: int) -> None:
        try:
            nbytes = os.path.getsize(path)
        except OSError:
            nbytes = -1
        self._conn.execute(
            """INSERT INTO wordlist_stats (path, entries, bytes, last_used)
               VALUES (?,?,?,?)
               ON CONFLICT(path) DO UPDATE SET
                   entries=excluded.entries, bytes=excluded.bytes,
                   last_used=excluded.last_used""",
            (path, entries, nbytes, utc_now_iso()))
        self._conn.commit()

    # -- read ----------------------------------------------------------------
    def history(self, limit: int | None = 25, only_found: bool = False,
                algo: str | None = None, status: str | None = None,
                query: str | None = None, date_from: str | None = None,
                date_to: str | None = None, offset: int = 0) -> list[dict]:
        """Return newest audit passes matching optional filters.

        A None limit is reserved for explicit full-history exports. All filter
        values are parameterized; the hash query treats punctuation literally.
        """
        if isinstance(offset, bool) or int(offset) < 0 or int(offset) > 1_000_000:
            raise ValueError("history offset must be between 0 and 1000000")
        offset = int(offset)
        sql = "SELECT * FROM crack_sessions"
        clauses, params = [], []
        if only_found or status == "recovered":
            clauses.append("found = 1")
        elif status == "failed":
            clauses.append("found = 0")
        if algo:
            clauses.append("hash_algo = ?")
            params.append(algo)
        if query:
            clauses.append("instr(lower(target_hash), lower(?)) > 0")
            params.append(query)
        if date_from:
            lower_date = datetime.strptime(date_from, "%Y-%m-%d").date()
            clauses.append("ts_utc >= ?")
            params.append(lower_date.isoformat() + " 00:00:00 UTC")
        if date_to:
            upper_date = datetime.strptime(date_to, "%Y-%m-%d").date() + timedelta(days=1)
            clauses.append("ts_utc < ?")
            params.append(upper_date.isoformat() + " 00:00:00 UTC")
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY id DESC"
        if limit is not None:
            if int(limit) < 1:
                raise ValueError("history limit must be positive or None")
            sql += " LIMIT ? OFFSET ?"
            params.extend((int(limit), offset))
        elif offset:
            sql += " LIMIT -1 OFFSET ?"
            params.append(offset)
        raw_rows = self._conn.execute(sql, params).fetchall()
        rows: list[dict] = []
        for raw in raw_rows:
            row = dict(raw)
            encrypted = row.pop("plaintext_encrypted", None)
            row["plaintext_encrypted"] = encrypted is not None
            if encrypted is not None and self.encryption_passphrase:
                row["plaintext"] = _decrypt_plaintext(
                    encrypted, self.encryption_passphrase,
                    row["hash_algo"], row["target_hash"])
            rows.append(row)
        return rows

    def verify_encryption_passphrase(self) -> bool:
        """Verify the configured passphrase against the newest encrypted audit value."""
        passphrase = self.encryption_passphrase
        if not passphrase:
            raise AuditEncryptionError("no history encryption passphrase is configured")
        _validate_encryption_passphrase(passphrase)
        row = self._conn.execute(
            """SELECT hash_algo, target_hash, plaintext_encrypted
               FROM crack_sessions
               WHERE plaintext_encrypted IS NOT NULL
               ORDER BY id DESC LIMIT 1"""
        ).fetchone()
        if row is not None:
            _decrypt_plaintext(
                row["plaintext_encrypted"], passphrase,
                row["hash_algo"], row["target_hash"],
            )
        return True

    def clear_history(self) -> dict[str, int]:
        """Delete all audit passes and cached wordlist metadata atomically.

        The operation deliberately leaves the database schema and SQLite file
        intact so the dashboard can continue using the same database handle.
        """
        with self._conn:
            sessions = self._conn.execute("DELETE FROM crack_sessions").rowcount
            wordlists = self._conn.execute("DELETE FROM wordlist_stats").rowcount
        return {
            "sessions_deleted": max(0, int(sessions)),
            "wordlists_deleted": max(0, int(wordlists)),
        }

    def stats(self) -> dict:
        cur = self._conn.execute(
            """SELECT COUNT(*) AS sessions,
                      SUM(found) AS cracked,
                      SUM(attempts) AS total_attempts,
                      AVG(elapsed_sec) AS avg_elapsed,
                      MAX(rate_hps) AS best_rate
               FROM crack_sessions""").fetchone()
        wl = self._conn.execute("SELECT COUNT(*) AS lists FROM wordlist_stats").fetchone()
        return dict(cur) | {"wordlists_tracked": wl["lists"]}

    def reports(self, days: int = 30) -> dict:
        """Summarize per-algorithm performance and a gap-filled UTC daily trend."""
        if days not in (7, 30, 90):
            raise ValueError("report period must be 7, 30, or 90 days")

        today = datetime.now(timezone.utc).date()
        start = today - timedelta(days=days - 1)
        start_text, end_text = start.isoformat(), today.isoformat()

        algorithm_rows = self._conn.execute(
            """SELECT hash_algo AS algorithm,
                      COUNT(*) AS passes,
                      SUM(found) AS recovered,
                      SUM(attempts) AS attempts,
                      ROUND(AVG(elapsed_sec), 3) AS average_elapsed,
                      ROUND(AVG(rate_hps), 2) AS average_rate,
                      MAX(rate_hps) AS peak_rate
               FROM crack_sessions
               GROUP BY hash_algo
               ORDER BY passes DESC, hash_algo ASC"""
        ).fetchall()

        daily_rows = self._conn.execute(
            """SELECT substr(ts_utc, 1, 10) AS day,
                      COUNT(*) AS passes,
                      SUM(found) AS recovered,
                      SUM(attempts) AS attempts
               FROM crack_sessions
               WHERE ts_utc >= ? AND ts_utc < ?
               GROUP BY substr(ts_utc, 1, 10)
               ORDER BY day ASC""",
            (start_text + " 00:00:00 UTC",
             (today + timedelta(days=1)).isoformat() + " 00:00:00 UTC"),
        ).fetchall()
        daily_by_date = {row["day"]: dict(row) for row in daily_rows}

        daily = []
        for offset in range(days):
            day = (start + timedelta(days=offset)).isoformat()
            row = daily_by_date.get(day, {})
            daily.append({
                "day": day,
                "passes": int(row.get("passes") or 0),
                "recovered": int(row.get("recovered") or 0),
                "failed": max(0, int(row.get("passes") or 0)
                              - int(row.get("recovered") or 0)),
                "attempts": int(row.get("attempts") or 0),
            })

        algorithms = []
        for row in algorithm_rows:
            record = dict(row)
            passes = int(record.get("passes") or 0)
            recovered = int(record.get("recovered") or 0)
            record["passes"] = passes
            record["recovered"] = recovered
            record["failed"] = max(0, passes - recovered)
            record["attempts"] = int(record.get("attempts") or 0)
            record["success_rate"] = round(
                recovered / passes * 100, 1) if passes else 0.0
            record["average_elapsed"] = float(
                record.get("average_elapsed") or 0.0)
            record["average_rate"] = float(record.get("average_rate") or 0.0)
            record["peak_rate"] = float(record.get("peak_rate") or 0.0)
            algorithms.append(record)

        return {
            "days": days,
            "from": start_text,
            "to": end_text,
            "algorithms": algorithms,
            "daily": daily,
        }

    def close(self):
        self._conn.close()


def fmt_session_row(row: dict) -> str:
    status = "CRACKED" if row["found"] else "failed "
    if not row["found"]:
        plain = "-"
    elif row.get("plaintext"):
        plain = row["plaintext"]
    elif row.get("plaintext_encrypted"):
        plain = "[encrypted]"
    else:
        plain = "[not stored]"
    wordlist = (row["wordlist"] or "-")
    short_wl = os.path.basename(str(wordlist)) if wordlist != "-" else "-"
    return (f"[{row['id']:>4}] {status} | {row['ts_utc']} | "
            f"{row['hash_algo']:<9} | {row['target_hash'][:16]:<16}… "
            f"-> {plain:<24} | {row['attempts']:>10,} attempts | "
            f"{row['elapsed_sec']:>7.2f}s | {row['rate_hps']:>10,.0f} h/s | "
            f"{row['workers']}w/{row['engine']:<14} | {row['method']:<10} | {short_wl}")


def print_history(path: str = DEFAULT_DB, limit: int = 25,
                  only_found: bool = False, algo: str | None = None,
                  encryption_passphrase: str | None = None,
                  use_env_passphrase: bool = True) -> None:
    if not os.path.exists(path):
        print(f"No audit database yet at {path}")
        return
    db = AuditDB(
        path,
        encryption_passphrase=encryption_passphrase,
        use_env_passphrase=use_env_passphrase,
    )
    try:
        rows = db.history(limit=limit, only_found=only_found, algo=algo)
        if not rows:
            print("No sessions recorded yet.")
            return
        print(f"{'=' * 118}\nCracking audit history  ({path})\n{'=' * 118}")
        for r in rows:
            print(fmt_session_row(r))
        s = db.stats()
        print('-' * 118)
        print(f"Sessions: {s['sessions']} | Cracked: {s['cracked'] or 0} | "
              f"Total attempts: {s['total_attempts'] or 0:,} | "
              f"Avg time: {s['avg_elapsed'] or 0:.2f}s | "
              f"Best rate: {s['best_rate'] or 0:,.0f} h/s | "
              f"Wordlists tracked: {s['wordlists_tracked']}")
    finally:
        db.close()


if __name__ == "__main__":
    _argv = sys.argv[1:]
    _path = _argv[0] if _argv else DEFAULT_DB
    _limit = int(_argv[1]) if len(_argv) > 1 else 25
    print_history(_path, _limit)
