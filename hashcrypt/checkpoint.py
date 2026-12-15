"""Crash-safe persistence for resumable dashboard search checkpoints.

Checkpoint files contain search configuration and candidate offsets only. They
never contain recovered plaintext. Writes use a same-directory temporary file
and atomic replace so an interrupted write cannot corrupt the last checkpoint.
"""
from __future__ import annotations

import json
import os
import tempfile
import threading
import time
from typing import Any

SCHEMA_VERSION = 1
MAX_CHECKPOINT_BYTES = 1024 * 1024
_CHECKPOINT_IO_LOCK = threading.RLock()
_REPLACE_RETRIES = 6


class CheckpointError(ValueError):
    """Raised when a checkpoint is malformed or incompatible."""


def _reject_non_finite_constant(value: str) -> None:
    raise ValueError(f"non-finite JSON number is not allowed: {value}")


def _replace_checkpoint_with_retry(source: str, destination: str) -> None:
    """Retry transient Windows sharing violations during atomic replacement."""
    for attempt in range(_REPLACE_RETRIES + 1):
        try:
            os.replace(source, destination)
            return
        except PermissionError:
            if attempt >= _REPLACE_RETRIES:
                raise
            # Windows scanners/readers may briefly hold the destination without
            # delete sharing. A short bounded backoff preserves atomic writes.
            time.sleep(min(0.025 * (2 ** attempt), 0.25))


def _save_checkpoint(path: str, payload: dict[str, Any]) -> None:
    """Atomically persist a bounded, JSON-safe checkpoint payload."""
    if not isinstance(payload, dict):
        raise CheckpointError("checkpoint payload must be an object")
    document = {"schema_version": SCHEMA_VERSION, "payload": payload}
    try:
        encoded = json.dumps(
            document, ensure_ascii=False, sort_keys=True, allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, RecursionError) as exc:
        raise CheckpointError("checkpoint payload is not valid JSON data") from exc
    if len(encoded) > MAX_CHECKPOINT_BYTES:
        raise CheckpointError("checkpoint exceeds the maximum supported size")

    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".hashcrypt-checkpoint-",
                                     suffix=".tmp", dir=directory)
    try:
        if os.name == "posix":
            os.chmod(temporary, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        _replace_checkpoint_with_retry(temporary, path)
        if os.name == "posix":
            directory_fd = os.open(
                directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0),
            )
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
    except Exception:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def save_checkpoint(path: str, payload: dict[str, Any]) -> None:
    """Serialize checkpoint writes with reads and clears in this process."""
    with _CHECKPOINT_IO_LOCK:
        _save_checkpoint(path, payload)


def _load_checkpoint(path: str) -> dict[str, Any] | None:
    """Load a checkpoint, returning None when no checkpoint exists."""
    try:
        with open(path, "rb") as stream:
            raw = stream.read(MAX_CHECKPOINT_BYTES + 1)
        if len(raw) > MAX_CHECKPOINT_BYTES:
            raise CheckpointError("checkpoint exceeds the maximum supported size")
        document = json.loads(
            raw.decode("utf-8"), parse_constant=_reject_non_finite_constant,
        )
    except FileNotFoundError:
        return None
    except CheckpointError:
        raise
    except (OSError, UnicodeError, ValueError) as exc:
        raise CheckpointError(f"could not read checkpoint: {exc}") from exc
    if (not isinstance(document, dict)
            or type(document.get("schema_version")) is not int
            or document.get("schema_version") != SCHEMA_VERSION):
        raise CheckpointError("unsupported or invalid checkpoint schema")
    payload = document.get("payload")
    if not isinstance(payload, dict):
        raise CheckpointError("checkpoint payload is missing or invalid")
    return payload


def load_checkpoint(path: str) -> dict[str, Any] | None:
    """Load a checkpoint without racing an in-process atomic replacement."""
    with _CHECKPOINT_IO_LOCK:
        return _load_checkpoint(path)


def _clear_checkpoint(path: str) -> bool:
    """Remove a checkpoint; return False if it does not exist."""
    try:
        os.unlink(path)
        return True
    except FileNotFoundError:
        return False


def clear_checkpoint(path: str) -> bool:
    """Remove a checkpoint without racing an in-process read or write."""
    with _CHECKPOINT_IO_LOCK:
        return _clear_checkpoint(path)
