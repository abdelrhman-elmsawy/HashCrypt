"""One-pass dictionary search for multiple authorized audit hashes."""
from __future__ import annotations

import os
import re
import threading
import time

from hashcrypt import cracker

MAX_HASHLIST_BYTES = 10 * 1024 * 1024
MAX_HASHES = 100_000
_HEX = re.compile(r"^[0-9a-fA-F]+$")


def load_hashlist(path: str, algorithm: str, max_bytes: int = MAX_HASHLIST_BYTES,
                  max_entries: int = MAX_HASHES) -> list[str]:
    """Load unique hexadecimal targets matching the selected digest size."""
    algorithm = cracker.resolve_algorithm(algorithm)
    if not os.path.isfile(path):
        raise FileNotFoundError(f"hashlist not found: {path}")
    if os.path.getsize(path) > max_bytes:
        raise ValueError(f"hashlist exceeds the {max_bytes}-byte size limit")
    # Use the same digest implementation as the search engine so formats
    # with portable fallback implementations work on every supported OS.
    if algorithm in cracker.ADAPTIVE_ALGOS:
        raise ValueError("adaptive hashes must be audited one target at a time")
    expected = len(cracker.compute_digest("", algorithm))
    expected_lengths = {expected}
    if algorithm == "lm":
        expected_lengths.add(16)
    targets, seen = [], set()
    with open(path, "r", encoding="utf-8", errors="replace") as stream:
        for line_no, raw in enumerate(stream, 1):
            value = raw.strip()
            if not value or value.startswith("#"):
                continue
            if len(value) not in expected_lengths or not _HEX.fullmatch(value):
                expected_text = " or ".join(str(length) for length in sorted(expected_lengths))
                raise ValueError(
                    f"invalid {algorithm} hash at line {line_no}: expected {expected_text} hexadecimal characters")
            value = value.lower()
            if value not in seen:
                if len(targets) >= max_entries:
                    raise ValueError(f"hashlist exceeds the {max_entries}-entry limit")
                seen.add(value)
                targets.append(value)
    if not targets:
        raise ValueError("hashlist contains no valid targets")
    return targets


def search_hashlist(targets: list[str], algorithm: str, words: list[str],
                    salt: str = "", position: str = "append",
                    stop: threading.Event | None = None, progress_callback=None) -> dict:
    """Compare each candidate once against all remaining targets."""
    algorithm = cracker.resolve_algorithm(algorithm)
    if position not in ("append", "prepend"):
        raise ValueError("salt position must be append or prepend")
    remaining = set(target.lower() for target in targets)
    matches = {}
    started = time.perf_counter()
    attempts = 0
    total = len(words)
    for word in words:
        if stop is not None and stop.is_set():
            break
        candidate = (salt + word) if salt and position == "prepend" else (word + salt if salt else word)
        digest = cracker.compute_digest(candidate, algorithm)
        attempts += 1
        matched = (
            [target for target in remaining if digest.startswith(target)]
            if algorithm == "lm" else ([digest] if digest in remaining else [])
        )
        for target in matched:
            # Store the original candidate, not the salt-decorated input bytes.
            matches[target] = word
            remaining.remove(target)
        if not remaining:
            break
        if progress_callback and (attempts % 256 == 0 or attempts == total):
            progress_callback(attempts, total)
    if progress_callback:
        progress_callback(attempts, total)
    elapsed = max(time.perf_counter() - started, 1e-9)
    return {
        "matches": matches,
        "unmatched": remaining,
        "attempts": attempts,
        "total_candidates": total,
        "elapsed": elapsed,
        "rate": attempts / elapsed,
        "aborted": bool(stop is not None and stop.is_set() and remaining),
        "workers": 1,
        "engine": "sequential",
    }
