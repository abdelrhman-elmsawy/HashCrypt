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
    with open(path, "r", encoding="utf-8-sig", errors="replace") as stream:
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
                    stop: threading.Event | None = None, progress_callback=None,
                    pause_event: threading.Event | None = None,
                    start_index: int = 0,
                    match_callback=None) -> dict:
    """Compare each candidate once against all remaining targets.

    Pause is cooperative and checked before every candidate. start_index and
    candidate_offset make the exact next candidate explicit for safe resume.
    """
    algorithm = cracker.resolve_algorithm(algorithm)
    if position not in ("append", "prepend"):
        raise ValueError("salt position must be append or prepend")
    total = len(words)
    if isinstance(start_index, bool) or not isinstance(start_index, int) or not 0 <= start_index <= total:
        raise ValueError("start_index must be between zero and the wordlist length")

    remaining = set(target.lower() for target in targets)
    matches = {}
    started = time.perf_counter()
    attempts = 0
    candidate_offset = start_index
    for index in range(start_index, total):
        while pause_event is not None and pause_event.is_set():
            if stop is not None and stop.is_set():
                break
            time.sleep(0.05)
        if stop is not None and stop.is_set():
            candidate_offset = index
            break

        word = words[index]
        candidate = (salt + word) if salt and position == "prepend" else (word + salt if salt else word)
        digest = cracker.compute_digest(candidate, algorithm)
        attempts += 1
        candidate_offset = index + 1
        matched = (
            [target for target in remaining if digest.startswith(target)]
            if algorithm == "lm" else ([digest] if digest in remaining else [])
        )
        for target in matched:
            matches[target] = word
            remaining.remove(target)
            if match_callback:
                match_callback(algorithm, target, word, index)
        if progress_callback and (candidate_offset % 256 == 0 or candidate_offset == total):
            progress_callback(candidate_offset, total)
        if not remaining:
            break

    if progress_callback:
        progress_callback(candidate_offset, total)
    elapsed = max(time.perf_counter() - started, 1e-9)
    return {
        "matches": matches,
        "unmatched": remaining,
        "attempts": attempts,
        "total_candidates": total,
        "candidate_offset": candidate_offset,
        "elapsed": elapsed,
        "rate": attempts / elapsed,
        "aborted": bool(stop is not None and stop.is_set() and remaining),
        "workers": 1,
        "engine": "sequential",
    }


def load_mixed_hashlist(path: str, default_algorithm: str | None = None,
                        max_bytes: int = MAX_HASHLIST_BYTES,
                        max_entries: int = MAX_HASHES) -> list[tuple[str, str]]:
    """Load unique algorithm-qualified targets for a mixed one-pass audit.

    Lines use algorithm:hex_digest. Bare digests require a default algorithm.
    Adaptive and externally salted formats remain single-format workflows.
    """
    if not os.path.isfile(path):
        raise FileNotFoundError(f"hashlist not found: {path}")
    if os.path.getsize(path) > max_bytes:
        raise ValueError(f"hashlist exceeds the {max_bytes}-byte size limit")

    fallback = cracker.resolve_algorithm(default_algorithm) if default_algorithm else None
    targets: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    with open(path, "r", encoding="utf-8-sig", errors="replace") as stream:
        for line_no, raw in enumerate(stream, 1):
            value = raw.strip()
            if not value or value.startswith("#"):
                continue
            if ":" in value:
                name, digest = value.split(":", 1)
                try:
                    algorithm = cracker.resolve_algorithm(name.strip())
                except (ValueError, KeyError) as exc:
                    raise ValueError(
                        f"unsupported algorithm prefix at line {line_no}: {name!r}"
                    ) from exc
                digest = digest.strip()
            else:
                if fallback is None:
                    raise ValueError(
                        f"hash at line {line_no} has no algorithm prefix; "
                        "use algorithm:hash or provide --algo"
                    )
                algorithm, digest = fallback, value

            if algorithm in cracker.ADAPTIVE_ALGOS:
                raise ValueError(
                    f"adaptive format {algorithm} at line {line_no} is not supported "
                    "in mixed hashlists; audit it as a single target"
                )
            if algorithm in cracker.SALTED_ALGORITHMS:
                raise ValueError(
                    f"salted format {algorithm} at line {line_no} is not supported "
                    "in mixed hashlists; use a single-algorithm salted hashlist"
                )
            if not cracker.validate_hash_target(digest, algorithm):
                raise ValueError(
                    f"invalid {algorithm} hash at line {line_no}: target format or length is invalid"
                )

            target = (algorithm, digest.lower())
            if target not in seen:
                if len(targets) >= max_entries:
                    raise ValueError(f"hashlist exceeds the {max_entries}-entry limit")
                seen.add(target)
                targets.append(target)

    if not targets:
        raise ValueError("hashlist contains no valid targets")
    return targets


def search_mixed_hashlist(targets: list[tuple[str, str]], words: list[str],
                          stop: threading.Event | None = None,
                          progress_callback=None,
                          pause_event: threading.Event | None = None,
                          start_index: int = 0,
                          match_callback=None) -> dict:
    """Compare candidates against multiple fast formats with pause/resume offsets.

    Attempt accounting is candidate-based: testing one word against several
    algorithms still counts as one candidate pass.
    """
    remaining_by_algorithm: dict[str, set[str]] = {}
    for algorithm, target in targets:
        algorithm = cracker.resolve_algorithm(algorithm)
        if algorithm in cracker.ADAPTIVE_ALGOS or algorithm in cracker.SALTED_ALGORITHMS:
            raise ValueError(f"{algorithm} is not supported in mixed hashlists")
        if not cracker.validate_hash_target(target, algorithm):
            raise ValueError(f"invalid {algorithm} target")
        remaining_by_algorithm.setdefault(algorithm, set()).add(target.lower())
    if not remaining_by_algorithm:
        raise ValueError("hashlist contains no valid targets")
    total = len(words)
    if isinstance(start_index, bool) or not isinstance(start_index, int) or not 0 <= start_index <= total:
        raise ValueError("start_index must be between zero and the wordlist length")

    matches: dict[tuple[str, str], str] = {}
    started = time.perf_counter()
    attempts = 0
    candidate_offset = start_index
    for index in range(start_index, total):
        while pause_event is not None and pause_event.is_set():
            if stop is not None and stop.is_set():
                break
            time.sleep(0.05)
        if stop is not None and stop.is_set():
            candidate_offset = index
            break

        word = words[index]
        attempts += 1
        candidate_offset = index + 1
        for algorithm, active in remaining_by_algorithm.items():
            if not active:
                continue
            digest = cracker.compute_digest(word, algorithm)
            if algorithm == "lm":
                matched = []
                first_half = digest[:16]
                if first_half in active:
                    matched.append(first_half)
                if digest in active:
                    matched.append(digest)
            else:
                matched = [digest] if digest in active else []
            for target in matched:
                matches[(algorithm, target)] = word
                active.discard(target)
                if match_callback:
                    match_callback(algorithm, target, word, index)
        if progress_callback and (candidate_offset % 256 == 0 or candidate_offset == total):
            progress_callback(candidate_offset, total)
        if not any(remaining_by_algorithm.values()):
            break

    if progress_callback:
        progress_callback(candidate_offset, total)
    remaining = {
        (algorithm, target)
        for algorithm, hashes in remaining_by_algorithm.items()
        for target in hashes
    }
    elapsed = max(time.perf_counter() - started, 1e-9)
    return {
        "matches": matches,
        "unmatched": remaining,
        "attempts": attempts,
        "total_candidates": total,
        "candidate_offset": candidate_offset,
        "elapsed": elapsed,
        "rate": attempts / elapsed,
        "aborted": bool(stop is not None and stop.is_set() and remaining),
        "workers": 1,
        "engine": "sequential",
    }
