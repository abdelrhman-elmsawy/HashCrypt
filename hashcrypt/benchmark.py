"""Local, non-persistent throughput benchmark for supported digest engines."""

from __future__ import annotations

import time
from typing import Iterable

from . import cracker


def run_benchmark(algorithms: Iterable[str] | None = None,
                  seconds: float = 1.0,
                  sample: str = "HashCrypt-benchmark") -> list[dict[str, float | str]]:
    """Measure candidate hashes per second for each selected supported algorithm.

    The benchmark hashes a fixed synthetic sample repeatedly. It does not read
    wordlists, inspect target hashes, or write audit records.
    """
    if isinstance(seconds, bool) or not isinstance(seconds, (int, float)):
        raise ValueError("benchmark duration must be a number")
    if not 0.01 <= float(seconds) <= 60.0:
        raise ValueError("benchmark duration must be between 0.01 and 60 seconds")
    if not isinstance(sample, str) or not sample:
        raise ValueError("benchmark sample must be a non-empty string")

    raw_algorithms = sorted(
        (set(cracker.HASHLIB_ALGOS) - set(cracker.SALTED_ALGORITHMS)) | {"ntlm"}
    )
    selected = list(algorithms) if algorithms is not None else raw_algorithms
    if not selected:
        raise ValueError("select at least one algorithm")

    raw_set = set(raw_algorithms)
    normalized: list[str] = []
    for name in selected:
        algo = cracker.resolve_algorithm(name)
        if algo not in raw_set:
            raise ValueError("benchmark supports raw digest algorithms only")
        if algo not in normalized:
            normalized.append(algo)

    results: list[dict[str, float | str]] = []
    for algo in normalized:
        count = 0
        started = time.perf_counter()
        deadline = started + float(seconds)
        while time.perf_counter() < deadline:
            cracker.compute_digest(sample, algo)
            count += 1
        elapsed = max(time.perf_counter() - started, 1e-12)
        results.append({
            "algorithm": algo,
            "name": cracker.FRIENDLY_NAMES.get(algo, algo.upper()),
            "candidates": float(count),
            "elapsed": elapsed,
            "rate": count / elapsed,
        })
    return results
