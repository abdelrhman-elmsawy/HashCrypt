"""Bounded, deterministic dictionary mutation rules for authorized audits."""
from __future__ import annotations
from collections.abc import Iterable, Iterator

RULES = ("capitalize", "upper", "lower", "leetspeak", "append-digits", "append-years")
MAX_CANDIDATES = 250_000
_LEET = str.maketrans({"a": "4", "e": "3", "i": "1", "o": "0", "s": "5", "t": "7"})

def _variants(word: str, rule: str) -> Iterator[str]:
    if rule == "capitalize":
        yield word.capitalize()
    elif rule == "upper":
        yield word.upper()
    elif rule == "lower":
        yield word.lower()
    elif rule == "leetspeak":
        yield word.translate(_LEET)
    elif rule == "append-digits":
        for number in range(100):
            yield f"{word}{number}"
    elif rule == "append-years":
        for year in range(2000, 2031):
            yield f"{word}{year}"

def mutate_candidates(words: Iterable[str], rules: Iterable[str],
                      max_candidates: int = MAX_CANDIDATES) -> list[str]:
    """Return original words and unique variants in first-seen order."""
    if isinstance(max_candidates, bool) or not isinstance(max_candidates, int):
        raise ValueError("candidate limit must be an integer")
    if not 1 <= max_candidates <= MAX_CANDIDATES:
        raise ValueError(f"candidate limit must be between 1 and {MAX_CANDIDATES}")
    selected = list(dict.fromkeys(rules))
    unknown = [rule for rule in selected if rule != "all" and rule not in RULES]
    if unknown:
        raise ValueError("unknown mutation rule(s): " + ", ".join(unknown))
    if "all" in selected:
        selected = list(RULES)
    results: list[str] = []
    seen: set[str] = set()
    def add(candidate: str) -> None:
        if candidate not in seen:
            if len(results) >= max_candidates:
                raise ValueError(
                    f"mutation expansion exceeds the {max_candidates:,}-candidate safety limit; "
                    "use fewer rules or a smaller wordlist")
            seen.add(candidate)
            results.append(candidate)
    for word in words:
        if not isinstance(word, str) or not word:
            continue
        add(word)
        for rule in selected:
            for candidate in _variants(word, rule):
                add(candidate)
    return results
