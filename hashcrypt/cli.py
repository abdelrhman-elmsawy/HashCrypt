#!/usr/bin/env python3
"""
HashCrypt — credential auditing console (Phase 3 interface).

    hashcrypt identify <hash>          identify a hash's algorithm
    hashcrypt crack <hash> -w W ...    dictionary / brute-force attack
    hashcrypt history                  review saved audit records
    hashcrypt stats                    aggregate audit statistics
    hashcrypt web [--port N]           launch the local Astro dashboard

Run `hashcrypt --help` or `hashcrypt crack --help` for full option lists.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import sqlite3
import sys
import threading
import time

# allow `python hashcrypt/cli.py` from the project root
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hashcrypt import __version__, cracker, identifier, storage  # noqa: E402
from hashcrypt.mutations import RULES, mutate_candidates  # noqa: E402

# ---------------------------------------------------------------------------
# Color management
# ---------------------------------------------------------------------------

GREEN, RED, YELLOW, CYAN, BLUE, MAGENTA, DIM, BOLD = (
    "\033[92m", "\033[91m", "\033[93m", "\033[96m", "\033[94m",
    "\033[95m", "\033[2m", "\033[1m")
RESET = "\033[0m"

_USE_COLOR = sys.stdout.isatty()      # never emit codes into pipes/logs

# ---------------------------------------------------------------------------
# Banner — a programmatically-rendered pixel-art logotype (no trailing
# whitespace, guaranteed alignment) + framed info panel. DANGER palette.
# ---------------------------------------------------------------------------

_PIXEL_FONT: dict[str, list[str]] = {
    "H": ["#   #", "#   #", "#   #", "#####",
          "#   #", "#   #", "#   #"],
    "A": [" ### ", "#   #", "#   #", "#####",
          "#   #", "#   #", "#   #"],
    "S": [" ####", "#    ", "#    ", " ### ",
          "    #", "    #", "#### "],
    "C": [" ### ", "#   #", "#    ", "#    ",
          "#    ", "#   #", " ### "],
    "R": ["#### ", "#   #", "#   #", "#### ",
          "# #  ", "#  # ", "#   #"],
    "Y": ["#   #", "#   #", " # # ", "  #  ",
          "  #  ", "  #  ", "  #  "],
    "P": ["#### ", "#   #", "#   #", "#### ",
          "#    ", "#    ", "#    "],
    "T": ["#####", "  #  ", "  #  ", "  #  ",
          "  #  ", "  #  ", "  #  "],
}
# 256-color red gradient (bright → deep)
_R1 = "\033[38;5;196m"
_R2 = "\033[38;5;160m"
_R3 = "\033[38;5;124m"
_DECK_DOWN = [_R1, _R1, _R2, _R2, _R2, _R3, _R3]
_DECK_UP = list(reversed(_DECK_DOWN))

W = 78                                  # banner design width (fits 80-col TTYs)


def _logo_rows(word: str) -> list[str]:
    """Render a word at ×2 scale: every pixel column becomes two display cols."""
    letters: list[list[str]] = []
    for ch in word.upper():
        if ch in _PIXEL_FONT:
            letters.append(["".join("██" if c == "#" else "  " for c in row)
                            for row in _PIXEL_FONT[ch]])
    return [" ".join(letter[r] for letter in letters) for r in range(7)]


def _vlen(s: str) -> int:
    """Visible length of a possibly-ANSI-colored string."""
    return len(re.sub(r"\033\[[0-9;]*m", "", s))


def _center(text: str, width: int, fill: str = " ") -> str:
    pad = max(0, width - _vlen(text))
    left = pad // 2
    return fill * left + text + fill * (pad - left)


def _hexrain(width: int) -> str:
    """Decorative fake-hash strip — fresh bytes on every launch."""
    chunks: list[str] = []
    while True:
        chunk = os.urandom(4).hex()
        if chunks and len(" ".join(chunks + [chunk])) > width:
            break
        chunks.append(chunk)
    return " ".join(chunks)


def c_rail(s: str) -> str:
    """Bright rail color for the info lines."""
    return s if not _USE_COLOR else f"{BOLD}{_R1}{s}{RESET}"


def c_lab(s: str) -> str:
    """Deep label color for the info lines."""
    return s if not _USE_COLOR else f"{_R2}{s}{RESET}"


def _rail(label: str, value: str) -> str:
    """One info row with glowing side rails, padded to the design width."""
    lab = f"{label:<9}"
    pad = max(0, W - 13 - _vlen(value))
    return c_rail("▐") + " " + c_lab(lab) + value + " " * pad + c_rail("▐")


def _banner() -> str:
    """Compose the v3 DANGER banner honoring the current color mode."""
    c = (lambda s, col: s if not _USE_COLOR else f"{col}{s}{RESET}")

    sid = "0x" + os.urandom(4).hex().upper()
    nproc = os.cpu_count() or 1

    lines: list[str] = []
    # hex-rain canopies (fresh bytes every launch)
    rain = _center("▒▒ " + _hexrain(W - 14) + " ▒▒", W, "·")
    lines.append(c(rain, _R3))
    lines.append("")
    # chunky double-width logotype in two decks (bright → deep gradient)
    for i, row in enumerate(_logo_rows("HASH")):
        lines.append(c("  " + row, _DECK_DOWN[i]))
    for i, row in enumerate(_logo_rows("CRYPT")):
        lines.append(c("  " + row, _DECK_UP[i]))
    lines.append("")
    # glow divider
    lines.append(c(_center("☠ ─────  D A N G E R   Z O N E  ───── ☠", W, "─"), _R1))
    lines.append("")
    # command chips
    chips = "  ".join(c("[ " + m + " ]", _R2)
                      for m in ("identify", "crack", "history", "stats", "web"))
    lines.append(_center(chips, W))
    lines.append("")
    # info rails
    lines.append(_rail("engine", "hashlib · threads · processes · abort-safe"))
    lines.append(_rail("wordlist", "wordlists/ · /usr/share/wordlists/*"))
    lines.append(_rail("session", sid + " · pid " + str(os.getpid())
                       + " · " + str(nproc) + " cores"))
    lines.append("")
    # DANGER ribbon + bottom canopy
    ribbon = "☠ DANGER MODE ACTIVE · v" + __version__ + " · destructive capability ☠"
    lines.append(c(_center(ribbon, W, "─"), BOLD + _R1))
    lines.append(c(_center("▒▒ " + _hexrain(W - 14) + " ▒▒", W, "·"), _R3))
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Live progress renderer (single-line, redrawn ~6×/s from a daemon thread)
# ---------------------------------------------------------------------------

def _fmt(n: float) -> str:
    """Compact number formatting: 1.2k / 3.4M / 2.1G."""
    for unit, div in (("G", 1e9), ("M", 1e6), ("k", 1e3)):
        if abs(n) >= div:
            return f"{n / div:.1f}{unit}"
    return f"{n:,.0f}"


class LiveProgress:
    def __init__(self, total: int | None, algorithm: str, label: str):
        self.total = total
        self.algorithm = algorithm
        self.label = label
        self.count = 0
        self.started = time.perf_counter()
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._is_tty = sys.stdout.isatty()
        if self._is_tty:                              # live line renderer
            threading.Thread(target=self._spin, daemon=True).start()

    def __call__(self, count: int, total: int | None):
        with self._lock:
            self.count = count
            if total:
                self.total = total

    def _render(self) -> str:
        now = time.perf_counter()
        rate = self.count / max(now - self.started, 1e-9)
        base = f"[{self.label}]"
        if self.total:
            pct = min(self.count / self.total * 100, 100.0)
            filled = int(pct / 100 * 26)
            bar = ("█" * filled).ljust(26, "░")
            eta = (self.total - self.count) / rate if rate > 0 else 0
            return (f"{c_dim(base)} {c_Y(f'|{bar}|')}  "
                    f"{pct:5.1f}%  {_fmt(self.count)} / {_fmt(self.total)}  "
                    f"{c_C(f'{_fmt(rate)} h/s')}  "
                    f"ETA {time.strftime('%H:%M:%S', time.gmtime(eta))}  "
                    f"· {self.algorithm}")
        return (f"{c_dim(base)} {_fmt(self.count)} tried  "
                f"{c_C(f'{_fmt(rate)} h/s')}  · {self.algorithm}")

    def _spin(self):
        while not self._stop.wait(0.15):
            sys.stdout.write("\r\033[K" + self._render())
            sys.stdout.flush()

    def finish(self, found: bool, plaintext: str | None, aborted: bool = False):
        self._stop.set()
        if self._is_tty:
            sys.stdout.write("\r\033[K" + self._render() + "\n")
            sys.stdout.flush()
        if aborted:
            sys.stdout.write(f"{YELLOW}[⏹] aborted{RESET} — partial scan, "
                             "no session logged.\n")
        elif found:
            sys.stdout.write(f"{GREEN}[✓] CRACKED{RESET} → {BOLD}{plaintext}{RESET}\n")
        else:
            sys.stdout.write(f"{RED}[✗] exhausted{RESET} — no match in this "
                             "candidate set.\n")


def c_dim(s: str) -> str:
    return s if not _USE_COLOR else f"{DIM}{s}{RESET}"


def c_Y(s: str) -> str:
    """Danger-palette bar color."""
    return s if not _USE_COLOR else f"{RED}{s}{RESET}"


def c_C(s: str) -> str:
    """Danger-palette accent (was cyan)."""
    return s if not _USE_COLOR else f"{RED}{s}{RESET}"


# ---------------------------------------------------------------------------
# Sub-commands
# ---------------------------------------------------------------------------

def cmd_identify(args) -> int:
    analysis = identifier.analyze_hash(args.hash)
    print(analysis)
    return 0


def cmd_gen(args) -> int:
    """Utility: generate reference hashes for testing."""
    salt = getattr(args, "salt", None) or ""
    for algo in args.algorithms:
        try:
            algo_n = cracker.resolve_algorithm(algo)
        except ValueError as e:
            print(f"{RED}{e}{RESET}")
            return 2
        if algo_n in cracker.ADAPTIVE_ALGOS:
            print(f"{RED}[!] {algo_n} uses an encoded adaptive format and cannot be generated by 'gen'.{RESET}")
            return 2
        if algo_n in cracker.SALTED_ALGORITHMS:
            if not salt:
                print(f"{RED}[!] Salted format {algo_n} requires --salt.{RESET}")
                return 2
            pos = cracker.salt_position_for_algorithm(algo_n)
            payload = (salt + args.word) if pos == "prepend" else (args.word + salt)
        else:
            if salt:
                print(f"{RED}[!] Raw digest format {algo_n} does not accept --salt; choose a salted format such as sha256_pass_salt.{RESET}")
                return 2
            payload = args.word
        try:
            digest = cracker.compute_digest(payload, algo_n)
        except (ValueError, RuntimeError) as e:
            print(f"{RED}[!] {e}{RESET}")
            return 2
        print(f"{cracker.FRIENDLY_NAMES[algo_n]:<14} {digest}   (plaintext: {args.word!r})")
    return 0


def _bundled_wordlist_path() -> str:
    """Return the small demo wordlist shipped with the installed package."""
    return os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "data", "common_passwords.txt")


def _prompt_encryption_passphrase(confirm: bool = False) -> str:
    """Get a passphrase without putting it in shell history or process arguments."""
    passphrase = os.environ.get("HASHCRYPT_ENCRYPTION_PASSPHRASE")
    if not passphrase:
        from getpass import getpass
        passphrase = getpass("HashCrypt audit encryption passphrase: ")
        if confirm:
            repeated = getpass("Confirm encryption passphrase: ")
            if passphrase != repeated:
                raise ValueError("passphrases do not match")
    if len(passphrase) < 12:
        raise ValueError("encryption passphrase must contain at least 12 characters")
    try:
        import cryptography  # noqa: F401
    except ImportError as exc:
        raise ValueError(
            "encrypted audit storage requires the optional dependency; "
            "install with: pip install hashcrypt[secure]"
        ) from exc
    return passphrase


def cmd_crack(args) -> int:
    """Run a full cracking session: identify → attack → report → audit-log."""
    # Validate CLI values before loading files, opening the audit DB, or starting work.
    try:
        threads = args.threads
        if isinstance(threads, bool) or not isinstance(threads, int) or not 1 <= threads <= 16:
            raise ValueError("Worker count must be an integer between 1 and 16.")

        max_candidates = getattr(args, "max_candidates", 1_000_000)
        if (isinstance(max_candidates, bool) or not isinstance(max_candidates, int)
                or not 1 <= max_candidates <= 10_000_000):
            raise ValueError("Candidate budget must be an integer between 1 and 10,000,000.")

        lengths = args.lengths
        if (not isinstance(lengths, (tuple, list)) or len(lengths) != 2
                or any(isinstance(v, bool) or not isinstance(v, int) for v in lengths)):
            raise ValueError("Candidate lengths must be two integers.")
        min_len, max_len = lengths
        if not 1 <= min_len <= max_len <= 8:
            raise ValueError("Candidate lengths must satisfy 1 <= min <= max <= 8.")

        charset = args.brute
        if charset is not None:
            if not isinstance(charset, str) or not 1 <= len(charset) <= 32:
                raise ValueError("Brute-force charset must contain 1 to 32 characters.")
            if len(set(charset)) != len(charset):
                raise ValueError("Brute-force charset must not contain duplicate characters.")
    except (AttributeError, TypeError, ValueError) as e:
        print(f"{RED}[!] Invalid crack options: {e}{RESET}")
        return 2
    target = args.hash.strip()
    analysis = identifier.analyze_hash(target)

    print(f"{c_C('[*] Target')}     : {target}")
    print(f"    best guess : {BOLD}{analysis.best or 'unknown'}{RESET}"
          if _USE_COLOR else f"    best guess : {analysis.best or 'unknown'}")

    # ---- decide algorithm(s) -------------------------------------------------
    try:
        if args.algo:
            algos = [cracker.resolve_algorithm(args.algo)]
        elif analysis.crackable and len(target) == 32:
            algos = None        # 32-hex shapes can match MD5, NTLM, MD4, or full LM
        elif analysis.crackable:
            algos = [analysis.crackable]
        else:
            print(f"{RED}[!] Could not map this hash to a crackable algorithm.{RESET}")
            if not sys.stdin.isatty():
                return 2
            try:
                cm = input("    Force an algorithm anyway (md5/md4/ntlm/sha1/sha256/sha512)? "
                           "[blank=abort]: ")
            except EOFError:
                return 2
            algos = [cracker.resolve_algorithm(cm)] if cm else None
            if not algos:
                return 2
    except ValueError as e:
        print(f"{RED}[!] {e}{RESET}")
        return 2

    selected_algorithms = algos or (["md5", "ntlm", "md4"] if len(target) == 32 else [])
    if any(algo in cracker.SALTED_ALGORITHMS for algo in selected_algorithms) and not args.salt:
        print(f"{RED}[!] Selected salted format requires --salt.{RESET}")
        return 2
    if any(algo in cracker.SLOW_ALGOS for algo in selected_algorithms) and args.salt:
        print(f"{RED}[!] bcrypt, sha512crypt, phpass, and LM do not accept an external --salt.{RESET}")
        return 2
    for algorithm in selected_algorithms:
        try:
            valid_target = cracker.validate_hash_target(target, algorithm)
        except (RuntimeError, ValueError) as exc:
            print(f"{RED}[!] {algorithm} is unavailable or the target is invalid: {exc}{RESET}")
            return 2
        if not valid_target:
            print(f"{RED}[!] Target hash does not match the {algorithm} format.{RESET}")
            return 2

    # ---- gather candidates ---------------------------------------------------
    words: list[str] | None = None
    wordlist_path = args.wordlist or _bundled_wordlist_path()
    if wordlist_path:
        try:
            words = cracker.load_wordlist(wordlist_path)
            if any(algo in cracker.SLOW_ALGOS for algo in selected_algorithms) and len(words) > cracker.MAX_ADAPTIVE_CANDIDATES:
                raise ValueError(
                    f"Adaptive formats are capped at {cracker.MAX_ADAPTIVE_CANDIDATES:,} dictionary candidates per run."
                )
            print(f"{c_C('[*] Wordlist')}   : {wordlist_path} "
                  f"({len(words):,} unique entries)")
            rules = getattr(args, "rules", None)
            if rules:
                original_count = len(words)
                words = mutate_candidates(words, rules)
                if any(algo in cracker.SLOW_ALGOS for algo in selected_algorithms) and len(words) > cracker.MAX_ADAPTIVE_CANDIDATES:
                    raise ValueError(
                        f"Adaptive formats are capped at {cracker.MAX_ADAPTIVE_CANDIDATES:,} dictionary candidates per run after mutation expansion."
                    )
                print(f"{c_C('[*] Mutations')}  : {', '.join(rules)} "
                      f"({len(words) - original_count:,} added; {len(words):,} total)")
        except (OSError, ValueError) as e:
            print(f"{RED}[!] Could not load or expand wordlist: {e}{RESET}")
            return 2

    if not words and not args.brute:
        print(f"{RED}[!] No candidates available — check the bundled wordlist or provide -w WORDLIST / -b CHARSET.{RESET}")
        return 2

    # Bound the worst-case candidate workload across all planned algorithm passes.
    dictionary_passes = (
        ["md5", "ntlm", "md4"] if words and algos is None else
        ([algos[0]] if words and algos else [])
    )
    brute_algorithms = (
        (algos if algos is not None else
         (["md5", "ntlm", "md4"] if len(target) == 32
          else [analysis.crackable or "md5"]))
        if args.brute else []
    )
    dictionary_budget = len(words or []) * len(dictionary_passes)
    brute_budget = (
        cracker._keyspace_size(len(args.brute), *args.lengths)
        * len(brute_algorithms)
        if args.brute else 0
    )
    if args.brute and any(algo in cracker.SLOW_ALGOS for algo in brute_algorithms):
        brute_keyspace = cracker._keyspace_size(len(args.brute), *args.lengths)
        if brute_keyspace > cracker.MAX_ADAPTIVE_CANDIDATES:
            print(
                f"{RED}[!] Adaptive formats are capped at {cracker.MAX_ADAPTIVE_CANDIDATES:,} "
                f"brute-force candidates per run (planned: {brute_keyspace:,}).{RESET}"
            )
            return 2
    planned_candidates = dictionary_budget + brute_budget
    if planned_candidates > max_candidates:
        print(
            f"{RED}[!] Planned search exceeds the candidate budget "
            f"({planned_candidates:,} > {max_candidates:,}). "
            "Narrow the wordlist/charset/length range or raise --max-candidates "
            f"up to the 10,000,000 hard limit.{RESET}"
        )
        return 2

    stop = threading.Event()
    encryption_passphrase = None
    if getattr(args, "encrypt_plaintext", False) and not args.no_log:
        try:
            encryption_passphrase = _prompt_encryption_passphrase(confirm=True)
        except ValueError as e:
            print(f"{RED}[!] {e}{RESET}")
            return 2

    db = None
    if not args.no_log:
        try:
            db = storage.AuditDB(
                args.db, store_plaintext=getattr(args, "store_plaintext", False),
                encryption_passphrase=encryption_passphrase,
                use_env_passphrase=False)
        except (OSError, sqlite3.Error, storage.AuditEncryptionError) as e:
            print(f"{YELLOW}[!] Could not open audit DB ({e}); continuing without "
                  f"logging.{RESET}")

    total_result = None
    pass_results = []
    ret = 1
    try:
        # ---- dictionary passes ------------------------------------------------
        passes = []
        if words:
            passes = ["md5", "ntlm", "md4"] if algos is None else [algos[0]]

        all_found = None
        for algo in passes:
            label = f"dict/{cracker.FRIENDLY_NAMES[algo]}"
            lp = LiveProgress(len(words), cracker.FRIENDLY_NAMES[algo], label)
            try:
                res = cracker.crack_dictionary(
                    target, algo, words, workers=args.threads,
                    use_processes=args.processes,
                    salt=args.salt or "",
                    position=cracker.salt_position_for_algorithm(algo) or args.salt_pos,
                    progress_callback=lp, stop=stop)
            except (ValueError, RuntimeError) as exc:
                lp.finish(False, None, True)
                print(f"{RED}[!] {exc}{RESET}")
                return 2
            except KeyboardInterrupt:
                lp.finish(False, None, True)
                raise
            total_result = res
            res["algorithm"], res["method"], res["target"] = algo, "dictionary", target
            pass_results.append(dict(res))
            lp.finish(res["found"], res["plaintext"], res.get("aborted", False))
            if res.get("aborted"):
                return 130
            if res["found"]:
                all_found = res
                break

        # ---- brute-force pass -------------------------------------------------
        if not all_found and args.brute:
            brute_algos = (algos if algos is not None else
                           (["md5", "ntlm", "md4"] if len(target) == 32
                            else [analysis.crackable or "md5"]))
            keyspace = cracker._keyspace_size(len(args.brute), *args.lengths)
            print(f"{c_C('[*] Brute-force keyspace')}  : {keyspace:,} candidates "
                  f"({len(args.brute)}^len {args.lengths[0]}..{args.lengths[1]})")
            for algo in brute_algos:
                label = f"brute/{cracker.FRIENDLY_NAMES[algo]}"
                lp = LiveProgress(keyspace, cracker.FRIENDLY_NAMES[algo], label)
                try:
                    res = cracker.crack_bruteforce(
                        target, algo, args.brute, *args.lengths, workers=args.threads,
                        use_processes=args.processes, salt=args.salt or "",
                        position=cracker.salt_position_for_algorithm(algo) or args.salt_pos,
                        progress_callback=lp, stop=stop)
                except (ValueError, RuntimeError) as exc:
                    lp.finish(False, None, True)
                    print(f"{RED}[!] {exc}{RESET}")
                    return 2
                except KeyboardInterrupt:
                    lp.finish(False, None, True)
                    raise
                total_result = res
                res["algorithm"], res["method"], res["target"] = algo, "bruteforce", target
                pass_results.append(dict(res))
                lp.finish(res["found"], res["plaintext"], res.get("aborted", False))
                if res.get("aborted"):
                    return 130
                if res["found"]:
                    all_found = res
                    break

        # ---- aggregate every attempted algorithm pass -----------------------
        session_attempts = sum(int(r.get("attempts", 0) or 0)
                               for r in pass_results)
        session_candidates = sum(int(r.get("total_candidates", 0) or 0)
                                  for r in pass_results)
        session_elapsed = sum(float(r.get("elapsed", 0.0) or 0.0)
                              for r in pass_results)
        session_rate = session_attempts / max(session_elapsed, 1e-9)

        # ---- report -----------------------------------------------------------
        if all_found:
            res = all_found
            print(f"{GREEN}{'═' * 74}{RESET}")
            print(f"  {GREEN}PASSWORD{RESET}  {BOLD}{res['plaintext']}{RESET}")
            print(f"  {c_C('ALGORITHM')}  {res['algorithm']}   "
                  f"{c_C('HASH')}  {res['target']}")
            print(f"  {c_C('ATTEMPTS')}   {session_attempts:,} / "
                  f"{session_candidates:,} across {len(pass_results)} pass(es)")
            print(f"  {c_C('TIME')}      {session_elapsed:.3f}s  @  "
                  f"{session_rate:,.0f} h/s aggregate")
            print(f"  {c_C('ENGINE')}    {res['engine']} × {res['workers']} "
                  f"worker(s) — {res['method']}")
            print(f"{GREEN}{'═' * 74}{RESET}")
        else:
            print(f"{RED}[!] No match recovered across {len(pass_results)} "
                  f"algorithm pass(es): {session_attempts:,} attempts out of "
                  f"{session_candidates:,} candidates over "
                  f"{session_elapsed:.2f}s.{RESET}")
            print(f"{DIM}    hints: bigger wordlist? --salt? "
                  f"--algo ntlm? brute-force charset?{RESET}")
        ret = 0 if all_found else 1

        # ---- audit log ---------------------------------------------------------
        if db is not None:
            try:
                if words:
                    db.log_wordlist(wordlist_path, len(words))
                # One row per algorithm/search pass keeps ambiguous-hash
                # attempts attributable and prevents earlier passes vanishing.
                for pass_result in pass_results:
                    db.log_session(storage.AuditRecord(
                        algorithm=pass_result["algorithm"],
                        target_hash=target,
                        method=pass_result["method"],
                        found=bool(pass_result.get("found")),
                        plaintext=pass_result.get("plaintext"),
                        attempts=pass_result.get("attempts", 0),
                        total_candidates=pass_result.get("total_candidates", 0),
                        elapsed_sec=pass_result.get("elapsed", 0.0),
                        rate_hps=pass_result.get("rate", 0.0),
                        workers=pass_result.get("workers", args.threads),
                        engine=pass_result.get("engine", "sequential"),
                        wordlist=args.wordlist,
                        salt_used=args.salt,
                        user_note=args.note,
                    ))
                if all_found:
                    print(f"{DIM}[i] Audit pass record(s) saved to {args.db}{RESET}")
            except (OSError, sqlite3.Error, storage.AuditEncryptionError) as e:
                print(f"{YELLOW}[!] Audit logging failed ({e}); "
                      f"the scan result is still available but was not fully saved.{RESET}")
        return ret
    except KeyboardInterrupt:
        stop.set()
        time.sleep(0.4)
        raise
    finally:
        if db is not None:
            try:
                db.close()
            except (OSError, sqlite3.Error) as e:
                print(f"{YELLOW}[!] Could not close audit database cleanly: {e}{RESET}")


def cmd_hashlist(args) -> int:
    """Search one candidate stream against single- or mixed-algorithm targets."""
    from hashcrypt.hashlist import (
        load_hashlist, load_mixed_hashlist,
        search_hashlist, search_mixed_hashlist,
    )
    algorithm_input = getattr(args, "algo", None)
    salt = getattr(args, "salt", None) or ""
    salt_pos = getattr(args, "salt_pos", "append")
    try:
        fallback = cracker.resolve_algorithm(algorithm_input) if algorithm_input else None
        # Keep the established salted single-algorithm workflow unchanged.
        if salt or (fallback in cracker.SALTED_ALGORITHMS if fallback else False):
            if fallback is None:
                raise ValueError("--algo is required when using --salt")
            if fallback in cracker.ADAPTIVE_ALGOS:
                raise ValueError("adaptive hashes must be audited one target at a time")
            if fallback in cracker.SALTED_ALGORITHMS and not salt:
                raise ValueError("the selected salted format requires --salt")
            if fallback in cracker.SLOW_ALGOS and salt:
                raise ValueError("LM and adaptive formats do not accept an external --salt")
            legacy_targets = load_hashlist(args.hashlist, fallback)
            targets = [(fallback, target) for target in legacy_targets]
            words = cracker.load_wordlist(args.wordlist)
            if fallback in cracker.SLOW_ALGOS and len(words) > cracker.MAX_ADAPTIVE_CANDIDATES:
                raise ValueError(
                    f"LM hashlist searches are capped at {cracker.MAX_ADAPTIVE_CANDIDATES:,} candidates per run"
                )
            result = search_hashlist(
                legacy_targets, fallback, words, salt=salt,
                position=cracker.salt_position_for_algorithm(fallback) or salt_pos)
            matches = {(fallback, target): plaintext
                       for target, plaintext in result["matches"].items()}
            unmatched = {(fallback, target) for target in result["unmatched"]}
        else:
            targets = load_mixed_hashlist(args.hashlist, default_algorithm=fallback)
            words = cracker.load_wordlist(args.wordlist)
            if any(algo in cracker.SLOW_ALGOS for algo, _ in targets):
                if len(words) > cracker.MAX_ADAPTIVE_CANDIDATES:
                    raise ValueError(
                        f"LM hashlist searches are capped at {cracker.MAX_ADAPTIVE_CANDIDATES:,} candidates per run"
                    )
            result = search_mixed_hashlist(targets, words)
            matches = result["matches"]
            unmatched = result["unmatched"]
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"{RED}[!] {exc}{RESET}")
        return 2

    encryption_passphrase = None
    if getattr(args, "encrypt_plaintext", False) and not args.no_log:
        try:
            encryption_passphrase = _prompt_encryption_passphrase(confirm=True)
        except ValueError as exc:
            print(f"{RED}[!] {exc}{RESET}")
            return 2

    algorithms = sorted({algorithm for algorithm, _ in targets})
    algorithm_label = algorithms[0] if len(algorithms) == 1 else f"{len(algorithms)} algorithms"
    print(f"{c_C('[*] Targets')}    : {len(targets):,} unique hashes ({algorithm_label})")
    print(f"{c_C('[*] Wordlist')}   : {len(words):,} unique candidates")
    print(f"{c_C('[*] Attempts')}   : {result['attempts']:,} candidates (one shared pass)")
    print(f"{c_C('[*] Recovered')}  : {len(matches):,} / {len(targets):,}")
    for algorithm, target in targets:
        plaintext = matches.get((algorithm, target))
        if plaintext is not None:
            print(f"{GREEN}[✓]{RESET} {algorithm}: {target} -> {plaintext}")
    if unmatched:
        print(f"{YELLOW}[i] Unmatched targets: {len(unmatched):,}{RESET}")

    if not args.no_log:
        db = None
        try:
            db = storage.AuditDB(
                args.db, store_plaintext=getattr(args, "store_plaintext", False),
                encryption_passphrase=encryption_passphrase,
                use_env_passphrase=False)
            db.log_wordlist(args.wordlist, len(words))
            records = []
            for algorithm, target in targets:
                plaintext = matches.get((algorithm, target))
                records.append(storage.AuditRecord(
                    algorithm=algorithm, target_hash=target, method="hashlist",
                    found=plaintext is not None, plaintext=plaintext,
                    attempts=result["attempts"], total_candidates=result["total_candidates"],
                    elapsed_sec=result["elapsed"], rate_hps=result["rate"],
                    workers=1, engine="sequential", wordlist=args.wordlist,
                    salt_used=salt or None, user_note=getattr(args, "note", None)))
            db.log_sessions(records)
            print(f"{DIM}[i] Audit records saved to {args.db}{RESET}")
        except (OSError, sqlite3.Error, storage.AuditEncryptionError) as exc:
            print(f"{YELLOW}[!] Audit logging failed: {exc}{RESET}")
        finally:
            if db is not None:
                try:
                    db.close()
                except (OSError, sqlite3.Error) as exc:
                    print(f"{YELLOW}[!] Could not close audit database cleanly: {exc}{RESET}")
    return 0 if not unmatched else 1

def cmd_history(args) -> int:
    if not os.path.exists(args.db):
        print(f"{YELLOW}No audit database yet at {args.db}{RESET}")
        return 0
    try:
        algo_filter = cracker.resolve_algorithm(args.algo) if args.algo else None
        encryption_passphrase = None
        if getattr(args, "decrypt_plaintext", False):
            encryption_passphrase = _prompt_encryption_passphrase(confirm=False)
        storage.print_history(
            args.db, args.limit, args.found_only, algo_filter,
            encryption_passphrase=encryption_passphrase,
            use_env_passphrase=False)
    except (OSError, sqlite3.Error, storage.AuditEncryptionError, ValueError) as e:
        print(f"{RED}[!] Could not read audit history: {e}{RESET}")
        return 2
    return 0


def cmd_export(args) -> int:
    """Export filtered audit records as CSV or JSON.

    Plaintext is omitted unless the operator explicitly opts in. Encrypted
    values are decrypted only when --decrypt-plaintext is requested.
    """
    if not os.path.exists(args.db):
        print(f"{RED}[!] Could not export audit history: audit database not found at {args.db}{RESET}",
              file=sys.stderr)
        return 2
    db = None
    try:
        algo_filter = (
            cracker.resolve_algorithm(args.algo)
            if getattr(args, "algo", None) else None
        )
        passphrase = (_prompt_encryption_passphrase(confirm=False)
                      if getattr(args, "decrypt_plaintext", False) else None)
        db = storage.AuditDB(
            args.db, encryption_passphrase=passphrase,
            use_env_passphrase=False)
        rows = db.history(
            limit=None,
            algo=algo_filter,
            status=(None if args.status == "all" else args.status),
            query=getattr(args, "query", None),
            date_from=getattr(args, "date_from", None),
            date_to=getattr(args, "date_to", None),
        )
        include_plaintext = (
            getattr(args, "include_plaintext", False)
            or getattr(args, "decrypt_plaintext", False)
        )
        if not include_plaintext:
            rows = [{key: value for key, value in row.items()
                     if key != "plaintext"} for row in rows]

        if args.format == "json":
            from datetime import datetime, timezone
            payload = {
                "exported_at": datetime.now(timezone.utc).isoformat(),
                "count": len(rows),
                "filters": {
                    "algorithm": args.algo,
                    "status": args.status,
                    "query": args.query,
                    "from": args.date_from,
                    "to": args.date_to,
                },
                "history": rows,
            }
            rendered = json.dumps(payload, ensure_ascii=False, indent=2, default=str) + "\n"
        else:
            from io import StringIO
            fields = [
                "id", "ts_utc", "hash_algo", "target_hash", "found",
                *(["plaintext"] if include_plaintext else []),
                "plaintext_encrypted", "method", "attempts",
                "total_candidates", "elapsed_sec", "rate_hps", "workers",
                "engine", "wordlist", "salt_used", "user_note",
            ]
            buffer = StringIO(newline="")
            writer = csv.DictWriter(buffer, fieldnames=fields, extrasaction="ignore")
            writer.writeheader()
            for row in rows:
                record = dict(row)
                record["found"] = "recovered" if record.get("found") else "failed"
                for key, value in record.items():
                    if not isinstance(value, str):
                        continue
                    probe = value.lstrip()
                    while probe and (ord(probe[0]) < 32 or ord(probe[0]) == 127):
                        probe = probe[1:]
                    if probe[:1] in {"=", "+", "-", "@"}:
                        record[key] = "'" + value
                writer.writerow(record)
            rendered = buffer.getvalue()

        if args.output == "-":
            sys.stdout.write(rendered)
            if rendered and not rendered.endswith("\n"):
                sys.stdout.write("\n")
        else:
            if include_plaintext and os.name == "posix":
                fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8", newline="") as stream:
                    stream.write(rendered)
                os.chmod(args.output, 0o600)
            else:
                with open(args.output, "w", encoding="utf-8", newline="") as stream:
                    stream.write(rendered)
        return 0
    except (OSError, sqlite3.Error, storage.AuditEncryptionError, ValueError) as exc:
        print(f"{RED}[!] Could not export audit history: {exc}{RESET}", file=sys.stderr)
        return 2
    finally:
        if db is not None:
            try:
                db.close()
            except (OSError, sqlite3.Error) as exc:
                print(f"{YELLOW}[!] Could not close audit database cleanly: {exc}{RESET}",
                      file=sys.stderr)


def cmd_stats(args) -> int:
    """Aggregate audit statistics across the complete audit database."""
    if not os.path.exists(args.db):
        print(f"{YELLOW}No audit database yet at {args.db}{RESET}")
        return 0
    try:
        db = storage.AuditDB(args.db, use_env_passphrase=False)
    except (OSError, sqlite3.Error, storage.AuditEncryptionError) as e:
        print(f"{RED}[!] Could not open audit database: {e}{RESET}")
        return 2
    try:
        conn = db._conn
        totals = conn.execute(
            """SELECT COUNT(*) AS sessions,
                      COALESCE(SUM(found), 0) AS cracked,
                      COALESCE(SUM(attempts), 0) AS attempts,
                      COALESCE(SUM(elapsed_sec), 0) AS elapsed
               FROM crack_sessions"""
        ).fetchone()
        sessions = totals["sessions"]
        if not sessions:
            print("No audit passes recorded yet.")
            return 0

        best = conn.execute(
            """SELECT rate_hps, hash_algo, engine, workers
               FROM crack_sessions ORDER BY rate_hps DESC, id DESC LIMIT 1"""
        ).fetchone()
        latest = conn.execute(
            """SELECT ts_utc, found, plaintext, plaintext_encrypted
               FROM crack_sessions ORDER BY id DESC LIMIT 1"""
        ).fetchone()
        by_algo = conn.execute(
            """SELECT hash_algo, COUNT(*) AS count FROM crack_sessions
               GROUP BY hash_algo ORDER BY count DESC, hash_algo"""
        ).fetchall()
        by_method = conn.execute(
            """SELECT method, SUM(found) AS cracked FROM crack_sessions
               GROUP BY method ORDER BY cracked DESC, method"""
        ).fetchall()

        cracked = totals["cracked"]
        elapsed_sum = float(totals["elapsed"] or 0.0)
        elapsed_secs = max(0, int(elapsed_sum))
        elapsed_hms = f"{elapsed_secs // 3600:02d}:{(elapsed_secs % 3600) // 60:02d}:{elapsed_secs % 60:02d}"
        if latest["plaintext_encrypted"]:
            latest_status = "encrypted"
        elif latest["plaintext"] is not None:
            latest_status = "redacted"
        else:
            latest_status = "-"
        print(f"{BOLD}HashCrypt audit-pass statistics{RESET}  ({args.db})")
        print(f"{'═' * 74}")
        print(f"  audit passes    : {sessions:>10,}")
        print(f"  successful      : {cracked:>10,}  "
              f"({cracked / sessions * 100:.1f}% success rate)")
        print(f"  unsuccessful    : {sessions - cracked:>10,}")
        print(f"  total attempts  : {totals['attempts']:>10,}")
        print(f"  elapsed time    : {elapsed_sum:>10,.1f}s "
              f"(≈ {elapsed_hms})")
        print(f"  best rate       : {best['rate_hps']:>10,.0f} h/s   "
              f"[{best['hash_algo']} · {best['engine']} × {best['workers']}]")
        print(f"  ----------------")
        print(f"  by algorithm    : "
              + ", ".join(f"{r['hash_algo']} × {r['count']}" for r in by_algo))
        print(f"  cracked by method: "
              + ", ".join(f"{r['method']} × {r['cracked'] or 0}" for r in by_method))
        print(f"  last audit pass : {latest['ts_utc']} "
              f"— {'CRACKED' if latest['found'] else 'no match'}"
              f" ({latest_status})")
        print(f"{'═' * 74}")
        print(f"{DIM}  wordlists tracked : {db.stats()['wordlists_tracked']}{RESET}")
        return 0
    except (OSError, sqlite3.Error) as e:
        print(f"{RED}[!] Could not read audit statistics: {e}{RESET}")
        return 2
    finally:
        try:
            db.close()
        except (OSError, sqlite3.Error) as e:
            print(f"{YELLOW}[!] Could not close audit database cleanly: {e}{RESET}")


# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------


def cmd_benchmark(args) -> int:
    """Measure local candidate-hash throughput without writing audit data."""
    from hashcrypt.benchmark import run_benchmark
    try:
        results = run_benchmark(args.algorithms, args.seconds)
    except ValueError as exc:
        print(f"{RED}[!] {exc}{RESET}")
        return 2
    print("Local synthetic benchmark (not a cracking-speed guarantee)")
    print(f"{'Algorithm':<16} {'Candidates':>12} {'Seconds':>10} {'Candidates/s':>16}")
    print("-" * 58)
    for result in results:
        print(f"{result['name']:<16} {int(result['candidates']):>12,} "
              f"{result['elapsed']:>10.3f} {result['rate']:>16,.0f}")
    print("\nNo hashes, plaintexts, or audit records were created.")
    return 0

def _configure_console_streams() -> None:
    """Prevent legacy Windows code pages from crashing on decorative Unicode."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(errors="replace")
            except (OSError, ValueError):
                # Captured streams and embedded consoles may not be reconfigurable.
                pass


def main(argv=None) -> int:
    _configure_console_streams()
    parser = argparse.ArgumentParser(
        prog="hashcrypt",
        description="Multi-threaded hash cracker with auto identification, "
                    "dictionary & brute-force engines, and SQLite audit logging.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    parser.add_argument("--version", action="version", version=f"HashCrypt v{__version__}")
    parser.add_argument("--no-color", action="store_true",
                        help="disable ANSI colors")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_id = sub.add_parser("identify", help="identify a hash's algorithm")
    p_id.add_argument("hash")

    p_gen = sub.add_parser("gen", help="generate hashes of a word (for testing)")
    p_gen.add_argument("word")
    p_gen.add_argument("--algorithms", nargs="+",
                       default=["md5", "md4", "ntlm", "sha1", "sha256", "sha512"])
    p_gen.add_argument("--salt",
                       help="explicit salt value for salted formats such as sha256_pass_salt")

    p_crack = sub.add_parser("crack", help="run a cracking session")
    p_crack.add_argument("hash")
    p_crack.add_argument("-w", "--wordlist", help="path to a dictionary wordlist")
    p_crack.add_argument("-a", "--algo",
                         help="force algorithm (md5, md4, ntlm, sha1, sha256, sha512, ...)")
    p_crack.add_argument("-b", "--brute",
                         help="unique brute-force characters (1–32), e.g. '0123456789'")
    p_crack.add_argument("-l", "--lengths", nargs=2, type=int, metavar=("MIN", "MAX"),
                         default=[1, 6], help="brute-force length range (1–8; MIN must not exceed MAX)")
    p_crack.add_argument("-t", "--threads", type=int, default=4,
                         help="worker count: brute-force threads, or process workers with --processes (1–16)")
    p_crack.add_argument("--max-candidates", type=int, default=1_000_000,
                         help="maximum planned candidates across all algorithm passes (hard limit: 10,000,000)")
    p_crack.add_argument("-p", "--processes", action="store_true",
                         help="use the multiprocess engine instead of threads")
    p_crack.add_argument("--salt", help="salt string appended/prepended to candidates")
    p_crack.add_argument("--salt-pos", choices=["append", "prepend"], default="append")
    p_crack.add_argument("--db", default=storage.DEFAULT_DB, help="audit database path")
    p_crack.add_argument("--no-log", action="store_true",
                         help="skip writing to the audit database")
    p_crack_privacy = p_crack.add_mutually_exclusive_group()
    p_crack_privacy.add_argument("--store-plaintext", action="store_true",
                                 help="store recovered plaintext without encryption (highly sensitive)")
    p_crack_privacy.add_argument("--encrypt-plaintext", action="store_true",
                                 help="encrypt recovered plaintext at rest using a passphrase prompt")
    p_crack.add_argument("--note", help="free-text note stored with the audit record")
    p_crack.add_argument("--rules", nargs="+", choices=list(RULES) + ["all"],
                         help="apply bounded dictionary mutations: " + ", ".join(RULES) + ", all")

    p_hashlist = sub.add_parser("hashlist", help="search a mixed-algorithm hashlist in one shared candidate pass")
    p_hashlist.add_argument("hashlist", help="file containing one hexadecimal hash per line")
    p_hashlist.add_argument("-w", "--wordlist", required=True, help="dictionary wordlist path")
    p_hashlist.add_argument("-a", "--algo", help="default algorithm for unprefixed lines; mixed files use algorithm:hash")
    p_hashlist.add_argument("--salt", help="prepend or append a simple salt to candidates")
    p_hashlist.add_argument("--salt-pos", choices=["append", "prepend"], default="append")
    p_hashlist.add_argument("--db", default=storage.DEFAULT_DB, help="audit database path")
    p_hashlist.add_argument("--no-log", action="store_true", help="skip audit database writes")
    p_hashlist_privacy = p_hashlist.add_mutually_exclusive_group()
    p_hashlist_privacy.add_argument("--store-plaintext", action="store_true",
                                    help="store recovered plaintext without encryption (highly sensitive)")
    p_hashlist_privacy.add_argument("--encrypt-plaintext", action="store_true",
                                    help="encrypt recovered plaintext at rest using a passphrase prompt")
    p_hashlist.add_argument("--note", help="free-text audit note")

    p_hist = sub.add_parser("history", help="review saved audit records")
    p_hist.add_argument("--found-only", action="store_true")
    p_hist.add_argument("--algo")
    p_hist.add_argument("--limit", type=int, default=25)
    p_hist.add_argument("--db", default=storage.DEFAULT_DB, help="audit database path")
    p_hist.add_argument("--decrypt-plaintext", action="store_true",
                        help="prompt for a passphrase to unlock encrypted audit plaintext")

    p_export = sub.add_parser("export", help="export filtered audit history as CSV or JSON")
    p_export.add_argument("--format", choices=["csv", "json"], default="csv")
    p_export.add_argument("--output", default="-",
                          help="output file path, or - for standard output")
    p_export.add_argument("--algo", help="filter by canonical algorithm name")
    p_export.add_argument("--status", choices=["all", "recovered", "failed"], default="all")
    p_export.add_argument("--query", help="case-insensitive substring filter for target hashes")
    p_export.add_argument("--from-date", dest="date_from", help="inclusive UTC date (YYYY-MM-DD)")
    p_export.add_argument("--to-date", dest="date_to", help="inclusive UTC date (YYYY-MM-DD)")
    p_export.add_argument("--include-plaintext", action="store_true",
                          help="include plaintext already stored in the audit database")
    p_export.add_argument("--decrypt-plaintext", action="store_true",
                          help="prompt to decrypt encrypted plaintext and include it in the export")
    p_export.add_argument("--db", default=storage.DEFAULT_DB, help="audit database path")

    p_stats = sub.add_parser("stats", help="aggregate audit-pass statistics")
    p_stats.add_argument("--db", default=storage.DEFAULT_DB, help="audit database path")

    p_benchmark = sub.add_parser("benchmark", help="measure local algorithm throughput")
    p_benchmark.add_argument("--seconds", type=float, default=1.0,
                             help="measurement duration per algorithm (0.01–60 seconds)")
    p_benchmark.add_argument("--algorithms", nargs="+",
                             help="optional algorithm names; defaults to all supported engines")

    p_web = sub.add_parser("web", help="launch the local Astro dashboard")
    p_web.add_argument("--host", default="127.0.0.1")
    p_web.add_argument("--port", type=int, default=5000)

    # accept `--no-color` either before or after the sub-command
    for _p in (p_id, p_gen, p_crack, p_hashlist, p_hist, p_export, p_stats, p_benchmark, p_web):
        _p.add_argument("--no-color", action="store_true", default=argparse.SUPPRESS,
                        help=argparse.SUPPRESS)

    args = parser.parse_args(argv)
    no_color = getattr(args, "no_color", False)
    if no_color or not _USE_COLOR:
        globals()["_USE_COLOR"] = False
        globals().update({k: "" for k in
                          ("GREEN", "RED", "YELLOW", "CYAN", "BLUE", "MAGENTA",
                           "DIM", "BOLD", "RESET")})

    if args.cmd != "export":
        print(_banner())

    try:
        if args.cmd == "identify":
            return cmd_identify(args)
        if args.cmd == "gen":
            return cmd_gen(args)
        if args.cmd == "history":
            return cmd_history(args)
        if args.cmd == "export":
            return cmd_export(args)
        if args.cmd == "stats":
            return cmd_stats(args)
        if args.cmd == "benchmark":
            return cmd_benchmark(args)
        if args.cmd == "web":
            from hashcrypt import webapp
            webapp.run(args.host, args.port)
            return 0
        if args.cmd == "crack":
            return cmd_crack(args)
        if args.cmd == "hashlist":
            return cmd_hashlist(args)
        return 1
    except KeyboardInterrupt:
        # engines already got the stopEvent via KeyboardInterrupt handling
        print(f"\n{YELLOW}[⏹] interrupted by user (Ctrl+C){RESET}")
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
