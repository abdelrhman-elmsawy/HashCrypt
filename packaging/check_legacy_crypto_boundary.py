#!/usr/bin/env python3
"""Guard the intentionally narrow legacy-cryptography compatibility boundary."""

from __future__ import annotations

from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
RUST_SRC = ROOT / "rust" / "src"
LEGACY_RUST = RUST_SRC / "legacy_hash_compat.rs"
PY_CRACKER = ROOT / "hashcrypt" / "cracker.py"

RUST_LEGACY_PATTERNS = (
    r"\bMd4\s*::\s*digest\s*\(",
    r"\bMd5\s*::\s*digest\s*\(",
    r"\bSha1\s*::\s*digest\s*\(",
    r"\bRipemd160\s*::\s*digest\s*\(",
    r"\bDes\s*::\s*new_from_slice\s*\(",
    r"\buse\s+des\s*::",
)
FORBIDDEN_BOUNDARY_CAPABILITIES = (
    "std::fs", "std::net", "reqwest", "axum", "rusqlite", "sqlx",
    "TcpListener", "TcpStream",
)


def fail(message: str) -> None:
    print(f"LEGACY CRYPTO BOUNDARY: FAIL: {message}", file=sys.stderr)
    raise SystemExit(1)


if not LEGACY_RUST.is_file():
    fail("Rust compatibility module is missing")

legacy_text = LEGACY_RUST.read_text(encoding="utf-8")
if "Compatibility-only digest implementations" not in legacy_text:
    fail("Rust compatibility module is missing its scope marker")

des_call_count = len(re.findall(r"\bDes\s*::\s*new_from_slice\s*\(", legacy_text))
if des_call_count != 2:
    fail(f"expected exactly two DES call sites for LM and NetNTLMv1, found {des_call_count}")
if "fn netntlmv1_response(" not in legacy_text or "fn compute_lm_hash(" not in legacy_text:
    fail("the two DES compatibility operations must remain limited to LM and NetNTLMv1")
for capability in FORBIDDEN_BOUNDARY_CAPABILITIES:
    if capability in legacy_text:
        fail(f"compatibility module must not depend on {capability}")

for path in RUST_SRC.rglob("*.rs"):
    if path == LEGACY_RUST:
        continue
    text = path.read_text(encoding="utf-8")
    for pattern in RUST_LEGACY_PATTERNS:
        if re.search(pattern, text):
            fail(f"legacy crypto primitive escaped the compatibility module: {path.relative_to(ROOT)} ({pattern})")

if not PY_CRACKER.is_file():
    fail("Python candidate engine is missing")
python_text = PY_CRACKER.read_text(encoding="utf-8")
md4_calls = list(re.finditer(r"""hashlib\.new\(\s*["']md4["']""", python_text))
if len(md4_calls) != 1:
    fail(f"expected exactly one Python MD4 provider call, found {len(md4_calls)}")
if "usedforsecurity=False" not in python_text[md4_calls[0].start():python_text.find(chr(10), md4_calls[0].start())]:
    fail("the Python MD4 compatibility call must explicitly set usedforsecurity=False")
call = md4_calls[0]
line_start = python_text.rfind("\n", 0, call.start()) + 1
prefix = python_text[:line_start]
if "# codeql[py/weak-sensitive-data-hashing]" not in prefix.splitlines()[-1]:
    fail("the Python MD4 compatibility call must retain its narrowly scoped CodeQL suppression")
function_start = python_text.rfind("def _md4(", 0, call.start())
if function_start < 0:
    fail("the Python MD4 provider call must remain inside _md4()")
for path in (ROOT / "hashcrypt").rglob("*.py"):
    if path == PY_CRACKER:
        continue
    text = path.read_text(encoding="utf-8")
    if re.search(r"""hashlib\.new\(\s*["']md4["']""", text):
        fail(f"MD4 provider call escaped hashcrypt/cracker.py: {path.relative_to(ROOT)}")

print("LEGACY CRYPTO BOUNDARY: PASS")
print("Rust legacy digest/DES primitives remain isolated in rust/src/legacy_hash_compat.rs")
print("Python MD4 provider use remains limited to hashcrypt/cracker.py::_md4")
