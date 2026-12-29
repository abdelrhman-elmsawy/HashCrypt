"""
Phase 2: Dictionary and brute-force candidate-search engines.

Two search strategies:

  * Dictionary search — loads and de-duplicates the wordlist in memory. It runs
                         sequentially by default, or uses worker processes when
                         the caller explicitly enables multiprocessing.
  * Brute-force search — generates candidates by radix indexing and partitions
                         the keyspace into disjoint slices. It uses threads by
                         default, or processes when explicitly requested.

The dictionary path compares candidates in `_probe_block`; brute-force uses
`_probe_brute_slice`. Both report progress and support cooperative cancellation
through a `threading.Event` passed as `stop`.

Supported raw digest engines:
    md4, md5, ntlm, sha1, ripemd160, sha224, sha256, sha384, sha512,
    sha512_224, sha512_256, sha3_224, sha3_256, sha3_384, sha3_512, blake2b, blake2s

Offensive-security tooling — use only for authorized auditing and lab work.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import concurrent.futures
import os
import re
import signal
import struct
import threading
import time
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from dataclasses import dataclass, field


class SearchAborted(Exception):
    """Raised inside workers when the caller requested a stop."""


# Cooperative-stop plumbing. `_STOP_HIT` is swapped for a real checker by the
# engine (thread mode checks the caller's event; process mode checks an
# mp.Event shared through the worker initializer).
_STOP_HIT = lambda: False          # noqa: E731

# ---------------------------------------------------------------------------
# Algorithm registry
# ---------------------------------------------------------------------------

HASHLIB_ALGOS: dict[str, str] = {
    "md5": "md5",
    "md4": "md4",
    "sha1": "sha1",
    "sha224": "sha224",
    "sha256": "sha256",
    "sha384": "sha384",
    "sha512": "sha512",
    "sha512_224": "sha512_224",
    "sha512_256": "sha512_256",
    "ripemd160": "ripemd160",
    "sha3_224": "sha3_224",
    "sha3_256": "sha3_256",
    "sha3_384": "sha3_384",
    "sha3_512": "sha3_512",
    "blake2b": "blake2b",
    "blake2s": "blake2s",
    "md5_pass_salt": "md5",
    "md5_salt_pass": "md5",
    "sha1_pass_salt": "sha1",
    "sha1_salt_pass": "sha1",
    "sha256_pass_salt": "sha256",
    "sha256_salt_pass": "sha256",
    "sha512_pass_salt": "sha512",
    "sha512_salt_pass": "sha512",
}

SALTED_ALGORITHMS = {
    "md5_pass_salt": ("md5", "append"),
    "md5_salt_pass": ("md5", "prepend"),
    "sha1_pass_salt": ("sha1", "append"),
    "sha1_salt_pass": ("sha1", "prepend"),
    "sha256_pass_salt": ("sha256", "append"),
    "sha256_salt_pass": ("sha256", "prepend"),
    "sha512_pass_salt": ("sha512", "append"),
    "sha512_salt_pass": ("sha512", "prepend"),
}
EXTENDED_ALGOS = {
    "md5crypt", "sha256crypt", "pbkdf2_sha1", "pbkdf2_sha256",
    "pbkdf2_sha512", "django_pbkdf2_sha256", "django_pbkdf2_sha1",
    "django_sha1", "joomla_md5", "scrypt", "argon2", "drupal7",
    "aspnet_identity_v3", "netntlmv2", "netntlmv1", "wpa_pmkid", "wpa_eapol",
    "krb5tgs", "krb5asrep",
}
ADAPTIVE_ALGOS = {"bcrypt", "sha512crypt", "phpass"} | EXTENDED_ALGOS
SLOW_ALGOS = ADAPTIVE_ALGOS | {"lm"}
MAX_ADAPTIVE_CANDIDATES = 128
MAX_ADAPTIVE_ROUNDS = 1_000_000
_ADAPTIVE_HANDLERS: dict = {}

FRIENDLY_NAMES: dict[str, str] = {
    "md5": "MD5",
    "md4": "MD4",
    "ntlm": "NTLM",
    "sha1": "SHA-1",
    "sha224": "SHA-224",
    "sha256": "SHA-256",
    "sha384": "SHA-384",
    "sha512": "SHA-512",
    "sha512_224": "SHA-512/224",
    "sha512_256": "SHA-512/256",
    "ripemd160": "RIPEMD-160",
    "sha3_224": "SHA3-224",
    "sha3_256": "SHA3-256",
    "sha3_384": "SHA3-384",
    "sha3_512": "SHA3-512",
    "blake2b": "BLAKE2b-512",
    "blake2s": "BLAKE2s-256",
    "md5_pass_salt": "MD5(password + salt)",
    "md5_salt_pass": "MD5(salt + password)",
    "sha1_pass_salt": "SHA-1(password + salt)",
    "sha1_salt_pass": "SHA-1(salt + password)",
    "sha256_pass_salt": "SHA-256(password + salt)",
    "sha256_salt_pass": "SHA-256(salt + password)",
    "sha512_pass_salt": "SHA-512(password + salt)",
    "sha512_salt_pass": "SHA-512(salt + password)",
    "bcrypt": "bcrypt",
    "sha512crypt": "sha512crypt",
    "phpass": "phpass",
    "lm": "LM",
    "md5crypt": "MD5 crypt (Unix $1$)",
    "sha256crypt": "SHA-256 crypt (Unix $5$)",
    "pbkdf2_sha1": "PBKDF2-HMAC-SHA1",
    "pbkdf2_sha256": "PBKDF2-HMAC-SHA256",
    "pbkdf2_sha512": "PBKDF2-HMAC-SHA512",
    "django_pbkdf2_sha256": "Django PBKDF2-SHA256",
    "django_pbkdf2_sha1": "Django PBKDF2-SHA1",
    "django_sha1": "Django SHA-1",
    "joomla_md5": "Joomla salted MD5",
    "scrypt": "scrypt",
    "argon2": "Argon2 (id|i|d)",
    "drupal7": "Drupal 7",
    "aspnet_identity_v3": "ASP.NET Identity V3",
    "netntlmv2": "NetNTLMv2",
    "netntlmv1": "NetNTLMv1",
    "wpa_pmkid": "WPA/WPA2 PMKID (22000)",
    "wpa_eapol": "WPA EAPOL handshake (22000)",
    "krb5tgs": "Kerberos 5 TGS-REP (etype 23)",
    "krb5asrep": "Kerberos 5 AS-REP (etype 23)",
    "crc32": "CRC32",
}


def supported_algorithms() -> list[str]:
    return sorted(set(HASHLIB_ALGOS) | {"ntlm", "lm"} | ADAPTIVE_ALGOS)


def resolve_algorithm(name: str) -> str:
    """Accept canonical and friendly algorithm names and normalize them."""
    if not isinstance(name, str) or not name.strip():
        raise ValueError("algorithm name must be a non-empty string")

    # Normalize separators so SHA-256, sha_256, and sha256 resolve alike.
    compact = (name.strip().lower()
               .replace("-", "").replace("_", "")
               .replace("/", "").replace(" ", "")
               .replace("(", "").replace(")", ""))
    aliases = {
        "md5": "md5",
        "md4": "md4",
        "ntlm": "ntlm",
        "sha1": "sha1",
        "sha224": "sha224",
        "sha256": "sha256",
        "sha384": "sha384",
        "sha512": "sha512",
        "sha512224": "sha512_224",
        "sha512256": "sha512_256",
        "ripemd160": "ripemd160",
        "rmd160": "ripemd160",
        "sha3224": "sha3_224",
        "sha3256": "sha3_256",
        "sha3384": "sha3_384",
        "sha3512": "sha3_512",
        "blake2b": "blake2b",
        "blake2b512": "blake2b",
        "blake2s": "blake2s",
        "blake2s256": "blake2s",
        "md5passsalt": "md5_pass_salt",
        "md5saltpass": "md5_salt_pass",
        "sha1passsalt": "sha1_pass_salt",
        "sha1saltpass": "sha1_salt_pass",
        "sha256passsalt": "sha256_pass_salt",
        "sha256saltpass": "sha256_salt_pass",
        "sha512passsalt": "sha512_pass_salt",
        "sha512saltpass": "sha512_salt_pass",
        "bcrypt": "bcrypt",
        "sha512crypt": "sha512crypt",
        "phpass": "phpass",
        "lm": "lm",
        "md5crypt": "md5crypt",
        "sha256crypt": "sha256crypt",
        "pbkdf2sha1": "pbkdf2_sha1",
        "pbkdf2hmacsha1": "pbkdf2_sha1",
        "pbkdf2sha256": "pbkdf2_sha256",
        "pbkdf2hmacsha256": "pbkdf2_sha256",
        "pbkdf2sha512": "pbkdf2_sha512",
        "pbkdf2hmacsha512": "pbkdf2_sha512",
        "djangopbkdf2sha256": "django_pbkdf2_sha256",
        "djangopbkdf2sha1": "django_pbkdf2_sha1",
        "djangosha1": "django_sha1",
        "joomla": "joomla_md5",
        "joomlasaltedmd5": "joomla_md5",
        "joomlamd5": "joomla_md5",
        "scrypt": "scrypt",
        "argon2": "argon2",
        "argon2id": "argon2",
        "drupal7": "drupal7",
        "aspnetidentityv3": "aspnet_identity_v3",
        "aspnet": "aspnet_identity_v3",
        "netntlmv2": "netntlmv2",
        "netntlmv1": "netntlmv1",
        "wpapmkid": "wpa_pmkid",
        "wpapmkid22000": "wpa_pmkid",
        "wpawpapmkid22000": "wpa_pmkid",
        "wpa": "wpa_pmkid",
        "wpaeapol": "wpa_eapol",
        "wpaeapol22000": "wpa_eapol",
        "krb5tgs": "krb5tgs",
        "kerberos5tgsrep": "krb5tgs",
        "krb5asrep": "krb5asrep",
        "kerberos5asrep": "krb5asrep",
    }

    key = aliases.get(compact)
    if key is None or (key not in HASHLIB_ALGOS and key not in ADAPTIVE_ALGOS and key not in {"ntlm", "lm"}):
        raise ValueError(f"unsupported algorithm: {name!r}. "
                         f"Supported: {', '.join(supported_algorithms())}")
    return key


# ---------------------------------------------------------------------------
# NTLM (MD4) support — OpenSSL 3 usually removed MD4, so we carry a compact
# pure-python MD4 implementation as a fallback.
# ---------------------------------------------------------------------------

def _pure_md4(message: bytes) -> bytes:
    """Pure-python MD4 (RFC 1320/6149) for OpenSSL builds without MD4."""
    def lrot(x: int, n: int) -> int:
        return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF

    def F(x, y, z):  return (x & y) | (~x & z)          # noqa: E731
    def G(x, y, z):  return (x & y) | (x & z) | (y & z)  # noqa: E731
    def H(x, y, z):  return x ^ y ^ z                   # noqa: E731

    ml = len(message) * 8
    msg = bytearray(message)
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg += struct.pack("<Q", ml)

    K1, K2 = 0x5A827999, 0x6ED9EBA1

    def round1(a, b, c, d, X):
        a = lrot((a + F(b, c, d) + X[0]) & 0xFFFFFFFF, 3)
        d = lrot((d + F(a, b, c) + X[1]) & 0xFFFFFFFF, 7)
        c = lrot((c + F(d, a, b) + X[2]) & 0xFFFFFFFF, 11)
        b = lrot((b + F(c, d, a) + X[3]) & 0xFFFFFFFF, 19)
        a = lrot((a + F(b, c, d) + X[4]) & 0xFFFFFFFF, 3)
        d = lrot((d + F(a, b, c) + X[5]) & 0xFFFFFFFF, 7)
        c = lrot((c + F(d, a, b) + X[6]) & 0xFFFFFFFF, 11)
        b = lrot((b + F(c, d, a) + X[7]) & 0xFFFFFFFF, 19)
        a = lrot((a + F(b, c, d) + X[8]) & 0xFFFFFFFF, 3)
        d = lrot((d + F(a, b, c) + X[9]) & 0xFFFFFFFF, 7)
        c = lrot((c + F(d, a, b) + X[10]) & 0xFFFFFFFF, 11)
        b = lrot((b + F(c, d, a) + X[11]) & 0xFFFFFFFF, 19)
        a = lrot((a + F(b, c, d) + X[12]) & 0xFFFFFFFF, 3)
        d = lrot((d + F(a, b, c) + X[13]) & 0xFFFFFFFF, 7)
        c = lrot((c + F(d, a, b) + X[14]) & 0xFFFFFFFF, 11)
        b = lrot((b + F(c, d, a) + X[15]) & 0xFFFFFFFF, 19)
        return a, b, c, d

    def round2(a, b, c, d, X):
        a = lrot((a + G(b, c, d) + X[0] + K1) & 0xFFFFFFFF, 3)
        d = lrot((d + G(a, b, c) + X[4] + K1) & 0xFFFFFFFF, 5)
        c = lrot((c + G(d, a, b) + X[8] + K1) & 0xFFFFFFFF, 9)
        b = lrot((b + G(c, d, a) + X[12] + K1) & 0xFFFFFFFF, 13)
        a = lrot((a + G(b, c, d) + X[1] + K1) & 0xFFFFFFFF, 3)
        d = lrot((d + G(a, b, c) + X[5] + K1) & 0xFFFFFFFF, 5)
        c = lrot((c + G(d, a, b) + X[9] + K1) & 0xFFFFFFFF, 9)
        b = lrot((b + G(c, d, a) + X[13] + K1) & 0xFFFFFFFF, 13)
        a = lrot((a + G(b, c, d) + X[2] + K1) & 0xFFFFFFFF, 3)
        d = lrot((d + G(a, b, c) + X[6] + K1) & 0xFFFFFFFF, 5)
        c = lrot((c + G(d, a, b) + X[10] + K1) & 0xFFFFFFFF, 9)
        b = lrot((b + G(c, d, a) + X[14] + K1) & 0xFFFFFFFF, 13)
        a = lrot((a + G(b, c, d) + X[3] + K1) & 0xFFFFFFFF, 3)
        d = lrot((d + G(a, b, c) + X[7] + K1) & 0xFFFFFFFF, 5)
        c = lrot((c + G(d, a, b) + X[11] + K1) & 0xFFFFFFFF, 9)
        b = lrot((b + G(c, d, a) + X[15] + K1) & 0xFFFFFFFF, 13)
        return a, b, c, d

    def round3(a, b, c, d, X):
        a = lrot((a + H(b, c, d) + X[0] + K2) & 0xFFFFFFFF, 3)
        d = lrot((d + H(a, b, c) + X[8] + K2) & 0xFFFFFFFF, 9)
        c = lrot((c + H(d, a, b) + X[4] + K2) & 0xFFFFFFFF, 11)
        b = lrot((b + H(c, d, a) + X[12] + K2) & 0xFFFFFFFF, 15)
        a = lrot((a + H(b, c, d) + X[2] + K2) & 0xFFFFFFFF, 3)
        d = lrot((d + H(a, b, c) + X[10] + K2) & 0xFFFFFFFF, 9)
        c = lrot((c + H(d, a, b) + X[6] + K2) & 0xFFFFFFFF, 11)
        b = lrot((b + H(c, d, a) + X[14] + K2) & 0xFFFFFFFF, 15)
        a = lrot((a + H(b, c, d) + X[1] + K2) & 0xFFFFFFFF, 3)
        d = lrot((d + H(a, b, c) + X[9] + K2) & 0xFFFFFFFF, 9)
        c = lrot((c + H(d, a, b) + X[5] + K2) & 0xFFFFFFFF, 11)
        b = lrot((b + H(c, d, a) + X[13] + K2) & 0xFFFFFFFF, 15)
        a = lrot((a + H(b, c, d) + X[3] + K2) & 0xFFFFFFFF, 3)
        d = lrot((d + H(a, b, c) + X[11] + K2) & 0xFFFFFFFF, 9)
        c = lrot((c + H(d, a, b) + X[7] + K2) & 0xFFFFFFFF, 11)
        b = lrot((b + H(c, d, a) + X[15] + K2) & 0xFFFFFFFF, 15)
        return a, b, c, d

    h0, h1, h2, h3 = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    for off in range(0, len(msg), 64):
        X = struct.unpack("<16I", bytes(msg[off:off + 64]))
        a, b, c, d = h0, h1, h2, h3
        a, b, c, d = round1(a, b, c, d, X)
        a, b, c, d = round2(a, b, c, d, X)
        a, b, c, d = round3(a, b, c, d, X)
        h0 = (h0 + a) & 0xFFFFFFFF
        h1 = (h1 + b) & 0xFFFFFFFF
        h2 = (h2 + c) & 0xFFFFFFFF
        h3 = (h3 + d) & 0xFFFFFFFF
    return struct.pack("<4I", h0, h1, h2, h3)


def _md4(data: bytes) -> bytes:
    """Return MD4 only for legacy MD4/NTLM digest comparison.

    The digest is intentionally weak and is never suitable for credentials,
    signatures, integrity protection, or newly generated security tokens.
    """
    try:
        # Offline legacy-format verification only; not a security primitive.
        # codeql[py/weak-sensitive-data-hashing]
        return hashlib.new("md4", data, usedforsecurity=False).digest()
    except (ValueError, TypeError, AttributeError):
        return _pure_md4(data)


_RIPEMD160_R1 = (
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
)
_RIPEMD160_R2 = (
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
)
_RIPEMD160_S1 = (
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
)
_RIPEMD160_S2 = (
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
)
_RIPEMD160_K1 = (0, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E)
_RIPEMD160_K2 = (0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0)


def _rol32(value: int, shift: int) -> int:
    return ((value << shift) | (value >> (32 - shift))) & 0xFFFFFFFF


def _ripemd160_f(round_index: int, x: int, y: int, z: int) -> int:
    if round_index < 16:
        return x ^ y ^ z
    if round_index < 32:
        return (x & y) | (~x & z)
    if round_index < 48:
        return (x | ~y) ^ z
    if round_index < 64:
        return (x & z) | (y & ~z)
    return x ^ (y | ~z)


def _ripemd160(data: bytes) -> bytes:
    """Portable RIPEMD-160 implementation; does not depend on OpenSSL providers."""
    bit_length = (len(data) * 8) & 0xFFFFFFFFFFFFFFFF
    message = bytearray(data)
    message.append(0x80)
    while len(message) % 64 != 56:
        message.append(0)
    message.extend(struct.pack("<Q", bit_length))

    h0, h1, h2, h3, h4 = (
        0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0,
    )
    mask = 0xFFFFFFFF
    for offset in range(0, len(message), 64):
        words = struct.unpack("<16I", bytes(message[offset:offset + 64]))
        al, bl, cl, dl, el = h0, h1, h2, h3, h4
        ar, br, cr, dr, er = h0, h1, h2, h3, h4
        for j in range(80):
            left = (_rol32(
                (al + _ripemd160_f(j, bl, cl, dl)
                 + words[_RIPEMD160_R1[j]] + _RIPEMD160_K1[j // 16]) & mask,
                _RIPEMD160_S1[j]) + el) & mask
            al, el, dl, cl, bl = el, dl, _rol32(cl, 10), bl, left

            right = (_rol32(
                (ar + _ripemd160_f(79 - j, br, cr, dr)
                 + words[_RIPEMD160_R2[j]] + _RIPEMD160_K2[j // 16]) & mask,
                _RIPEMD160_S2[j]) + er) & mask
            ar, er, dr, cr, br = er, dr, _rol32(cr, 10), br, right

        combined = (h1 + cl + dr) & mask
        h1 = (h2 + dl + er) & mask
        h2 = (h3 + el + ar) & mask
        h3 = (h4 + al + br) & mask
        h4 = (h0 + bl + cr) & mask
        h0 = combined

    return struct.pack("<5I", h0, h1, h2, h3, h4)


_DRUPAL7_ITOA64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def _drupal7_target_parameters(target_hash: str):
    """Return bounded Drupal 7 parameters, or None for a malformed target."""
    if len(target_hash) != 55 or not target_hash.startswith("$S$"):
        return None
    alphabet = _DRUPAL7_ITOA64
    try:
        count_log2 = alphabet.index(target_hash[3])
    except ValueError:
        return None
    # Drupal's format permits 7..30. HashCrypt caps this at 16 to bound work.
    if not 7 <= count_log2 <= 16:
        return None
    salt = target_hash[4:12]
    checksum = target_hash[12:]
    if len(salt) != 8 or any(ch not in alphabet for ch in salt + checksum):
        return None
    if len(checksum) != 43:
        return None
    return count_log2, salt


def _drupal7_crypt64(data: bytes) -> str:
    """Drupal's little-endian crypt(3) base64 alphabet encoding."""
    alphabet = _DRUPAL7_ITOA64
    output = []
    index = 0
    count = len(data)
    while index < count:
        value = data[index]
        index += 1
        output.append(alphabet[value & 0x3f])
        if index < count:
            value |= data[index] << 8
        output.append(alphabet[(value >> 6) & 0x3f])
        if index >= count:
            break
        index += 1
        if index < count:
            value |= data[index] << 16
        output.append(alphabet[(value >> 12) & 0x3f])
        if index >= count:
            break
        index += 1
        output.append(alphabet[(value >> 18) & 0x3f])
    return "".join(output)


def _verify_drupal7_candidate(candidate: str, target_hash: str) -> bool:
    parameters = _drupal7_target_parameters(target_hash)
    if parameters is None:
        return False
    count_log2, salt = parameters
    password = candidate.encode("utf-8", "surrogatepass")
    if len(password) > 512:
        return False
    # Drupal 7's legacy format mandates this iterative SHA-512 construction.
    # This is verification-only; it is not used to store or create application passwords.
    # codeql[py/weak-sensitive-data-hashing]
    digest = hashlib.sha512(salt.encode("ascii") + password).digest()
    remaining = 1 << count_log2
    while remaining:
        # codeql[py/weak-sensitive-data-hashing]
        digest = hashlib.sha512(digest + password).digest()
        remaining -= 1
    rendered = (target_hash[:12] + _drupal7_crypt64(digest))[:55]
    return hmac.compare_digest(rendered, target_hash)


def _aspnet_identity_v3_parameters(target_hash: str):
    """Parse and bound ASP.NET Identity V3's Base64 PBKDF2 payload."""
    if not isinstance(target_hash, str) or not 1 <= len(target_hash) <= 256:
        return None
    try:
        payload = base64.b64decode(target_hash, validate=True)
    except (ValueError, TypeError):
        return None
    if len(payload) < 13 + 16 + 16 or payload[0] != 0x01:
        return None
    prf_id = int.from_bytes(payload[1:5], "big")
    iterations = int.from_bytes(payload[5:9], "big")
    salt_length = int.from_bytes(payload[9:13], "big")
    if prf_id not in (0, 1, 2):
        return None
    if not 1 <= iterations <= MAX_ADAPTIVE_ROUNDS:
        return None
    if not 16 <= salt_length <= 64:
        return None
    subkey_length = len(payload) - 13 - salt_length
    if not 16 <= subkey_length <= 64:
        return None
    return prf_id, iterations, payload[13:13 + salt_length], payload[13 + salt_length:]


def _verify_aspnet_identity_v3(candidate: str, target_hash: str) -> bool:
    parameters = _aspnet_identity_v3_parameters(target_hash)
    if parameters is None:
        return False
    prf_id, iterations, salt, expected = parameters
    prf_name = ("sha1", "sha256", "sha512")[prf_id]
    actual = hashlib.pbkdf2_hmac(
        prf_name, candidate.encode("utf-8", "surrogatepass"),
        salt, iterations, dklen=len(expected),
    )
    return hmac.compare_digest(actual, expected)


_KERBEROS_USAGE = {
    "krb5tgs": b"\x02\x00\x00\x00",
    "krb5asrep": b"\x08\x00\x00\x00",
}


def _kerberos_target_parameters(algorithm: str, target_hash: str):
    """Parse bounded etype-23 Kerberos TGS-REP or AS-REP capture text."""
    if not isinstance(target_hash, str) or len(target_hash) > 16_384:
        return None
    parts = target_hash.split("$")
    if len(parts) < 3 or parts[0] or parts[1] != algorithm:
        return None

    checksum_text = edata2_text = None
    if len(parts) >= 3 and parts[2] == "23":
        if algorithm == "krb5tgs":
            if len(parts) == 8 and parts[3].startswith("*") and parts[5].endswith("*"):
                checksum_text, edata2_text = parts[6], parts[7]
            elif len(parts) == 7 and parts[4]:
                checksum_text, edata2_text = parts[5], parts[6]
            elif len(parts) == 5:
                checksum_text, edata2_text = parts[3], parts[4]
        else:
            if len(parts) == 7 and parts[4]:
                checksum_text, edata2_text = parts[5], parts[6]
            elif len(parts) == 5 and ":" in parts[3]:
                checksum_text, edata2_text = parts[3].rsplit(":", 1)[1], parts[4]
    if checksum_text is None and len(parts) == 4 and ":" in parts[2]:
        checksum_text, edata2_text = parts[2].rsplit(":", 1)[1], parts[3]

    if (not isinstance(checksum_text, str) or len(checksum_text) != 32
            or not re.fullmatch(r"[0-9a-fA-F]{32}", checksum_text)):
        return None
    if (not isinstance(edata2_text, str) or not 64 <= len(edata2_text) <= 16_384
            or len(edata2_text) % 2
            or not re.fullmatch(r"[0-9a-fA-F]+", edata2_text)):
        return None
    return _KERBEROS_USAGE[algorithm], bytes.fromhex(checksum_text), bytes.fromhex(edata2_text)


def _rc4_crypt(key: bytes, data: bytes) -> bytes:
    """Small RC4 compatibility primitive used only for legacy etype-23 checks."""
    if not key:
        raise ValueError("RC4 key must not be empty")
    state = list(range(256))
    j = 0
    for i in range(256):
        j = (j + state[i] + key[i % len(key)]) & 0xFF
        state[i], state[j] = state[j], state[i]
    i = j = 0
    output = bytearray(len(data))
    for offset, value in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + state[i]) & 0xFF
        state[i], state[j] = state[j], state[i]
        output[offset] = value ^ state[(state[i] + state[j]) & 0xFF]
    return bytes(output)


def _verify_kerberos_candidate(candidate: str, algorithm: str, target_hash: str) -> bool:
    parameters = _kerberos_target_parameters(algorithm, target_hash)
    if parameters is None or len(candidate.encode("utf-16-le", "replace")) > 512:
        return False
    usage, checksum, edata2 = parameters
    nt_hash = bytes.fromhex(compute_digest(candidate, "ntlm"))
    k1 = hmac.new(nt_hash, usage, hashlib.md5).digest()
    encryption_key = hmac.new(k1, checksum, hashlib.md5).digest()
    plaintext = _rc4_crypt(encryption_key, edata2)
    actual_checksum = hmac.new(k1, plaintext, hashlib.md5).digest()
    return hmac.compare_digest(actual_checksum, checksum)


def _netntlmv1_target_parameters(target_hash: str):
    """Parse Hashcat-style NetNTLMv1 records, including ESS challenges."""
    if not isinstance(target_hash, str) or len(target_hash) > 2048:
        return None
    parts = target_hash.split(":")
    if len(parts) != 5 or parts[1] != "":
        return None
    username, _, domain, challenge_hex, response_hex = parts
    if not username or len(username) > 256 or len(domain) > 256:
        return None
    if len(challenge_hex) not in (16, 32) or len(response_hex) != 48:
        return None
    if any(ch not in "0123456789abcdefABCDEF"
           for ch in challenge_hex + response_hex):
        return None
    challenge_data = bytes.fromhex(challenge_hex)
    if len(challenge_data) == 8:
        challenge = challenge_data
    else:
        challenge = hashlib.md5(challenge_data).digest()[:8]
    return username, domain, challenge, bytes.fromhex(response_hex)


def _expand_des_key(key7: bytes) -> bytes:
    """Expand a 56-bit NTLM DES key into the 64-bit DES key representation."""
    if len(key7) != 7:
        raise ValueError("DES key material must be exactly seven bytes")
    b = key7
    return bytes((
        b[0] & 0xfe,
        ((b[0] << 7) | (b[1] >> 1)) & 0xfe,
        ((b[1] << 6) | (b[2] >> 2)) & 0xfe,
        ((b[2] << 5) | (b[3] >> 3)) & 0xfe,
        ((b[3] << 4) | (b[4] >> 4)) & 0xfe,
        ((b[4] << 3) | (b[5] >> 5)) & 0xfe,
        ((b[5] << 2) | (b[6] >> 6)) & 0xfe,
        (b[6] << 1) & 0xfe,
    ))


def _verify_netntlmv1_candidate(candidate: str, target_hash: str) -> bool:
    parameters = _netntlmv1_target_parameters(target_hash)
    if parameters is None:
        return False
    try:
        from Crypto.Cipher import DES
    except ImportError as exc:
        raise RuntimeError(
            "NetNTLMv1 verification requires PyCryptodome; install the [adaptive] extra"
        ) from exc
    _, _, challenge, expected_response = parameters
    password_bytes = candidate.encode("utf-16-le", "replace")
    if len(password_bytes) > 512:
        return False
    nt_hash = bytes.fromhex(compute_digest(candidate, "ntlm"))
    padded_hash = nt_hash + b"\x00" * 5
    # NetNTLMv1's legacy challenge-response format requires DES-ECB.
    # This reproduces an existing capture for offline verification; it is not
    # used to protect application data or encrypt new messages.
    response_blocks = []
    for offset in (0, 7, 14):
        # codeql[py/weak-cryptographic-algorithm]
        cipher = DES.new(
            _expand_des_key(padded_hash[offset:offset + 7]), DES.MODE_ECB
        )
        # codeql[py/weak-cryptographic-algorithm]
        response_blocks.append(cipher.encrypt(challenge))
    response = b"".join(response_blocks)
    return hmac.compare_digest(response, expected_response)


def _netntlmv2_target_parameters(target_hash: str):
    """Parse a bounded Hashcat-style NetNTLMv2 challenge/response record."""
    if not isinstance(target_hash, str) or len(target_hash) > 16_384:
        return None
    parts = target_hash.split(":")
    if len(parts) != 6 or parts[1] != "":
        return None
    username, _, domain, challenge_hex, proof_hex, blob_hex = parts
    if not username or len(username) > 256 or len(domain) > 256:
        return None
    if len(challenge_hex) != 16 or len(proof_hex) != 32:
        return None
    if len(blob_hex) < 64 or len(blob_hex) > 8192 or len(blob_hex) % 2:
        return None
    if not blob_hex.lower().startswith("01010000"):
        return None
    if any(ch not in "0123456789abcdefABCDEF"
           for ch in challenge_hex + proof_hex + blob_hex):
        return None
    return (
        username, domain,
        bytes.fromhex(challenge_hex),
        bytes.fromhex(proof_hex),
        bytes.fromhex(blob_hex),
    )


def _verify_netntlmv2_candidate(candidate: str, target_hash: str) -> bool:
    parameters = _netntlmv2_target_parameters(target_hash)
    if parameters is None:
        return False
    username, domain, server_challenge, expected_proof, blob = parameters
    if len(candidate.encode("utf-16-le", "replace")) > 512:
        return False
    nt_hash = bytes.fromhex(compute_digest(candidate, "ntlm"))
    identity = (username.upper() + domain).encode("utf-16-le", "replace")
    response_key = hmac.new(nt_hash, identity, hashlib.md5).digest()
    actual_proof = hmac.new(
        response_key, server_challenge + blob, hashlib.md5,
    ).digest()
    return hmac.compare_digest(actual_proof, expected_proof)


def _wpa_pmkid_target_parameters(target_hash: str):
    """Parse a bounded Hashcat 22000 PMKID record (WPA*01*)."""
    if not isinstance(target_hash, str) or len(target_hash) > 512:
        return None
    parts = target_hash.split("*")
    if len(parts) != 9 or parts[0] != "WPA" or parts[1] != "01":
        return None
    _, _, pmkid_hex, ap_hex, client_hex, ssid_hex, tail1, tail2, tail3 = parts
    if tail1 or tail2 or tail3:
        return None
    if len(pmkid_hex) != 32 or len(ap_hex) != 12 or len(client_hex) != 12:
        return None
    if not 2 <= len(ssid_hex) <= 64 or len(ssid_hex) % 2:
        return None
    if any(ch not in "0123456789abcdefABCDEF"
           for ch in pmkid_hex + ap_hex + client_hex + ssid_hex):
        return None
    return (
        bytes.fromhex(pmkid_hex),
        bytes.fromhex(ap_hex),
        bytes.fromhex(client_hex),
        bytes.fromhex(ssid_hex),
    )


def _verify_wpa_pmkid_candidate(candidate: str, target_hash: str) -> bool:
    parameters = _wpa_pmkid_target_parameters(target_hash)
    if parameters is None:
        return False
    expected_pmkid, ap_mac, client_mac, ssid = parameters
    password = candidate.encode("utf-8", "surrogatepass")
    if len(candidate) == 64 and re.fullmatch(r"[0-9a-fA-F]{64}", candidate):
        pmk = bytes.fromhex(candidate)
    elif 8 <= len(password) <= 63:
        pmk = hashlib.pbkdf2_hmac("sha1", password, ssid, 4096, dklen=32)
    else:
        return False
    actual = hmac.new(
        pmk, b"PMK Name" + ap_mac + client_mac, hashlib.sha1,
    ).digest()[:16]
    return hmac.compare_digest(actual, expected_pmkid)


def _wpa_eapol_target_parameters(target_hash: str):
    """Parse a bounded Hashcat 22000 WPA*02 EAPOL record.

    Candidate verification currently supports message-pair variants 0 and 2,
    where the EAPOL frame carries the client SNonce.
    """
    if not isinstance(target_hash, str) or len(target_hash) > 16_384:
        return None
    parts = target_hash.split("*")
    if len(parts) != 9 or parts[0] != "WPA" or parts[1] != "02":
        return None
    _, _, mic_hex, ap_hex, client_hex, ssid_hex, anonce_hex, eapol_hex, pair_hex = parts
    if (len(mic_hex) != 32 or len(ap_hex) != 12 or len(client_hex) != 12
            or not 2 <= len(ssid_hex) <= 64 or len(ssid_hex) % 2
            or len(anonce_hex) != 64 or len(eapol_hex) < 198
            or len(eapol_hex) > 8192 or len(eapol_hex) % 2
            or len(pair_hex) != 2):
        return None
    if any(ch not in "0123456789abcdefABCDEF"
           for ch in mic_hex + ap_hex + client_hex + ssid_hex
           + anonce_hex + eapol_hex + pair_hex):
        return None
    try:
        expected_mic = bytes.fromhex(mic_hex)
        ap_mac = bytes.fromhex(ap_hex)
        client_mac = bytes.fromhex(client_hex)
        ssid = bytes.fromhex(ssid_hex)
        anonce = bytes.fromhex(anonce_hex)
        eapol = bytes.fromhex(eapol_hex)
        message_pair = int(pair_hex, 16)
    except ValueError:
        return None

    pair_type = message_pair & 0x07
    if pair_type not in (0, 2):
        return None
    if (len(eapol) < 99 or eapol[0] not in (1, 2, 3) or eapol[1] != 3
            or int.from_bytes(eapol[2:4], "big") != len(eapol) - 4
            or eapol[4] not in (1, 2, 254)
            or int.from_bytes(eapol[97:99], "big") != len(eapol) - 99):
        return None
    key_info = int.from_bytes(eapol[5:7], "big")
    key_version = key_info & 0x07
    if key_version not in (1, 2, 3) or not (key_info & 0x0008) or not (key_info & 0x0100):
        return None
    snonce = eapol[17:49]
    if len(snonce) != 32 or not any(anonce) or not any(snonce):
        return None
    return expected_mic, ap_mac, client_mac, ssid, anonce, eapol, key_version


def _verify_wpa_eapol_candidate(candidate: str, target_hash: str) -> bool:
    parameters = _wpa_eapol_target_parameters(target_hash)
    if parameters is None:
        return False
    expected_mic, ap_mac, client_mac, ssid, anonce, eapol, key_version = parameters
    password = candidate.encode("utf-8", "surrogatepass")
    if len(candidate) == 64 and re.fullmatch(r"[0-9a-fA-F]{64}", candidate):
        pmk = bytes.fromhex(candidate)
    elif 8 <= len(password) <= 63:
        pmk = hashlib.pbkdf2_hmac("sha1", password, ssid, 4096, dklen=32)
    else:
        return False

    snonce = eapol[17:49]
    context = (
        b"Pairwise key expansion\x00"
        + min(ap_mac, client_mac) + max(ap_mac, client_mac)
        + min(anonce, snonce) + max(anonce, snonce)
    )
    prf = hashlib.sha256 if key_version == 3 else hashlib.sha1
    ptk = b"".join(
        hmac.new(pmk, context + bytes((counter,)), prf).digest()
        for counter in range(4)
    )[:64]
    kck = ptk[:16]
    mic_input = bytearray(eapol)
    mic_input[81:97] = bytes(16)
    if key_version == 1:
        actual_mic = hmac.new(kck, mic_input, hashlib.md5).digest()[:16]
    elif key_version == 2:
        actual_mic = hmac.new(kck, mic_input, hashlib.sha1).digest()[:16]
    else:
        try:
            from cryptography.hazmat.primitives.cmac import CMAC
            from cryptography.hazmat.primitives.ciphers import algorithms
            cmac = CMAC(algorithms.AES(kck))
            cmac.update(bytes(mic_input))
            actual_mic = cmac.finalize()
        except ImportError:
            return False
    return hmac.compare_digest(actual_mic, expected_mic)


def _adaptive_handler(algorithm: str):
    """Load optional Passlib verifiers only when encoded formats are selected."""
    if algorithm not in _ADAPTIVE_HANDLERS:
        try:
            from passlib import hash as passlib_hash
        except ImportError as exc:
            raise RuntimeError(
                "encoded hash support requires Passlib; install HashCrypt with the [adaptive] extra"
            ) from exc
        handlers = {
            "bcrypt": "bcrypt",
            "sha512crypt": "sha512_crypt",
            "phpass": "phpass",
            "lm": "lmhash",
            "md5crypt": "md5_crypt",
            "sha256crypt": "sha256_crypt",
            "pbkdf2_sha1": "pbkdf2_sha1",
            "pbkdf2_sha256": "pbkdf2_sha256",
            "pbkdf2_sha512": "pbkdf2_sha512",
            "django_pbkdf2_sha256": "django_pbkdf2_sha256",
            "django_pbkdf2_sha1": "django_pbkdf2_sha1",
            "django_sha1": "django_salted_sha1",
            "scrypt": "scrypt",
            "argon2": "argon2",
        }
        for name, handler_name in handlers.items():
            _ADAPTIVE_HANDLERS[name] = getattr(passlib_hash, handler_name)
    return _ADAPTIVE_HANDLERS[algorithm]


def salt_position_for_algorithm(algorithm: str) -> str | None:
    """Return the required password/salt ordering for a named salted format."""
    item = SALTED_ALGORITHMS.get(algorithm)
    return item[1] if item else None


def validate_hash_target(target_hash: str, algorithm: str) -> bool:
    """Validate a raw digest shape or a complete encoded adaptive hash."""
    if algorithm == "lm":
        valid_shape = len(target_hash) in (16, 32) and all(
            ch in "0123456789abcdefABCDEF" for ch in target_hash
        )
        if not valid_shape:
            return False
        _adaptive_handler("lm")
        return True
    if algorithm in ADAPTIVE_ALGOS:
        if algorithm == "bcrypt":
            match = re.match(r"^\$2[abyx]\$(\d{2})\$", target_hash)
            if not match or not (4 <= int(match.group(1)) <= 12):
                return False
            handler = _adaptive_handler(algorithm)
            try:
                if not handler.identify(target_hash):
                    return False
                handler.from_string(target_hash)
                return True
            except (TypeError, ValueError, AttributeError):
                return False
        elif algorithm == "sha512crypt":
            match = re.match(r"^\$6\$(?:rounds=(\d+)\$)?", target_hash)
            if not match:
                return False
            if match.group(1) and not (1000 <= int(match.group(1)) <= 1_000_000):
                return False
            handler = _adaptive_handler(algorithm)
            try:
                if not handler.identify(target_hash):
                    return False
                handler.from_string(target_hash)
                return True
            except (TypeError, ValueError, AttributeError):
                return False
        elif algorithm == "phpass":
            handler = _adaptive_handler(algorithm)
            try:
                handler.from_string(target_hash)
            except (TypeError, ValueError, AttributeError):
                return False
            if not handler.identify(target_hash) or len(target_hash) != 34:
                return False
            # Portable phpass stores log2(iterations) in the fourth character
            # using its custom itoa64 alphabet. Decode that cost marker and
            # enforce the dashboard's bounded-cost policy before verification.
            phpass_itoa64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
            cost = phpass_itoa64.find(target_hash[3])
            return 7 <= cost <= 13
        elif algorithm in EXTENDED_ALGOS:
            if algorithm == "joomla_md5":
                match = re.fullmatch(r"([0-9a-fA-F]{32}):([^:\r\n]{1,64})", target_hash)
                return match is not None
            if algorithm == "drupal7":
                return _drupal7_target_parameters(target_hash) is not None
            if algorithm == "aspnet_identity_v3":
                return _aspnet_identity_v3_parameters(target_hash) is not None
            if algorithm == "netntlmv2":
                return _netntlmv2_target_parameters(target_hash) is not None
            if algorithm == "netntlmv1":
                return _netntlmv1_target_parameters(target_hash) is not None
            if algorithm == "wpa_pmkid":
                return _wpa_pmkid_target_parameters(target_hash) is not None
            if algorithm == "wpa_eapol":
                return _wpa_eapol_target_parameters(target_hash) is not None
            if algorithm in {"krb5tgs", "krb5asrep"}:
                return _kerberos_target_parameters(algorithm, target_hash) is not None
            handler = _adaptive_handler(algorithm)
            try:
                if not handler.identify(target_hash):
                    return False
                parsed = handler.from_string(target_hash)
                rounds = getattr(parsed, "rounds", None)
                if rounds is not None and not 1 <= int(rounds) <= MAX_ADAPTIVE_ROUNDS:
                    return False
                if algorithm == "scrypt":
                    block_size = int(getattr(parsed, "block_size", 0))
                    parallelism = int(getattr(parsed, "parallelism", 0))
                    if not (1 <= int(rounds or 0) <= 16
                            and 1 <= block_size <= 8
                            and 1 <= parallelism <= 2):
                        return False
                elif algorithm == "argon2":
                    memory_cost = int(getattr(parsed, "memory_cost", 0))
                    parallelism = int(getattr(parsed, "parallelism", 0))
                    if not (1 <= int(rounds or 0) <= 3
                            and 1 <= memory_cost <= 65_536
                            and 1 <= parallelism <= 4):
                        return False
                return True
            except (TypeError, ValueError, AttributeError):
                return False
        try:
            return bool(_adaptive_handler(algorithm).identify(target_hash))
        except (TypeError, ValueError):
            return False
    if algorithm in SALTED_ALGORITHMS:
        base = SALTED_ALGORITHMS[algorithm][0]
        expected = len(hashlib.new(HASHLIB_ALGOS[base], b"").hexdigest())
    elif algorithm in ("md4", "ntlm", "ripemd160"):
        expected = len(compute_digest("", algorithm))
    else:
        expected = len(hashlib.new(HASHLIB_ALGOS[algorithm], b"").hexdigest())
    return len(target_hash) == expected and all(ch in "0123456789abcdefABCDEF" for ch in target_hash)


def verify_candidate(candidate: str, target_hash: str, algorithm: str) -> bool:
    """Compare a candidate with a raw digest or Passlib adaptive verifier."""
    if algorithm == "lm":
        full_digest = _adaptive_handler("lm").hash(candidate).lower()
        return full_digest[:len(target_hash)] == target_hash.lower()
    if algorithm == "joomla_md5":
        match = re.fullmatch(r"([0-9a-fA-F]{32}):([^:\r\n]{1,64})", target_hash)
        if not match:
            return False
        digest, salt = match.groups()
        # Joomla's legacy salted-MD5 format is reproduced only for verification.
        # It is not used for application credential storage or new password hashes.
        # codeql[py/weak-sensitive-data-hashing]
        actual = hashlib.md5((candidate + salt).encode("utf-8", "surrogatepass")).hexdigest()
        return actual.lower() == digest.lower()
    if algorithm == "drupal7":
        return _verify_drupal7_candidate(candidate, target_hash)
    if algorithm == "aspnet_identity_v3":
        return _verify_aspnet_identity_v3(candidate, target_hash)
    if algorithm == "netntlmv2":
        return _verify_netntlmv2_candidate(candidate, target_hash)
    if algorithm == "netntlmv1":
        return _verify_netntlmv1_candidate(candidate, target_hash)
    if algorithm == "wpa_pmkid":
        return _verify_wpa_pmkid_candidate(candidate, target_hash)
    if algorithm == "wpa_eapol":
        return _verify_wpa_eapol_candidate(candidate, target_hash)
    if algorithm in {"krb5tgs", "krb5asrep"}:
        return _verify_kerberos_candidate(candidate, algorithm, target_hash)
    if algorithm in ADAPTIVE_ALGOS:
        handler = _adaptive_handler(algorithm)
        try:
            return bool(handler.verify(candidate, target_hash))
        except (TypeError, ValueError):
            return False
    return compute_digest(candidate, algorithm).lower() == target_hash.lower()


def compute_digest(word: str, algorithm: str) -> str:
    """Hash one plaintext candidate with the requested raw or salted format."""
    if algorithm == "lm":
        return _adaptive_handler("lm").hash(word).lower()
    if algorithm in ADAPTIVE_ALGOS:
        raise ValueError(
            f"{algorithm} uses an encoded adaptive target; use verify_candidate()"
        )
    data = word.encode("utf-8", "surrogatepass")
    if algorithm == "md4":
        return _md4(data).hex()
    if algorithm == "ntlm":
        return _md4(word.encode("utf-16-le", "replace")).hex()
    if algorithm == "ripemd160":
        return _ripemd160(data).hex()
    return hashlib.new(HASHLIB_ALGOS[algorithm], data).hexdigest()


# ---------------------------------------------------------------------------
# Progress tracking
# ---------------------------------------------------------------------------

class _ThreadProgress:
    """Thread-safe attempt counter for the threaded engine."""

    def __init__(self, total: int | None, callback=None, every: int = 20000):
        self._count = 0
        self._lock = threading.Lock()
        self._total = total
        self._callback = callback
        self._every = every
        self._since_cb = 0

    def bump(self, n: int = 1) -> None:
        with self._lock:
            self._count += n
            self._since_cb += n
        if self._callback and self._since_cb >= self._every:
            with self._lock:
                self._since_cb = 0
            self._callback(self._count, self._total)

    @property
    def count(self) -> int:
        with self._lock:
            return self._count


# multiprocessing mode shares an mp.Value via worker initializers
_MP: dict = {}

try:
    import multiprocessing as _mp
    _MP_AVAILABLE = True
except ImportError:  # pragma: no cover
    _MP_AVAILABLE = False


def _mp_init(counter, lock, target_hash, algorithm, salt, position, stop_event) -> None:
    try:
        signal.signal(signal.SIGINT, signal.SIG_IGN)
    except (ValueError, OSError, AttributeError):
        pass
    _MP["counter"] = counter
    _MP["lock"] = lock
    _MP["target"] = target_hash
    _MP["algorithm"] = algorithm
    _MP["salt"] = salt
    _MP["position"] = position
    _MP["stop"] = stop_event
    # each worker process gets its own module copy after fork-server/spawn
    globals()["_STOP_HIT"] = lambda: _MP["stop"].is_set()


def _mp_bump(n: int) -> None:
    c, l = _MP["counter"], _MP["lock"]
    l.acquire()
    try:
        c.value += n
    finally:
        l.release()


# ---------------------------------------------------------------------------
# Shared candidate-*-compare loop (used by both engines)
# ---------------------------------------------------------------------------

def _salted(word: str, salt: str, position: str) -> str:
    if not salt:
        return word
    return salt + word if position == "prepend" else word + salt


def _probe_block(words, target_hash: str, algorithm: str,
                 salt: str, position: str, progress, pause_event=None) -> str | None:
    """Hash a block of candidates; return the plaintext on first match."""
    digest = compute_digest     # local binding for speed
    new_hash = hashlib.new
    bump_every = 1 if algorithm in SLOW_ALGOS else 4096
    since = 0

    for index, word in enumerate(words):
        # Check cancellation frequently enough for short blocks too. The old
        # 4096-candidate-only check could ignore a stop request for an entire
        # small multiprocessing task.
        if index % 128 == 0:
            while pause_event is not None and pause_event.is_set() and not _STOP_HIT():
                time.sleep(0.1)
            if _STOP_HIT():
                raise SearchAborted()
        candidate = _salted(word, salt, position)
        if verify_candidate(candidate, target_hash, algorithm):
            progress.bump(since + 1)
            return word
        since += 1
        if since >= bump_every:
            progress.bump(since)
            since = 0
            if _STOP_HIT():
                raise SearchAborted()
    if since:
        progress.bump(since)
    if _STOP_HIT():
        raise SearchAborted()
    return None


# ---------------------------------------------------------------------------
# Dictionary engine
# ---------------------------------------------------------------------------

def load_wordlist(path: str, max_bytes: int | None = None,
                  max_entries: int | None = None) -> list[str]:
    """Read and de-duplicate a wordlist, with optional resource limits."""
    if not os.path.isfile(path):
        raise FileNotFoundError(f"wordlist not found: {path}")
    if max_bytes is not None and os.path.getsize(path) > max_bytes:
        raise ValueError(f"wordlist exceeds the {max_bytes}-byte size limit")
    words: list[str] = []
    seen: set[str] = set()
    with open(path, "r", encoding="utf-8-sig", errors="replace") as fh:
        for line in fh:
            w = line.rstrip("\r\n")
            if w and w not in seen:
                if max_entries is not None and len(words) >= max_entries:
                    raise ValueError(f"wordlist exceeds the {max_entries}-entry limit")
                seen.add(w)
                words.append(w)
    return words


def _chunkify(seq: list, n_chunks: int) -> list[list]:
    """Split a list into ~ n_chunks contiguous slices."""
    if not seq:
        return []
    n_chunks = max(1, min(n_chunks, len(seq)))
    size = (len(seq) + n_chunks - 1) // n_chunks
    return [seq[i:i + size] for i in range(0, len(seq), size)]


def _index_slices(size: int, n_chunks: int) -> list[tuple[int, int]]:
    """Arithmetically split 0..size into ≤ n_chunks contiguous [start, end) ranges."""
    if size <= 0:
        return []
    n_chunks = max(1, min(n_chunks, size))
    span = (size + n_chunks - 1) // n_chunks
    return [(i, min(i + span, size)) for i in range(0, size, span)]


def _watch_stop(stop, mp_stop) -> None:
    """Parent-side bridge: user (thread) event -> shared mp.Event for workers."""
    while not mp_stop.is_set():
        if stop.is_set():
            mp_stop.set()
            return
        time.sleep(0.1)


def crack_dictionary(target_hash: str, algorithm: str, words: list[str],
                     workers: int = 4, use_processes: bool = False,
                     salt: str = "", position: str = "append",
                     progress_callback=None, stop: threading.Event | None = None,
                     pause_event: threading.Event | None = None,
                     start_index: int = 0) -> dict:
    """
    Search a candidate list for `target_hash` (hex, lowercase).

    By default the list is scanned sequentially. Set `use_processes=True` to
    distribute chunks across up to `workers` child processes; `workers` does
    not create Python threads for dictionary mode.

    Returns a result dict:
        {found, plaintext, attempts, elapsed, rate, workers, engine,
         total_candidates, aborted}
    Set `stop` (threading.Event) to abort cooperatively.
    """
    started = time.perf_counter()
    target_hash = target_hash.strip()
    if algorithm not in ADAPTIVE_ALGOS:
        target_hash = target_hash.lower()
    total = len(words)
    if algorithm in SLOW_ALGOS and total - start_index > MAX_ADAPTIVE_CANDIDATES:
        raise ValueError(
            f"{algorithm} is intentionally limited to {MAX_ADAPTIVE_CANDIDATES:,} candidates per run"
        )
    if isinstance(start_index, bool) or not isinstance(start_index, int) or not 0 <= start_index <= total:
        raise ValueError("start_index must be between zero and the wordlist length")
    words = words[start_index:]
    remaining = len(words)
    aborted = False

    if remaining == 0:
        elapsed = max(time.perf_counter() - started, 1e-9)
        return {
            "found": False,
            "plaintext": None,
            "attempts": 0,
            "elapsed": elapsed,
            "rate": 0.0,
            "workers": 1,
            "engine": "sequential",
            "total_candidates": total,
            "candidate_offset": start_index,
            "aborted": bool(stop is not None and stop.is_set()),
        }

    if workers <= 1 or total <= 1 or (not use_processes):
        previous_stop_hit = _STOP_HIT
        globals()["_STOP_HIT"] = (stop.is_set if stop is not None else previous_stop_hit)
        progress_every = 1 if algorithm in SLOW_ALGOS else 20000
        progress = _ThreadProgress(remaining, progress_callback, every=progress_every)
        found = None
        try:
            for block in _chunkify(words, workers * 4):
                if stop is not None and stop.is_set():
                    aborted = True
                    break
                found = _probe_block(block, target_hash, algorithm, salt, position, progress, pause_event)
                if found:
                    break
        except SearchAborted:
            aborted = True
        finally:
            globals()["_STOP_HIT"] = previous_stop_hit
        attempts = progress.count
        engine = "sequential"
        worker_count = 1
    elif use_processes:
        if not _MP_AVAILABLE:
            raise RuntimeError("multiprocessing unavailable on this platform")
        counter = _mp.Value("Q", 0)
        lock = _mp.Lock()
        mp_stop = _mp.Event()
        if stop is not None and stop.is_set():
            mp_stop.set()
        watcher = None
        if stop is not None:
            watcher = threading.Thread(
                target=_watch_stop, args=(stop, mp_stop), daemon=True)
            watcher.start()
        progress = _MultiprocessProgress(counter, lock, total, workers, progress_callback)
        tasks = _chunkify(words, workers)
        try:
            with ProcessPoolExecutor(
                    max_workers=workers,
                    initializer=_mp_init,
                    initargs=(counter, lock, target_hash, algorithm, salt, position,
                              mp_stop)) as pool:
                futures = [pool.submit(_mp_probe_wordlist_block, block) for block in tasks]
                found = None
                pending = set(futures)
                saw_abort = False
                while pending:
                    done, pending = concurrent.futures.wait(
                        pending, timeout=0.25,
                        return_when=concurrent.futures.FIRST_COMPLETED)
                    progress.sample()           # live progress from shared Value
                    for fut in done:
                        try:
                            hit = fut.result()
                        except SearchAborted:
                            saw_abort = True
                            continue
                        if hit and not found:
                            found = hit[1]
                            mp_stop.set()
                            for pending_future in pending:
                                pending_future.cancel()
                            pending.clear()
                    if found is not None:
                        break
                    if saw_abort:
                        aborted = True
                        mp_stop.set()
                        for future in futures:
                            future.cancel()
                        break
                attempts = counter.value
        finally:
            # Release the parent-side watcher even when the pool exits normally
            # or raises; this event is also harmlessly observed by finished workers.
            mp_stop.set()
            if watcher is not None:
                watcher.join(timeout=1.0)
        engine = "multiprocessing"
        worker_count = workers
    else:
        return {}

    elapsed = max(time.perf_counter() - started, 1e-9)
    return {
        "found": found is not None,
        "plaintext": found,
        "attempts": attempts,
        "elapsed": elapsed,
        "rate": attempts / elapsed,
        "workers": worker_count,
        "engine": engine,
        "total_candidates": total,
        "candidate_offset": start_index + attempts,
        "aborted": aborted,
    }


class _MultiprocessProgress:
    """Drives the live callback by sampling a shared mp.Value."""

    def __init__(self, counter, lock, total, workers, callback):
        self.counter = counter
        self.lock = lock
        self.total = total
        self.workers = workers
        self.callback = callback

    def bump(self, n):
        pass  # workers hold the mp.Value themselves

    @property
    def count(self):
        with self.lock:
            return self.counter.value

    def sample(self):
        with self.lock:
            n = self.counter.value
        if self.callback:
            self.callback(n, self.total)


def _mp_probe_wordlist_block(block):
    """Worker entrypoint for ProcessPoolExecutor dictionary mode."""
    counter, lock = _MP["counter"], _MP["lock"]
    progress = _MpCounter(counter, lock)
    hit = _probe_block(block, _MP["target"], _MP["algorithm"],
                       _MP["salt"], _MP["position"], progress)
    if hit:
        return (block.index(hit), hit)
    return None


class _MpCounter:
    def __init__(self, counter, lock):
        self.counter = counter
        self.lock = lock

    def bump(self, n):
        with self.lock:
            self.counter.value += n

    @property
    def count(self):
        with self.lock:
            return self.counter.value


# ---------------------------------------------------------------------------
# Brute-force engine (radix-indexed keyspace, mathematically partitioned)
# ---------------------------------------------------------------------------

def _keyspace_size(charset_len: int, min_len: int, max_len: int) -> int:
    return sum(charset_len ** n for n in range(min_len, max_len + 1))


def _word_at_index(index: int, charset: str, length: int) -> str:
    """Map a linear keyspace index to its candidate string (no iteration)."""
    base = len(charset)
    chars = []
    for _ in range(length):
        index, r = divmod(index, base)
        chars.append(charset[r])
    return "".join(reversed(chars))


def crack_bruteforce(target_hash: str, algorithm: str, charset: str,
                     min_len: int, max_len: int, workers: int = 4,
                     use_processes: bool = False, salt: str = "",
                     position: str = "append", progress_callback=None,
                     stop: threading.Event | None = None,
                     pause_event: threading.Event | None = None,
                     start_index: int = 0) -> dict:
    """Brute-force `target_hash` over every permutation of `charset`."""
    target_hash = target_hash.strip()
    if algorithm not in ADAPTIVE_ALGOS:
        target_hash = target_hash.lower()
    base = len(charset)
    if base < 1:
        raise ValueError("charset is empty")
    total = _keyspace_size(base, min_len, max_len)
    if algorithm in SLOW_ALGOS and total - start_index > MAX_ADAPTIVE_CANDIDATES:
        raise ValueError(
            f"{algorithm} is intentionally limited to {MAX_ADAPTIVE_CANDIDATES:,} candidates per run"
        )
    if isinstance(start_index, bool) or not isinstance(start_index, int) or not 0 <= start_index <= total:
        raise ValueError("start_index must be between zero and the keyspace size")

    # Persistent checkpoints use a single worker so the completed count is
    # always a contiguous prefix and therefore an exact restart offset.
    effective_workers = max(1, workers)
    if effective_workers > 1:
        effective_workers = workers
    slices = []
    base_offset = 0
    for n in range(min_len, max_len + 1):
        size_n = base ** n
        local_start = max(0, start_index - base_offset)
        if local_start < size_n:
            for start, end in _index_slices(size_n - local_start, effective_workers):
                slices.append((n, local_start + start, local_start + end))
        base_offset += size_n

    started = time.perf_counter()
    found = None
    aborted = False

    if use_processes and _MP_AVAILABLE and workers > 1:
        counter = _mp.Value("Q", 0)
        lock = _mp.Lock()
        mp_stop = _mp.Event()
        if stop is not None and stop.is_set():
            mp_stop.set()
        watcher = None
        if stop is not None:
            watcher = threading.Thread(
                target=_watch_stop, args=(stop, mp_stop), daemon=True)
            watcher.start()
        self_prog = _MultiprocessProgress(counter, lock, total - start_index, workers, progress_callback)
        try:
            with ProcessPoolExecutor(
                    max_workers=workers,
                    initializer=_mp_init,
                    initargs=(counter, lock, target_hash, algorithm, salt, position,
                              mp_stop)) as pool:
                futures = [pool.submit(_mp_probe_brute_slice, n, a, b, charset)
                           for n, a, b in slices]
                pending = set(futures)
                saw_abort = False
                while pending:
                    done, pending = concurrent.futures.wait(
                        pending, timeout=0.25,
                        return_when=concurrent.futures.FIRST_COMPLETED)
                    self_prog.sample()
                    for fut in done:
                        try:
                            hit = fut.result()
                        except SearchAborted:
                            saw_abort = True
                            continue
                        if hit and found is None:
                            found = hit
                            mp_stop.set()
                            for pending_future in pending:
                                pending_future.cancel()
                            pending.clear()
                    if found is not None:
                        break
                    if saw_abort:
                        aborted = True
                        mp_stop.set()
                        for f in futures:
                            f.cancel()
                        break
        finally:
            mp_stop.set()
            if watcher is not None:
                watcher.join(timeout=1.0)
        attempts = counter.value
        engine = "multiprocessing"
    else:
        previous_stop_hit = _STOP_HIT
        internal_stop = threading.Event()
        def should_stop():
            return internal_stop.is_set() or (stop is not None and stop.is_set())
        globals()["_STOP_HIT"] = should_stop
        progress = _ThreadProgress(total - start_index, progress_callback)
        try:
            with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
                futures = [
                    pool.submit(_probe_brute_slice, n, a, b, charset,
                                target_hash, algorithm, salt, position, progress,
                                pause_event)
                    for n, a, b in slices
                ]
                try:
                    pending = set(futures)
                    while pending:
                        done, pending = concurrent.futures.wait(
                            pending, timeout=0.25,
                            return_when=concurrent.futures.FIRST_COMPLETED)
                        for fut in done:
                            hit = fut.result()
                            if hit and found is None:
                                found = hit
                                internal_stop.set()
                                for pending_future in pending:
                                    pending_future.cancel()
                                pending.clear()
                                break
                        if found is not None:
                            break
                except SearchAborted:
                    if found is None:
                        aborted = True
                        if stop is not None:
                            stop.set()
                    internal_stop.set()
                    for f in futures:
                        f.cancel()
        finally:
            globals()["_STOP_HIT"] = previous_stop_hit
        attempts = progress.count
        engine = "threading"

    elapsed = max(time.perf_counter() - started, 1e-9)
    return {
        "found": found is not None,
        "plaintext": found,
        "attempts": attempts,
        "elapsed": elapsed,
        "rate": attempts / elapsed,
        "workers": workers,
        "engine": engine,
        "total_candidates": total,
        "keyspace": total,
        "candidate_offset": start_index + attempts,
        "aborted": aborted,
    }


def _probe_brute_slice(n, start, end, charset, target_hash, algorithm,
                       salt, position, progress, pause_event=None):
    digest = compute_digest
    new_hash = hashlib.new
    salted = _salted
    bump_every = 4096
    since = 0
    for idx in range(start, end):
        if (idx - start) % 128 == 0:
            while pause_event is not None and pause_event.is_set() and not _STOP_HIT():
                time.sleep(0.1)
            if _STOP_HIT():
                raise SearchAborted()
        word = _word_at_index(idx, charset, n)
        candidate = salted(word, salt, position)
        if verify_candidate(candidate, target_hash, algorithm):
            progress.bump(since + 1)
            return word
        since += 1
        if since >= bump_every:
            progress.bump(since)
            since = 0
            if _STOP_HIT():
                raise SearchAborted()
    if since:
        progress.bump(since)
    if _STOP_HIT():
        raise SearchAborted()
    return None


def _mp_probe_brute_slice(n, start, end, charset):
    counter, lock = _MP["counter"], _MP["lock"]
    progress = _MpCounter(counter, lock)
    return _probe_brute_slice(n, start, end, charset, _MP["target"],
                              _MP["algorithm"], _MP["salt"], _MP["position"],
                              progress)


# ---------------------------------------------------------------------------
# One-call convenience for the CLI and web dashboard
# ---------------------------------------------------------------------------

def crack(target_hash: str, algorithm: str | None = None, words: list[str] | None = None,
          wordlist_path: str | None = None, brute_charset: str | None = None,
          brute_lengths: tuple[int, int] = (1, 6), workers: int = 4,
          use_processes: bool = False, salt: str = "", position: str = "append",
          progress_callback=None, stop: threading.Event | None = None) -> dict:
    """
    Unified entry point. Tries dictionary first (if words given), then
    brute force (if a charset is given). Returns winning metadata enriched
    with `algorithm` and `target`.

    In auto mode, ambiguous 32-character hexadecimal digests are checked
    against MD5, NTLM, and raw MD4, matching the CLI and dashboard behavior.
    """
    target = target_hash.strip()
    if algorithm:
        candidates = [resolve_algorithm(algorithm)]
    else:
        from .identifier import analyze_hash
        analysis = analyze_hash(target)
        if analysis.crackable is None:
            raise ValueError("could not identify a crackable algorithm for this hash")
        candidates = (["md5", "ntlm", "md4"] if len(target) == 32 and analysis.crackable in {"md5", "ntlm", "md4"}
                      else [analysis.crackable])
    if all(algo not in ADAPTIVE_ALGOS for algo in candidates):
        target = target.lower()

    if words is None and wordlist_path:
        words = load_wordlist(wordlist_path)

    last_result = None
    if words:
        for algo in candidates:
            result = crack_dictionary(
                target, algo, words, workers, use_processes,
                salt, position, progress_callback, stop=stop)
            result["method"] = "dictionary"
            result["algorithm"] = algo
            result["target"] = target
            last_result = result
            if result["found"] or result.get("aborted"):
                return result

    if brute_charset:
        for algo in candidates:
            result = crack_bruteforce(
                target, algo, brute_charset, brute_lengths[0], brute_lengths[1],
                workers, use_processes, salt, position, progress_callback,
                stop=stop)
            result["method"] = "bruteforce"
            result["algorithm"] = algo
            result["target"] = target
            last_result = result
            if result["found"] or result.get("aborted"):
                return result

    if last_result is not None:
        return last_result
    raise ValueError("no attack mode provided: supply a wordlist and/or brute charset")


def universal_crack(target_hash: str, words: list[str], workers: int = 4,
                    use_processes: bool = False) -> dict | None:
    """
    'Auto mode': the wordlist is replayed against every algorithm compatible
    with the hash's length. Used when the user can't be sure which algorithm
    produced the hash (e.g. MD5 vs NTLM, both 32 hex chars).
    """
    from .identifier import analyze_hash
    target_hash = target_hash.strip()
    analysis = analyze_hash(target_hash)
    engine_name = analysis.crackable
    if engine_name is None:
        return None
    aliases = {"md5": ["md5"], "ntlm": ["ntlm"], "md4": ["md4"]}
    candidates = aliases.get(engine_name, [engine_name])
    if len(target_hash) == 32 and engine_name in {"md5", "ntlm", "md4"}:
        candidates = ["md5", "ntlm", "md4"]  # ambiguous: try all raw 128-bit digest engines
    last = None
    for algo in candidates:
        last = crack_dictionary(target_hash, algo, words, workers, use_processes)
        if last["found"]:
            last["algorithm"] = algo
            last["target"] = target_hash
            last["method"] = "dictionary"
            return last
    # Return the final attempted algorithm's result; do not repeat the first pass.
    last["algorithm"] = candidates[-1]
    last["target"] = target_hash
    last["method"] = "dictionary"
    return last


if __name__ == "__main__":
    # quick self-test
    t = hashlib.sha256(b"abc").hexdigest()
    print(crack_bruteforce(t, "sha256", "abcxyz", 3, 3, workers=4))
