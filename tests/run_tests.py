
"""
Self-test suite for HashCrypt. Run: python3 tests/run_tests.py
Exercises all 4 phases: identification, engines, storage, and MD4 fallback.
"""

import base64
import csv
import hashlib
import hmac
import io
import struct
import json
import os
import re
import sqlite3
import sys
import tempfile
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
import time
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hashcrypt import cracker, identifier, storage, hashlist, webapp

# This suite exercises the retained legacy Flask template and API behavior.
# The Astro delivery path has separate integration tests in test_web_frontend.py.
if webapp.Flask is not None:
    webapp._ASTRO_DIST_DIR = Path(__file__).resolve().parent / "__missing_astro_bundle_fixture__"

PASS, FAIL = 0, 0


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [ok] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name} {detail}")


def t_identifier():
    print("- Phase 1: identification")
    cases = [
        ("8621ffdbc5698829397d97767ac13db3", "MD5", 32),
        ("af8978b1797b72acfff9595a5a2a373ec3d9106d", "SHA-1", 40),
        ("a9c43be948c5cabd56ef2bacffb77cdaa5eec49dd5eb0cc4129cf3eda5f0e74c", "SHA-256", 64),
        ("cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
         "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e", "SHA-512", 128),
        ("$2a$10$abcdefghijklmnopqrstuvABCDEFGHIJKLMNOPQRSTUVWXYZ01234", "bcrypt", 0),
        ("$6$rounds=4096$salt$" + "a" * 86, "SHA-512 crypt (Unix $6$)", 0),
        ("$NT$" + "0" * 32, "NTLM (hashcat $NT$ form)", 0),
    ]

    for h, expected, elen in cases:
        a = identifier.analyze_hash(h)
        check(f"{expected} recognized", a.best == expected, f"got {a.best}")
        if elen:
            check(f"{expected} length", a.length == elen)

    phpass_p = identifier.analyze_hash("$P$8ohUJ.1sdFw09/bMaAQPTGDNi2BIUt1")
    check("standard phpass $P$ signature is identified",
          phpass_p.best == "phpass")
    phpass_h = identifier.analyze_hash("$H$8ohUJ.1sdFw09/bMaAQPTGDNi2BIUt1")
    check("portable phpass $H$ signature is identified",
          phpass_h.best == "phpass")

    valid_bcrypt_x = identifier.analyze_hash(
        "$2x$10$abcdefghijklmnopqrstuvABCDEFGHIJKLMNOPQRSTUVWXYZ01234")
    check("legacy bcrypt 2x prefix is recognized",
          valid_bcrypt_x.best == "bcrypt")
    invalid_bcrypt_alphabet = identifier.analyze_hash(
        "$2a$10$" + "A" * 21 + "_" + "B" * 31)
    check("bcrypt rejects characters outside its alphabet",
          invalid_bcrypt_alphabet.best != "bcrypt")
    invalid_bcrypt_cost = identifier.analyze_hash(
        "$2a$99$" + "A" * 53)
    check("bcrypt rejects out-of-range cost values",
          invalid_bcrypt_cost.best != "bcrypt")

    dcc2 = identifier.analyze_hash(
        "$DCC2$10240#tom#domain#e4e938d12fe5974dc42a90120bd9c90f")
    check("complete DCC2 structure is identified",
          dcc2.best == "MS Cache 2 (DCC2)")
    malformed_dcc2 = identifier.analyze_hash(
        "$DCC2$10240#tom#e4e938d12fe5974dc42a90120bd9c9")
    check("truncated DCC2 digest is not identified",
          malformed_dcc2.best != "MS Cache 2 (DCC2)")

    eapol_probe = bytearray(99)
    eapol_probe[0:4] = b"\x02\x03\x00\x5f"
    eapol_probe[4] = 2
    eapol_probe[5:7] = (0x010A).to_bytes(2, "big")
    eapol_probe[17:49] = b"\x01" * 32
    wpa_eapol_probe = (
        "WPA*02*" + "a" * 32 + "*" + "001122334455" + "*"
        + "66778899aabb" + "*48617368*" + "b" * 64 + "*"
        + eapol_probe.hex() + "*00"
    )
    recognition_only_cases = [
        ("$1$salt$" + "a" * 22, "MD5 crypt (md5crypt, Unix $1$)"),
        ("$5$salt$" + "a" * 43, "SHA-256 crypt (Unix $5$)"),
        ("$pbkdf2-sha1$1000$c2FsdA$" + "A" * 28, "PBKDF2-SHA1"),
        ("$pbkdf2-sha256$1000$c2FsdA$" + "A" * 44, "PBKDF2-SHA256"),
        ("$pbkdf2-sha512$1000$c2FsdA$" + "A" * 88, "PBKDF2-SHA512"),
        ("$y$j9T$salt$" + "a" * 43, "yescrypt"),
        ("pbkdf2_sha256$260000$salt$" + "A" * 44, "Django PBKDF2-SHA256"),
        ("pbkdf2_sha1$100000$salt$" + "A" * 28, "Django PBKDF2-SHA1"),
        ("sha1$salt$" + "a" * 40, "Django SHA-1"),
        ("$S$D12345678" + "a" * 43, "Drupal 7"),
        ("a" * 32 + ":salt", "Joomla salted MD5"),
        ("AQAAAA" + "A" * 40, "ASP.NET Identity V3"),
        ("$scrypt$ln=15,r=8,p=1$c2FsdA$" + "A" * 32, "scrypt"),
        ("$argon2id$v=19$m=65536,t=2,p=1$c2FsdA$" + "A" * 32, "Argon2 (id|i|d)"),
        ("user::DOMAIN:" + "a" * 16 + ":" + "b" * 48, "NetNTLMv1"),
        ("user::DOMAIN:" + "a" * 16 + ":" + "b" * 32
         + ":" + "01010000" + "0" * 56, "NetNTLMv2"),
        ("$krb5tgs$23$user$realm$spn$" + "a" * 32 + "$" + "b" * 64, "Kerberos 5 TGS-REP"),
        ("$krb5asrep$23$user@REALM:" + "a" * 64, "Kerberos 5 AS-REP"),
        ("WPA*01*" + "a" * 32 + "*" + "b" * 12 + "*" + "c" * 12 + "*" + "64" * 4 + "***", "WPA PMKID (22000)"),
        (wpa_eapol_probe, "WPA EAPOL (22000)"),
    ]
    newly_searchable = {
        "MD5 crypt (md5crypt, Unix $1$)": "md5crypt",
        "SHA-256 crypt (Unix $5$)": "sha256crypt",
        "PBKDF2-SHA1": "pbkdf2_sha1",
        "PBKDF2-SHA256": "pbkdf2_sha256",
        "PBKDF2-SHA512": "pbkdf2_sha512",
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
    }
    for sample, expected in recognition_only_cases:
        result = identifier.analyze_hash(sample)
        expected_engine = newly_searchable.get(expected)
        check(f"format identification and capability: {expected}",
              result.best == expected and result.crackable == expected_engine,
              f"got {result.best}, crackable={result.crackable}")

    # Matching digest length without a hexadecimal digest must not select
    # a built-in cracking engine.
    non_hex = identifier.analyze_hash("g" * 64)
    check("non-hex digest is not marked crackable",
          non_hex.crackable is None)
    valid_hex = identifier.analyze_hash("a" * 64)
    check("hex digest retains a candidate engine",
          valid_hex.crackable == "sha256")
    check("CLI output labels identification scores as heuristic",
          "not probabilities" in str(valid_hex))

    # Length/charset fingerprints are weak evidence, not calibrated
    # probabilities. Only complete structural formats should score highly.
    for sample in ("a" * 32, "a" * 40, "a" * 56, "a" * 64,
                   "a" * 96, "a" * 128):
        heuristic = identifier.analyze_hash(sample)
        check(f"length-only candidates stay low confidence ({len(sample)})",
              bool(heuristic.candidates)
              and max(score for _, score in heuristic.candidates) <= 0.60)
    structural_bcrypt = identifier.analyze_hash(
        "$2a$10$abcdefghijklmnopqrstuvABCDEFGHIJKLMNOPQRSTUVWXYZ01234")
    check("complete structural formats retain high confidence",
          structural_bcrypt.candidates[0][1] >= 0.95)

    argon2 = identifier.analyze_hash(
        "$argon2id$v=19$m=65536,t=2,p=1$c2FsdA$aGFzaA")
    check("complete Argon2 PHC string is identified",
          argon2.best == "Argon2 (id|i|d)")
    malformed_argon2 = identifier.analyze_hash("$argon2id$not-a-valid-record")
    check("incomplete Argon2 prefix is not treated as a valid format",
          malformed_argon2.best != "Argon2 (id|i|d)")

    # A bare family marker is not a complete structured hash.
    for marker, label in [
        ("$pbkdf2$", "PBKDF2"),
        ("$pbkdf2-sha256$", "PBKDF2"),
        ("$scram$", "SCRAM"),
        ("$mysql$", "MySQL hash"),
        ("$mysql41$", "MySQL hash"),
        ("$blowfish$", "Blowfish/Eggdrop"),
    ]:
        check(f"bare {label} marker is not identified",
              identifier.analyze_hash(marker).best != label)

    pbkdf2 = identifier.analyze_hash(
        "$pbkdf2-sha256$29000$c2FsdA$Y2hlY2tzdW0")
    check("complete PBKDF2 structure is identified",
          pbkdf2.best == "PBKDF2-SHA256")
    malformed_pbkdf2 = identifier.analyze_hash(
        "$pbkdf2-sha256$not-a-round-count$c2FsdA$Y2hlY2tzdW0")
    check("malformed PBKDF2 rounds are not identified",
          malformed_pbkdf2.best != "PBKDF2")

    scram = identifier.analyze_hash(
        "SCRAM-SHA-256$4096:c2FsdA==$c3RvcmVk:a2V5")
    check("complete SCRAM-SHA-256 structure is identified",
          scram.best == "SCRAM-SHA-256")
    malformed_scram = identifier.analyze_hash(
        "SCRAM-SHA-256$rounds:salt$stored:server")
    check("malformed SCRAM iteration count is not identified",
          malformed_scram.best != "SCRAM-SHA-256")

    mysql41 = identifier.analyze_hash("*" + "A" * 40)
    check("MySQL 4.1+ structure is identified",
          mysql41.best == "MySQL 4.1+")
    malformed_mysql41 = identifier.analyze_hash("*" + "A" * 39)
    check("truncated MySQL 4.1+ hash is not identified",
          malformed_mysql41.best != "MySQL 4.1+")

    md5crypt = identifier.analyze_hash("$1$salt1234$" + "a" * 22)
    check("complete md5crypt structure is identified",
          md5crypt.best == "MD5 crypt (md5crypt, Unix $1$)")
    malformed_md5crypt = identifier.analyze_hash("$1$salt$" + "a" * 21)
    check("md5crypt with truncated checksum is not identified",
          malformed_md5crypt.best != "MD5 crypt (md5crypt, Unix $1$)")

    sha256crypt = identifier.analyze_hash(
        "$5$salt$" + "a" * 43)
    check("complete sha256crypt structure is identified",
          sha256crypt.best == "SHA-256 crypt (Unix $5$)")
    malformed_sha256crypt = identifier.analyze_hash(
        "$5$salt$" + "a" * 42)
    check("sha256crypt with truncated checksum is not identified",
          malformed_sha256crypt.best != "SHA-256 crypt (Unix $5$)")

    sha512crypt = identifier.analyze_hash(
        "$6$rounds=5000$salt$" + "a" * 86)
    check("complete sha512crypt rounds structure is identified",
          sha512crypt.best == "SHA-512 crypt (Unix $6$)")
    malformed_sha512crypt = identifier.analyze_hash(
        "$6$salt$" + "a" * 85)
    check("sha512crypt with truncated checksum is not identified",
          malformed_sha512crypt.best != "SHA-512 crypt (Unix $6$)")

    apr1 = identifier.analyze_hash("$apr1$salt$" + "a" * 22)
    check("complete APR1 structure is identified",
          apr1.best == "MD5 crypt (APR1, Apache)")
    malformed_apr1 = identifier.analyze_hash("$apr1$salt$" + "a" * 21)
    check("APR1 with truncated checksum is not identified",
          malformed_apr1.best != "MD5 crypt (APR1, Apache)")


def t_engines():
    print("- Phase 2: cracking engines")

    # Friendly names must normalize to the same engine keys as canonical names.
    for supplied, expected in (
        ("SHA-1", "sha1"), ("SHA-224", "sha224"),
        ("SHA-256", "sha256"), ("SHA-384", "sha384"),
        ("SHA-512", "sha512"), ("SHA-512/224", "sha512_224"),
        ("SHA-512/256", "sha512_256"), ("RIPEMD-160", "ripemd160"),
        ("rmd160", "ripemd160"), ("SHA3-224", "sha3_224"),
        ("SHA3-256", "sha3_256"), ("SHA3-384", "sha3_384"),
        ("SHA3-512", "sha3_512"), ("BLAKE2b-512", "blake2b"),
        ("BLAKE2s-256", "blake2s"), ("NTLM", "ntlm"),
        ("sha_256", "sha256"), ("sha3_256", "sha3_256"),
        ("md5_pass_salt", "md5_pass_salt"),
        ("md5_salt_pass", "md5_salt_pass"),
        ("sha1_pass_salt", "sha1_pass_salt"),
        ("sha1_salt_pass", "sha1_salt_pass"),
        ("sha256_pass_salt", "sha256_pass_salt"),
        ("sha256_salt_pass", "sha256_salt_pass"),
        ("sha512_pass_salt", "sha512_pass_salt"),
        ("sha512_salt_pass", "sha512_salt_pass"),
        ("bcrypt", "bcrypt"), ("sha512crypt", "sha512crypt"),
        ("phpass", "phpass"), ("lm", "lm"),
        ("md5crypt", "md5crypt"), ("sha256crypt", "sha256crypt"),
        ("pbkdf2_sha1", "pbkdf2_sha1"),
        ("pbkdf2_sha256", "pbkdf2_sha256"),
        ("pbkdf2_sha512", "pbkdf2_sha512"),
        ("PBKDF2-HMAC-SHA1", "pbkdf2_sha1"),
        ("PBKDF2-HMAC-SHA256", "pbkdf2_sha256"),
        ("PBKDF2-HMAC-SHA512", "pbkdf2_sha512"),
        ("django_pbkdf2_sha256", "django_pbkdf2_sha256"),
        ("django_pbkdf2_sha1", "django_pbkdf2_sha1"),
        ("django_sha1", "django_sha1"), ("joomla", "joomla_md5"),
        ("joomla_md5", "joomla_md5"),
        ("scrypt", "scrypt"), ("argon2", "argon2"), ("argon2id", "argon2"),
        ("drupal7", "drupal7"),
        ("aspnet_identity_v3", "aspnet_identity_v3"),
        ("aspnet", "aspnet_identity_v3"),
        ("netntlmv2", "netntlmv2"),
        ("netntlmv1", "netntlmv1"),
        ("wpa_pmkid", "wpa_pmkid"), ("wpa", "wpa_pmkid"),
        ("WPA PMKID (22000)", "wpa_pmkid"),
        ("krb5tgs", "krb5tgs"), ("Kerberos 5 TGS-REP", "krb5tgs"),
        ("krb5asrep", "krb5asrep"), ("Kerberos 5 AS-REP", "krb5asrep"),
    ):
        try:
            resolved = cracker.resolve_algorithm(supplied)
        except ValueError:
            resolved = None
        check(f"algorithm alias {supplied} resolves",
              resolved == expected, f"got {resolved}")
    # Passlib-backed formats and built-in structured verifiers are search-only.
    from passlib import hash as passlib_hash
    encoded_cases = (
        ("md5crypt", "md5_crypt", {"salt": "salt1234"}),
        ("sha256crypt", "sha256_crypt", {"salt": "salt1234", "rounds": 1000}),
        ("pbkdf2_sha1", "pbkdf2_sha1", {"salt": b"salt1234", "rounds": 1000}),
        ("pbkdf2_sha256", "pbkdf2_sha256", {"salt": b"salt1234", "rounds": 1000}),
        ("pbkdf2_sha512", "pbkdf2_sha512", {"salt": b"salt1234", "rounds": 1000}),
        ("django_pbkdf2_sha256", "django_pbkdf2_sha256", {"salt": "salt1234", "rounds": 1000}),
        ("django_pbkdf2_sha1", "django_pbkdf2_sha1", {"salt": "salt1234", "rounds": 1000}),
        ("django_sha1", "django_salted_sha1", {"salt": "salt1234"}),
        ("scrypt", "scrypt", {
            "salt": b"salt1234", "rounds": 14, "block_size": 8, "parallelism": 1,
        }),
        ("argon2", "argon2", {
            "salt": b"salt1234", "rounds": 2, "memory_cost": 65536, "parallelism": 2,
        }),
    )
    for algorithm, handler_name, settings in encoded_cases:
        handler = getattr(passlib_hash, handler_name)
        encoded = handler.using(**settings).hash("hashcrypt-format-test")
        check(f"{algorithm} validates its encoded target",
              cracker.validate_hash_target(encoded, algorithm))
        result = cracker.crack_dictionary(
            encoded, algorithm, ["definitely-wrong", "hashcrypt-format-test"],
            workers=1,
        )
        check(f"{algorithm} dictionary candidate verification",
              result.get("found") and result.get("plaintext") == "hashcrypt-format-test",
              str(result))
        check(f"{algorithm} rejects a wrong candidate",
              not cracker.verify_candidate("definitely-wrong", encoded, algorithm))

    pbkdf2_cap_target = passlib_hash.pbkdf2_sha256.using(
        salt=b"salt1234", rounds=1000,
    ).hash("hashcrypt-format-test")
    pbkdf2_over_limit = pbkdf2_cap_target.replace(
        "$1000$", "$1000001$", 1,
    )
    check("PBKDF2 rejects encoded rounds above the work-factor ceiling",
          not cracker.validate_hash_target(pbkdf2_over_limit, "pbkdf2_sha256"))

    sha256crypt_cap_target = passlib_hash.sha256_crypt.using(
        salt="salt1234", rounds=1000,
    ).hash("hashcrypt-format-test")
    sha256crypt_over_limit = sha256crypt_cap_target.replace(
        "$5$rounds=1000$", "$5$rounds=1000001$", 1,
    )
    check("SHA-256-crypt rejects encoded rounds above the work-factor ceiling",
          not cracker.validate_hash_target(sha256crypt_over_limit, "sha256crypt"))

    scrypt_cap_target = passlib_hash.scrypt.using(
        salt=b"salt1234", rounds=14, block_size=8, parallelism=1,
    ).hash("hashcrypt-format-test")
    scrypt_over_limit = scrypt_cap_target.replace("ln=14", "ln=17", 1)
    check("scrypt rejects excessive memory-cost parameters",
          not cracker.validate_hash_target(scrypt_over_limit, "scrypt"))

    argon2_cap_target = passlib_hash.argon2.using(
        salt=b"salt1234", rounds=2, memory_cost=65536, parallelism=2,
    ).hash("hashcrypt-format-test")
    argon2_over_limit = argon2_cap_target.replace("m=65536", "m=131072", 1)
    check("Argon2 rejects memory cost above 65,536 KiB",
          not cracker.validate_hash_target(argon2_over_limit, "argon2"))

    # Fixed Drupal 7 vector from the documented $S$ SHA-512 stretching scheme.
    drupal7_target = "$S$5salt12341zDM9SJXzT3my1FDohdKj5WkfpDpl0yrQ96sinG0B3T"
    check("Drupal 7 validates a complete $S$ target",
          cracker.validate_hash_target(drupal7_target, "drupal7"))
    check("Drupal 7 verifies its known candidate",
          cracker.verify_candidate("hashcrypt-format-test", drupal7_target, "drupal7"))
    check("Drupal 7 rejects an incorrect candidate",
          not cracker.verify_candidate("definitely-wrong", drupal7_target, "drupal7"))
    drupal7_over_limit = drupal7_target[:3] + "F" + drupal7_target[4:]
    check("Drupal 7 rejects log2 work factors above 16",
          not cracker.validate_hash_target(drupal7_over_limit, "drupal7"))
    drupal7_result = cracker.crack_dictionary(
        drupal7_target, "drupal7",
        ["definitely-wrong", "hashcrypt-format-test"], workers=1,
    )
    check("Drupal 7 dictionary candidate verification",
          drupal7_result.get("found")
          and drupal7_result.get("plaintext") == "hashcrypt-format-test",
          str(drupal7_result))

    aspnet_targets = {}
    for prf_id, prf_name in enumerate(("sha1", "sha256", "sha512")):
        aspnet_salt = b"HashCryptSalt123"
        aspnet_password = b"hashcrypt-format-test"
        aspnet_iterations = 1000
        aspnet_subkey = hashlib.pbkdf2_hmac(
            prf_name, aspnet_password, aspnet_salt, aspnet_iterations, dklen=32,
        )
        aspnet_payload = (
            b"\x01"
            + struct.pack(">III", prf_id, aspnet_iterations, len(aspnet_salt))
            + aspnet_salt + aspnet_subkey
        )
        aspnet_target = base64.b64encode(aspnet_payload).decode("ascii")
        aspnet_targets[prf_id] = aspnet_target
        check(f"ASP.NET Identity V3 validates PRF {prf_name}",
              cracker.validate_hash_target(aspnet_target, "aspnet_identity_v3"))
        check(f"ASP.NET Identity V3 verifies PRF {prf_name}",
              cracker.verify_candidate(
                  "hashcrypt-format-test", aspnet_target, "aspnet_identity_v3",
              ))
        check(f"ASP.NET Identity V3 rejects wrong PRF {prf_name} candidate",
              not cracker.verify_candidate(
                  "definitely-wrong", aspnet_target, "aspnet_identity_v3",
              ))

    aspnet_dictionary = cracker.crack_dictionary(
        aspnet_targets[1], "aspnet_identity_v3",
        ["definitely-wrong", "hashcrypt-format-test"], workers=1,
    )
    check("ASP.NET Identity V3 dictionary candidate verification",
          aspnet_dictionary.get("found")
          and aspnet_dictionary.get("plaintext") == "hashcrypt-format-test",
          str(aspnet_dictionary))

    aspnet_bad_prf = bytearray(base64.b64decode(aspnet_targets[1]))
    aspnet_bad_prf[4] = 3
    check("ASP.NET Identity V3 rejects unknown PRF identifiers",
          not cracker.validate_hash_target(
              base64.b64encode(aspnet_bad_prf).decode("ascii"),
              "aspnet_identity_v3",
          ))
    aspnet_bad_iterations = bytearray(base64.b64decode(aspnet_targets[1]))
    aspnet_bad_iterations[5:9] = struct.pack(">I", 1_000_001)
    check("ASP.NET Identity V3 rejects excessive PBKDF2 iterations",
          not cracker.validate_hash_target(
              base64.b64encode(aspnet_bad_iterations).decode("ascii"),
              "aspnet_identity_v3",
          ))

    netntlm_password = "hashcrypt-format-test"
    # Precomputed legacy protocol vector; tests do not generate HMAC-MD5 responses.
    netntlm_target = (
        "hashcrypt-user::HASHCRYPT:0123456789abcdef:"
        "ec214047ffced2db04cd758150d52f5d:"
        "0101000000000000010203040506070811121314151617180000000000000000"
    )
    check("NetNTLMv2 validates a complete challenge-response record",
          cracker.validate_hash_target(netntlm_target, "netntlmv2"))
    check("NetNTLMv2 verifies its candidate",
          cracker.verify_candidate(netntlm_password, netntlm_target, "netntlmv2"))
    check("NetNTLMv2 rejects a wrong candidate",
          not cracker.verify_candidate("definitely-wrong", netntlm_target, "netntlmv2"))
    netntlm_dictionary = cracker.crack_dictionary(
        netntlm_target, "netntlmv2",
        ["definitely-wrong", netntlm_password], workers=1,
    )
    check("NetNTLMv2 dictionary candidate verification",
          netntlm_dictionary.get("found")
          and netntlm_dictionary.get("plaintext") == netntlm_password,
          str(netntlm_dictionary))
    check("NetNTLMv2 rejects malformed capture records",
          not cracker.validate_hash_target(
              netntlm_target.rsplit(":", 1)[0] + ":xyz", "netntlmv2",
          ))

    wpa_password = "hashcrypt-wifi-pass"
    wpa_ssid = b"HashCrypt"
    wpa_ap = bytes.fromhex("001122334455")
    wpa_client = bytes.fromhex("66778899aabb")
    wpa_pmk = hashlib.pbkdf2_hmac(
        "sha1", wpa_password.encode("utf-8"), wpa_ssid, 4096, dklen=32,
    )
    wpa_pmkid = hmac.new(
        wpa_pmk, b"PMK Name" + wpa_ap + wpa_client, hashlib.sha1,
    ).digest()[:16]
    wpa_target = (
        "WPA*01*" + wpa_pmkid.hex() + "*"
        + wpa_ap.hex() + "*" + wpa_client.hex() + "*"
        + wpa_ssid.hex() + "***"
    )
    check("WPA PMKID validates a complete 22000 record",
          cracker.validate_hash_target(wpa_target, "wpa_pmkid"))
    check("WPA PMKID verifies its passphrase",
          cracker.verify_candidate(wpa_password, wpa_target, "wpa_pmkid"))
    check("WPA PMKID accepts a raw 64-hex pre-shared key",
          cracker.verify_candidate(wpa_pmk.hex(), wpa_target, "wpa_pmkid"))
    check("WPA PMKID rejects an incorrect passphrase",
          not cracker.verify_candidate(
              "incorrect-passphrase", wpa_target, "wpa_pmkid",
          ))
    wpa_dictionary = cracker.crack_dictionary(
        wpa_target, "wpa_pmkid",
        ["incorrect-passphrase", wpa_password], workers=1,
    )
    check("WPA PMKID dictionary candidate verification",
          wpa_dictionary.get("found")
          and wpa_dictionary.get("plaintext") == wpa_password,
          str(wpa_dictionary))
    check("WPA PMKID rejects short passphrases",
          not cracker.verify_candidate("short", wpa_target, "wpa_pmkid"))
    # Build a synthetic, structurally valid WPA*02 handshake and its MIC
    # so the EAPOL candidate verifier is tested end-to-end without external captures.
    eapol_password = "aaaaaaaa"
    eapol_ssid = b"HashCrypt"
    eapol_ap = bytes.fromhex("001122334455")
    eapol_client = bytes.fromhex("66778899aabb")
    eapol_anonce = b"\xaa" * 32
    eapol_snonce = b"\xbb" * 32
    eapol_pmk = hashlib.pbkdf2_hmac(
        "sha1", eapol_password.encode("utf-8"), eapol_ssid, 4096, dklen=32,
    )
    eapol_frame = bytearray(99)
    eapol_frame[0:4] = b"\x02\x03\x00\x5f"
    eapol_frame[4] = 2
    eapol_frame[5:7] = (0x010A).to_bytes(2, "big")
    eapol_frame[17:49] = eapol_snonce
    context = (
        b"Pairwise key expansion\x00"
        + min(eapol_ap, eapol_client) + max(eapol_ap, eapol_client)
        + min(eapol_anonce, eapol_snonce) + max(eapol_anonce, eapol_snonce)
    )
    ptk = b"".join(
        hmac.new(eapol_pmk, context + bytes((counter,)), hashlib.sha1).digest()
        for counter in range(4)
    )[:64]
    eapol_frame[81:97] = hmac.new(
        ptk[:16], bytes(eapol_frame), hashlib.sha1,
    ).digest()[:16]
    wpa_eapol_target = (
        "WPA*02*" + eapol_frame[81:97].hex() + "*"
        + eapol_ap.hex() + "*" + eapol_client.hex() + "*"
        + eapol_ssid.hex() + "*" + eapol_anonce.hex() + "*"
        + eapol_frame.hex() + "*00"
    )
    check("WPA EAPOL validates a complete 22000 handshake",
          cracker.validate_hash_target(wpa_eapol_target, "wpa_eapol"))
    check("WPA EAPOL verifies its passphrase",
          cracker.verify_candidate(eapol_password, wpa_eapol_target, "wpa_eapol"))
    check("WPA EAPOL rejects an incorrect passphrase",
          not cracker.verify_candidate("incorrect-passphrase", wpa_eapol_target, "wpa_eapol"))
    eapol_dictionary = cracker.crack_dictionary(
        wpa_eapol_target, "wpa_eapol",
        ["incorrect-passphrase", eapol_password], workers=1,
    )
    check("WPA EAPOL dictionary candidate verification",
          eapol_dictionary.get("found")
          and eapol_dictionary.get("plaintext") == eapol_password,
          str(eapol_dictionary))
    check("WPA EAPOL record is not misclassified as PMKID",
          not cracker.validate_hash_target(wpa_eapol_target, "wpa_pmkid"))

    # NetNTLMv1 uses the published known-answer vector below; tests do not generate DES responses.

    microsoft_netntlmv1 = (
        "User::Domain:0123456789abcdef:"
        "67c43011f30298a2ad35ece64f16331c44bdbed927841f94"
    )
    check("Microsoft MS-NLMP NetNTLMv1 known-answer vector",
          cracker.verify_candidate(
              "Password", microsoft_netntlmv1, "netntlmv1",
          ))
    microsoft_netntlm1_ess = (
        "User::Domain:0123456789abcdefaaaaaaaaaaaaaaaa:"
        "7537f803ae367128ca458204bde7caf81e97ed2683267232"
    )
    check("Microsoft MS-NLMP NetNTLMv1 ESS known-answer vector",
          cracker.verify_candidate(
              "Password", microsoft_netntlm1_ess, "netntlmv1",
          ))

    microsoft_netntlmv2_blob = (
        "010100000000000000000000" "00000000"
        "aaaaaaaaaaaaaaaa" "00000000"
        "02000c00" "44006f006d00610069006e00"
        "01000c00" "530065007200760065007200"
        "00000000" "00000000"
    )
    microsoft_netntlmv2 = (
        "User::Domain:0123456789abcdef:"
        "68cd0ab851e51c96aabc927bebef6a1c:"
        + microsoft_netntlmv2_blob
    )
    check("Microsoft MS-NLMP NetNTLMv2 known-answer vector",
          cracker.verify_candidate(
              "Password", microsoft_netntlmv2, "netntlmv2",
          ))

    brute_encoded_target = passlib_hash.md5_crypt.using(
        salt="salt1234"
    ).hash("a")
    brute_encoded_result = cracker.crack_bruteforce(
        brute_encoded_target, "md5crypt", "ab", 1, 6, workers=1,
    )
    check("md5crypt bounded brute-force candidate verification",
          brute_encoded_result.get("found")
          and brute_encoded_result.get("plaintext") == "a",
          str(brute_encoded_result))

    joomla_salt = "salt1234"
    joomla_password = "hashcrypt-format-test"
    # Precomputed legacy Joomla test vector; avoid generating a weak digest in the test suite.
    joomla_target = "630e7b406b2de59a645d4e95aba7db66:" + joomla_salt
    check("joomla salted MD5 validates its encoded target",
          cracker.validate_hash_target(joomla_target, "joomla_md5"))
    joomla_result = cracker.crack_dictionary(
        joomla_target, "joomla_md5",
        ["definitely-wrong", joomla_password], workers=1,
    )
    check("joomla salted MD5 candidate verification",
          joomla_result.get("found")
          and joomla_result.get("plaintext") == joomla_password,
          str(joomla_result))
    check("joomla salted MD5 rejects malformed targets",
          not cracker.validate_hash_target("not-a-joomla-hash", "joomla_md5"))

    # Expensive encoded formats remain bounded to a deliberately small list.
    try:
        cracker.crack_dictionary(
            encoded, "django_pbkdf2_sha256", ["x"] * 129, workers=1,
        )
        encoded_budget_rejected = False
    except ValueError:
        encoded_budget_rejected = True
    check("encoded adaptive search enforces the 128-candidate ceiling",
          encoded_budget_rejected)

    # SHA-512 truncated variants have distinct standardized IVs and digests.
    vectors = {
        "sha512_224": "6ed0dd02806fa89e25de060c19d3ac86cabb87d6a0ddd05c333b84f4",
        "sha512_256": "c672b8d1ef56ed28ab87c3622c5114069bdd3ad7b8f9737498d0c01ecef0967a",
    }
    for algorithm, expected in vectors.items():
        try:
            actual = cracker.compute_digest("", algorithm)
        except (ValueError, TypeError) as exc:
            actual = None
            detail = str(exc)
        else:
            detail = actual
        check(f"{algorithm} matches the standardized empty-input vector",
              actual == expected, detail)
        word = "hashcrypt-test"
        target = cracker.compute_digest(word, algorithm)
        result = cracker.crack_dictionary(target, algorithm, ["wrong", word])
        check(f"{algorithm} works in dictionary candidate search",
              result.get("found") and result.get("plaintext") == word)
    # RIPEMD-160 is implemented in pure Python so it is independent of
    # OpenSSL provider availability on Windows and Linux.
    ripemd_vectors = {
        "": "9c1185a5c5e9fc54612808977ee8f548b2258d31",
        "a": "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe",
        "abc": "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc",
        "message digest": "5d0689ef49d2fae572b881b123a85ffa21595f36",
    }
    for sample, expected in ripemd_vectors.items():
        actual = cracker.compute_digest(sample, "ripemd160")
        check(f"RIPEMD-160 standard vector {sample!r}",
              actual == expected, actual)
    check("RIPEMD-160 identification maps to its candidate engine",
          identifier._pick_engine("ripemd160", ripemd_vectors["abc"])
          == ("ripemd160", "ripemd160"))
    try:
        sha512crypt_alias = cracker.resolve_algorithm("SHA-512-crypt")
    except ValueError:
        sha512crypt_alias = None
    check("sha512crypt alias resolves to its adaptive verifier",
          sha512crypt_alias == "sha512crypt")
    try:
        cracker.compute_digest("candidate", "bcrypt")
        adaptive_digest_rejected = False
    except ValueError:
        adaptive_digest_rejected = True
    check("encoded adaptive targets cannot be generated as raw digests",
          adaptive_digest_rejected)
    try:
        cracker.resolve_algorithm("")
        empty_algorithm_rejected = False
    except ValueError:
        empty_algorithm_rejected = True
    check("empty algorithm name is rejected",
          empty_algorithm_rejected)

    from contextlib import redirect_stdout
    from io import StringIO
    from hashcrypt import cli

    # Exercise a friendly alias through the complete CLI command path.
    with tempfile.TemporaryDirectory() as d:
        alias_wordlist = os.path.join(d, "alias.txt")
        with open(alias_wordlist, "w", encoding="utf-8") as fh:
            fh.write("not-the-password\nsha-alias-check\n")
        alias_target = cracker.compute_digest("sha-alias-check", "sha256")
        alias_output = StringIO()
        with redirect_stdout(alias_output):
            alias_code = cli.cmd_crack(SimpleNamespace(
                hash=alias_target, algo="SHA-256",
                wordlist=alias_wordlist, brute=None, lengths=(1, 1),
                threads=1, processes=False, salt=None, salt_pos="append",
                no_log=True, note=None,
            ))
        check("CLI cracks using the friendly SHA-256 algorithm name",
              alias_code == 0 and "PASSWORD" in alias_output.getvalue()
              and "sha256" in alias_output.getvalue().lower(),
              repr(alias_output.getvalue()))

        ripemd_wordlist = os.path.join(d, "ripemd.txt")
        ripemd_word = "portable-ripemd-cli"
        with open(ripemd_wordlist, "w", encoding="utf-8") as fh:
            fh.write("not-the-password\n" + ripemd_word + "\n")
        ripemd_target = cracker.compute_digest(ripemd_word, "ripemd160")
        ripemd_output = StringIO()
        with redirect_stdout(ripemd_output):
            ripemd_code = cli.cmd_crack(SimpleNamespace(
                hash=ripemd_target, algo="RIPEMD-160",
                wordlist=ripemd_wordlist, brute=None, lengths=(1, 1),
                threads=1, processes=False, salt=None, salt_pos="append",
                no_log=True, note=None,
            ))
        check("CLI cracks RIPEMD-160 using its explicit algorithm alias",
              ripemd_code == 0 and ripemd_word in ripemd_output.getvalue(),
              repr(ripemd_output.getvalue()))

    with tempfile.TemporaryDirectory() as d:
        wl_path = os.path.join(d, "bounded.txt")
        with open(wl_path, "w", encoding="utf-8") as fh:
            fh.write(chr(10).join(["alpha", "beta"]) + chr(10))
        check("wordlist loads within configured limits",
              cracker.load_wordlist(wl_path, max_bytes=100, max_entries=2)
              == ["alpha", "beta"])
        try:
            cracker.load_wordlist(wl_path, max_bytes=2)
            byte_limit_rejected = False
        except ValueError:
            byte_limit_rejected = True
        check("wordlist byte limit enforced", byte_limit_rejected)
        try:
            cracker.load_wordlist(wl_path, max_entries=1)
            entry_limit_rejected = False
        except ValueError:
            entry_limit_rejected = True
        check("wordlist entry limit enforced", entry_limit_rejected)

    for algo, word in (
        ("md5", "dragon"),
        ("md4", "raw-md4-check"),
        ("sha256", "letmein"),
        ("ntlm", "shadow"),
        ("sha1", "football"),
        ("sha224", "football-224"),
        ("sha384", "football-384"),
        ("sha512", "monkey"),
        ("ripemd160", "ripemd-160-check"),
        ("sha3_224", "sha3-224"),
        ("sha3_256", "sha3-256"),
        ("sha3_384", "sha3-384"),
        ("sha3_512", "sha3-512"),
        ("blake2b", "blake2b"),
        ("blake2s", "blake2s")
    ):
        target = cracker.compute_digest(word, algo)
        words = ["zzz", "wrong", word, "pass"]
        res = cracker.crack_dictionary(target, algo, words, workers=4)
        check(f"{algo} dictionary", res["found"] and res["plaintext"] == word)

    # Every registered engine must also work through the brute-force path.
    for algo in cracker.supported_algorithms():
        if algo in cracker.ADAPTIVE_ALGOS:
            continue
        brute_word = "cab"
        brute_target = cracker.compute_digest(brute_word, algo)
        brute_result = cracker.crack_bruteforce(
            brute_target, algo, "abc", 3, 3, workers=1)
        check(f"{algo} brute-force",
              brute_result["found"]
              and brute_result["plaintext"] == brute_word)

    # NTLM must use the same UTF-16LE replacement behavior in the public
    # digest helper and both search engines, including lone-surrogate input.
    surrogate_candidate = chr(0xD800)
    surrogate_target = cracker.compute_digest(surrogate_candidate, "ntlm")
    surrogate_dictionary = cracker.crack_dictionary(
        surrogate_target, "ntlm", [surrogate_candidate], workers=1)
    check("ntlm dictionary digest is consistent for surrogate input",
          surrogate_dictionary["found"]
          and surrogate_dictionary["plaintext"] == surrogate_candidate)
    surrogate_brute = cracker.crack_bruteforce(
        surrogate_target, "ntlm", surrogate_candidate, 1, 1, workers=1)
    check("ntlm brute-force digest is consistent for surrogate input",
          surrogate_brute["found"]
          and surrogate_brute["plaintext"] == surrogate_candidate)

    # Cooperative pause/resume: a paused dictionary worker must remain alive
    # without consuming candidates, then continue when the pause event clears.
    pause_event = threading.Event()
    pause_event.set()
    pause_result = {}
    pause_target = cracker.compute_digest("resume-check", "sha256")
    pause_thread = threading.Thread(
        target=lambda: pause_result.update(cracker.crack_dictionary(
            pause_target, "sha256", ["wrong", "resume-check"],
            workers=1, pause_event=pause_event)))
    pause_thread.start()
    time.sleep(0.05)
    stayed_paused = pause_thread.is_alive()
    pause_event.clear()
    pause_thread.join(timeout=2)
    check("dictionary engine pauses and resumes cooperatively",
          stayed_paused and not pause_thread.is_alive()
          and pause_result.get("found")
          and pause_result.get("plaintext") == "resume-check")


    # A stop request must break the pause wait without requiring a resume.
    def check_cancel_while_paused(label, search):
        stop_event = threading.Event()
        pause_while_cancelled = threading.Event()
        pause_while_cancelled.set()
        result = {}
        worker = threading.Thread(
            target=lambda: result.update(search(stop_event, pause_while_cancelled)),
            daemon=True,
        )
        worker.start()
        time.sleep(0.05)
        remained_paused = worker.is_alive() and not result
        stop_event.set()
        worker.join(timeout=2)
        stopped_while_paused = (
            not worker.is_alive()
            and result.get("aborted")
            and result.get("attempts") == 0
        )
        if worker.is_alive():
            # Let a broken implementation finish its tiny test search so the
            # regression reports a failure without leaking a blocked thread.
            pause_while_cancelled.clear()
            worker.join(timeout=2)
        check(f"{label} worker exits when cancelled while paused",
              remained_paused and stopped_while_paused)

    dictionary_cancel_target = cracker.compute_digest("not-in-candidates", "sha256")
    check_cancel_while_paused(
        "dictionary",
        lambda stop, pause: cracker.crack_dictionary(
            dictionary_cancel_target, "sha256", ["wrong", "still-wrong"],
            workers=1, stop=stop, pause_event=pause),
    )
    brute_cancel_target = cracker.compute_digest("not-in-keyspace", "sha256")
    check_cancel_while_paused(
        "brute-force",
        lambda stop, pause: cracker.crack_bruteforce(
            brute_cancel_target, "sha256", "abc", 1, 3, workers=1,
            stop=stop, pause_event=pause),
    )

    # Brute force, threaded
    target = cracker.compute_digest("xyz", "sha256")
    res = cracker.crack_bruteforce(
        target, "sha256", "abcxyz", 3, 3, workers=4
    )
    check("sha256 brute (threading)", res["found"] and res["plaintext"] == "xyz")

    md4_target = cracker.compute_digest("cab", "md4")
    md4_res = cracker.crack_bruteforce(md4_target, "md4", "abc", 3, 3, workers=2)
    check("md4 brute (threading)", md4_res["found"] and md4_res["plaintext"] == "cab")
    md4_mp_res = cracker.crack_bruteforce(
        md4_target, "md4", "abc", 3, 3, workers=2, use_processes=True
    )
    check("md4 brute (multiprocessing)",
          md4_mp_res["found"] and md4_mp_res["plaintext"] == "cab")

    # Brute force, multiprocessing
    target = cracker.compute_digest("cat", "md5")
    res = cracker.crack_bruteforce(
        target, "md5", "act", 3, 3, workers=2, use_processes=True
    )
    check("md5 brute (multiprocessing)", res["found"] and res["plaintext"] == "cat")

    early_brute_target = cracker.compute_digest("a", "md5")
    early_brute = cracker.crack_bruteforce(
        early_brute_target, "md5", "abc", 1, 5, workers=2
    )
    check("threaded brute-force stops remaining work after a hit",
          early_brute["found"] and early_brute["plaintext"] == "a"
          and early_brute["attempts"] < early_brute["keyspace"]
          and not early_brute["aborted"])
    early_brute_mp = cracker.crack_bruteforce(
        early_brute_target, "md5", "abc", 1, 5, workers=2,
        use_processes=True
    )
    check("multiprocessing brute-force stops remaining work after a hit",
          early_brute_mp["found"] and early_brute_mp["plaintext"] == "a"
          and early_brute_mp["attempts"] < early_brute_mp["keyspace"]
          and not early_brute_mp["aborted"])

    # Brute-force cancellation must be honored before any candidate is tested.
    stopped_brute = threading.Event()
    stopped_brute.set()
    res = cracker.crack_bruteforce(
        cracker.compute_digest("never", "md5"), "md5", "abc", 1, 4,
        workers=2, stop=stopped_brute
    )
    check("pre-cancelled brute-force stops immediately",
          res["aborted"] and res["attempts"] == 0)

    mp_stopped_brute = threading.Event()
    mp_stopped_brute.set()
    res = cracker.crack_bruteforce(
        cracker.compute_digest("never", "md5"), "md5", "abc", 1, 4,
        workers=2, use_processes=True, stop=mp_stopped_brute
    )
    check("pre-cancelled multiprocessing brute-force stops immediately",
          res["aborted"] and res["attempts"] == 0)

    # Dictionary via multiprocessing
    target = cracker.compute_digest("welcome", "ntlm")
    res = cracker.crack_dictionary(
        target, "ntlm", ["welcome", "xx"], workers=2,
        use_processes=True
    )
    check("ntlm dict (multiprocessing)", res["found"] and res["plaintext"] == "welcome")

    ripemd_mp_word = "portable-ripemd-process"
    ripemd_mp_target = cracker.compute_digest(ripemd_mp_word, "ripemd160")
    ripemd_mp_result = cracker.crack_dictionary(
        ripemd_mp_target, "ripemd160", ["wrong", ripemd_mp_word],
        workers=2, use_processes=True)
    check("RIPEMD-160 dictionary works with multiprocessing",
          ripemd_mp_result["found"]
          and ripemd_mp_result["plaintext"] == ripemd_mp_word)

    md4_mp_target = cracker.compute_digest("md4-mp", "md4")
    md4_mp_dict = cracker.crack_dictionary(
        md4_mp_target, "md4", ["wrong", "md4-mp"], workers=2,
        use_processes=True
    )
    check("md4 dict (multiprocessing)",
          md4_mp_dict["found"] and md4_mp_dict["plaintext"] == "md4-mp")

    # A hit at the start of one process chunk should stop the other workers
    # instead of forcing the entire dictionary to be exhausted.
    early_words = ["early-hit"] + [f"candidate-{i}" for i in range(20000)]
    early_target = cracker.compute_digest("early-hit", "md5")
    early_res = cracker.crack_dictionary(
        early_target, "md5", early_words, workers=2, use_processes=True
    )
    check("multiprocessing dictionary stops remaining work after a hit",
          early_res["found"] and early_res["plaintext"] == "early-hit"
          and early_res["attempts"] < len(early_words))

    # Salts
    target = hashlib.md5(b"2024dragon").hexdigest()
    res = cracker.crack_dictionary(
        target, "md5", ["dragon"], salt="2024", position="prepend"
    )
    check("salt prepend", res["found"])

    target = hashlib.sha256(b"dragon2024").hexdigest()
    res = cracker.crack_dictionary(
        target, "sha256", ["dragon"], salt="2024", position="append"
    )
    check("salt append", res["found"])

    # No-match reports failure but correct attempt count
    res = cracker.crack_dictionary(
        cracker.compute_digest("nope", "md5"), "md5", ["a", "b", "c"]
    )
    check("no-match counted", not res["found"] and res["attempts"] == 3)

    check("dictionary reports sequential engine",
          res["engine"] == "sequential" and res["workers"] == 1)

    previous_stop = cracker._STOP_HIT
    stopped = threading.Event()
    stopped.set()
    res = cracker.crack_dictionary(
        cracker.compute_digest("never", "md5"), "md5", ["a", "b", "c"],
        stop=stopped
    )
    check("pre-cancelled dictionary stops immediately",
          res["aborted"] and res["attempts"] == 0)
    check("thread stop callback restored",
          cracker._STOP_HIT is previous_stop)

    mp_stopped = threading.Event()
    mp_stopped.set()
    mp_res = cracker.crack_dictionary(
        cracker.compute_digest("never", "md5"), "md5", ["a", "b", "c"],
        workers=2, use_processes=True, stop=mp_stopped
    )
    check("pre-cancelled multiprocessing dictionary aborts",
          mp_res["aborted"] and mp_res["attempts"] == 0)

    mp_stop = __import__("multiprocessing").Event()
    watcher_stop = threading.Event()
    watcher = threading.Thread(
        target=cracker._watch_stop, args=(watcher_stop, mp_stop), daemon=True)
    watcher.start()
    mp_stop.set()
    watcher.join(timeout=1.0)
    check("multiprocessing stop watcher exits when job ends",
          not watcher.is_alive())

    # Unified crack() with auto-identification + fallback chain
    res = cracker.universal_crack(
        cracker.compute_digest("hello123", "ntlm"),
        ["wrong", "hello123"]
    )
    check("auto md5->ntlm fallback", res and res["plaintext"] == "hello123")
    raw_md4_target = cracker.compute_digest("raw-md4-auto", "md4")
    raw_md4_auto = cracker.universal_crack(raw_md4_target, ["wrong", "raw-md4-auto"])
    check("auto mode includes raw MD4 for ambiguous 32-hex hashes",
          raw_md4_auto and raw_md4_auto["algorithm"] == "md4"
          and raw_md4_auto["plaintext"] == "raw-md4-auto")
    original_crack_dictionary = cracker.crack_dictionary
    auto_attempted_algorithms = []
    def track_auto_pass(target_hash, algorithm, words, workers=4,
                        use_processes=False, **kwargs):
        auto_attempted_algorithms.append(algorithm)
        return original_crack_dictionary(
            target_hash, algorithm, words, workers=workers,
            use_processes=use_processes, **kwargs)
    cracker.crack_dictionary = track_auto_pass
    try:
        no_match = cracker.universal_crack(
            cracker.compute_digest("not-in-list", "md5"), ["wrong-a", "wrong-b"])
    finally:
        cracker.crack_dictionary = original_crack_dictionary
    check("auto mode runs each ambiguous algorithm once",
          no_match is not None and not no_match["found"]
          and auto_attempted_algorithms == ["md5", "ntlm", "md4"]
          and no_match["algorithm"] == "md4")

    # The one-call API must use the same 32-hex fallback chain as CLI/web.
    api_ntlm_target = cracker.compute_digest("auto-api-ntlm", "ntlm")
    api_ntlm = cracker.crack(
        api_ntlm_target, words=["wrong", "auto-api-ntlm"])
    check("unified crack auto mode falls back to NTLM",
          api_ntlm["found"] and api_ntlm["algorithm"] == "ntlm"
          and api_ntlm["plaintext"] == "auto-api-ntlm")
    api_md4_target = cracker.compute_digest("auto-api-md4", "md4")
    api_md4 = cracker.crack(
        api_md4_target, words=["wrong", "auto-api-md4"])
    check("unified crack auto mode falls back to raw MD4",
          api_md4["found"] and api_md4["algorithm"] == "md4"
          and api_md4["plaintext"] == "auto-api-md4")
    api_brute_target = cracker.compute_digest("cab", "ntlm")
    api_brute = cracker.crack(
        api_brute_target, brute_charset="abc",
        brute_lengths=(3, 3), workers=1)
    check("unified crack auto brute-force falls back to NTLM",
          api_brute["found"] and api_brute["algorithm"] == "ntlm"
          and api_brute["plaintext"] == "cab")


def t_salted_and_adaptive_formats():
    print("- Phase 2b: salted and adaptive hash formats")

    # Salted fast hashes are explicit formats so their input ordering is unambiguous.
    salted_cases = (
        ("md5_pass_salt", "md5", "append"),
        ("md5_salt_pass", "md5", "prepend"),
        ("sha1_pass_salt", "sha1", "append"),
        ("sha1_salt_pass", "sha1", "prepend"),
        ("sha256_pass_salt", "sha256", "append"),
        ("sha256_salt_pass", "sha256", "prepend"),
        ("sha512_pass_salt", "sha512", "append"),
        ("sha512_salt_pass", "sha512", "prepend"),
    )
    salt = "HashCrypt-Salt"
    word = "salted-audit-candidate"
    for algorithm, base_algorithm, position in salted_cases:
        candidate = word + salt if position == "append" else salt + word
        target = cracker.compute_digest(candidate, base_algorithm)
        result = cracker.crack_dictionary(
            target, algorithm, ["not-the-password", word],
            salt=salt, position=position, workers=1)
        check(f"{algorithm} dictionary candidate ordering",
              result.get("found") and result.get("plaintext") == word)
        check(f"{algorithm} validates raw target size",
              cracker.validate_hash_target(target, algorithm))

    # LM is a legacy fast hash format; both full and first-half targets are valid.
    lm_plaintext = "secret7"
    lm_target = cracker.compute_digest(lm_plaintext, "lm")
    lm_short_target = lm_target[:16]
    check("LM full and half-length targets validate",
          cracker.validate_hash_target(lm_target, "lm")
          and cracker.validate_hash_target(lm_short_target, "lm"))
    check("LM verifier checks both full and half-length targets",
          cracker.verify_candidate(lm_plaintext, lm_target, "lm")
          and cracker.verify_candidate(lm_plaintext, lm_short_target, "lm"))
    lm_search = cracker.crack_dictionary(
        lm_short_target, "lm", ["wrong", lm_plaintext], workers=1)
    check("LM short target works in dictionary search",
          lm_search.get("found") and lm_search.get("plaintext") == lm_plaintext)

    try:
        from passlib.hash import bcrypt as bcrypt_handler
        from passlib.hash import md5_crypt as md5crypt_handler
        from passlib.hash import phpass as phpass_handler
        from passlib.hash import sha512_crypt as sha512crypt_handler
    except ImportError as exc:
        check("adaptive Passlib dependency is available", False, str(exc))
        return

    adaptive_word = "adaptive-check-2026"
    adaptive_vectors = (
        ("bcrypt", bcrypt_handler.using(rounds=4).hash(adaptive_word)),
        ("md5crypt", md5crypt_handler.using(salt="salt").hash(adaptive_word)),
        ("sha512crypt", sha512crypt_handler.using(rounds=5000).hash(adaptive_word)),
        ("phpass", phpass_handler.using(rounds=12).hash(adaptive_word)),
    )
    for algorithm, target in adaptive_vectors:
        check(f"{algorithm} encoded target is identified as supported",
              cracker.validate_hash_target(target, algorithm))
        check(f"{algorithm} verifies the correct candidate",
              cracker.verify_candidate(adaptive_word, target, algorithm)
              and not cracker.verify_candidate("wrong-candidate", target, algorithm))
        result = cracker.crack_dictionary(
            target, algorithm, ["wrong-candidate", adaptive_word], workers=1)
        check(f"{algorithm} works in bounded dictionary search",
              result.get("found") and result.get("plaintext") == adaptive_word)

    expensive_bcrypt = adaptive_vectors[0][1].replace("$04$", "$17$", 1)
    expensive_sha512crypt = adaptive_vectors[1][1].replace(
        "$6$", "$6$rounds=1000001$", 1)
    check("bcrypt target with excessive cost is rejected",
          not cracker.validate_hash_target(expensive_bcrypt, "bcrypt"))
    check("sha512crypt target with excessive rounds is rejected",
          not cracker.validate_hash_target(expensive_sha512crypt, "sha512crypt"))
    expensive_phpass = phpass_handler.using(rounds=14).hash(adaptive_word)
    check("phpass target with excessive cost is rejected",
          not cracker.validate_hash_target(expensive_phpass, "phpass"))

    try:
        cracker.crack_dictionary(
            adaptive_vectors[0][1], "bcrypt",
            [f"candidate-{index}" for index in range(
                cracker.MAX_ADAPTIVE_CANDIDATES + 1)],
            workers=1)
        adaptive_budget_rejected = False
    except ValueError:
        adaptive_budget_rejected = True
    check("adaptive dictionary search enforces the candidate budget",
          adaptive_budget_rejected)


def t_kerberos_etype23_formats():
    print("- Phase 2c: Kerberos etype-23 candidate verification")
    tgs = "$krb5tgs$23$*user$realm$test/spn*$b548e10f5694ae018d7ad63c257af7dc$35e8e45658860bc31a859b41a08989265f4ef8afd75652ab4d7a30ef151bf6350d879ae189a8cb769e01fa573c6315232b37e4bcad9105520640a781e5fd85c09615e78267e494f433f067cc6958200a82f70627ce0eebc2ac445729c2a8a0255dc3ede2c4973d2d93ac8c1a56b26444df300cb93045d05ff2326affaa3ae97f5cd866c14b78a459f0933a550e0b6507bf8af27c2391ef69fbdd649dd059a4b9ae2440edd96c82479645ccdb06bae0eead3b7f639178a90cf24d9a"
    asrep = "$krb5asrep$23$user@domain.com:3e156ada591263b8aab0965f5aebd837$007497cb51b6c8116d6407a782ea0e1c5402b17db7afa6b05a6d30ed164a9933c754d720e279c6c573679bd27128fe77e5fea1f72334c1193c8ff0b370fadc6368bf2d49bbfdba4c5dccab95e8c8ebfdc75f438a0797dbfb2f8a1a5f4c423f9bfc1fea483342a11bd56a216f4d5158ccc4b224b52894fadfba3957dfe4b6b8f5f9f9fe422811a314768673e0c924340b8ccb84775ce9defaa3baa0910b676ad0036d13032b0dd94e3b13903cc738a7b6d00b0b3c210d1f972a6c7cae9bd3c959acf7565be528fc179118f28c679f6deeee1456f0781eb8154e18e49cb27b64bf74cd7112a0ebae2102ac"
    for algorithm, target in (("krb5tgs", tgs), ("krb5asrep", asrep)):
        check(f"{algorithm} validates a bounded etype-23 target",
              cracker.validate_hash_target(target, algorithm))
        check(f"{algorithm} verifies the known candidate",
              cracker.verify_candidate("hashcat", target, algorithm))
        check(f"{algorithm} rejects an incorrect candidate",
              not cracker.verify_candidate("wrong-candidate", target, algorithm))
        result = cracker.crack_dictionary(
            target, algorithm, ["wrong-candidate", "hashcat"], workers=1)
        check(f"{algorithm} works in bounded dictionary search",
              result.get("found") and result.get("plaintext") == "hashcat")
    check("Kerberos rejects unsupported etypes",
          not cracker.validate_hash_target(tgs.replace("$23$", "$18$", 1), "krb5tgs"))
    check("Kerberos rejects malformed encrypted data",
          not cracker.validate_hash_target(tgs[:-2] + "zz", "krb5tgs"))


def t_md4_fallback():
    print("- Phase 2b: pure-python MD4 fallback")

    check(
        "MD4('')",
        cracker._pure_md4(b"").hex() == "31d6cfe0d16ae931b73c59d7e0c089c0"
    )

    check(
        "MD4('a')",
        cracker._pure_md4(b"a").hex() == "bde52cb31de33e46245e05fbdbd6fb24"
    )

    check(
        "MD4('abc')",
        cracker._pure_md4(b"abc").hex() == "a448017aaf21d8525fc10ae87aa6729d"
    )

    raw_md4 = cracker.compute_digest("password", "md4")
    check("MD4 uses raw UTF-8 bytes",
          raw_md4 == "8a9d093f14f8701df17732b2bb182c74")
    ntlm = cracker._pure_md4("password".encode("utf-16-le")).hex()

    check(
        "NTLM('password')",
        ntlm == "8846f7eaee8fb117ad06bdd830b7586c"
    )
    check("MD4 and NTLM remain distinct",
          raw_md4 != cracker.compute_digest("password", "ntlm"))
    check("MD4 engine mapping stays distinct from NTLM",
          identifier._pick_engine("md4", raw_md4)[1] == "md4")


def t_storage():
    print("- Phase 4: audit storage")
    old_encryption_env = os.environ.get("HASHCRYPT_ENCRYPTION_PASSPHRASE")
    os.environ.pop("HASHCRYPT_ENCRYPTION_PASSPHRASE", None)

    # Installed packages should default to a per-user writable directory,
    # while an existing checkout database remains the active audit store.
    old_data_env = os.environ.get("HASHCRYPT_DATA_DIR")
    old_local = os.environ.get("LOCALAPPDATA")
    old_appdata = os.environ.get("APPDATA")
    old_xdg = os.environ.get("XDG_DATA_HOME")
    old_platform = storage.sys.platform
    try:
        os.environ["HASHCRYPT_DATA_DIR"] = os.path.join(
            tempfile.gettempdir(), "hashcrypt-test-user-data")
        check("custom audit data directory override",
              storage._default_data_dir() == os.path.abspath(
                  os.environ["HASHCRYPT_DATA_DIR"]))
        check("custom audit database path override",
              storage._default_db_path().startswith(
                  os.path.abspath(os.environ["HASHCRYPT_DATA_DIR"])))
        os.environ.pop("HASHCRYPT_DATA_DIR", None)
        os.environ["LOCALAPPDATA"] = os.path.join(
            tempfile.gettempdir(), "hashcrypt-test-local")
        storage.sys.platform = "win32"
        check("Windows audit data directory",
              storage._default_data_dir() == os.path.join(
                  os.environ["LOCALAPPDATA"], "HashCrypt"))
        storage.sys.platform = "linux"
        os.environ["XDG_DATA_HOME"] = os.path.join(
            tempfile.gettempdir(), "hashcrypt-test-xdg")
        check("XDG audit data directory",
              storage._default_data_dir() == os.path.join(
                  os.environ["XDG_DATA_HOME"], "hashcrypt"))
        with tempfile.TemporaryDirectory() as legacy_root:
            package_file = os.path.join(
                legacy_root, "site-packages", "hashcrypt", "storage.py")
            legacy_db = os.path.join(
                legacy_root, "site-packages", "data", "audit_log.db")
            os.makedirs(os.path.dirname(package_file), exist_ok=True)
            os.makedirs(os.path.dirname(legacy_db), exist_ok=True)
            with open(legacy_db, "wb") as fh:
                fh.write(b"")
            check("existing legacy audit database is preserved",
                  storage._default_db_path(package_file) == legacy_db)
    finally:
        storage.sys.platform = old_platform
        for key, value in (
            ("HASHCRYPT_DATA_DIR", old_data_env),
            ("LOCALAPPDATA", old_local),
            ("APPDATA", old_appdata),
            ("XDG_DATA_HOME", old_xdg),
        ):
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    # Initialization failures must close the SQLite handle rather than
    # leaving a connection alive after schema setup raises.
    real_connect = sqlite3.connect
    original_schema = storage._SCHEMA
    tracked_connections = []

    class TrackingConnection(sqlite3.Connection):
        was_closed = False

        def close(self):
            self.was_closed = True
            return super().close()

    def tracking_connect(path):
        conn = real_connect(path, factory=TrackingConnection)
        tracked_connections.append(conn)
        return conn

    try:
        storage.sqlite3.connect = tracking_connect
        storage._SCHEMA = "THIS IS NOT VALID SQL;"
        with tempfile.TemporaryDirectory() as failed_dir:
            try:
                storage.AuditDB(os.path.join(failed_dir, "broken.db"))
            except sqlite3.Error:
                init_failed = True
            else:
                init_failed = False
        check("failed audit schema initialization closes SQLite connection",
              init_failed and len(tracked_connections) == 1
              and tracked_connections[0].was_closed)
    finally:
        storage.sqlite3.connect = real_connect
        storage._SCHEMA = original_schema

    with tempfile.TemporaryDirectory() as d:
        db_path = os.path.join(d, "audit.db")
        db = storage.AuditDB(db_path, store_plaintext=True)

        sid = db.log_session(storage.AuditRecord(
            algorithm="md5",
            target_hash="a" * 32,
            method="dictionary",
            found=True,
            plaintext="hunter2",
            attempts=9999,
            total_candidates=10000,
            elapsed_sec=1.5,
            rate_hps=6666.0,
            workers=8,
            engine="threading",
            wordlist="test.txt",
            salt_used="salt' \" ; DROP TABLE crack_sessions; --",
            user_note="quote ' ; SQL payload: \" ); DROP TABLE crack_sessions; --"
        ))

        check("log_session returns id", sid == 1)
        index_names = {
            row["name"] for row in db._conn.execute(
                "PRAGMA index_list('crack_sessions')").fetchall()
        }
        check("audit storage creates indexes for algorithm and date reports",
              "idx_sessions_algo_found_ts" in index_names
              and "idx_sessions_ts" in index_names)
        if os.name == "posix":
            db_mode = os.stat(db_path).st_mode & 0o777
            check("audit database file permissions are owner-only",
                  db_mode == 0o600)

        hist = db.history(only_found=True)
        check(
            "history only-found",
            len(hist) == 1 and hist[0]["plaintext"] == "hunter2"
        )
        check("audit text fields safely preserve SQL-like input",
              hist[0]["user_note"] ==
              "quote ' ; SQL payload: \" ); DROP TABLE crack_sessions; --"
              and hist[0]["salt_used"] ==
              "salt' \" ; DROP TABLE crack_sessions; --"
              and len(db.history()) == 1)

        s = db.stats()
        check("stats aggregates", s["sessions"] == 1 and s["cracked"] == 1)

        db.log_wordlist("test.txt", 100)
        check("wordlist tracked", db.stats()["wordlists_tracked"] == 1)

        db.close()

        private_db = storage.AuditDB(os.path.join(d, "private-default.db"))
        private_db.log_session(storage.AuditRecord(
            algorithm="md5", target_hash="b" * 32, method="dictionary",
            found=True, plaintext="sensitive-demo-value", attempts=1,
            total_candidates=1, elapsed_sec=0.1, rate_hps=10.0,
            workers=1, engine="sequential"
        ))
        private_hist = private_db.history()
        check("plaintext is not stored by default",
              len(private_hist) == 1 and private_hist[0]["plaintext"] is None)
        check("explicit opt-in is required to persist plaintext",
              private_db.store_plaintext is False)
        check("redacted audit row formats safely",
              "[not stored]" in storage.fmt_session_row(private_hist[0]))
        private_db.close()

        # Encrypted-at-rest records must never place recovered text in the
        # plaintext column and should remain redacted until the DB is unlocked.
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: F401
            encryption_available = True
        except ImportError:
            encryption_available = False
        if encryption_available:
            secure_path = os.path.join(d, "encrypted-audit.db")
            passphrase = "correct horse battery staple"
            secure_db = storage.AuditDB(
                secure_path, encryption_passphrase=passphrase)
            secure_db.log_session(storage.AuditRecord(
                algorithm="sha256", target_hash="c" * 64, method="dictionary",
                found=True, plaintext="encrypted-secret-value", attempts=2,
                total_candidates=2, elapsed_sec=0.2, rate_hps=10.0,
                workers=1, engine="sequential"))
            raw_secure = secure_db._conn.execute(
                "SELECT plaintext, plaintext_encrypted FROM crack_sessions"
            ).fetchone()
            raw_ciphertext = bytes(raw_secure["plaintext_encrypted"] or b"")
            check("encrypted audit plaintext is absent from the plaintext column",
                  raw_secure["plaintext"] is None
                  and raw_ciphertext.startswith(b"HCPT\x01")
                  and b"encrypted-secret-value" not in raw_ciphertext)
            secure_db.close()

            locked_db = storage.AuditDB(secure_path)
            locked_row = locked_db.history(limit=None)[0]
            check("encrypted audit history stays redacted while locked",
                  locked_row["plaintext"] is None
                  and locked_row["plaintext_encrypted"] is True)
            locked_db.close()

            unlocked_db = storage.AuditDB(
                secure_path, encryption_passphrase=passphrase)
            check("history unlock verifies the correct passphrase",
                  unlocked_db.verify_encryption_passphrase() is True)
            unlocked_row = unlocked_db.history(limit=None)[0]
            check("correct passphrase decrypts the original audit value",
                  unlocked_row["plaintext"] == "encrypted-secret-value"
                  and unlocked_row["plaintext_encrypted"] is True)
            unlocked_db.close()

            wrong_db = storage.AuditDB(
                secure_path, encryption_passphrase="incorrect passphrase")
            try:
                try:
                    wrong_db.verify_encryption_passphrase()
                    wrong_unlock_rejected = False
                except storage.AuditEncryptionError:
                    wrong_unlock_rejected = True
                check("history unlock rejects an incorrect passphrase",
                      wrong_unlock_rejected)
                try:
                    wrong_db.history(limit=None)
                    wrong_passphrase_rejected = False
                except storage.AuditEncryptionError:
                    wrong_passphrase_rejected = True
            finally:
                wrong_db.close()
            check("incorrect passphrase cannot decrypt authenticated audit data",
                  wrong_passphrase_rejected)

            # KDF work factors are attacker-controlled envelope metadata.
            # Reject malformed/out-of-policy values before running PBKDF2.
            invalid_work_factors = (
                0, 1, 99_999, 2_000_001, -1, True, False, 100_000.0, "600000",
            )
            for work_factor in invalid_work_factors:
                try:
                    storage._derive_encryption_key(
                        passphrase, bytes(16), work_factor)
                    rejected_work_factor = False
                except storage.AuditEncryptionError:
                    rejected_work_factor = True
                check(
                    f"encrypted audit rejects invalid KDF work factor {work_factor!r}",
                    rejected_work_factor,
                )

            # Changing only the embedded iteration count must not trigger an
            # expensive derivation; it must fail at the envelope validation.
            tampered_iterations = bytearray(raw_ciphertext)
            iteration_offset = len(storage._ENCRYPTION_MAGIC) + 16
            tampered_iterations[iteration_offset:iteration_offset + 4] = (
                (2_000_001).to_bytes(4, "big"))
            try:
                storage._decrypt_plaintext(
                    bytes(tampered_iterations), passphrase, "sha256", "c" * 64)
                tampered_work_factor_rejected = False
            except storage.AuditEncryptionError:
                tampered_work_factor_rejected = True
            check(
                "encrypted audit rejects tampered KDF metadata before derivation",
                tampered_work_factor_rejected,
            )
        else:
            check("encrypted audit storage is an optional secure extra",
                  True)

        # Upgrade an older SQLite schema in place without discarding old rows.
        legacy_path = os.path.join(d, "legacy-audit.db")
        legacy_schema = storage._SCHEMA.replace(
            "    plaintext_encrypted BLOB,\n", "")
        legacy_conn = sqlite3.connect(legacy_path)
        legacy_conn.executescript(legacy_schema)
        legacy_conn.execute(
            """INSERT INTO crack_sessions
               (ts_utc, hash_algo, target_hash, method, found, plaintext,
                attempts, total_candidates, elapsed_sec, rate_hps, workers,
                engine, wordlist, salt_used, user_note)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            ("2026-12-06 00:00:00 UTC", "md5", "d" * 32, "dictionary",
             1, "legacy-plaintext", 1, 1, 0.1, 10.0, 1, "sequential",
             None, None, None))
        legacy_conn.commit()
        legacy_conn.close()
        migrated_db = storage.AuditDB(legacy_path)
        migrated_columns = {
            row["name"] for row in migrated_db._conn.execute(
                "PRAGMA table_info('crack_sessions')").fetchall()
        }
        migrated_rows = migrated_db.history(limit=None)
        check("legacy audit database gains the encryption column without data loss",
              "plaintext_encrypted" in migrated_columns
              and len(migrated_rows) == 1
              and migrated_rows[0]["plaintext"] == "legacy-plaintext")
        migrated_db.close()

        # CLI statistics must aggregate the complete table, not just the
        # most recent 10,000 rows.
        large_path = os.path.join(d, "large-audit.db")
        large_db = storage.AuditDB(large_path)
        large_db._conn.executemany(
            """INSERT INTO crack_sessions
               (ts_utc, hash_algo, target_hash, method, found, plaintext,
                attempts, total_candidates, elapsed_sec, rate_hps, workers,
                engine, wordlist, salt_used, user_note)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            [
                ("2026-12-06 00:00:00 UTC", "md5", f"{i:032x}",
                 "dictionary", 0, None, 2, 2, 0.5, 4.0, 1,
                 "sequential", None, None, None)
                for i in range(10005)
            ],
        )
        large_db._conn.commit()
        large_db.close()
        from hashcrypt import cli
        from contextlib import redirect_stdout
        from io import StringIO
        output = StringIO()
        with redirect_stdout(output):
            stats_code = cli.cmd_stats(SimpleNamespace(db=large_path))
        check("CLI stats include audit passes beyond the latest 10,000",
              stats_code == 0 and "10,005" in output.getvalue()
              and "elapsed time" in output.getvalue())

    if old_encryption_env is None:
        os.environ.pop("HASHCRYPT_ENCRYPTION_PASSPHRASE", None)
    else:
        os.environ["HASHCRYPT_ENCRYPTION_PASSPHRASE"] = old_encryption_env


def t_cli_database_errors():
    print("- Phase 5: CLI audit database errors")
    from hashcrypt import cli
    from contextlib import redirect_stdout
    from io import StringIO

    with tempfile.TemporaryDirectory() as d:
        broken_db = os.path.join(d, "not-a-database.db")
        with open(broken_db, "w", encoding="utf-8") as fh:
            fh.write("this is not a SQLite database")

        output = StringIO()
        with redirect_stdout(output):
            history_code = cli.cmd_history(SimpleNamespace(
                db=broken_db, limit=10, found_only=False, algo=None))
        check("history reports malformed audit database without traceback",
              history_code == 2 and "Could not read audit history" in output.getvalue())

        output = StringIO()
        with redirect_stdout(output):
            stats_code = cli.cmd_stats(SimpleNamespace(db=broken_db))
        check("stats reports malformed audit database without traceback",
              stats_code == 2 and "Could not open audit database" in output.getvalue())

        valid_db = os.path.join(d, "close-failure.db")
        original_audit_db = cli.storage.AuditDB
        original_audit_db(valid_db).close()

        class CloseFailingAuditDB:
            def __init__(self, *args, **kwargs):
                self.inner = original_audit_db(*args, **kwargs)
                self._conn = self.inner._conn
            def close(self):
                self.inner.close()
                raise sqlite3.OperationalError("simulated close failure")

        cli.storage.AuditDB = CloseFailingAuditDB
        try:
            output = StringIO()
            with redirect_stdout(output):
                close_code = cli.cmd_stats(SimpleNamespace(db=valid_db))
        finally:
            cli.storage.AuditDB = original_audit_db
        check("stats preserves report when database close fails",
              close_code == 0 and "No audit passes recorded yet." in output.getvalue()
              and "Could not close audit database cleanly" in output.getvalue())

        wordlist_path = os.path.join(d, "known-word.txt")
        with open(wordlist_path, "w", encoding="utf-8") as fh:
            fh.write("demo\n")

        closed = []
        class FailingSessionAuditDB:
            def __init__(self, *args, **kwargs):
                pass
            def log_wordlist(self, *args, **kwargs):
                pass
            def log_session(self, *args, **kwargs):
                raise sqlite3.OperationalError("simulated disk write failure")
            def close(self):
                closed.append(True)

        original_audit_db = cli.storage.AuditDB
        original_crack_dictionary = cli.cracker.crack_dictionary
        cli.storage.AuditDB = FailingSessionAuditDB
        cli.cracker.crack_dictionary = lambda *args, **kwargs: {
            "found": True, "plaintext": "demo", "attempts": 1,
            "total_candidates": 1, "elapsed": 0.01, "rate": 100.0,
            "workers": 1, "engine": "sequential", "aborted": False,
        }
        try:
            output = StringIO()
            with redirect_stdout(output):
                crack_code = cli.cmd_crack(SimpleNamespace(
                    hash=hashlib.md5(b"demo").hexdigest(), algo="md5",
                    wordlist=wordlist_path, brute=None, lengths=(1, 1),
                    threads=1, processes=False, salt=None, salt_pos="append",
                    no_log=False, store_plaintext=False, db="unused.db",
                    note=None,
                ))
        finally:
            cli.storage.AuditDB = original_audit_db
            cli.cracker.crack_dictionary = original_crack_dictionary
        check("scan result survives audit write failure",
              crack_code == 0 and "PASSWORD" in output.getvalue()
              and "Audit logging failed" in output.getvalue(),
              repr(output.getvalue()))
        check("audit database closes after a write failure", closed == [True])


def t_cli_encrypted_audit():
    print("- Phase 5: encrypted audit plaintext CLI")
    from contextlib import redirect_stdout
    from io import StringIO
    from hashcrypt import cli

    old_passphrase = os.environ.get("HASHCRYPT_ENCRYPTION_PASSPHRASE")
    try:
        with tempfile.TemporaryDirectory() as d:
            wordlist = os.path.join(d, "words.txt")
            with open(wordlist, "w", encoding="utf-8") as fh:
                fh.write("wrong-candidate\nsecure-audit-value\n")
            db_path = os.path.join(d, "encrypted-cli.db")
            target = cracker.compute_digest("secure-audit-value", "md5")
            passphrase = "test-only-secure-passphrase"
            os.environ["HASHCRYPT_ENCRYPTION_PASSPHRASE"] = passphrase
            output = StringIO()
            with redirect_stdout(output):
                code = cli.cmd_crack(SimpleNamespace(
                    hash=target, algo="md5", wordlist=wordlist, brute=None,
                    lengths=(1, 1), threads=1, processes=False, salt=None,
                    salt_pos="append", db=db_path, no_log=False,
                    store_plaintext=False, encrypt_plaintext=True,
                    note="encrypted CLI regression", rules=None))
            check("CLI encrypt-plaintext option completes a dictionary audit",
                  code == 0 and "secure-audit-value" in output.getvalue())

            os.environ.pop("HASHCRYPT_ENCRYPTION_PASSPHRASE", None)
            locked_db = storage.AuditDB(db_path)
            locked = locked_db.history(limit=None)
            check("CLI encrypted audit is redacted when the environment key is absent",
                  len(locked) == 1 and locked[0]["plaintext"] is None
                  and locked[0]["plaintext_encrypted"] is True)
            locked_db.close()

            os.environ["HASHCRYPT_ENCRYPTION_PASSPHRASE"] = passphrase
            output = StringIO()
            with redirect_stdout(output):
                history_code = cli.cmd_history(SimpleNamespace(
                    db=db_path, limit=10, found_only=False, algo=None,
                    decrypt_plaintext=True))
            check("CLI history decrypt-plaintext unlocks an encrypted audit",
                  history_code == 0 and "secure-audit-value" in output.getvalue())

            os.environ["HASHCRYPT_ENCRYPTION_PASSPHRASE"] = "incorrect-but-long-passphrase"
            output = StringIO()
            with redirect_stdout(output):
                wrong_code = cli.cmd_history(SimpleNamespace(
                    db=db_path, limit=10, found_only=False, algo=None,
                    decrypt_plaintext=True))
            check("CLI history refuses an incorrect encryption passphrase",
                  wrong_code == 2 and "incorrect or data is damaged" in output.getvalue())
    finally:
        if old_passphrase is None:
            os.environ.pop("HASHCRYPT_ENCRYPTION_PASSPHRASE", None)
        else:
            os.environ["HASHCRYPT_ENCRYPTION_PASSPHRASE"] = old_passphrase


def t_cli_multi_algorithm_audit():
    print("- Phase 5: multi-algorithm CLI audit")
    from hashcrypt import cli
    from contextlib import redirect_stdout
    from io import StringIO

    with tempfile.TemporaryDirectory() as d:
        wordlist_path = os.path.join(d, "small-wordlist.txt")
        with open(wordlist_path, "w", encoding="utf-8") as fh:
            fh.write("alpha\nbeta\ngamma\n")
        db_path = os.path.join(d, "audit.db")
        target = hashlib.md5(b"not-in-this-wordlist").hexdigest()
        output = StringIO()
        with redirect_stdout(output):
            code = cli.cmd_crack(SimpleNamespace(
                hash=target, algo=None, wordlist=wordlist_path,
                brute=None, lengths=(1, 1), threads=1, processes=False,
                salt=None, salt_pos="append", no_log=False,
                store_plaintext=False, db=db_path, note=None,
            ))

        db = storage.AuditDB(db_path)
        try:
            rows = db.history(limit=10)
            algorithms = {row["hash_algo"] for row in rows}
            attempts = sum(row["attempts"] for row in rows)
            check("CLI summary counts all ambiguous 32-hex algorithm passes",
                  code == 1 and "9 attempts out of 9 candidates" in output.getvalue(),
                  repr(output.getvalue()))
            check("CLI audit stores one row for each attempted algorithm",
                  len(rows) == 3 and algorithms == {"md5", "ntlm", "md4"}
                  and attempts == 9
                  and all(not row["found"] for row in rows))
        finally:
            db.close()


def t_cli_input_validation():
    print("- Phase 5: CLI input validation")
    from hashcrypt import cli
    from contextlib import redirect_stdout
    from io import StringIO

    target = hashlib.md5(b"demo").hexdigest()
    invalid_cases = [
        ("rejects worker count below minimum", {"threads": 0, "lengths": (1, 1), "brute": "ab"}),
        ("rejects worker count above maximum", {"threads": 17, "lengths": (1, 1), "brute": "ab"}),
        ("rejects zero candidate length", {"threads": 2, "lengths": (0, 1), "brute": "ab"}),
        ("rejects reversed candidate lengths", {"threads": 2, "lengths": (3, 2), "brute": "ab"}),
        ("rejects candidate length above maximum", {"threads": 2, "lengths": (1, 9), "brute": "ab"}),
        ("rejects duplicate charset characters", {"threads": 2, "lengths": (1, 1), "brute": "aab"}),
        ("rejects empty brute-force charset", {"threads": 2, "lengths": (1, 1), "brute": ""}),
        ("rejects oversized brute-force charset", {"threads": 2, "lengths": (1, 1), "brute": "abcdefghijklmnopqrstuvwxyz1234567"}),
    ]
    for name, options in invalid_cases:
        output = StringIO()
        with redirect_stdout(output):
            code = cli.cmd_crack(SimpleNamespace(
                hash=target, algo=None, wordlist=None, processes=False,
                salt=None, salt_pos="append", no_log=True, note=None,
                **options
            ))
        check(name, code == 2 and "[!]" in output.getvalue())


    parser_cases = [
        ("parser rejects zero workers", ["crack", target, "--no-log", "-t", "0"]),
        ("parser rejects invalid brute-force lengths",
         ["crack", target, "--no-log", "-b", "ab", "-l", "0", "1"]),
    ]
    for name, argv in parser_cases:
        output = StringIO()
        with redirect_stdout(output):
            code = cli.main(argv)
        check(name, code == 2 and "Invalid crack options" in output.getvalue())


def t_cli_wordlist_errors():
    print("- Phase 5: CLI wordlist filesystem errors")
    from hashcrypt import cli

    original_loader = cracker.load_wordlist
    def denied_wordlist(*args, **kwargs):
        raise PermissionError("access denied")

    cracker.load_wordlist = denied_wordlist
    try:
        code = cli.cmd_crack(SimpleNamespace(
            hash=hashlib.md5(b"demo").hexdigest(),
            algo="md5",
            wordlist="restricted-wordlist.txt",
            brute=None, lengths=(1, 1), threads=2, processes=False,
            salt=None, salt_pos="append", no_log=True, note=None,
        ))
    finally:
        cracker.load_wordlist = original_loader
    check("CLI handles unreadable wordlist without traceback", code == 2)
    with tempfile.TemporaryDirectory() as d:
        wordlist_path = os.path.join(d, "small.txt")
        with open(wordlist_path, "w", encoding="utf-8") as fh:
            fh.write("not-a-match\n")
        from contextlib import redirect_stdout
        from io import StringIO
        md4_target = cracker.compute_digest("b", "md4")
        output = StringIO()
        audit_rows = []
        original_audit_db = cli.storage.AuditDB

        class CapturingAuditDB:
            def __init__(self, *args, **kwargs):
                pass
            def log_wordlist(self, *args, **kwargs):
                pass
            def log_session(self, record):
                audit_rows.append(record)
            def close(self):
                pass

        cli.storage.AuditDB = CapturingAuditDB
        try:
            with redirect_stdout(output):
                md4_code = cli.cmd_crack(SimpleNamespace(
                    hash=md4_target, algo=None, wordlist=wordlist_path,
                    brute="abc", lengths=(1, 1), threads=2, processes=False,
                    salt=None, salt_pos="append", no_log=False,
                    store_plaintext=False, db="unused.db", note=None,
                ))
        finally:
            cli.storage.AuditDB = original_audit_db
        check("CLI auto brute-force falls back to raw MD4",
              md4_code == 0 and "PASSWORD" in output.getvalue()
              and "md4" in output.getvalue())
        check("CLI aggregates all ambiguous-algorithm pass statistics",
              "across 6 pass(es)" in output.getvalue())
        check("CLI audit retains all six algorithm pass records",
              len(audit_rows) == 6
              and [row.algorithm for row in audit_rows] ==
                  ["md5", "ntlm", "md4", "md5", "ntlm", "md4"]
              and sum(bool(row.found) for row in audit_rows) == 1
              and audit_rows[-1].found)


def t_webapp():
    print("- Phase 5: web dashboard API")
    from hashcrypt import webapp, hashlist
    if webapp.Flask is None:
        check("Flask dashboard dependency available", False)
        return
    client = webapp.app.test_client()
    legacy_protocol_vectors = json.loads(
        (Path(__file__).resolve().parents[1] / "rust" / "tests" / "fixtures" / "legacy-protocol-vectors.json")
        .read_text(encoding="utf-8")
    )
    kerberos_asrep_target = legacy_protocol_vectors["kerberos"]["asrep"]
    webapp._job.clear()
    webapp._job.update({"state": "idle"})
    check("Flask bounds request bodies before parsing",
          webapp.app.config.get("MAX_CONTENT_LENGTH") == 32 * 1024 * 1024)
    oversized_json = client.post(
        "/api/v1/wordlists",
        data=b'{"name":"large.txt","content":"' + b"x" * (32 * 1024 * 1024) + b'"}',
        content_type="application/json",
    )
    oversized_payload = oversized_json.get_json(silent=True) or {}
    check("oversized v1 JSON requests fail with a bounded versioned error",
          oversized_json.status_code == 413
          and oversized_payload.get("api_version") == 1
          and "32 MiB" in oversized_payload.get("error", ""))
    v1_jobs_idle = client.get("/api/v1/jobs")
    idle_jobs_payload = v1_jobs_idle.get_json(silent=True) or {}
    check("Python Jobs API advertises its implemented singleton lifecycle while idle",
          v1_jobs_idle.status_code == 200
          and idle_jobs_payload.get("api_version") == 1
          and idle_jobs_payload.get("backend") == "python"
          and idle_jobs_payload.get("capabilities") == {
              "read": True, "read_detail": True, "create": True, "pause": True,
              "resume": True, "cancel": True, "checkpoint": True,
              "discard_checkpoint": True,
          }
          and idle_jobs_payload.get("jobs") == []
          and v1_jobs_idle.headers.get("Cache-Control") == "no-store"
          and v1_jobs_idle.headers.get("X-Content-Type-Options") == "nosniff")
    webapp._job.clear()
    webapp._job.update({
        "state": "aborted", "algo": "sha256", "total": 10,
        "progress": 3, "percent": 30.0, "attempts": 3,
    })
    aborted_session = client.get("/api/v1/session").get_json(silent=True) or {}
    check("v1 Python session maps an explicit stop to the shared cancelled state",
          aborted_session.get("session", {}).get("status") == "cancelled")
    python_job_id = "a" * 32
    webapp._job.clear()
    webapp._job.update({
        "id": python_job_id, "state": "running", "algo": "sha256", "mode": "dictionary",
        "total": 10, "progress": 3, "percent": 30.0, "attempts": 3,
        "hash": "private-target", "plaintext": "private-value",
        "salt": "private-salt", "salt_pos": "private-salt-position",
        "wordlist": "private-wordlist-path", "hashlist_path": "private-hashlist-path",
        "charset": "private-charset", "rules": ["private-mutation-rule"],
        "minlen": 1, "maxlen": 8, "max_candidates": 10_000_000,
    })
    v1_jobs_running = client.get("/api/v1/jobs")
    v1_jobs_payload = v1_jobs_running.get_json(silent=True) or {}
    v1_jobs = v1_jobs_payload.get("jobs") or []
    check("Python Jobs API lists the active singleton with a stable opaque ID",
          v1_jobs_running.status_code == 200
          and v1_jobs_payload.get("api_version") == 1
          and v1_jobs_payload.get("backend") == "python"
          and all(v1_jobs_payload.get("capabilities", {}).get(name) is True for name in (
              "read", "read_detail", "create", "pause", "resume", "cancel",
              "checkpoint", "discard_checkpoint",
          ))
          and len(v1_jobs) == 1
          and v1_jobs[0].get("id") == python_job_id
          and v1_jobs[0].get("status") == "running"
          and v1_jobs[0].get("algorithm") == "sha256"
          and v1_jobs[0].get("progress") == {
              "completed": 3, "total": 10, "percent": 30.0,
          }
          and all(secret not in v1_jobs_running.get_data(as_text=True) for secret in (
              "private-target", "private-value", "private-salt", "private-salt-position",
              "private-wordlist-path", "private-hashlist-path", "private-charset",
              "private-mutation-rule",
          )))
    v1_job_detail = client.get(f"/api/v1/jobs/{python_job_id}")
    v1_job_detail_payload = v1_job_detail.get_json(silent=True) or {}
    check("Python Jobs API reads safe per-job detail by ID",
          v1_job_detail.status_code == 200
          and v1_job_detail_payload.get("api_version") == 1
          and v1_job_detail_payload.get("backend") == "python"
          and v1_job_detail_payload.get("id") == python_job_id
          and v1_job_detail_payload.get("status") == "running"
          and v1_job_detail_payload.get("next_index") == 3
          and v1_job_detail_payload.get("total_candidates") == 10
          and v1_job_detail.headers.get("Cache-Control") == "no-store"
          and all(secret not in v1_job_detail.get_data(as_text=True) for secret in (
              "private-target", "private-value", "private-salt", "private-salt-position",
              "private-wordlist-path", "private-hashlist-path", "private-charset",
              "private-mutation-rule",
          )))
    unknown_job_detail = client.get("/api/v1/jobs/" + ("b" * 32))
    check("Python Jobs API returns 404 for unknown job IDs",
          unknown_job_detail.status_code == 404
          and unknown_job_detail.get_json().get("api_version") == 1)
    webapp._job.clear()
    webapp._job.update({
        "state": "running", "algo": "sha256", "total": 10,
        "progress": 3, "percent": 30.0, "attempts": 3,
        "started_at": time.time() - 2, "rate": 4.0,
        "target": "private-target", "plaintext": "private-value",
        "hash": "private-hash-value", "salt": "private-salt",
        "salt_pos": "private-salt-position", "wordlist": "private-wordlist-path",
        "charset": "private-charset", "rules": ["private-mutation-rule"],
        "hashlist_path": "private-hashlist-path",
        "matches": [{"plaintext": "private-value"}],
    })
    live_session = client.get("/api/v1/session")
    live_payload = live_session.get_json(silent=True) or {}
    live_metrics = live_payload.get("session") or {}
    check("v1 Python session exposes live progress, speed and ETA without secrets",
          live_session.status_code == 200
          and live_payload.get("api_version") == 1
          and live_payload.get("backend") == "python"
          and live_metrics.get("status") == "running"
          and live_metrics.get("progress") == {
              "completed": 3, "total": 10, "percent": 30.0,
          }
          and live_metrics.get("attempts") == 3
          and live_metrics.get("rate_per_second") == 4.0
          and live_metrics.get("eta_seconds") is not None
          and live_metrics.get("elapsed_seconds") >= 2.0
          and all(secret not in live_session.get_data(as_text=True) for secret in (
              "private-target", "private-value", "private-hash-value", "private-salt",
              "private-salt-position", "private-wordlist-path", "private-charset",
              "private-mutation-rule", "private-hashlist-path",
          ))
          and live_session.headers.get("Cache-Control") == "no-store")
    webapp._job.clear()
    webapp._job.update({"state": "idle"})
    original_start_for_jobs = webapp._start_crack
    created_job_id = "c" * 32
    def fake_python_job_start(form, resume_payload=None):
        with webapp._job_lock:
            webapp._job.clear()
            webapp._job.update({
                "id": created_job_id, "state": "running", "hash": form.get("hash"),
                "algorithm": form.get("algo") or "auto", "mode": "bruteforce",
                "progress": 0, "total": 4, "attempts": 0, "percent": 0.0,
                "rate": 0.0, "workers": 1,
                "pause_event": threading.Event(), "stop_event": threading.Event(),
            })
        return webapp.jsonify(state="running")
    webapp._start_crack = fake_python_job_start
    try:
        created_python_job = client.post("/api/v1/jobs", json={
            "hash": hashlib.sha256(b"target").hexdigest(),
            "algorithm": "sha256", "charset": "ab",
            "min_length": 1, "max_length": 2,
            "max_candidates": 6, "threads": 1,
        })
    finally:
        webapp._start_crack = original_start_for_jobs
    created_python_payload = created_python_job.get_json(silent=True) or {}
    check("Python Jobs API creates a bounded session and returns a stable ID",
          created_python_job.status_code == 202
          and created_python_payload.get("api_version") == 1
          and created_python_payload.get("backend") == "python"
          and created_python_payload.get("started") is True
          and created_python_payload.get("id") == created_job_id
          and created_python_payload.get("status") == "queued"
          and created_python_payload.get("total_candidates") == 4
          and created_python_job.headers.get("Cache-Control") == "no-store")

    pause_event = webapp._job.get("pause_event")
    stop_event = webapp._job.get("stop_event")
    paused_job = client.post(f"/api/v1/jobs/{created_job_id}/pause")
    paused_payload = paused_job.get_json(silent=True) or {}
    check("Python Jobs API pauses the identified worker",
          paused_job.status_code == 200
          and paused_payload.get("id") == created_job_id
          and paused_payload.get("status") == "paused"
          and pause_event.is_set())
    resumed_job = client.post(f"/api/v1/jobs/{created_job_id}/resume")
    resumed_payload = resumed_job.get_json(silent=True) or {}
    check("Python Jobs API resumes the identified paused worker",
          resumed_job.status_code == 200
          and resumed_payload.get("id") == created_job_id
          and resumed_payload.get("status") == "running"
          and not pause_event.is_set())
    cancelled_job = client.post(f"/api/v1/jobs/{created_job_id}/cancel")
    cancelled_payload = cancelled_job.get_json(silent=True) or {}
    check("Python Jobs API cancels the identified worker",
          cancelled_job.status_code == 200
          and cancelled_payload.get("id") == created_job_id
          and cancelled_payload.get("status") == "cancelling"
          and stop_event.is_set())
    wrong_job_action = client.post("/api/v1/jobs/" + ("d" * 32) + "/cancel")
    check("Python Jobs API rejects controls for unknown IDs",
          wrong_job_action.status_code == 404
          and wrong_job_action.get_json().get("api_version") == 1)

    replacement_job_id = "d" * 32
    replacement_pause_event = threading.Event()
    replacement_stop_event = threading.Event()
    with webapp._job_lock:
        webapp._job.clear()
        webapp._job.update({
            "id": replacement_job_id, "state": "running",
            "pause_event": replacement_pause_event, "stop_event": replacement_stop_event,
        })
    with webapp.app.test_request_context("/pause", method="POST"):
        stale_pause_response = webapp.app.view_functions["pause"](expected_job_id=created_job_id)
    with webapp.app.test_request_context("/stop", method="POST"):
        stale_cancel_response = webapp.app.view_functions["stop"](expected_job_id=created_job_id)
    with webapp._job_lock:
        webapp._job["state"] = "paused"
    with webapp.app.test_request_context("/resume", method="POST"):
        stale_resume_response = webapp.app.view_functions["resume"](expected_job_id=created_job_id)
    def _view_status(result):
        return result[1] if isinstance(result, tuple) else result.status_code
    check("Python lifecycle helpers re-check the job ID inside the state lock",
          _view_status(stale_pause_response) == 404
          and _view_status(stale_cancel_response) == 404
          and _view_status(stale_resume_response) == 404
          and webapp._job.get("id") == replacement_job_id
          and webapp._job.get("state") == "paused"
          and not replacement_pause_event.is_set()
          and not replacement_stop_event.is_set())
    webapp._job.clear()
    webapp._job.update({"state": "idle"})
    v1_mutation = client.post("/api/v1/mutate", json={
        "words": ["dragon"], "rules": ["capitalize", "append-digits"],
        "max_candidates": 120,
    })
    v1_mutation_payload = v1_mutation.get_json(silent=True) or {}
    check("Python v1 mutation matches the shared Rust response contract",
          v1_mutation.status_code == 200
          and v1_mutation_payload.get("api_version") == 1
          and v1_mutation_payload.get("rules") == ["capitalize", "append-digits"]
          and v1_mutation_payload.get("candidate_count") == len(v1_mutation_payload.get("candidates", []))
          and v1_mutation_payload.get("candidates", [None])[0] == "dragon"
          and "Dragon" in v1_mutation_payload.get("candidates", [])
          and "dragon99" in v1_mutation_payload.get("candidates", []))
    for invalid_mutation in (
        {"words": [], "rules": []},
        {"words": ["x" * 257], "rules": []},
        {"words": ["x"], "rules": ["unknown-rule"]},
        {"words": ["x"], "rules": [], "max_candidates": True},
        {"words": ["x"], "rules": [], "max_candidates": 50_001},
        {"words": ["x"], "rules": [1]},
    ):
        invalid_response = client.post("/api/v1/mutate", json=invalid_mutation)
        invalid_payload = invalid_response.get_json(silent=True) or {}
        check("v1 mutation rejects invalid inputs with versioned error envelope",
              invalid_response.status_code == 400
              and invalid_payload.get("api_version") == 1
              and isinstance(invalid_payload.get("error"), str))
    oversized_mutation = client.post("/api/v1/mutate", json={
        "words": ["dragon"], "rules": ["append-digits"], "max_candidates": 10,
    })
    check("v1 mutation enforces the candidate expansion limit",
          oversized_mutation.status_code == 400
          and (oversized_mutation.get_json(silent=True) or {}).get("api_version") == 1)

    v1_digest = hashlib.sha256(b"contract-test").hexdigest()
    v1_response = client.post("/api/v1/identify", json={"hash": v1_digest})
    v1_payload = v1_response.get_json(silent=True) or {}
    check("v1 identify returns the shared backend-neutral response shape",
          v1_response.status_code == 200
          and v1_payload.get("input") == v1_digest
          and v1_payload.get("candidates", [None])[0] == "sha256"
          and v1_payload.get("ambiguous") is True
          and set(v1_payload) == {"input", "candidates", "ambiguous"})
    # Shared contract vectors are consumed by both Python and Rust tests.
    with open(os.path.join(os.path.dirname(__file__), "fixtures", "api-v1-shared-contract.json"), encoding="utf-8") as fixture_file:
        shared_contract = json.load(fixture_file)
    shared_hash = shared_contract["hash"]
    shared_hash_response = client.post("/api/v1/hash", json={
        "algorithm": shared_hash["algorithm"], "value": shared_hash["value"],
    })
    check("shared API v1 hash fixture matches the canonical response",
          shared_hash_response.status_code == 200
          and shared_hash_response.get_json() == shared_hash["response"])
    shared_identify = shared_contract["identify"]
    shared_identify_response = client.post("/api/v1/identify", json={"hash": shared_identify["hash"]})
    shared_identify_payload = shared_identify_response.get_json(silent=True) or {}
    check("shared API v1 identify fixture is backend-neutral",
          shared_identify_response.status_code == 200
          and shared_identify_payload.get("input") == shared_identify["hash"]
          and shared_identify_payload.get("candidates", [None])[0] == shared_identify["candidate"]
          and set(shared_identify_payload) == {"input", "candidates", "ambiguous"})
    shared_invalid = shared_contract["invalid_hash"]
    shared_invalid_response = client.post("/api/v1/hash", json=shared_invalid)
    shared_invalid_payload = shared_invalid_response.get_json(silent=True) or {}
    check("shared API v1 invalid request uses the versioned error envelope",
          shared_invalid_response.status_code == 400
          and shared_invalid_payload.get("api_version") == shared_contract["api_version"]
          and isinstance(shared_invalid_payload.get("error"), str))
    v1_hash_response = client.post("/api/v1/hash", json={"algorithm": "SHA-256", "value": "abc"})
    v1_hash_payload = v1_hash_response.get_json(silent=True) or {}
    check("v1 hash computes a canonical raw digest",
          v1_hash_response.status_code == 200
          and v1_hash_payload == {
              "api_version": 1, "algorithm": "sha256",
              "digest": hashlib.sha256(b"abc").hexdigest(),
          })
    v1_salted_response = client.post("/api/v1/hash", json={
        "algorithm": "md5_pass_salt", "value": "alpha", "salt": "pepper",
    })
    check("v1 hash preserves explicit salted concatenation order",
          v1_salted_response.status_code == 200
          and v1_salted_response.get_json().get("digest") == hashlib.md5(b"alphapepper").hexdigest())
    for invalid_hash_request in (
        {"algorithm": "md5_pass_salt", "value": "alpha"},
        {"algorithm": "sha256", "value": "alpha", "salt": "pepper"},
        {"algorithm": "bcrypt", "value": "alpha"},
        {"algorithm": "unknown", "value": "alpha"},
    ):
        invalid_hash_response = client.post("/api/v1/hash", json=invalid_hash_request)
        invalid_payload = invalid_hash_response.get_json(silent=True) or {}
        check(f"v1 hash rejects invalid request {invalid_hash_request!r} with shared error envelope",
              invalid_hash_response.status_code == 400
              and invalid_payload.get("api_version") == 1
              and isinstance(invalid_payload.get("error"), str))
    structured_identification_cases = (
        ("$y$j9T$salt$" + "a" * 43, ["yescrypt"], False),
        ("$apr1$salt$" + "a" * 22, ["apr1"], False),
        ("SCRAM-SHA-256$4096:c2FsdA==$c3RvcmVk:a2V5", ["scram_sha256"], False),
        ("$DCC2$10240#tom#domain#e4e938d12fe5974dc42a90120bd9c90f", ["ms_cache2"], False),
        ("*" + "A" * 40, ["mysql41"], False),
        ("a" * 32 + ":" + "b" * 32, ["joomla_md5", "ntlm_hash_pair"], True),
        ("$2a$10$abcdefghijklmnopqrstuvABCDEFGHIJKLMNOPQRSTUVWXYZ01234", ["bcrypt"], False),
        ("$lm$" + "a" * 32, ["lm"], False),
        ("$NT$" + "a" * 32, ["ntlm"], False),
        ("$pbkdf2$10000$c2FsdA$aGFzaA",
         ["pbkdf2_sha1", "pbkdf2_sha256", "pbkdf2_sha512"], True),
    )
    for structured_hash, expected_candidates, expected_ambiguous in structured_identification_cases:
        structured_response = client.post(
            "/api/v1/identify", json={"hash": structured_hash},
        )
        structured_payload = structured_response.get_json(silent=True) or {}
        check(f"v1 identify recognizes structured Python signature {expected_candidates[0]}",
              structured_response.status_code == 200
              and structured_payload.get("input") == structured_hash
              and structured_payload.get("candidates") == expected_candidates
              and structured_payload.get("ambiguous") is expected_ambiguous
              and set(structured_payload) == {"input", "candidates", "ambiguous"},
              str(structured_payload))
    long_kerberos_response = client.post(
        "/api/v1/identify", json={"hash": kerberos_asrep_target},
    )
    long_kerberos_payload = long_kerberos_response.get_json(silent=True) or {}
    check("v1 identify accepts the full encoded Kerberos AS-REP target",
          len(kerberos_asrep_target) > 512
          and long_kerberos_response.status_code == 200
          and long_kerberos_payload.get("input") == kerberos_asrep_target
          and long_kerberos_payload.get("candidates") == ["krb5asrep"])
    oversized_raw_hex_response = client.post(
        "/api/v1/identify", json={"hash": "a" * 513},
    )
    oversized_raw_hex_payload = oversized_raw_hex_response.get_json(silent=True) or {}
    oversized_raw_hex_estimate = client.post(
        "/estimate",
        data={"hash": "a" * 513, "algo": "sha256", "charset": "abc", "minlen": "1", "maxlen": "1"},
    )
    oversized_raw_hex_estimate_payload = oversized_raw_hex_estimate.get_json(silent=True) or {}
    check("Python estimate preserves the 512-character raw hexadecimal limit",
          oversized_raw_hex_estimate.status_code == 400
          and "raw hexadecimal" in oversized_raw_hex_estimate_payload.get("error", ""))
    check("v1 identify preserves the 512-character raw hexadecimal limit",
          oversized_raw_hex_response.status_code == 400
          and "raw hexadecimal" in oversized_raw_hex_payload.get("error", ""))
    malformed_kerberos_target = "$krb5asrep$23$user@REALM:" + "a" * 31 + "$" + "b" * 64
    malformed_kerberos_response = client.post(
        "/api/v1/identify", json={"hash": malformed_kerberos_target},
    )
    check("v1 identify rejects malformed Kerberos AS-REP checksum lengths",
          malformed_kerberos_response.status_code == 400)
    oversized_identify_target = "x" * (webapp.MAX_HASH_TARGET_CHARS + 1)
    oversized_identify_response = client.post(
        "/api/v1/identify", json={"hash": oversized_identify_target},
    )
    oversized_identify_payload = oversized_identify_response.get_json(silent=True) or {}
    check("v1 identify rejects targets above the configured 16 KiB bound",
          oversized_identify_response.status_code == 400
          and str(webapp.MAX_HASH_TARGET_CHARS) in oversized_identify_payload.get("error", ""))

    invalid_v1_response = client.post("/api/v1/identify", json={"hash": "not-a-digest"})
    check("v1 identify rejects unrecognized non-hex input with versioned error envelope",
          invalid_v1_response.status_code == 400
          and (invalid_v1_response.get_json(silent=True) or {}).get("api_version") == 1
          and isinstance((invalid_v1_response.get_json(silent=True) or {}).get("error"), str))
    malformed_signature_response = client.post(
        "/api/v1/identify",
        json={"hash": "$DCC2$10240#tom#e4e938d12fe5974dc42a90120bd9c9"},
    )
    check("v1 identify does not match malformed structured signatures",
          malformed_signature_response.status_code == 400
          and isinstance(
              (malformed_signature_response.get_json(silent=True) or {}).get("error"),
              str,
          ))
    malformed_v1_response = client.post("/api/v1/identify", json={"value": v1_digest})
    check("v1 identify requires the canonical hash request field",
          malformed_v1_response.status_code == 400)
    response = client.get("/")
    dashboard_html = response.get_data(as_text=True)
    health_response = client.get("/healthz")
    health_payload = health_response.get_json(silent=True) or {}
    check("dashboard health endpoint returns an explicit healthy status",
          health_response.status_code == 200
          and health_payload.get("status") == "ok")
    dashboard_css_response = client.get("/static/dashboard.css")
    dashboard_js_response = client.get("/static/dashboard.js")
    dashboard_css = dashboard_css_response.get_data(as_text=True)
    dashboard_js = dashboard_js_response.get_data(as_text=True)
    dashboard_js = dashboard_js.replace("\r\n", "\n")
    check("dashboard page loads", response.status_code == 200)
    changelog_response = client.get("/changelog")
    changelog_html = changelog_response.get_data(as_text=True)
    check("changelog page renders packaged release history",
          changelog_response.status_code == 200
          and "Changelog" in changelog_html
          and "2.3.0" in changelog_html
          and "View source changelog" in changelog_html)
    check("dashboard styles and behavior load from packaged static assets",
          dashboard_css_response.status_code == 200
          and dashboard_js_response.status_code == 200
          and 'rel="stylesheet"' in dashboard_html
          and 'src="/static/dashboard.js"' in dashboard_html
          and "<style>" not in dashboard_html
          and "<script>" not in dashboard_html)
    template_ids = set(re.findall(r'\bid="([^"]+)"', dashboard_html))
    script_ids = set(re.findall(r'\$\("([^"]+)"\)', dashboard_js))
    check("dashboard script references only existing template elements",
          bool(script_ids) and script_ids.issubset(template_ids),
          f"missing IDs: {sorted(script_ids - template_ids)}")
    check("dashboard announces history and analytics loading states",
          'id="history-table-wrap"' in dashboard_html
          and 'id="analytics"' in dashboard_html
          and 'aria-live="polite"' in dashboard_html
          and 'aria-busy", "true"' in dashboard_js
          and "Loading matching audit passes" in dashboard_js)
    check("history results use a keyboard-accessible responsive region",
          'class="responsive-table-wrap"' in dashboard_html
          and 'tabindex="0"' in dashboard_html)
    history_loader_start = dashboard_js.find("function loadHistory()")
    history_loader_end = dashboard_js.find("\nfunction exportHistory()", history_loader_start)
    history_loader = dashboard_js[history_loader_start:history_loader_end]
    check("history filters do not refetch global audit summary stats",
          history_loader_start >= 0 and history_loader_end > history_loader_start
          and "loadHistoryStats();" not in history_loader
          and dashboard_js.count("loadHistoryStats();") == 2
          and "loadHistoryStats();\nloadHistory();" in dashboard_js)
    check("history summary ignores stale statistics responses",
          "let historyStatsRequestId = 0;" in dashboard_js
          and "const requestId = ++historyStatsRequestId;" in dashboard_js
          and dashboard_js.count("requestId !== historyStatsRequestId") == 2)
    check("live session polling avoids overlapping status requests",
          "statusRequestInFlight" in dashboard_js
          and ".finally(() => {" in dashboard_js
          and "statusRequestInFlight = false;" in dashboard_js)
    check("live status polling pauses while the dashboard is hidden",
          "function stopStatusPolling()" in dashboard_js
          and 'if (document.visibilityState === "hidden")' in dashboard_js
          and "function handleDashboardVisibilityChange()" in dashboard_js
          and 'document.addEventListener("visibilitychange", handleDashboardVisibilityChange);' in dashboard_js
          and "else pollStatus();" in dashboard_js
          and dashboard_js.count("stopStatusPolling();") >= 3)
    check("live session state and final results are announced accessibly",
          'id="st-state" role="status" aria-live="polite"' in dashboard_html
          and 'id="result" aria-live="polite"' in dashboard_html)
    check("live session controls serialize pause, resume and stop requests",
          "sessionActionInFlight" in dashboard_js
          and "async function postSessionAction(" in dashboard_js
          and '["pausebtn", "resumebtn", "stopbtn", "resume-saved-btn", "discard-saved-btn"]' in dashboard_js
          and 'sessionActionInFlight || j.state !== "running"' in dashboard_js
          and 'sessionActionInFlight || j.state !== "paused"' in dashboard_js
          and 'sessionActionInFlight || hashlistMode' not in dashboard_js
          and '$("pausebtn").disabled = hashlistMode || currentState !== "running";' not in dashboard_js
          and 'sessionActionInFlight || !["running", "starting", "paused"].includes(j.state)' in dashboard_js)
    check("checkpoint resume and discard share the session action lock",
          "async function resumeSavedCheckpoint()" in dashboard_js
          and "async function discardSavedCheckpoint()" in dashboard_js
          and "function beginCheckpointAction()" in dashboard_js
          and "beginSessionAction();" in dashboard_js
          and "await checkSavedCheckpoint();" in dashboard_js)
    check("checkpoint availability lookups ignore stale responses",
          "let checkpointStatusRequestVersion = 0;" in dashboard_js
          and "function beginCheckpointAction()" in dashboard_js
          and "checkpointStatusRequestVersion += 1;" in dashboard_js
          and "const requestVersion = ++checkpointStatusRequestVersion;" in dashboard_js
          and "requestVersion !== checkpointStatusRequestVersion" in dashboard_js
          and dashboard_js.count("beginCheckpointAction();") == 2)
    check("saved checkpoint controls are locked during active sessions",
          '$("resume-saved-btn").disabled = sessionActionInFlight || activeSession;' in dashboard_js
          and '$("discard-saved-btn").disabled = sessionActionInFlight || activeSession;' in dashboard_js
          and '["running", "starting", "stopping", "paused"].includes(currentState)' in dashboard_js
          and dashboard_js.count('const currentState = $("st-state").getAttribute("data-state");') == 2)
    check("status polling assigns live session button states once",
          dashboard_js.count('$("pausebtn").disabled = sessionActionInFlight || j.state !== "running";') == 1
          and dashboard_js.count('$("resumebtn").disabled = sessionActionInFlight || j.state !== "paused";') == 1
          and '|| hashlistMode || j.state' not in dashboard_js
          and dashboard_js.count('$("stopbtn").disabled = sessionActionInFlight || !["running", "starting", "paused"].includes(j.state);') == 1
          and '$("pausebtn").disabled = j.state !== "running";' not in dashboard_js)
    check("server-reported active sessions lock new audit submission",
          'const activeSession = ["running", "starting", "stopping", "paused"].includes(j.state);' in dashboard_js
          and '$("go").disabled = sessionActionInFlight || activeSession;' in dashboard_js
          and "if (activeSession) return;" in dashboard_js)
    check("session actions invalidate status snapshots requested before the action",
          "let statusRequestVersion = 0;" in dashboard_js
          and "function beginSessionAction()" in dashboard_js
          and "statusRequestVersion += 1;" in dashboard_js
          and dashboard_js.count("beginSessionAction();") == 3
          and "const requestVersion = statusRequestVersion;" in dashboard_js
          and "requestVersion !== statusRequestVersion || sessionActionInFlight" in dashboard_js)
    check("status polling pauses during session actions and ignores stale responses",
          "if (statusRequestInFlight || sessionActionInFlight) return;" in dashboard_js
          and "// Drop status snapshots that were requested before a session action began." in dashboard_js
          and dashboard_js.count("if (requestVersion !== statusRequestVersion || sessionActionInFlight) return;") == 2)
    check("new session controls stay locked until the server accepts the job",
          "// Serialize job creation with pause, resume, stop and checkpoint actions." in dashboard_js
          and "sessionActionInFlight = true;" in dashboard_js
          and "setSessionActionControlsDisabled(true);" in dashboard_js
          and '$("go").disabled = true;' in dashboard_js)
    check("form submission is blocked while a session is active",
          'const currentSessionState = $("st-state").getAttribute("data-state");' in dashboard_js
          and '["running", "starting", "stopping", "paused"].includes(currentSessionState)' in dashboard_js
          and "An audit is already active. Stop it before starting another." in dashboard_js)
    check("rejected session startup reconciles from authoritative server status",
          "Reconcile with the server; a rejected start must not overwrite an active session." in dashboard_js
          and 'toast(err.message || "dashboard unreachable");' in dashboard_js
          and "pollStatus();" in dashboard_js
          and "function resetUI()" not in dashboard_js)
    check("dashboard explains heuristic identification scores",
          "Scores are heuristic rankings, not probabilities."
          in dashboard_js)
    check("dashboard renders the refreshed workspace heading",
          "Hash auditing workspace" in dashboard_html
          and "LOCAL WORKSPACE" in dashboard_html)
    check("dashboard exposes the multi-target and single-target modes",
          'id="audit-mode"' in dashboard_html
          and 'id="hashlist-fields"' in dashboard_html
          and 'id="hash-target-fields"' in dashboard_html)
    check("dashboard documents algorithm-prefixed mixed hashlists",
          "algorithm:hash" in dashboard_html
          and "Bare hashes use the default algorithm below" in dashboard_html)
    check("dashboard exposes salted formats, mutation rules and auto-fit",
          'id="salt"' in dashboard_html and 'id="salt-pos"' in dashboard_html
          and 'id="rules"' in dashboard_html and 'id="autofit"' in dashboard_html
          and 'function autoFit()' in dashboard_js)
    check("dashboard exposes persistent light/dark theme and ETA",
          'id="theme-toggle"' in dashboard_html
          and 'data-theme="light"' in dashboard_css
          and 'id="st-eta"' in dashboard_html and 'const fmtEta = seconds =>' in dashboard_js)
    check("dashboard shows authorized-use and local-only guidance",
          "Only test hashes from accounts" in dashboard_html
          and "Local-only dashboard" in dashboard_html)
    check("dashboard progress indicator exposes accessible values",
          'role="progressbar"' in dashboard_html
          and 'aria-valuenow="0"' in dashboard_html)
    check("dashboard includes responsive and reduced-motion styles",
          "@media (max-width: 640px)" in dashboard_css
          and "prefers-reduced-motion: reduce" in dashboard_css)
    check("dashboard analytics tables are keyboard-accessible scroll regions",
          'class="algo-report-wrap responsive-table-wrap" role="region" aria-label="Algorithm comparison results" tabindex="0"' in dashboard_html
          and 'class="benchmark-results responsive-table-wrap" id="benchmark-results" role="region" aria-label="Benchmark results" tabindex="0" aria-live="polite"' in dashboard_html
          and "-webkit-overflow-scrolling:touch" in dashboard_css)
    check("dashboard stacks workspace controls on narrow mobile screens",
          "@media (max-width: 480px)" in dashboard_css
          and "#crackform > .row:not(#saved-checkpoint-row)" in dashboard_css
          and "@media (max-width: 360px)" in dashboard_css
          and ".grid3 > div:first-child { grid-column:1/-1; }" in dashboard_css
          and ".history-actions button:last-child { grid-column:1/-1; }" in dashboard_css)
    check("light theme overrides hardcoded dark analytics and filter colors",
          'html[data-theme="light"] .analytics-head h3' in dashboard_css
          and 'html[data-theme="light"] .algo-report-table td' in dashboard_css
          and 'html[data-theme="light"] .history-filters input' in dashboard_css
          and 'html[data-theme="light"] .security-note p' in dashboard_css
          and 'html[data-theme="light"] .estimate-grid strong' in dashboard_css
          and 'html[data-theme="light"] th' in dashboard_css
          and 'html[data-theme="light"] nav .author' in dashboard_css)
    check("light theme keeps disabled controls visible and refresh actions readable",
          'html[data-theme="light"] .btn-refresh' in dashboard_css
          and 'html[data-theme="light"] button:disabled' in dashboard_css
          and ':where(a,button,input,select,textarea,[tabindex]):focus-visible' in dashboard_css)
    check("dashboard clipboard reports success only after copy resolves",
          "await navigator.clipboard.writeText(t)" in dashboard_js
          and "Copy failed. Select the value and copy it manually." in dashboard_js)
    check("dashboard renders the brute-force keyspace preview",
          "Search space preview" in dashboard_html
          and 'id="estimate-total"' in dashboard_html
          and 'fetch("/estimate"' in dashboard_js)
    check("dashboard renders all-time audit summary metrics",
          'id="history-stats"' in dashboard_html
          and 'id="hs-success"' in dashboard_html
          and 'fetch("/stats"' in dashboard_js)
    check("dashboard renders history filters and CSV export controls",
          'id="history-q"' in dashboard_html
          and 'id="history-algo"' in dashboard_html
          and 'id="history-status"' in dashboard_html
          and 'id="history-from"' in dashboard_html
          and 'function exportHistory()' in dashboard_js
          and '"/history/export"' in dashboard_js)
    check("dashboard renders algorithm comparison and daily trend reports",
          'id="algo-report-rows"' in dashboard_html
          and 'id="daily-trend"' in dashboard_html
          and 'id="report-days"' in dashboard_html
          and 'fetch("/reports?days="' in dashboard_js)
    response = client.get("/status")
    check("initial job state is idle", response.status_code == 200 and response.get_json()["state"] == "idle")
    response = client.get("/status", headers={"Host": "attacker.example"})
    check("dashboard rejects non-loopback Host on status reads",
          response.status_code == 403)
    response = client.get("/history", headers={"Host": "attacker.example"})
    check("dashboard rejects non-loopback Host on history reads",
          response.status_code == 403)

    # Exercise the actual Dashboard hashlist + mutation route against trusted
    # temporary files, then exercise a single-target salted format.
    original_wordlist_dirs = os.environ.get("HASHCRYPT_WEB_WORDLIST_DIRS")
    original_audit_db = webapp.storage.AuditDB
    webapp_db_path = None
    original_dashboard_job = dict(webapp._job)
    try:
        with tempfile.TemporaryDirectory(prefix="hashcrypt-dashboard-form-") as data_dir:
            os.environ["HASHCRYPT_WEB_WORDLIST_DIRS"] = data_dir
            webapp_db_path = os.path.join(data_dir, "dashboard-test.db")
            webapp.storage.AuditDB = lambda *args, **kwargs: original_audit_db(
                webapp_db_path, *args, **kwargs,
            )

            wordlist_path = os.path.join(data_dir, "words.txt")
            with open(wordlist_path, "w", encoding="utf-8") as handle:
                handle.write("dragon\nsecret-candidate\n")

            expected_hash = hashlib.md5(b"Dragon").hexdigest()
            hashlist_path = os.path.join(data_dir, "targets.txt")
            with open(hashlist_path, "w", encoding="utf-8") as handle:
                handle.write(expected_hash + "\n")

            webapp._job.clear()
            webapp._job.update({"state": "idle"})
            started_hashlist = client.post("/hashlist", data={
                "algo": "md5",
                "hashlist": hashlist_path,
                "wordlist": wordlist_path,
                "rules": ["capitalize"],
            })
            deadline = time.time() + 4
            hashlist_state = None
            while time.time() < deadline:
                hashlist_state = client.get("/status").get_json()
                if hashlist_state.get("state") in ("done", "error", "aborted"):
                    break
                time.sleep(0.01)
            check("dashboard hashlist route runs bounded mutation rules and records matches",
                  started_hashlist.status_code == 200
                  and hashlist_state.get("state") == "done"
                  and hashlist_state.get("match_count") == 1
                  and hashlist_state.get("matches", [{}])[0].get("plaintext") == "Dragon")

            webapp._job.clear()
            webapp._job.update({"state": "idle"})
            over_budget_start = client.post("/crack", data={
                "hash": hashlib.md5(b"never-start").hexdigest(),
                "algo": "md5", "wordlist": wordlist_path,
                "charset": "ab", "minlen": "1", "maxlen": "3",
                "max_candidates": "10",
            })
            check("dashboard rejects over-budget jobs before starting a worker",
                  over_budget_start.status_code == 400
                  and "exceeds" in over_budget_start.get_json().get("error", ""))

            salted_word = "secret-candidate"
            salted_value = "known-salt"
            salted_target = hashlib.md5(
                (salted_word + salted_value).encode("utf-8")
            ).hexdigest()
            with open(wordlist_path, "w", encoding="utf-8") as handle:
                handle.write(salted_word + "\n")
            webapp._job.clear()
            webapp._job.update({"state": "idle"})
            started_salted = client.post("/crack", data={
                "hash": salted_target,
                "algo": "md5_pass_salt",
                "wordlist": wordlist_path,
                "salt": salted_value,
                "salt_pos": "prepend",  # format enforces password + salt
                "threads": "1",
                "minlen": "1",
                "maxlen": "2",
            })
            deadline = time.time() + 4
            salted_state = None
            while time.time() < deadline:
                salted_state = client.get("/status").get_json()
                if salted_state.get("state") in ("done", "error", "aborted"):
                    break
                time.sleep(0.01)
            check("dashboard single-target route applies salted algorithm ordering",
                  started_salted.status_code == 200
                  and salted_state.get("state") == "done"
                  and salted_state.get("found") is True
                  and salted_state.get("plaintext") == salted_word)

            # Public, non-secret fixture candidate; the wordlist is temporary test data only.
            kerberos_candidate = legacy_protocol_vectors["kerberos"]["test_candidate"]
            with open(wordlist_path, "w", encoding="utf-8") as handle:
                handle.write(kerberos_candidate + "\n")
            webapp._job.clear()
            webapp._job.update({"state": "idle"})
            started_kerberos = client.post("/crack", data={
                "hash": kerberos_asrep_target,
                "algo": "krb5asrep",
                "wordlist": wordlist_path,
                "threads": "1",
                "minlen": "1",
                "maxlen": "1",
            })
            deadline = time.time() + 4
            kerberos_state = None
            while time.time() < deadline:
                kerberos_state = client.get("/status").get_json()
                if kerberos_state.get("state") in ("done", "error", "aborted"):
                    break
                time.sleep(0.01)
            check("dashboard single-target route audits full-length Kerberos AS-REP captures",
                  started_kerberos.status_code == 200
                  and kerberos_state.get("state") == "done"
                  and kerberos_state.get("found") is True
                  and kerberos_state.get("plaintext") == kerberos_candidate)
    finally:
        webapp.storage.AuditDB = original_audit_db
        if original_wordlist_dirs is None:
            os.environ.pop("HASHCRYPT_WEB_WORDLIST_DIRS", None)
        else:
            os.environ["HASHCRYPT_WEB_WORDLIST_DIRS"] = original_wordlist_dirs
        webapp._job.clear()
        webapp._job.update(original_dashboard_job if original_dashboard_job else {"state": "idle"})

    # Protected remote mode must require a long secret, an exact Host allowlist,
    # HTTPS, and same-origin mutations while preserving the local-only default.
    import base64
    public_env_keys = (
        "HASHCRYPT_PUBLIC_ACCESS", "HASHCRYPT_WEB_USERNAME",
        "HASHCRYPT_WEB_PASSWORD", "HASHCRYPT_WEB_ALLOWED_HOSTS",
        "RENDER_EXTERNAL_HOSTNAME",
    )
    saved_public_env = {key: os.environ.get(key) for key in public_env_keys}
    try:
        os.environ["HASHCRYPT_PUBLIC_ACCESS"] = "1"
        os.environ["HASHCRYPT_WEB_USERNAME"] = "operator"
        os.environ["HASHCRYPT_WEB_PASSWORD"] = "long-test-only-password-32-chars"
        os.environ["HASHCRYPT_WEB_ALLOWED_HOSTS"] = "hashcrypt-test.onrender.com"
        os.environ.pop("RENDER_EXTERNAL_HOSTNAME", None)
        public_client = webapp.app.test_client()
        public_url = "https://hashcrypt-test.onrender.com"

        response = public_client.get("/", base_url=public_url)
        check("protected web dashboard requires Basic authentication",
              response.status_code == 401
              and response.headers.get("WWW-Authenticate", "").startswith("Basic"))

        auth_value = "Basic " + base64.b64encode(
            b"operator:long-test-only-password-32-chars").decode("ascii")
        auth_headers = {"Authorization": auth_value}
        response = public_client.get(
            "/", base_url="http://hashcrypt-test.onrender.com",
            headers={"Authorization": auth_value})
        check("protected web dashboard refuses plaintext HTTP requests",
              response.status_code == 403
              and "HTTPS is required" in response.get_json().get("error", ""))

        response = public_client.get("/", base_url=public_url,
                                     headers={"Authorization": "Basic " +
                                     base64.b64encode(b"operator:wrong-password").decode("ascii")})
        check("protected web dashboard rejects incorrect credentials",
              response.status_code == 401)

        response = public_client.get("/", base_url=public_url, headers=auth_headers)
        protected_html = response.get_data(as_text=True)
        check("protected web dashboard loads after authentication",
              response.status_code == 200
              and "Password-protected dashboard" in protected_html
              and "PRIVATE WEB SESSION" in protected_html
              and response.headers.get("Cache-Control") == "private, no-store"
              and response.headers.get("Strict-Transport-Security"))

        response = public_client.get("/healthz", base_url=public_url)
        check("deployment health endpoint does not expose dashboard data",
              response.status_code == 200 and response.get_json() == {"status": "ok"})

        response = public_client.get(
            "/history", base_url="https://attacker.example", headers=auth_headers)
        check("protected web dashboard rejects hosts outside its allowlist",
              response.status_code == 403)

        digest = hashlib.md5(b"authorized-demo").hexdigest()
        response = public_client.post(
            "/identify", base_url=public_url,
            headers={**auth_headers, "Origin": "https://attacker.example"},
            json={"hash": digest})
        check("protected web dashboard rejects cross-origin mutations",
              response.status_code == 403)

        response = public_client.post(
            "/identify", base_url=public_url,
            headers={**auth_headers, "Origin": public_url},
            json={"hash": digest})
        check("protected web dashboard accepts authenticated same-origin HTTPS requests",
              response.status_code == 200 and response.get_json().get("length") == 32)

        response = public_client.post(
            "/benchmark", base_url=public_url,
            headers={**auth_headers, "Origin": public_url},
            json={"algorithms": ["md5"], "seconds": 0.05})
        check("protected web dashboard allows authenticated bounded benchmarks",
              response.status_code == 200
              and response.get_json().get("audit_saved") is False)

        os.environ["HASHCRYPT_WEB_PASSWORD"] = "too-short"
        response = public_client.get("/", base_url=public_url, headers=auth_headers)
        check("protected web dashboard fails closed for weak deployment secrets",
              response.status_code == 503)

        os.environ.pop("HASHCRYPT_WEB_USERNAME", None)
        response = public_client.get("/healthz", base_url=public_url)
        check("health endpoint fails closed when protected mode is misconfigured",
              response.status_code == 503)
    finally:
        for key, value in saved_public_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
    original_history_db = webapp.storage.AuditDB
    class FailingHistoryDB:
        def __init__(self, *args, **kwargs):
            raise OSError("simulated history database failure")
    webapp.storage.AuditDB = FailingHistoryDB
    try:
        response = client.get("/history")
        check("history API hides internal storage errors",
              response.status_code == 503
              and response.get_json().get("error") ==
                  "audit history is temporarily unavailable"
              and "simulated history database failure" not in response.get_data(as_text=True))
    finally:
        webapp.storage.AuditDB = original_history_db

    history_db_closed = []
    class FailingHistoryQueryDB:
        def history(self, limit=25, **kwargs):
            raise OSError("simulated history query failure")
        def close(self):
            history_db_closed.append(True)
    webapp.storage.AuditDB = lambda: FailingHistoryQueryDB()
    try:
        response = client.get("/history")
        check("history API closes storage and hides query errors",
              response.status_code == 503 and history_db_closed == [True]
              and response.get_json().get("error") ==
                  "audit history is temporarily unavailable"
              and "simulated history query failure" not in response.get_data(as_text=True))
    finally:
        webapp.storage.AuditDB = original_history_db

    class FailingHistoryCloseDB:
        def history(self, limit=25, **kwargs):
            return []
        def close(self):
            raise OSError("simulated history close failure")
    webapp.storage.AuditDB = lambda: FailingHistoryCloseDB()
    try:
        response = client.get("/history")
        check("history API hides database close errors",
              response.status_code == 503
              and response.get_json().get("error") ==
                  "audit history is temporarily unavailable"
              and "simulated history close failure" not in response.get_data(as_text=True))
    finally:
        webapp.storage.AuditDB = original_history_db

    class FailingVersionedHistoryDB:
        def __init__(self, *args, **kwargs):
            raise OSError("simulated versioned history database failure")
    webapp.storage.AuditDB = FailingVersionedHistoryDB
    try:
        for path in ("/api/v1/history", "/api/v1/history/export"):
            response = client.get(path)
            check(f"versioned {path} hides database construction errors",
                  response.status_code == 503
                  and response.get_json().get("api_version") == 1
                  and response.get_json().get("error") ==
                      "audit history is temporarily unavailable"
                  and "simulated versioned history database failure" not in response.get_data(as_text=True))
    finally:
        webapp.storage.AuditDB = original_history_db

    versioned_history_closed = []
    class FailingVersionedHistoryQueryDB:
        def __init__(self, *args, **kwargs):
            pass
        def history(self, **kwargs):
            raise OSError("simulated versioned history query failure")
        def stats(self):
            return {}
        def close(self):
            versioned_history_closed.append(True)
    webapp.storage.AuditDB = lambda *args, **kwargs: FailingVersionedHistoryQueryDB()
    try:
        for path in ("/api/v1/history", "/api/v1/history/export"):
            response = client.get(path)
            check(f"versioned {path} closes storage and hides query errors",
                  response.status_code == 503
                  and response.get_json().get("api_version") == 1
                  and response.get_json().get("error") ==
                      "audit history is temporarily unavailable"
                  and "simulated versioned history query failure" not in response.get_data(as_text=True))
        check("versioned history and export close failed query connections",
              versioned_history_closed == [True, True])
    finally:
        webapp.storage.AuditDB = original_history_db

    bundled_wordlist = webapp._resolve_wordlist(None)
    check("dashboard finds packaged demo wordlist",
          bundled_wordlist is not None and os.path.isfile(bundled_wordlist))
    check("packaged demo wordlist loads",
          bool(cracker.load_wordlist(bundled_wordlist)) if bundled_wordlist else False)
    from hashcrypt import cli
    check("CLI bundled demo wordlist exists",
          os.path.isfile(cli._bundled_wordlist_path()))
    stop_event = threading.Event()
    webapp._job.update({"state": "starting", "stop_event": stop_event})
    response = client.post("/stop")
    check("stop endpoint marks startup job as stopping",
          response.status_code == 200 and stop_event.is_set()
          and webapp._job.get("state") == "stopping")
    paused_stop_event = threading.Event()
    webapp._job.clear()
    webapp._job.update({
        "state": "paused", "stop_event": paused_stop_event,
        "pause_event": threading.Event(),
    })
    response = client.post("/stop")
    check("stop endpoint moves paused job to stopping",
          response.status_code == 200 and paused_stop_event.is_set()
          and webapp._job.get("state") == "stopping")
    webapp._job.clear()
    webapp._job.update({"state": "idle"})

    original_thread = webapp.threading.Thread
    class FailingWorkerThread:
        def __init__(self, *args, **kwargs):
            pass
        def start(self):
            raise RuntimeError("simulated worker startup failure")
    webapp.threading.Thread = FailingWorkerThread
    try:
        response = client.post("/crack", data={
            "hash": hashlib.md5(b"demo").hexdigest(),
        })
        check("dashboard hides worker thread startup details",
              response.status_code == 503
              and webapp._job.get("state") == "error"
              and webapp._job.get("error") ==
                  "Could not start the crack worker. Check the server logs for details."
              and "simulated worker startup failure" not in
                  webapp._job.get("error", ""))
    finally:
        webapp.threading.Thread = original_thread
        webapp._job.clear()
        webapp._job.update({"state": "idle"})

    original_checkpoint_loader = webapp.checkpoint.load_checkpoint
    def failing_checkpoint_loader(path):
        raise webapp.checkpoint.CheckpointError(
            "private checkpoint path and parser details"
        )
    webapp.checkpoint.load_checkpoint = failing_checkpoint_loader
    try:
        response = client.get("/checkpoint")
        check("checkpoint status hides internal checkpoint errors",
              response.status_code == 503
              and response.get_json().get("error") ==
                  "saved checkpoint is unavailable"
              and "private checkpoint path" not in response.get_data(as_text=True))
        response = client.post("/resume-checkpoint")
        check("checkpoint resume hides internal checkpoint errors",
              response.status_code == 503
              and response.get_json().get("error") ==
                  "saved checkpoint could not be loaded"
              and "private checkpoint path" not in response.get_data(as_text=True))
        response = client.get("/api/v1/session/checkpoint")
        v1_error_payload = response.get_json(silent=True) or {}
        check("v1 checkpoint inspection hides internal storage errors",
              response.status_code == 503
              and v1_error_payload.get("api_version") == 1
              and v1_error_payload.get("backend") == "python"
              and v1_error_payload.get("error") == "saved checkpoint is unavailable"
              and "private checkpoint path" not in response.get_data(as_text=True))
    finally:
        webapp.checkpoint.load_checkpoint = original_checkpoint_loader

    response = client.post("/benchmark", json={
        "algorithms": ["not-a-supported-hash-algorithm"], "seconds": 0.05,
    })
    check("benchmark endpoint hides backend exception details",
          response.status_code == 400
          and response.get_json().get("error") ==
              "benchmark request contains an unsupported option"
          and "not-a-supported-hash-algorithm" not in response.get_data(as_text=True))

    response = client.post("/identify", json={"hash": hashlib.md5(b"demo").hexdigest()})
    check("identify JSON request", response.status_code == 200)
    response = client.post(
        "/identify", json={"hash": hashlib.md5(b"demo").hexdigest()},
        headers={"Origin": "https://attacker.example", "Host": "localhost"}
    )
    check("dashboard rejects cross-origin POSTs", response.status_code == 403)
    response = client.post(
        "/identify", json={"hash": hashlib.md5(b"demo").hexdigest()},
        headers={"Origin": "http://attacker.example", "Host": "attacker.example"}
    )
    check("dashboard rejects matching non-loopback Host and Origin",
          response.status_code == 403)
    response = client.post("/identify", data="not-json", content_type="text/plain")
    check("identify handles non-JSON input", response.status_code == 400)
    response = client.post("/identify", json=["not", "an", "object"])
    check("identify handles JSON arrays safely", response.status_code == 400)
    response = client.post("/crack", data={"hash": "abc", "threads": "invalid"})
    check("crack rejects malformed worker count", response.status_code == 400)
    response = client.post("/crack", data={"hash": "abc", "algo": "unknown-algorithm"})
    check("crack rejects unsupported algorithm", response.status_code == 400)
    response = client.post("/crack", data={
        "hash": "unrecognized-hash-12345",
    })
    check("dashboard auto mode rejects unidentified hash instead of assuming MD5",
          response.status_code == 400
          and "select one explicitly" in response.get_json().get("error", ""))
    response = client.post("/crack", data={"hash": "abc", "threads": "17"})
    check("crack enforces worker limit", response.status_code == 400)
    try:
        webapp.run(host="0.0.0.0")
        bind_rejected = False
    except SystemExit:
        bind_rejected = True
    check("dashboard refuses non-loopback bind", bind_rejected)
    check("invalid explicit wordlist is not silently replaced",
          webapp._resolve_wordlist("definitely-missing-wordlist.txt") is None)

    saved_wordlist_env = {
        key: os.environ.get(key)
        for key in ("HASHCRYPT_PUBLIC_ACCESS", "HASHCRYPT_WEB_WORDLIST_DIRS")
    }
    try:
        # Remote mode must not read arbitrary host paths. Only the bundled,
        # application-data, and explicitly configured wordlist roots are trusted.
        with tempfile.TemporaryDirectory() as allowed_dir, \
                tempfile.TemporaryDirectory() as outside_dir:
            allowed_path = os.path.join(allowed_dir, "allowed.txt")
            outside_path = os.path.join(outside_dir, "outside.txt")
            for path in (allowed_path, outside_path):
                with open(path, "w", encoding="utf-8") as handle:
                    handle.write("test-candidate\\n")
            os.environ["HASHCRYPT_PUBLIC_ACCESS"] = "1"
            os.environ["HASHCRYPT_WEB_WORDLIST_DIRS"] = allowed_dir
            check("dashboard accepts wordlists inside an explicitly trusted remote directory",
                  webapp._resolve_wordlist(allowed_path) == os.path.realpath(allowed_path))
            check("dashboard accepts an unambiguous trusted wordlist filename",
                  webapp._resolve_wordlist("allowed.txt") == os.path.realpath(allowed_path))
            check("remote dashboard rejects wordlists outside trusted directories",
                  webapp._resolve_wordlist(outside_path) is None)
            check("remote dashboard rejects traversal paths not present in the trusted index",
                  webapp._resolve_wordlist(os.path.join(allowed_dir, "..",
                      os.path.basename(outside_dir), "outside.txt")) is None)
            symlink_path = os.path.join(allowed_dir, "outside-link.txt")
            try:
                os.symlink(outside_path, symlink_path)
            except (OSError, NotImplementedError):
                pass
            else:
                check("remote dashboard rejects symlinks escaping trusted directories",
                      webapp._resolve_wordlist(symlink_path) is None)
    finally:
        for key, value in saved_wordlist_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    original_resolve = webapp._resolve_wordlist
    original_loader = cracker.load_wordlist
    webapp._resolve_wordlist = lambda path: path
    def oversized_wordlist(*args, **kwargs):
        raise ValueError("wordlist exceeds the configured size limit")
    cracker.load_wordlist = oversized_wordlist
    try:
        response = client.post("/crack", data={
            "hash": hashlib.md5(b"demo").hexdigest(),
            "wordlist": "oversized-test-wordlist.txt",
        })
        state = client.get("/status").get_json()
        payload = response.get_json() or {}
        check("dashboard rejects wordlist resource-limit errors before queueing",
              response.status_code == 400
              and payload.get("error") ==
                  "wordlist could not be loaded or exceeds configured resource limits"
              and state is not None and state.get("state") == "idle")
        check("dashboard leaves no stale result fields after wordlist rejection",
              state is not None and not state.get("found")
              and state.get("plaintext") is None)
    finally:
        webapp._resolve_wordlist = original_resolve
        cracker.load_wordlist = original_loader
        webapp._job.clear()
        webapp._job.update({"state": "idle"})

    # Exercise the complete dashboard start → reject duplicate → stop → aborted
    # lifecycle without running a real search or writing an audit record.
    original_resolve = webapp._resolve_wordlist
    original_loader = cracker.load_wordlist
    original_dictionary = cracker.crack_dictionary
    started = threading.Event()

    webapp._resolve_wordlist = lambda path: path or bundled_wordlist
    cracker.load_wordlist = lambda *args, **kwargs: ["not-a-match"]

    def wait_for_dashboard_stop(target, algorithm, words, **kwargs):
        stop = kwargs.get("stop")
        started.set()
        if stop is not None:
            stop.wait(2.0)
        return {
            "found": False, "plaintext": None, "attempts": 0,
            "total_candidates": len(words), "elapsed": 0.01, "rate": 0.0,
            "workers": 1, "engine": "sequential",
            "aborted": bool(stop and stop.is_set()),
        }

    cracker.crack_dictionary = wait_for_dashboard_stop
    webapp._job.clear()
    webapp._job.update({"state": "idle"})
    try:
        target = hashlib.md5(b"dashboard-lifecycle-test").hexdigest()
        response = client.post("/crack", data={
            "hash": target, "wordlist": "lifecycle-test.txt",
        })
        check("dashboard accepts first job",
              response.status_code == 200 and started.wait(1.0))
        duplicate = client.post("/crack", data={
            "hash": target, "wordlist": "lifecycle-test.txt",
        })
        check("dashboard rejects a second active job",
              duplicate.status_code == 409)
        stopped = client.post("/stop")
        deadline = time.time() + 3
        state = None
        while time.time() < deadline:
            state = client.get("/status").get_json()
            if state.get("state") in ("aborted", "error", "done"):
                break
            time.sleep(0.01)
        check("dashboard stop completes as aborted",
              stopped.status_code == 200 and state is not None
              and state.get("state") == "aborted")
    finally:
        webapp._resolve_wordlist = original_resolve
        cracker.load_wordlist = original_loader
        cracker.crack_dictionary = original_dictionary
        webapp._job.clear()
        webapp._job.update({"state": "idle"})

    # Auto-mode must aggregate all attempted MD5/NTLM/MD4 passes and
    # preserve a separate audit row for each algorithm. The fixture matches
    # raw MD4 only, so the test verifies the complete fallback chain.
    original_resolve = webapp._resolve_wordlist
    original_loader = cracker.load_wordlist
    original_audit_db = webapp.storage.AuditDB
    aggregated_audit_rows = []
    webapp._resolve_wordlist = lambda path: path
    cracker.load_wordlist = lambda *args, **kwargs: ["b"]

    class CapturingDashboardAuditDB:
        def __init__(self, *args, **kwargs):
            pass
        def log_session(self, record):
            aggregated_audit_rows.append(record)
        def close(self):
            pass

    webapp.storage.AuditDB = CapturingDashboardAuditDB
    webapp._job.clear()
    webapp._job.update({"state": "idle"})
    try:
        target = cracker.compute_digest("b", "md4")
        response = client.post("/crack", data={
            "hash": target, "wordlist": "multi-pass-test.txt",
        })
        deadline = time.time() + 3
        state = None
        while time.time() < deadline:
            state = client.get("/status").get_json()
            if state.get("state") in ("done", "error", "aborted"):
                break
            time.sleep(0.01)
        check("dashboard completes all ambiguous MD5/NTLM/MD4 passes",
              response.status_code == 200 and state is not None
              and state.get("state") == "done"
              and state.get("found") and state.get("algorithm") == "md4")
        check("dashboard aggregates attempts and candidates across passes",
              state is not None and state.get("pass_count") == 3
              and state.get("attempts") == 3 and state.get("total") == 3)
        check("dashboard audit stores each attempted algorithm separately",
              [row.algorithm for row in aggregated_audit_rows]
                  == ["md5", "ntlm", "md4"]
              and sum(bool(row.found) for row in aggregated_audit_rows) == 1
              and aggregated_audit_rows[-1].found)
    finally:
        webapp._resolve_wordlist = original_resolve
        cracker.load_wordlist = original_loader
        webapp.storage.AuditDB = original_audit_db
        webapp._job.clear()
        webapp._job.update({"state": "idle"})

    # An audit-store failure must be visible as an error, not a false success.
    original_resolve = webapp._resolve_wordlist
    original_loader = cracker.load_wordlist
    original_dictionary = cracker.crack_dictionary
    original_audit_db = webapp.storage.AuditDB
    webapp._resolve_wordlist = lambda path: path or bundled_wordlist
    cracker.load_wordlist = lambda *args, **kwargs: ["not-a-match"]
    cracker.crack_dictionary = lambda target, algorithm, words, **kwargs: {
        "found": False, "plaintext": None, "attempts": len(words),
        "total_candidates": len(words), "elapsed": 0.01, "rate": 100.0,
        "workers": 1, "engine": "sequential", "aborted": False,
    }

    class FailingAuditDB:
        def __init__(self, *args, **kwargs):
            raise OSError("simulated audit storage failure")

    webapp.storage.AuditDB = FailingAuditDB
    webapp._job.clear()
    webapp._job.update({"state": "idle"})
    try:
        target = hashlib.md5(b"dashboard-audit-failure").hexdigest()
        response = client.post("/crack", data={
            "hash": target, "wordlist": "audit-failure-test.txt",
        })
        # Windows/Python 3.9 runners can take longer to schedule the
        # background worker; keep the monkeypatch active until its terminal
        # state is observed so the test cannot restore AuditDB too early.
        deadline = time.time() + 10
        state = None
        while time.time() < deadline:
            state = client.get("/status").get_json()
            if state.get("state") in ("error", "done", "aborted"):
                break
            time.sleep(0.02)
        check("dashboard hides audit database initialization details",
              response.status_code == 200 and state is not None
              and state.get("state") == "error"
              and state.get("error") ==
                  "The crack job failed. Check the server logs for details."
              and "simulated audit storage failure" not in state.get("error", ""))
        check("audit failure does not report a successful completion",
              state is not None and state.get("state") != "done")
    finally:
        webapp._resolve_wordlist = original_resolve
        cracker.load_wordlist = original_loader
        cracker.crack_dictionary = original_dictionary
        webapp.storage.AuditDB = original_audit_db
        webapp._job.clear()
        webapp._job.update({"state": "idle"})

def t_webapp_estimate_and_stats():
    print("- Phase 5: dashboard estimate and lifetime statistics")
    from hashcrypt import webapp
    if webapp.Flask is None:
        check("dashboard estimate and stats require Flask", False)
        return

    client = webapp.app.test_client()
    md5_target = hashlib.md5(b"preview-only").hexdigest()

    response = client.post("/estimate", data={
        "hash": md5_target, "charset": "ab", "minlen": "2", "maxlen": "3",
    })
    estimate = response.get_json()
    check("auto estimate accounts for all ambiguous 32-hex algorithms",
          response.status_code == 200
          and estimate.get("algorithms") == ["md5", "ntlm", "md4"]
          and estimate.get("algorithm_count") == 3)
    check("estimate calculates exact per-algorithm and total keyspace",
          estimate.get("candidates_per_algorithm") == 12
          and estimate.get("total_candidates") == 36)

    response = client.post("/estimate", data={
        "hash": md5_target, "algo": "sha256",
        "charset": "ab", "minlen": "2", "maxlen": "3",
    })
    forced = response.get_json()
    check("explicit algorithm estimate uses one pass",
          response.status_code == 200
          and forced.get("algorithms") == ["sha256"]
          and forced.get("total_candidates") == 12)

    response = client.post("/estimate", data={
        "hash": md5_target, "charset": "0123456789",
        "minlen": "1", "maxlen": "8",
    })
    large = response.get_json()
    check("estimate flags large search spaces without inventing an ETA",
          response.status_code == 200
          and large.get("warning_level") == "high"
          and "take a long time" in large.get("warning", "")
          and "eta" not in large)

    response = client.post("/estimate", data={
        "hash": md5_target, "algo": "md5", "charset": "ab",
        "minlen": "1", "maxlen": "3", "candidate_budget": "10",
    })
    over_budget = response.get_json()
    check("estimate reports candidate-budget overflow",
          response.status_code == 200
          and over_budget.get("within_budget") is False
          and over_budget.get("candidate_budget") == 10
          and "exceeds" in over_budget.get("warning", ""))

    response = client.post("/estimate", data={
        "hash": md5_target, "algo": "md5", "charset": "ab",
        "minlen": "1", "maxlen": "3", "candidate_budget": "10000001",
    })
    check("estimate rejects candidate budgets above the hard maximum",
          response.status_code == 400
          and "10,000,000" in response.get_json().get("error", ""))

    response = client.post("/estimate", data={
        "hash": md5_target, "charset": "aab", "minlen": "1", "maxlen": "2",
    })
    check("estimate rejects duplicate charset characters",
          response.status_code == 400
          and "duplicate" in response.get_json().get("error", ""))

    response = client.post("/estimate", data={
        "hash": "not-a-supported-hash", "charset": "ab",
        "minlen": "1", "maxlen": "2",
    })
    check("auto estimate rejects unidentified hashes",
          response.status_code == 400
          and "select one explicitly" in response.get_json().get("error", ""))

    response = client.post("/estimate", data={
        "hash": md5_target, "charset": "ab", "minlen": "3", "maxlen": "2",
    })
    check("estimate rejects reversed candidate lengths",
          response.status_code == 400)

    response = client.post("/estimate", data={
        "hash": md5_target, "minlen": "1", "maxlen": "2",
    })
    empty_charset = response.get_json()
    check("estimate handles dictionary-only configuration",
          response.status_code == 200
          and empty_charset.get("enabled") is False
          and empty_charset.get("total_candidates") == 0)

    with tempfile.TemporaryDirectory() as d:
        db_path = os.path.join(d, "dashboard-stats.db")
        original_audit_db = webapp.storage.AuditDB
        seed_db = original_audit_db(db_path, store_plaintext=True)
        seed_db.log_session(storage.AuditRecord(
            algorithm="md5", target_hash="a" * 32, method="dictionary",
            found=True, plaintext="demo-value", attempts=5,
            total_candidates=10, elapsed_sec=0.5, rate_hps=10.0,
            workers=1, engine="sequential"))
        seed_db.log_session(storage.AuditRecord(
            algorithm="sha256", target_hash="b" * 64, method="bruteforce",
            found=False, plaintext=None, attempts=7,
            total_candidates=20, elapsed_sec=1.5, rate_hps=4.0,
            workers=2, engine="threading"))
        seed_db.log_wordlist("fixture-wordlist.txt", 10)
        seed_db.close()
        webapp.storage.AuditDB = lambda: original_audit_db(db_path)
        try:
            response = client.get("/stats")
            summary = response.get_json()
            check("stats endpoint aggregates the complete audit database",
                  response.status_code == 200
                  and summary.get("sessions") == 2
                  and summary.get("recovered") == 1
                  and summary.get("failed") == 1
                  and summary.get("success_rate") == 50.0
                  and summary.get("total_attempts") == 12
                  and summary.get("wordlists_tracked") == 1)
            check("stats endpoint includes all-time performance metrics",
                  summary.get("average_elapsed") == 1.0
                  and summary.get("best_rate") == 10.0)
        finally:
            webapp.storage.AuditDB = original_audit_db

    response = client.get("/stats", headers={"Host": "attacker.example"})
    check("stats endpoint rejects non-loopback Host headers",
          response.status_code == 403)

    original_audit_db = webapp.storage.AuditDB
    class FailingStatsDB:
        def __init__(self, *args, **kwargs):
            raise OSError("simulated stats database failure")
    webapp.storage.AuditDB = FailingStatsDB
    try:
        response = client.get("/stats")
        check("stats endpoint hides internal storage failures",
              response.status_code == 503
              and response.get_json().get("error") ==
                  "audit statistics are temporarily unavailable"
              and "simulated stats database failure" not in response.get_data(as_text=True))
    finally:
        webapp.storage.AuditDB = original_audit_db



def t_webapp_reports():
    print("- Phase 5: algorithm comparison and daily audit trend")
    from hashcrypt import webapp
    if webapp.Flask is None:
        check("dashboard reports require Flask", False)
        return

    original_audit_db = webapp.storage.AuditDB
    today = datetime.now(timezone.utc).date()
    yesterday = today - timedelta(days=1)

    with tempfile.TemporaryDirectory() as d:
        db_path = os.path.join(d, "dashboard-reports.db")
        seed_db = original_audit_db(db_path, store_plaintext=True)
        seed_records = [
            ("md5", "a" * 32, True, 20, 0.5, 40.0, today),
            ("md5", "b" * 32, False, 5, 1.5, 3.0, yesterday),
            ("sha256", "c" * 64, True, 9, 0.3, 30.0, today),
        ]
        for algorithm, target, found, attempts, elapsed, rate, day in seed_records:
            row_id = seed_db.log_session(storage.AuditRecord(
                algorithm=algorithm,
                target_hash=target,
                method="dictionary",
                found=found,
                plaintext="lab-value" if found else None,
                attempts=attempts,
                total_candidates=attempts + 2,
                elapsed_sec=elapsed,
                rate_hps=rate,
                workers=1,
                engine="sequential",
            ))
            seed_db._conn.execute(
                "UPDATE crack_sessions SET ts_utc = ? WHERE id = ?",
                (f"{day.isoformat()} 12:00:00 UTC", row_id),
            )
        seed_db._conn.commit()

        direct = seed_db.reports(days=7)
        check("storage reports algorithm aggregates with recovery rate and speed",
              len(direct["algorithms"]) == 2
              and direct["algorithms"][0]["algorithm"] == "md5"
              and direct["algorithms"][0]["passes"] == 2
              and direct["algorithms"][0]["recovered"] == 1
              and direct["algorithms"][0]["failed"] == 1
              and direct["algorithms"][0]["attempts"] == 25
              and direct["algorithms"][0]["success_rate"] == 50.0
              and direct["algorithms"][0]["average_elapsed"] == 1.0
              and direct["algorithms"][0]["average_rate"] == 21.5
              and direct["algorithms"][0]["peak_rate"] == 40.0)
        check("storage reports produce a gap-filled UTC daily series",
              len(direct["daily"]) == 7
              and direct["daily"][-1]["day"] == today.isoformat()
              and direct["daily"][-1]["passes"] == 2
              and direct["daily"][-1]["recovered"] == 2
              and direct["daily"][-1]["attempts"] == 29
              and direct["daily"][-2]["day"] == yesterday.isoformat()
              and direct["daily"][-2]["passes"] == 1
              and direct["daily"][-2]["failed"] == 1
              and sum(1 for day in direct["daily"] if day["passes"] == 0) == 5)
        try:
            seed_db.reports(days=14)
        except ValueError:
            invalid_period = True
        else:
            invalid_period = False
        check("storage rejects unsupported analytics periods", invalid_period)
        seed_db.close()

        webapp.storage.AuditDB = lambda: original_audit_db(db_path)
        try:
            client = webapp.app.test_client()
            response = client.get("/reports?days=7")
            report = response.get_json()
            check("reports API returns algorithm comparisons and date range",
                  response.status_code == 200
                  and report.get("days") == 7
                  and report.get("from") == (today - timedelta(days=6)).isoformat()
                  and report.get("to") == today.isoformat()
                  and len(report.get("algorithms", [])) == 2)
            check("reports API returns all requested dates including zero days",
                  len(report.get("daily", [])) == 7
                  and sum(1 for day in report["daily"] if day["passes"] == 0) == 5)

            response = client.get("/reports?days=30")
            thirty = response.get_json()
            check("reports API supports 30-day trend periods",
                  response.status_code == 200
                  and thirty.get("days") == 30
                  and len(thirty.get("daily", [])) == 30)
            response = client.get("/reports?days=90")
            ninety = response.get_json()
            check("reports API supports 90-day trend periods",
                  response.status_code == 200
                  and ninety.get("days") == 90
                  and len(ninety.get("daily", [])) == 90)

            response = client.get("/api/v1/reports?days=7")
            versioned = response.get_json()
            check("versioned reports API exposes the shared analytics envelope",
                  response.status_code == 200
                  and versioned.get("api_version") == 1
                  and versioned.get("backend") == "python"
                  and versioned.get("report", {}).get("days") == 7
                  and len(versioned.get("report", {}).get("daily", [])) == 7)
            response = client.get("/api/v1/reports?days=14")
            check("versioned reports API rejects unsupported periods",
                  response.status_code == 400
                  and response.get_json().get("api_version") == 1)

            for query in ("/reports?days=0", "/reports?days=14",
                          "/reports?days=abc"):
                response = client.get(query)
                check(f"reports API rejects invalid period ({query})",
                      response.status_code == 400)

            response = client.get(
                "/reports", headers={"Host": "attacker.example"})
            check("reports API rejects non-loopback Host headers",
                  response.status_code == 403)
        finally:
            webapp.storage.AuditDB = original_audit_db

    original_audit_db = webapp.storage.AuditDB
    class FailingReportsDB:
        def __init__(self, *args, **kwargs):
            raise OSError("simulated reports database failure")
    webapp.storage.AuditDB = FailingReportsDB
    try:
        response = webapp.app.test_client().get("/reports")
        check("reports API hides internal storage failures",
              response.status_code == 503
              and response.get_json().get("error") ==
                  "audit reports are temporarily unavailable"
              and "simulated reports database failure" not in response.get_data(as_text=True))
    finally:
        webapp.storage.AuditDB = original_audit_db


def t_webapp_multi_algorithm_audit():
    print("- Phase 5: multi-algorithm dashboard audit")
    from hashcrypt import webapp
    if webapp.Flask is None:
        check("dashboard multi-algorithm audit requires Flask", False)
        return

    original_resolve = webapp._resolve_wordlist
    original_loader = cracker.load_wordlist
    original_dictionary = cracker.crack_dictionary
    original_audit_db = webapp.storage.AuditDB

    with tempfile.TemporaryDirectory() as d:
        db_path = os.path.join(d, "dashboard-audit.db")
        webapp._resolve_wordlist = lambda path: path or "fixture-wordlist.txt"
        cracker.load_wordlist = lambda *args, **kwargs: ["alpha", "beta", "gamma"]

        def no_match_dictionary(target_hash, algorithm, words, **kwargs):
            return {
                "found": False, "plaintext": None,
                "attempts": len(words), "total_candidates": len(words),
                "elapsed": 0.01, "rate": len(words) / 0.01,
                "workers": 1, "engine": "sequential", "aborted": False,
            }

        cracker.crack_dictionary = no_match_dictionary
        webapp.storage.AuditDB = lambda: original_audit_db(db_path)
        webapp._job.clear()
        webapp._job.update({"state": "idle"})
        try:
            client = webapp.app.test_client()
            target = hashlib.md5(b"not-in-this-wordlist").hexdigest()
            response = client.post("/crack", data={
                "hash": target, "wordlist": "fixture-wordlist.txt",
            })
            # This route starts a background worker; allow slower CI runners
            # enough time to finish the three ambiguous-format passes even when
            # other platform jobs are competing for CPU resources.
            deadline = time.time() + 60
            state = None
            while time.time() < deadline:
                state = client.get("/status").get_json()
                if state.get("state") in ("done", "error", "aborted"):
                    break
                time.sleep(0.01)

            check("dashboard summary aggregates all ambiguous-hash passes",
                  response.status_code == 200 and state is not None
                  and state.get("state") == "done"
                  and state.get("attempts") == 9
                  and state.get("total") == 9
                  and state.get("pass_count") == 3)
            db = original_audit_db(db_path)
            try:
                rows = db.history(limit=10)
                check("dashboard audit stores every attempted algorithm",
                      len(rows) == 3
                      and {row["hash_algo"] for row in rows}
                          == {"md5", "ntlm", "md4"}
                      and sum(row["attempts"] for row in rows) == 9)
            finally:
                db.close()

            # Mixed-format hashlist route: no fallback algorithm is required
            # when every target carries its own algorithm prefix.
            mixed_hashlist_path = os.path.join(d, "mixed-dashboard.txt")
            mixed_targets = [
                ("md5", cracker.compute_digest("alpha", "md5")),
                ("sha256", cracker.compute_digest("gamma", "sha256")),
                ("ntlm", cracker.compute_digest("beta", "ntlm")),
            ]
            with open(mixed_hashlist_path, "w", encoding="utf-8") as handle:
                for algorithm, digest in mixed_targets:
                    handle.write(f"{algorithm}:{digest}\n")
            webapp._job.clear()
            webapp._job.update({"state": "idle"})
            mixed_response = client.post("/hashlist", data={
                "hashlist": mixed_hashlist_path,
                "wordlist": "fixture-wordlist.txt",
            })
            mixed_state = None
            deadline = time.time() + 3
            while time.time() < deadline:
                mixed_state = client.get("/status").get_json()
                if mixed_state.get("state") in ("done", "error", "aborted"):
                    break
                time.sleep(0.01)
            check("dashboard runs a mixed MD5/SHA-256/NTLM hashlist in one pass",
                  mixed_response.status_code == 200
                  and mixed_state is not None
                  and mixed_state.get("state") == "done"
                  and mixed_state.get("algorithm") == "mixed"
                  and mixed_state.get("attempts") == 3
                  and mixed_state.get("match_count") == 3
                  and {item.get("algorithm") for item in mixed_state.get("matches", [])}
                      == {"md5", "sha256", "ntlm"})
            db = original_audit_db(db_path)
            try:
                rows = db.history(limit=None)
                mixed_rows = [row for row in rows if row["method"] == "hashlist"]
                check("dashboard mixed hashlist persists per-target algorithm metadata",
                      len(mixed_rows) == 3
                      and {row["hash_algo"] for row in mixed_rows}
                          == {"md5", "sha256", "ntlm"}
                      and all(row["attempts"] == 3 for row in mixed_rows))
            finally:
                db.close()
        finally:
            webapp._resolve_wordlist = original_resolve
            cracker.load_wordlist = original_loader
            cracker.crack_dictionary = original_dictionary
            webapp.storage.AuditDB = original_audit_db
            webapp._job.clear()
            webapp._job.update({"state": "idle"})



def t_webapp_benchmark():
    print("- Phase 5: dashboard local benchmark")
    from hashcrypt import webapp
    if webapp.Flask is None:
        check("dashboard benchmark requires Flask", False)
        return
    client = webapp.app.test_client()
    response = client.post("/benchmark", json={"algorithms": ["md5", "sha256"],
                                                "seconds": 0.05})
    payload = response.get_json() or {}
    check("dashboard benchmark returns per-algorithm throughput",
          response.status_code == 200 and payload.get("count") == 2
          and payload.get("audit_saved") is False
          and [row.get("algorithm") for row in payload.get("results", [])]
              == ["md5", "sha256"]
          and all(row.get("rate", 0) > 0 and row.get("candidates", 0) > 0
                  for row in payload.get("results", [])))
    for body in (
        {"algorithms": []}, {"algorithms": ["md5"] * 9},
        {"algorithms": ["unknown"], "seconds": 0.05},
        {"algorithms": ["md5"], "seconds": 0.01},
        {"algorithms": ["md5"], "seconds": 2.1},
        {"algorithms": "md5", "seconds": 0.05},
    ):
        response = client.post("/benchmark", json=body)
        check(f"dashboard benchmark rejects invalid request {body!r}",
              response.status_code == 400)
    response = client.post("/benchmark", json={"algorithms": ["md5"], "seconds": 0.05},
                           headers={"Host": "attacker.example"})
    check("dashboard benchmark rejects non-loopback Host headers",
          response.status_code == 403)
    response = client.post("/benchmark", json={"algorithms": ["md5"], "seconds": 0.05},
                           headers={"Origin": "http://attacker.example"})
    check("dashboard benchmark rejects cross-origin requests",
          response.status_code == 403)


def t_webapp_history_filters_and_export():
    print("- Phase 5: filtered audit history and CSV export")
    from hashcrypt import webapp
    if webapp.Flask is None:
        check("dashboard history filters and export require Flask", False)
        return

    original_audit_db = webapp.storage.AuditDB
    with tempfile.TemporaryDirectory() as d:
        db_path = os.path.join(d, "dashboard-history.db")
        seed_db = original_audit_db(db_path, store_plaintext=True)
        for index in range(54):
            found = index % 2 == 0
            session_id = seed_db.log_session(storage.AuditRecord(
                algorithm="md5",
                target_hash=f"{index:032x}",
                method="dictionary" if index % 3 else "bruteforce",
                found=found,
                plaintext=("=1+1" if index == 0 else f"lab-{index}") if found else None,
                attempts=index + 1,
                salt_used="\v=2+2" if index == 0 else None,
                user_note="\f@SUM(1+1)" if index == 0 else None,
                total_candidates=index + 2,
                elapsed_sec=0.25,
                rate_hps=float(index + 1),
                workers=1,
                engine="sequential",
            ))
            day = (index % 28) + 1
            seed_db._conn.execute(
                "UPDATE crack_sessions SET ts_utc = ? WHERE id = ?",
                (f"2026-11-{day:02d} 12:00:00 UTC", session_id),
            )
        seed_db.log_session(storage.AuditRecord(
            algorithm="sha256", target_hash="f" * 64, method="dictionary",
            found=False, plaintext=None, attempts=3, total_candidates=3,
            elapsed_sec=0.5, rate_hps=6.0, workers=1, engine="sequential",
        ))
        seed_db._conn.execute(
            "UPDATE crack_sessions SET ts_utc = ? WHERE hash_algo = 'sha256'",
            ("2026-11-16 13:00:00 UTC",),
        )
        seed_db._conn.commit()
        seed_db.close()

        webapp.storage.AuditDB = lambda *args, **kwargs: original_audit_db(
            db_path, *args, **kwargs,
        )
        try:
            client = webapp.app.test_client()

            response = client.get(
                "/history?algo=md5&status=recovered&from=2026-11-15&to=2026-11-20&limit=100")
            filtered = response.get_json()
            check("history filters combine algorithm, result, and UTC date range",
                  response.status_code == 200
                  and len(filtered.get("history", [])) == 6
                  and all(row["hash_algo"] == "md5" and row["found"]
                          for row in filtered["history"]))

            response = client.get(
                "/history?algo=md5&q=00000000000000000000000000000001")
            searched = response.get_json()
            check("history hash search is case-insensitive and exact-substring based",
                  response.status_code == 200
                  and len(searched.get("history", [])) == 1
                  and searched["history"][0]["target_hash"].endswith("1"))

            response = client.get("/history?algo=md5&q=%25")
            check("history search treats percent as a literal character",
                  response.status_code == 200
                  and response.get_json().get("history") == [])

            response = client.get("/history?algo=md5&status=failed&limit=7")
            limited = response.get_json()
            check("history supports failed-only results and a bounded page size",
                  response.status_code == 200
                  and len(limited.get("history", [])) == 7
                  and limited.get("limit") == 7
                  and all(not row["found"] for row in limited["history"]))

            invalid_cases = [
                ("/history?status=unknown", "invalid result filter"),
                ("/history?algo=unknown", "invalid algorithm filter"),
                ("/history?from=2026-13-01", "invalid date format"),
                ("/history?from=2026-11-20&to=2026-11-10", "reversed date range"),
                ("/history?limit=101", "history limit above maximum"),
                ("/history?q=" + ("x" * 129), "overlong hash search"),
            ]
            for path, label in invalid_cases:
                response = client.get(path)
                check(f"history rejects {label}", response.status_code == 400)

            response = client.get("/history/export?algo=md5&status=recovered")
            csv_text = response.get_data(as_text=True)
            exported = list(csv.DictReader(io.StringIO(csv_text)))
            check("CSV export includes all matching rows beyond the dashboard page limit",
                  response.status_code == 200
                  and response.mimetype == "text/csv"
                  and len(exported) == 27
                  and "attachment;" in response.headers.get("Content-Disposition", ""))
            formula_row = next((row for row in exported if row["id"] == "1"), {})
            check("CSV export neutralizes spreadsheet formulas in persisted plaintext",
                  formula_row.get("plaintext") == "'=1+1")
            check("CSV export neutralizes formulas after control whitespace",
                  formula_row.get("salt_used") == "'\v=2+2"
                  and formula_row.get("user_note") == "'\f@SUM(1+1)",
                  repr({key: formula_row.get(key)
                        for key in ("salt_used", "user_note")}))
            check("CSV export is marked private and served without MIME sniffing",
                  response.headers.get("Cache-Control", "").find("no-store") >= 0
                  and response.headers.get("X-Content-Type-Options") == "nosniff")

            response = client.get(
                "/history/export?algo=md5&status=recovered&from=2026-11-15&to=2026-11-20")
            ranged_export = list(csv.DictReader(io.StringIO(response.get_data(as_text=True))))
            check("CSV export applies the same date and status filters",
                  response.status_code == 200 and len(ranged_export) == 6)

            response = client.get("/history/export.json?algo=md5&status=recovered")
            json_export = response.get_json()
            check("JSON export includes all matching audit rows",
                  response.status_code == 200
                  and response.mimetype == "application/json"
                  and json_export.get("count") == 27
                  and len(json_export.get("history", [])) == 27
                  and "attachment;" in response.headers.get("Content-Disposition", ""))
            json_formula_row = next(
                (row for row in json_export.get("history", []) if row["id"] == 1), {})
            check("JSON export preserves original audit text without CSV formula rewriting",
                  json_formula_row.get("plaintext") == "=1+1")
            check("JSON export reports normalized active filters",
                  json_export.get("filters", {}).get("algorithm") == "md5"
                  and json_export.get("filters", {}).get("status") == "recovered")

            check("JSON export is marked private and served without MIME sniffing",
                  response.headers.get("Cache-Control", "").find("no-store") >= 0
                  and response.headers.get("X-Content-Type-Options") == "nosniff")

            response = client.get("/api/v1/history/export?algo=md5&status=recovered&limit=1000")
            safe_export = response.get_json()
            safe_row = next(
                (row for row in safe_export.get("history", []) if row["id"] == 1), {})
            check("versioned JSON export is bounded and uses a safe field allowlist",
                  response.status_code == 200
                  and safe_export.get("api_version") == 1
                  and safe_export.get("backend") == "python"
                  and safe_export.get("count") == 27
                  and safe_row.get("target_hash") == "0" * 32
                  and "plaintext" not in safe_row
                  and safe_row.get("plaintext_encrypted") is False
                  and "wordlist" not in safe_row
                  and "salt_used" not in safe_row
                  and "user_note" not in safe_row)
            response = client.get("/api/v1/history/export?limit=1001")
            check("versioned JSON export rejects a limit above 1,000",
                  response.status_code == 400
                  and response.get_json().get("api_version") == 1)
            response = client.get(
                "/history/export.json?algo=md5&status=recovered&from=2026-11-15&to=2026-11-20")
            ranged_json = response.get_json()
            check("JSON export applies the same date and status filters",
                  response.status_code == 200
                  and ranged_json.get("count") == 6)

            response = client.get(
                "/history/export", headers={"Host": "attacker.example"})
            check("CSV export rejects non-loopback Host headers",
                  response.status_code == 403)
        finally:
            webapp.storage.AuditDB = original_audit_db



def t_history_unlock_api():
    print("- Phase 5: versioned history unlock API")
    from hashcrypt import webapp, storage
    if webapp.Flask is None:
        check("history unlock API requires Flask", False)
        return
    original_audit_db = webapp.storage.AuditDB
    previous_passphrase = os.environ.pop("HASHCRYPT_ENCRYPTION_PASSPHRASE", None)
    token = None
    with tempfile.TemporaryDirectory(prefix="hashcrypt-history-unlock-") as directory:
        db_path = os.path.join(directory, "history.db")
        passphrase = "hashcrypt-history-session-pass"
        db = original_audit_db(
            db_path, encryption_passphrase=passphrase, use_env_passphrase=False,
        )
        db.log_session(storage.AuditRecord(
            algorithm="sha256", target_hash="c" * 64, method="dictionary",
            found=True, plaintext="session-unlocked-value", attempts=2,
            total_candidates=2, elapsed_sec=0.1, rate_hps=20.0,
            workers=1, engine="sequential",
        ))
        db.log_session(storage.AuditRecord(
            algorithm="sha256", target_hash="d" * 64, method="dictionary",
            found=False, plaintext=None, attempts=1,
            total_candidates=1, elapsed_sec=0.05, rate_hps=20.0,
            workers=1, engine="sequential",
        ))
        db.close()
        webapp.storage.AuditDB = lambda *args, **kwargs: original_audit_db(
            db_path, *args, **kwargs
        )
        client = webapp.app.test_client()
        try:
            locked = client.get("/api/v1/history")
            locked_rows = (locked.get_json() or {}).get("history", [])
            locked_row = next((row for row in locked_rows if row.get("target_hash") == "c" * 64), {})
            locked_unretained = next((row for row in locked_rows if row.get("target_hash") == "d" * 64), {})
            check("Python v1 history is normalized and redacted by default",
                  locked.status_code == 200
                  and locked.get_json().get("backend") == "python"
                  and locked_row.get("plaintext_encrypted") is True
                  and type(locked_row.get("found")) is bool
                  and locked_row.get("found") is True
                  and "plaintext" not in locked_row)
            check("Python v1 locked history omits plaintext for unretained entries",
                  locked_unretained.get("plaintext_encrypted") is False
                  and "plaintext" not in locked_unretained)
            denied = client.get("/api/v1/history?include_plaintext=true")
            check("Python v1 history refuses plaintext without an unlock session",
                  denied.status_code == 401
                  and denied.get_json().get("api_version") == 1)

            origin = {"Origin": "http://localhost"}
            short = client.post("/api/v1/history/unlock", json={
                "passphrase": "short",
            }, headers=origin)
            check("Python history unlock rejects weak passphrases before database verification",
                  short.status_code == 400
                  and short.get_json().get("api_version") == 1)

            bad = client.post("/api/v1/history/unlock", json={
                "passphrase": "incorrect-history-passphrase",
            }, headers=origin)
            check("Python history unlock rejects an incorrect passphrase",
                  bad.status_code == 401
                  and bad.get_json().get("api_version") == 1)

            unlocked = client.post("/api/v1/history/unlock", json={
                "passphrase": passphrase,
            }, headers=origin)
            unlock_payload = unlocked.get_json() or {}
            token = unlock_payload.get("session_token")
            check("Python history unlock returns a short-lived memory session",
                  unlocked.status_code == 200
                  and unlocked.headers.get("Cache-Control", "").find("no-store") >= 0
                  and unlocked.headers.get("X-Content-Type-Options") == "nosniff"
                  and unlock_payload.get("unlocked") is True
                  and unlock_payload.get("expires_in_seconds") == 900
                  and isinstance(token, str) and len(token) >= 32)

            headers = {"X-HashCrypt-Unlock-Token": token or ""}
            history = client.get(
                "/api/v1/history?include_plaintext=true", headers=headers,
            )
            history_rows = (history.get_json() or {}).get("history", [])
            history_row = next((row for row in history_rows if row.get("target_hash") == "c" * 64), {})
            unretained_row = next((row for row in history_rows if row.get("target_hash") == "d" * 64), {})
            check("Python v1 history decrypts plaintext only with explicit opt-in",
                  history.status_code == 200
                  and history.headers.get("Cache-Control", "").find("no-store") >= 0
                  and history.headers.get("X-Content-Type-Options") == "nosniff"
                  and type(history_row.get("found")) is bool
                  and history_row.get("found") is True
                  and history_row.get("plaintext") == "session-unlocked-value")
            check("Python v1 history omits plaintext when no value was retained",
                  unretained_row.get("plaintext_encrypted") is False
                  and "plaintext" not in unretained_row)

            exported = client.get(
                "/api/v1/history/export?include_plaintext=true", headers=headers,
            )
            export_rows = (exported.get_json() or {}).get("history", [])
            export_row = next((row for row in export_rows if row.get("target_hash") == "c" * 64), {})
            export_unretained = next((row for row in export_rows if row.get("target_hash") == "d" * 64), {})
            check("Python v1 export shares the unlock session and explicit plaintext opt-in",
                  exported.status_code == 200
                  and exported.headers.get("Cache-Control", "").find("no-store") >= 0
                  and exported.headers.get("X-Content-Type-Options") == "nosniff"
                  and export_row.get("plaintext") == "session-unlocked-value")
            check("Python v1 export omits plaintext when no value was retained",
                  export_unretained.get("plaintext_encrypted") is False
                  and "plaintext" not in export_unretained)

            locked_again = client.post(
                "/api/v1/history/lock", headers={**headers, **origin},
            )
            check("Python history lock revokes the in-memory session",
                  locked_again.status_code == 200
                  and locked_again.headers.get("Cache-Control", "").find("no-store") >= 0
                  and locked_again.headers.get("X-Content-Type-Options") == "nosniff"
                  and locked_again.get_json().get("locked") is True)
            after_lock = client.get(
                "/api/v1/history?include_plaintext=true", headers=headers,
            )
            check("revoked Python history sessions cannot retrieve plaintext",
                  after_lock.status_code == 401)

            re_unlocked = client.post("/api/v1/history/unlock", json={
                "passphrase": passphrase,
            }, headers=origin)
            expiring_token = (re_unlocked.get_json() or {}).get("session_token")
            if expiring_token:
                with webapp._history_unlock_lock:
                    webapp._history_unlock_sessions[expiring_token]["expires_at"] = time.monotonic() - 1
            expired = client.get(
                "/api/v1/history?include_plaintext=true",
                headers={"X-HashCrypt-Unlock-Token": expiring_token or ""},
            )
            expired_export = client.get(
                "/api/v1/history/export?include_plaintext=true",
                headers={"X-HashCrypt-Unlock-Token": expiring_token or ""},
            )
            check("expired Python history sessions cannot export plaintext",
                  re_unlocked.status_code == 200
                  and expired.status_code == 401
                  and expired_export.status_code == 401)
        finally:
            if token:
                webapp._revoke_history_unlock_session(token)
            webapp.storage.AuditDB = original_audit_db
            if previous_passphrase is not None:
                os.environ["HASHCRYPT_ENCRYPTION_PASSPHRASE"] = previous_passphrase


def t_benchmark():
    print("- Phase 6: local algorithm benchmark")
    from hashcrypt.benchmark import run_benchmark
    results = run_benchmark(["md5", "sha256", "MD5"], seconds=0.01)
    check("benchmark normalizes and de-duplicates selected algorithms",
          len(results) == 2
          and [row["algorithm"] for row in results] == ["md5", "sha256"])
    check("benchmark returns positive measurements",
          all(row["candidates"] > 0 and row["elapsed"] > 0 and row["rate"] > 0
              for row in results))
    for duration in (0, -1, 60.1, True, "1"):
        try:
            run_benchmark(["md5"], seconds=duration)
        except ValueError:
            valid = True
        else:
            valid = False
        check(f"benchmark rejects invalid duration {duration!r}", valid)
    for selected in (
        [], ["not-an-algorithm"], ["sha256_pass_salt"], ["bcrypt"], ["lm"]
    ):
        try:
            run_benchmark(selected, seconds=0.01)
        except ValueError:
            valid = True
        else:
            valid = False
        check(f"benchmark rejects invalid or non-raw selection {selected!r}", valid)




def t_mutations():
    print("- Phase 7: bounded dictionary mutation rules")
    from hashcrypt.mutations import RULES, mutate_candidates, MAX_CANDIDATES
    variants = mutate_candidates(["dragon", "dragon"], ["capitalize", "upper", "leetspeak"])
    check("mutation rules preserve originals and remove duplicates",
          variants[0] == "dragon" and len(variants) == len(set(variants)))
    check("capitalize, upper and leetspeak variants are generated",
          "Dragon" in variants and "DRAGON" in variants and "dr4g0n" in variants)
    digits = mutate_candidates(["test"], ["append-digits"])
    check("append-digits generates the 00–99 suffix range",
          len(digits) == 101 and "test0" in digits and "test99" in digits)
    years = mutate_candidates(["test"], ["append-years"])
    check("append-years generates the configured 2000–2030 range",
          len(years) == 32 and "test2000" in years and "test2030" in years)
    all_rules = mutate_candidates(["test"], ["all"], max_candidates=5000)
    check("all expands to every declared rule", all(rule in RULES for rule in RULES)
          and len(all_rules) > len(digits))
    for words, rules, limit in [
        (["x"], ["bad"], 10),
        (["x"], ["bad", "all"], 500),
        (["x"], ["all", "bad"], 500),
        (["x"], ["append-digits"], 10),
        (["x"], [], MAX_CANDIDATES + 1),
    ]:
        try:
            mutate_candidates(words, rules, max_candidates=limit)
        except ValueError:
            valid = True
        else:
            valid = False
        check("mutation rejects unknown rules, expansion overflow, and invalid limits", valid)


def t_hashlist():
    print("- Phase 8: multi-target hashlist search")
    from hashcrypt.hashlist import load_hashlist, search_hashlist
    words = ["alpha", "beta", "gamma", "delta"]
    targets = [cracker.compute_digest("alpha", "sha256"),
               cracker.compute_digest("gamma", "sha256")]
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "targets.txt")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("# authorized lab targets\n" + targets[0] + "\n" +
                     targets[0].upper() + "\n" + targets[1] + "\n")
        loaded = load_hashlist(path, "sha256")
        check("hashlist loader ignores comments and deduplicates targets",
              loaded == targets)
        result = search_hashlist(loaded, "sha256", words)
        check("one-pass search recovers multiple targets",
              result["matches"] == {targets[0]: "alpha", targets[1]: "gamma"}
              and not result["unmatched"] and result["attempts"] == 3)
        miss = search_hashlist([cracker.compute_digest("absent", "sha256")],
                               "sha256", words)
        check("hashlist search reports unmatched targets",
              not miss["matches"] and len(miss["unmatched"]) == 1
              and miss["attempts"] == len(words))
        salted = [cracker.compute_digest("2026beta", "sha256")]
        salt_result = search_hashlist(salted, "sha256", words,
                                      salt="2026", position="prepend")
        check("hashlist search supports prefix salts", salted[0] in salt_result["matches"])
        try:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("not-a-hash\\n")
            load_hashlist(path, "sha256")
            invalid_rejected = False
        except ValueError:
            invalid_rejected = True
        check("hashlist loader rejects malformed targets", invalid_rejected)
        try:
            load_hashlist(path, "sha256", max_bytes=1)
            size_rejected = False
        except ValueError:
            size_rejected = True
        check("hashlist loader enforces byte limits", size_rejected)

        # The configurable boundary is exact, unique targets count once, and
        # duplicates do not consume the target budget.
        limited_path = os.path.join(d, "limited-targets.txt")
        with open(limited_path, "w", encoding="utf-8") as fh:
            fh.write(targets[0] + "\n" + targets[0].upper() + "\n" + targets[1] + "\n")
        limited_loaded = load_hashlist(limited_path, "sha256", max_entries=2)
        check("single-format hashlist accepts the exact unique-entry limit and ignores duplicates",
              limited_loaded == targets)
        extra_digest = cracker.compute_digest("delta", "sha256")
        with open(limited_path, "a", encoding="utf-8") as fh:
            fh.write(extra_digest + "\n")
        try:
            load_hashlist(limited_path, "sha256", max_entries=2)
            entry_limit_rejected = False
        except ValueError:
            entry_limit_rejected = True
        check("single-format hashlist rejects the first unique entry over its limit",
              entry_limit_rejected)

        ripemd_target = cracker.compute_digest("alpha", "ripemd160")
        ripemd_path = os.path.join(d, "ripemd-targets.txt")
        with open(ripemd_path, "w", encoding="utf-8") as fh:
            fh.write(ripemd_target + "\n")
        ripemd_loaded = load_hashlist(ripemd_path, "RIPEMD-160")
        ripemd_search = search_hashlist(ripemd_loaded, "ripemd160", words)
        check("hashlist supports RIPEMD-160 without hashlib provider dependence",
              ripemd_loaded == [ripemd_target]
              and ripemd_search["matches"].get(ripemd_target) == "alpha")

        # Salted hashlist entries use a single explicit algorithm and ordering.
        salted_hash = hashlib.sha1(("known-salt" + "beta").encode("utf-8")).hexdigest()
        salted_path = os.path.join(d, "salted-targets.txt")
        with open(salted_path, "w", encoding="utf-8") as fh:
            fh.write(salted_hash + "\n")
        salted_loaded = load_hashlist(salted_path, "sha1_salt_pass")
        salted_search = search_hashlist(
            salted_loaded, "sha1_salt_pass", words,
            salt="known-salt", position="prepend")
        check("hashlist supports explicit salt+password format",
              salted_search["matches"].get(salted_hash) == "beta")

        lm_full = cracker.compute_digest("secret7", "lm")
        lm_short_path = os.path.join(d, "lm-short-targets.txt")
        with open(lm_short_path, "w", encoding="utf-8") as fh:
            fh.write(lm_full[:16] + "\n")
        lm_short_loaded = load_hashlist(lm_short_path, "lm")
        lm_short_search = search_hashlist(lm_short_loaded, "lm", ["wrong", "secret7"])
        check("hashlist accepts and verifies a 16-character LM half hash",
              lm_short_loaded == [lm_full[:16]]
              and lm_short_search["matches"].get(lm_full[:16]) == "secret7")

        # Exercise the actual CLI persistence path, not only the search helper.
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(targets[0] + "\n" + targets[1] + "\n")
        wordlist_path = os.path.join(d, "words.txt")
        with open(wordlist_path, "w", encoding="utf-8") as fh:
            fh.write("alpha\nbeta\ngamma\n")
        audit_path = os.path.join(d, "hashlist-audit.db")
        from contextlib import redirect_stdout
        from io import StringIO
        from hashcrypt import cli
        args = SimpleNamespace(
            algo="sha256", hashlist=path, wordlist=wordlist_path,
            salt=None, salt_pos="append", no_log=False, db=audit_path,
            store_plaintext=False, note="hashlist cli test")
        with redirect_stdout(StringIO()):
            cli_code = cli.cmd_hashlist(args)
        audit = storage.AuditDB(audit_path)
        try:
            rows = audit.history(limit=None)
            cli_logged = (cli_code == 0 and len(rows) == 2
                          and all(row["method"] == "hashlist" for row in rows)
                          and all(row["plaintext"] is None for row in rows))
        finally:
            audit.close()
        check("hashlist CLI persists every target and closes the audit DB",
              cli_logged)


    with tempfile.TemporaryDirectory() as mixed_dir:
        from contextlib import redirect_stdout
        from io import StringIO
        from hashcrypt import cli
        wordlist_path = os.path.join(mixed_dir, "mixed-words.txt")
        with open(wordlist_path, "w", encoding="utf-8") as fh:
            fh.write(chr(10).join(["alpha", "beta", "gamma"]) + chr(10))
        # Mixed-algorithm files qualify each digest with its own format.
        mixed_targets = [
            ("md5", cracker.compute_digest("alpha", "md5")),
            ("sha256", cracker.compute_digest("gamma", "sha256")),
            ("ntlm", cracker.compute_digest("beta", "ntlm")),
            ("sha1", cracker.compute_digest("not-present", "sha1")),
        ]
        mixed_path = os.path.join(mixed_dir, "mixed-targets.txt")
        with open(mixed_path, "w", encoding="utf-8") as fh:
            fh.write("# mixed algorithm fixture\n")
            for algorithm, target in mixed_targets:
                fh.write(f"{algorithm}:{target}\n")
            fh.write(f"md5:{mixed_targets[0][1].upper()}\n")
        from hashcrypt.hashlist import load_mixed_hashlist, search_mixed_hashlist
        mixed_loaded = load_mixed_hashlist(mixed_path)
        check("mixed hashlist parses algorithm-qualified targets and deduplicates per algorithm",
              mixed_loaded == mixed_targets)
    
        mixed_result = search_mixed_hashlist(mixed_loaded, ["alpha", "beta", "gamma", "delta"])
        check("mixed hashlist searches multiple digest algorithms in one candidate pass",
              mixed_result["matches"].get(mixed_targets[0]) == "alpha"
              and mixed_result["matches"].get(mixed_targets[1]) == "gamma"
              and mixed_result["matches"].get(mixed_targets[2]) == "beta"
              and mixed_targets[3] in mixed_result["unmatched"]
              and mixed_result["attempts"] == 4)

        lm_digest = cracker.compute_digest("secret7", "lm")
        lm_mixed_targets = [
            ("lm", lm_digest[:16]),
            ("md5", cracker.compute_digest("alpha", "md5")),
        ]
        lm_mixed_result = search_mixed_hashlist(
            lm_mixed_targets, ["wrong", "secret7", "alpha"])
        check("mixed hashlist supports LM half hashes alongside regular digests",
              lm_mixed_result["matches"].get(lm_mixed_targets[0]) == "secret7"
              and lm_mixed_result["matches"].get(lm_mixed_targets[1]) == "alpha"
              and lm_mixed_result["attempts"] == 3)

    
        fallback_path = os.path.join(mixed_dir, "fallback-targets.txt")
        with open(fallback_path, "w", encoding="utf-8") as fh:
            fh.write(mixed_targets[0][1] + "\n")
        fallback_loaded = load_mixed_hashlist(fallback_path, default_algorithm="MD5")
        check("mixed parser preserves legacy bare-hash files with a default algorithm",
              fallback_loaded == [mixed_targets[0]])
        try:
            load_mixed_hashlist(fallback_path)
            missing_fallback_rejected = False
        except ValueError:
            missing_fallback_rejected = True
        check("mixed parser requires a prefix or explicit fallback for bare hashes",
              missing_fallback_rejected)
    
        malformed_path = os.path.join(mixed_dir, "malformed-mixed.txt")
        with open(malformed_path, "w", encoding="utf-8") as fh:
            fh.write("unknown-algorithm:" + mixed_targets[0][1] + "\n")
        try:
            load_mixed_hashlist(malformed_path)
            unknown_algorithm_rejected = False
        except ValueError:
            unknown_algorithm_rejected = True
        check("mixed parser rejects unknown algorithm prefixes",
              unknown_algorithm_rejected)

        mixed_limit_path = os.path.join(mixed_dir, "mixed-limit.txt")
        with open(mixed_limit_path, "w", encoding="utf-8") as fh:
            fh.write(f"md5:{mixed_targets[0][1]}\n")
            fh.write(f"md5:{mixed_targets[0][1].upper()}\n")
            fh.write(f"sha256:{mixed_targets[1][1]}\n")
        mixed_limited = load_mixed_hashlist(mixed_limit_path, max_entries=2)
        check("mixed hashlist accepts exact unique-entry limit and ignores duplicates",
              mixed_limited == mixed_targets[:2])
        with open(mixed_limit_path, "a", encoding="utf-8") as fh:
            fh.write(f"ntlm:{mixed_targets[2][1]}\n")
        try:
            load_mixed_hashlist(mixed_limit_path, max_entries=2)
            mixed_limit_rejected = False
        except ValueError:
            mixed_limit_rejected = True
        check("mixed hashlist rejects the first unique entry over its limit",
              mixed_limit_rejected)
        try:
            load_mixed_hashlist(mixed_limit_path, max_bytes=1)
            mixed_byte_limit_rejected = False
        except ValueError:
            mixed_byte_limit_rejected = True
        check("mixed hashlist enforces byte limits", mixed_byte_limit_rejected)
    
        adaptive_path = os.path.join(mixed_dir, "adaptive-mixed.txt")
        with open(adaptive_path, "w", encoding="utf-8") as fh:
            fh.write("bcrypt:$2b$04$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789ab\n")
        try:
            load_mixed_hashlist(adaptive_path)
            adaptive_mixed_rejected = False
        except ValueError:
            adaptive_mixed_rejected = True
        check("mixed parser keeps adaptive hashes out of the shared fast-hash engine",
              adaptive_mixed_rejected)
    
        mixed_cli_path = os.path.join(mixed_dir, "mixed-cli.txt")
        with open(mixed_cli_path, "w", encoding="utf-8") as fh:
            for algorithm, target in mixed_targets[:3]:
                fh.write(f"{algorithm}:{target}\n")
        mixed_db_path = os.path.join(mixed_dir, "mixed-cli-audit.db")
        mixed_args = SimpleNamespace(
            algo=None, hashlist=mixed_cli_path, wordlist=wordlist_path,
            salt=None, salt_pos="append", no_log=False, db=mixed_db_path,
            store_plaintext=False, encrypt_plaintext=False,
            note="mixed hashlist test")
        mixed_output = StringIO()
        with redirect_stdout(mixed_output):
            mixed_cli_code = cli.cmd_hashlist(mixed_args)
        mixed_db = storage.AuditDB(mixed_db_path)
        try:
            mixed_rows = mixed_db.history(limit=None)
            mixed_algorithms = {row["hash_algo"] for row in mixed_rows}
            mixed_cli_logged = (
                mixed_cli_code == 0 and len(mixed_rows) == 3
                and mixed_algorithms == {"md5", "sha256", "ntlm"}
                and all(row["attempts"] == 3 for row in mixed_rows)
                and all(row["method"] == "hashlist" for row in mixed_rows)
            )
        finally:
            mixed_db.close()
        check("mixed hashlist CLI records each target with its own algorithm",
              mixed_cli_logged, repr(mixed_output.getvalue()))
    

def t_dictionary_resume_offset():
    print("- Phase 10: dictionary resume offsets")
    resume_words = ["skip-me", "also-skip", "resume-here", "last"]
    resume_target = cracker.compute_digest("resume-here", "sha256")
    resumed = cracker.crack_dictionary(
        resume_target, "sha256", resume_words, workers=1, start_index=2)
    check("dictionary engine resumes at the exact candidate offset",
          resumed["found"] and resumed["plaintext"] == "resume-here"
          and resumed["candidate_offset"] == 3
          and resumed["total_candidates"] == 4)
    try:
        cracker.crack_dictionary(resume_target, "sha256", resume_words,
                                 start_index=5)
        offset_rejected = False
    except ValueError:
        offset_rejected = True
    check("dictionary engine rejects offsets outside the wordlist", offset_rejected)



def t_bruteforce_resume_offset():
    print("- Phase 10: brute-force resume offsets")
    target = cracker.compute_digest("ab", "sha256")
    resumed = cracker.crack_bruteforce(
        target, "sha256", "ab", 1, 2, workers=1, start_index=2)
    check("brute-force resumes from exact global keyspace offset",
          resumed["found"] and resumed["plaintext"] == "ab"
          and resumed["candidate_offset"] == 4
          and resumed["total_candidates"] == 6)
    complete = cracker.crack_bruteforce(
        target, "sha256", "ab", 1, 2, workers=1, start_index=6)
    check("brute-force accepts end-of-keyspace checkpoint",
          not complete["found"] and complete["attempts"] == 0
          and complete["candidate_offset"] == 6)
    try:
        cracker.crack_bruteforce(target, "sha256", "ab", 1, 2,
                                 start_index=7)
        rejected = False
    except ValueError:
        rejected = True
    check("brute-force rejects offsets outside keyspace", rejected)


def t_checkpoint_storage():
    print("- Phase 9: crash-safe checkpoint storage")
    from hashcrypt.checkpoint import (
        CheckpointError, clear_checkpoint, load_checkpoint, save_checkpoint,
    )
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "state", "job.json")
        payload = {
            "job_id": "test-job", "phase": "dictionary",
            "algorithm_index": 1, "candidate_index": 128,
            "target_hash": hashlib.sha256(b"authorized-lab").hexdigest(),
        }
        check("checkpoint saves and reloads exact candidate offsets",
              save_checkpoint(path, payload) is None
              and load_checkpoint(path) == payload)
        original_replace = os.replace
        replace_attempts = [0]

        def transient_checkpoint_lock(source, destination):
            replace_attempts[0] += 1
            if replace_attempts[0] <= 2:
                raise PermissionError("simulated transient Windows file-sharing lock")
            return original_replace(source, destination)

        os.replace = transient_checkpoint_lock
        try:
            save_checkpoint(path, {"retry": "succeeded"})
            retry_result = load_checkpoint(path)
        finally:
            os.replace = original_replace
        check("checkpoint retries transient Windows sharing violations",
              replace_attempts[0] == 3 and retry_result == {"retry": "succeeded"})
        save_checkpoint(path, payload)
        original_replace = os.replace
        def failing_checkpoint_replace(source, destination):
            raise OSError("simulated atomic checkpoint replacement failure")
        os.replace = failing_checkpoint_replace
        try:
            try:
                save_checkpoint(path, {"replacement": "must not persist"})
                replace_failure_observed = False
            except OSError:
                replace_failure_observed = True
        finally:
            os.replace = original_replace
        temporary_files = [
            name for name in os.listdir(os.path.dirname(path))
            if name.startswith(".hashcrypt-checkpoint-")
        ]
        check("checkpoint atomic replace failure preserves the last good snapshot",
              replace_failure_observed
              and load_checkpoint(path) == payload
              and temporary_files == [])
        check("checkpoint clear removes persisted state",
              clear_checkpoint(path) and load_checkpoint(path) is None
              and not clear_checkpoint(path))
        save_checkpoint(path, payload)
        try:
            save_checkpoint(path, {"oversized": "x" * (1024 * 1024)})
            oversized_save_rejected = False
        except CheckpointError:
            oversized_save_rejected = True
        check("checkpoint refuses oversized payloads before replacing saved state",
              oversized_save_rejected and load_checkpoint(path) == payload)
        save_checkpoint(path, payload)
        try:
            save_checkpoint(path, {"non_finite": float("nan")})
            non_finite_rejected = False
        except CheckpointError:
            non_finite_rejected = True
        check("checkpoint rejects non-finite JSON numbers without replacing saved state",
              non_finite_rejected and load_checkpoint(path) == payload)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write('{"schema_version":true,"payload":{}}')
        try:
            load_checkpoint(path)
            rejected_boolean_version = False
        except CheckpointError:
            rejected_boolean_version = True
        check("checkpoint rejects boolean values masquerading as schema versions",
              rejected_boolean_version)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write('{"schema_version":999,"payload":{}}')
        try:
            load_checkpoint(path)
            rejected = False
        except CheckpointError:
            rejected = True
        check("checkpoint rejects incompatible schema versions", rejected)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("{broken")
        try:
            load_checkpoint(path)
            rejected = False
        except CheckpointError:
            rejected = True
        check("checkpoint reports corrupt JSON without silently resetting", rejected)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(" " * (1024 * 1024 + 1))
        try:
            load_checkpoint(path)
            rejected = False
        except CheckpointError:
            rejected = True
        check("checkpoint rejects oversized files before JSON parsing", rejected)



def t_webapp_checkpoint_api():
    print("- Phase 11: dashboard checkpoint API")
    from hashcrypt import webapp, checkpoint as checkpoint_store
    if webapp.Flask is None:
        check("dashboard checkpoint API requires Flask", False)
        return
    original_path = webapp._CHECKPOINT_PATH
    original_start = webapp._start_crack
    original_job = dict(webapp._job)
    original_wordlist_dirs = os.environ.get("HASHCRYPT_WEB_WORDLIST_DIRS")
    with tempfile.TemporaryDirectory() as d:
        os.environ["HASHCRYPT_WEB_WORDLIST_DIRS"] = d
        wordlist = os.path.join(d, "words.txt")
        with open(wordlist, "w", encoding="utf-8") as stream:
            stream.write("alpha\nbeta\n")
        webapp._CHECKPOINT_PATH = os.path.join(d, "checkpoint.json")
        client = webapp.app.test_client()
        empty = client.get("/checkpoint")
        check("checkpoint API reports no saved job when absent",
              empty.status_code == 200 and empty.get_json().get("available") is False)

        v1_empty_checkpoint = client.get("/api/v1/session/checkpoint")
        v1_empty_payload = v1_empty_checkpoint.get_json(silent=True) or {}
        check("v1 session checkpoint reports an absent checkpoint safely",
              v1_empty_checkpoint.status_code == 200
              and v1_empty_payload.get("api_version") == 1
              and v1_empty_payload.get("backend") == "python"
              and v1_empty_payload.get("checkpoint") == {"available": False}
              and v1_empty_checkpoint.headers.get("Cache-Control") == "no-store"
              and v1_empty_checkpoint.headers.get("X-Content-Type-Options") == "nosniff")
        signature = webapp._wordlist_signature(wordlist)
        checkpoint_job_id = "e" * 32
        payload = {
            "job_id": checkpoint_job_id,
            "config": {"hash": hashlib.sha256(b"target").hexdigest(),
                       "algo": "sha256", "threads": 2, "wordlist": wordlist,
                       "charset": "", "minlen": 1, "maxlen": 2},
            "phase": "dictionary", "algorithm_index": 0,
            "candidate_index": 1, "total_candidates": 2, "attempts": 1,
            "wordlist_signature": signature,
        }
        checkpoint_store.save_checkpoint(webapp._CHECKPOINT_PATH, payload)
        available = client.get("/checkpoint")
        check("checkpoint API exposes valid saved-job metadata",
              available.status_code == 200
              and available.get_json().get("available") is True
              and available.get_json().get("candidate_index") == 1)

        v1_checkpoint = client.get("/api/v1/session/checkpoint")
        v1_checkpoint_payload = v1_checkpoint.get_json(silent=True) or {}
        v1_checkpoint_meta = v1_checkpoint_payload.get("checkpoint") or {}
        check("v1 session checkpoint exposes validated metadata without stored secrets",
              v1_checkpoint.status_code == 200
              and v1_checkpoint_payload.get("api_version") == 1
              and v1_checkpoint_payload.get("backend") == "python"
              and v1_checkpoint_meta == {
                  "available": True, "phase": "dictionary",
                  "job_id": checkpoint_job_id, "next_index": 1,
                  "total_candidates": 2, "algorithm_index": 0, "algorithm": "sha256",
              }
              and payload["config"]["hash"] not in v1_checkpoint.get_data(as_text=True)
              and wordlist not in v1_checkpoint.get_data(as_text=True)
              and v1_checkpoint.headers.get("Cache-Control") == "no-store"
              and v1_checkpoint.headers.get("X-Content-Type-Options") == "nosniff")

        job_detail_after_restart = client.get(f"/api/v1/jobs/{checkpoint_job_id}")
        restarted_detail_payload = job_detail_after_restart.get_json(silent=True) or {}
        check("Python Jobs API lists a saved validated checkpoint as interrupted after restart",
              job_detail_after_restart.status_code == 200
              and restarted_detail_payload.get("id") == checkpoint_job_id
              and restarted_detail_payload.get("status") == "interrupted"
              and restarted_detail_payload.get("next_index") == 1
              and restarted_detail_payload.get("total_candidates") == 2
              and wordlist not in job_detail_after_restart.get_data(as_text=True)
              and payload["config"]["hash"] not in job_detail_after_restart.get_data(as_text=True))
        checkpoint_by_job = client.get(f"/api/v1/jobs/{checkpoint_job_id}/checkpoint")
        checkpoint_by_job_payload = checkpoint_by_job.get_json(silent=True) or {}
        checkpoint_by_job_meta = checkpoint_by_job_payload.get("checkpoint") or {}
        check("Python Jobs API inspects server-owned checkpoint metadata by ID",
              checkpoint_by_job.status_code == 200
              and checkpoint_by_job_meta.get("available") is True
              and checkpoint_by_job_meta.get("job_id") == checkpoint_job_id
              and checkpoint_by_job_meta.get("next_index") == 1
              and checkpoint_by_job_meta.get("total_candidates") == 2
              and wordlist not in checkpoint_by_job.get_data(as_text=True)
              and payload["config"]["hash"] not in checkpoint_by_job.get_data(as_text=True)
              and checkpoint_by_job.headers.get("Cache-Control") == "no-store")
        unknown_checkpoint = client.get("/api/v1/jobs/" + ("f" * 32) + "/checkpoint")
        check("Python Jobs API rejects checkpoint reads for another job ID",
              unknown_checkpoint.status_code == 404)

        tampered_cases = [
            ("boolean candidate offset", {"candidate_index": True}),
            ("negative candidate offset", {"candidate_index": -1}),
            ("candidate offset beyond wordlist", {"candidate_index": 99}),
            ("boolean algorithm offset", {"algorithm_index": False}),
            ("out-of-range algorithm offset", {"algorithm_index": 99}),
            ("invalid thread count", {"config": {"threads": True}}),
            ("invalid candidate length", {"config": {"minlen": 0}}),
            ("duplicate charset characters", {"config": {"charset": "aab"}}),
        ]
        for label, changes in tampered_cases:
            altered = dict(payload)
            altered["config"] = dict(payload["config"])
            for key, value in changes.items():
                if key == "config":
                    altered["config"].update(value)
                else:
                    altered[key] = value
            checkpoint_store.save_checkpoint(webapp._CHECKPOINT_PATH, altered)
            rejected = client.get("/checkpoint")
            check(f"checkpoint API rejects tampered {label}",
                  rejected.status_code == 409
                  and rejected.get_json().get("available") is False)

        checkpoint_store.save_checkpoint(webapp._CHECKPOINT_PATH, payload)
        mismatched_current_id = "f" * 32
        with webapp._job_lock:
            webapp._job.clear()
            webapp._job.update({"id": mismatched_current_id, "state": "aborted"})
        mismatched_resume = client.post(f"/api/v1/jobs/{mismatched_current_id}/resume")
        check("Python Jobs API cannot resume a checkpoint belonging to another current job ID",
              mismatched_resume.status_code == 404
              and mismatched_resume.get_json().get("api_version") == 1
              and checkpoint_store.load_checkpoint(webapp._CHECKPOINT_PATH) == payload)
        with webapp._job_lock:
            webapp._job.clear()
            webapp._job.update({"state": "idle"})
        lifecycle_lock_observations = []
        def observe_resume_start(config, resume=None):
            acquired = webapp._checkpoint_lifecycle_lock.acquire(blocking=False)
            lifecycle_lock_observations.append(acquired)
            if acquired:
                webapp._checkpoint_lifecycle_lock.release()
            return webapp.jsonify(resumed=True, target=config.get("hash"))
        webapp._start_crack = observe_resume_start
        resumed = client.post("/resume-checkpoint")
        check("resume endpoint passes saved configuration to job launcher",
              resumed.status_code == 200
              and resumed.get_json().get("resumed") is True)
        check("resume holds the lifecycle lock until the job launcher accepts the checkpoint",
              lifecycle_lock_observations == [False])
        with open(wordlist, "a", encoding="utf-8") as stream:
            stream.write("changed\\n")
        changed = client.get("/checkpoint")
        check("checkpoint API refuses changed wordlists",
              changed.status_code == 409
              and changed.get_json().get("available") is False)
        refused = client.post("/resume-checkpoint")
        check("resume endpoint refuses changed wordlists",
              refused.status_code == 409)
        for active_state in ("starting", "running", "stopping", "paused"):
            with webapp._job_lock:
                webapp._job.clear()
                webapp._job.update({"state": active_state})
            blocked_discard = client.post("/discard-checkpoint")
            check(f"discard endpoint preserves checkpoints while audit is {active_state}",
                  blocked_discard.status_code == 409
                  and checkpoint_store.load_checkpoint(webapp._CHECKPOINT_PATH) is not None)
        checkpoint_store.save_checkpoint(webapp._CHECKPOINT_PATH, payload)
        with webapp._job_lock:
            webapp._job.clear()
            webapp._job.update({"id": checkpoint_job_id, "state": "aborted"})
        per_job_discard = client.post(f"/api/v1/jobs/{checkpoint_job_id}/checkpoint/discard")
        per_job_discard_payload = per_job_discard.get_json(silent=True) or {}
        check("Python Jobs API discards a terminal job checkpoint by matching ID",
              per_job_discard.status_code == 200
              and per_job_discard_payload.get("id") == checkpoint_job_id
              and per_job_discard_payload.get("discarded") is True
              and checkpoint_store.load_checkpoint(webapp._CHECKPOINT_PATH) is None)
        repeated_job_discard = client.post(f"/api/v1/jobs/{checkpoint_job_id}/checkpoint/discard")
        check("Python checkpoint discard is idempotent for the same job ID",
              repeated_job_discard.status_code == 200
              and repeated_job_discard.get_json().get("discarded") is False)

        checkpoint_store.save_checkpoint(webapp._CHECKPOINT_PATH, payload)
        for active_state in ("starting", "running", "stopping", "paused"):
            with webapp._job_lock:
                webapp._job.clear()
                webapp._job.update({"id": checkpoint_job_id, "state": active_state})
            blocked_job_discard = client.post(f"/api/v1/jobs/{checkpoint_job_id}/checkpoint/discard")
            check(f"Python per-job checkpoint discard is blocked while {active_state}",
                  blocked_job_discard.status_code == 409
                  and blocked_job_discard.get_json().get("api_version") == 1
                  and checkpoint_store.load_checkpoint(webapp._CHECKPOINT_PATH) is not None)
        with webapp._job_lock:
            webapp._job.clear()
            webapp._job.update(original_job if original_job else {"state": "idle"})
        checkpoint_store.clear_checkpoint(webapp._CHECKPOINT_PATH)
        # Restore the fixture used by the legacy no-ID discard compatibility checks.
        checkpoint_store.save_checkpoint(webapp._CHECKPOINT_PATH, payload)
        for active_state in ("starting", "running", "stopping", "paused"):
            with webapp._job_lock:
                webapp._job.clear()
                webapp._job.update({"state": active_state})
            versioned_blocked = client.post("/api/v1/session/checkpoint/discard")
            check(f"v1 checkpoint discard refuses an active audit in {active_state}",
                  versioned_blocked.status_code == 409
                  and versioned_blocked.get_json().get("api_version") == 1
                  and checkpoint_store.load_checkpoint(webapp._CHECKPOINT_PATH) is not None)
        with webapp._job_lock:
            webapp._job.clear()
            webapp._job.update(original_job if original_job else {"state": "idle"})
        versioned_discarded = client.post("/api/v1/session/checkpoint/discard")
        versioned_payload = versioned_discarded.get_json(silent=True) or {}
        check("v1 checkpoint discard removes saved state with safe response headers",
              versioned_discarded.status_code == 200
              and versioned_payload == {
                  "api_version": 1, "backend": "python", "discarded": True,
              }
              and versioned_discarded.headers.get("Cache-Control") == "no-store"
              and versioned_discarded.headers.get("X-Content-Type-Options") == "nosniff"
              and checkpoint_store.load_checkpoint(webapp._CHECKPOINT_PATH) is None)
        original_clear_checkpoint = checkpoint_store.clear_checkpoint
        def failing_checkpoint_clear(path):
            raise OSError("private checkpoint path and filesystem details")
        checkpoint_store.clear_checkpoint = failing_checkpoint_clear
        try:
            with webapp._job_lock:
                webapp._job.clear()
                webapp._job.update({"state": "idle"})
            failed_discard = client.post("/api/v1/session/checkpoint/discard")
            failed_discard_payload = failed_discard.get_json(silent=True) or {}
            check("v1 checkpoint discard hides internal filesystem errors",
                  failed_discard.status_code == 503
                  and failed_discard_payload.get("api_version") == 1
                  and failed_discard_payload.get("backend") == "python"
                  and failed_discard_payload.get("error") == "saved checkpoint could not be discarded"
                  and "private checkpoint path" not in failed_discard.get_data(as_text=True))
        finally:
            checkpoint_store.clear_checkpoint = original_clear_checkpoint
        # Checkpoint writers must hold the job lock across the atomic file write;
        # otherwise a delayed runner snapshot could recreate a discarded file.
        lock_observations = []
        original_save = checkpoint_store.save_checkpoint
        def observe_checkpoint_lock(path, saved_payload):
            acquired = webapp._job_lock.acquire(blocking=False)
            lock_observations.append(acquired)
            if acquired:
                webapp._job_lock.release()
            return original_save(path, saved_payload)
        checkpoint_store.save_checkpoint = observe_checkpoint_lock
        with webapp._job_lock:
            previous_state = webapp._job.get("state")
            webapp._job["state"] = "running"
        try:
            webapp._save_dashboard_checkpoint(payload["config"], "dictionary", 0, 1)
        finally:
            checkpoint_store.save_checkpoint = original_save
            with webapp._job_lock:
                webapp._job["state"] = previous_state
        check("dashboard checkpoint persistence is serialized with job lifecycle changes",
              lock_observations == [False])
        discarded = client.post("/discard-checkpoint")
        check("legacy discard endpoint remains idempotent when checkpoint is absent",
              discarded.status_code == 200
              and checkpoint_store.load_checkpoint(webapp._CHECKPOINT_PATH) is None)
    if original_wordlist_dirs is None:
        os.environ.pop("HASHCRYPT_WEB_WORDLIST_DIRS", None)
    else:
        os.environ["HASHCRYPT_WEB_WORDLIST_DIRS"] = original_wordlist_dirs
    webapp._CHECKPOINT_PATH = original_path
    webapp._start_crack = original_start
    with webapp._job_lock:
        webapp._job.clear()
        webapp._job.update(original_job if original_job else {"state": "idle"})



def t_dashboard_checkpoint_restart_resume():
    print("- Phase 12: dashboard close-and-resume lifecycle")
    from hashcrypt import webapp
    if webapp.Flask is None:
        check("dashboard restart resume requires Flask", False)
        return
    original_path = webapp._CHECKPOINT_PATH
    original_dictionary = cracker.crack_dictionary
    original_audit_db = webapp.storage.AuditDB
    original_job = dict(webapp._job)
    original_wordlist_dirs = os.environ.get("HASHCRYPT_WEB_WORDLIST_DIRS")
    with tempfile.TemporaryDirectory() as d:
        # The fixture directory is explicitly trusted, matching the dashboard
        # configuration required for custom local wordlist locations.
        os.environ["HASHCRYPT_WEB_WORDLIST_DIRS"] = d
        wordlist = os.path.join(d, "resume-words.txt")
        with open(wordlist, "w", encoding="utf-8") as stream:
            stream.write("alpha\nbeta\ngamma\ndelta\n")
        db_path = os.path.join(d, "audit.db")
        webapp._CHECKPOINT_PATH = os.path.join(d, "dashboard-checkpoint.json")
        webapp.storage.AuditDB = lambda: original_audit_db(db_path)
        first_calls = []
        def interrupted_search(target, algorithm, words, **kwargs):
            first_calls.append(kwargs.get("start_index", 0))
            callback = kwargs.get("progress_callback")
            if callback:
                callback(2, len(words))
            return {"found": False, "plaintext": None, "attempts": 2,
                    "total_candidates": len(words), "candidate_offset": 2,
                    "elapsed": 0.01, "rate": 200.0, "workers": 1,
                    "engine": "sequential", "aborted": True}
        cracker.crack_dictionary = interrupted_search
        webapp._job.clear()
        webapp._job.update({"state": "idle"})
        client = webapp.app.test_client()
        target = hashlib.sha256(b"gamma").hexdigest()
        started = client.post("/crack", data={
            "hash": target, "algo": "sha256", "wordlist": wordlist,
            "threads": "1",
        })
        deadline = time.time() + 10
        state = None
        while time.time() < deadline:
            state = client.get("/status").get_json()
            if state and state.get("state") in ("aborted", "error", "done"):
                break
            time.sleep(0.01)
        saved = client.get("/checkpoint").get_json()
        check("interrupted dashboard job writes a persistent candidate checkpoint",
              started.status_code == 200 and state.get("state") == "aborted"
              and saved.get("available") is True
              and saved.get("candidate_index") == 2)

        # Simulate closing and reopening the Flask dashboard process.
        webapp._job.clear()
        webapp._job.update({"state": "idle"})
        resumed_calls = []
        def resumed_search(target_hash, algorithm, words, **kwargs):
            offset = kwargs.get("start_index", 0)
            resumed_calls.append(offset)
            return {"found": True, "plaintext": "gamma", "attempts": 1,
                    "total_candidates": len(words), "candidate_offset": offset + 1,
                    "elapsed": 0.01, "rate": 100.0, "workers": 1,
                    "engine": "sequential", "aborted": False}
        cracker.crack_dictionary = resumed_search
        resumed = client.post("/resume-checkpoint")
        deadline = time.time() + 10
        final_state = None
        while time.time() < deadline:
            final_state = client.get("/status").get_json()
            if final_state and final_state.get("state") in ("done", "error", "aborted"):
                break
            time.sleep(0.01)
        check("reopened dashboard resumes from the saved dictionary offset",
              resumed.status_code == 200 and resumed_calls == [2]
              and final_state.get("state") == "done"
              and final_state.get("found") is True
              and final_state.get("plaintext") == "gamma")
        check("completed resumed job clears its checkpoint",
              client.get("/checkpoint").get_json().get("available") is False)
    webapp._CHECKPOINT_PATH = original_path
    cracker.crack_dictionary = original_dictionary
    webapp.storage.AuditDB = original_audit_db
    if original_wordlist_dirs is None:
        os.environ.pop("HASHCRYPT_WEB_WORDLIST_DIRS", None)
    else:
        os.environ["HASHCRYPT_WEB_WORDLIST_DIRS"] = original_wordlist_dirs
    webapp._job.clear()
    webapp._job.update(original_job if original_job else {"state": "idle"})



def t_dashboard_bruteforce_checkpoint_resume():
    print("- Phase 13: dashboard brute-force checkpoint resume")
    from hashcrypt import webapp
    if webapp.Flask is None:
        check("dashboard brute-force resume requires Flask", False)
        return
    original_path = webapp._CHECKPOINT_PATH
    original_bruteforce = cracker.crack_bruteforce
    original_audit_db = webapp.storage.AuditDB
    original_job = dict(webapp._job)
    with tempfile.TemporaryDirectory() as d:
        webapp._CHECKPOINT_PATH = os.path.join(d, "brute-checkpoint.json")
        webapp.storage.AuditDB = lambda: original_audit_db(os.path.join(d, "audit.db"))
        calls = []
        def interrupted_bruteforce(target_hash, algorithm, charset, min_len, max_len, **kwargs):
            calls.append(kwargs.get("start_index", 0))
            callback = kwargs.get("progress_callback")
            if callback:
                callback(2, 6)
            return {"found": False, "plaintext": None, "attempts": 2,
                    "total_candidates": 6, "keyspace": 6,
                    "candidate_offset": 2, "elapsed": 0.01,
                    "rate": 200.0, "workers": 1, "engine": "sequential",
                    "aborted": True}
        cracker.crack_bruteforce = interrupted_bruteforce
        webapp._job.clear()
        webapp._job.update({"state": "idle"})
        client = webapp.app.test_client()
        target = hashlib.sha256(b"ba").hexdigest()
        started = client.post("/crack", data={
            "hash": target, "algo": "sha256", "charset": "ab",
            "minlen": "1", "maxlen": "2", "threads": "4",
        })
        deadline = time.time() + 3
        state = None
        while time.time() < deadline:
            state = client.get("/status").get_json()
            if state and state.get("state") in ("aborted", "error", "done"):
                break
            time.sleep(0.01)
        saved = client.get("/checkpoint").get_json()
        check("dashboard stores brute-force global keyspace offset",
              started.status_code == 200 and state.get("state") == "aborted"
              and saved.get("available") is True
              and saved.get("phase") == "bruteforce"
              and saved.get("candidate_index") == 2)

        webapp._job.clear()
        webapp._job.update({"state": "idle"})
        resumed_calls = []
        def resumed_bruteforce(target_hash, algorithm, charset, min_len, max_len, **kwargs):
            resumed_calls.append(kwargs.get("start_index", 0))
            return {"found": True, "plaintext": "ba", "attempts": 1,
                    "total_candidates": 6, "keyspace": 6,
                    "candidate_offset": kwargs.get("start_index", 0) + 1,
                    "elapsed": 0.01, "rate": 100.0, "workers": 1,
                    "engine": "sequential", "aborted": False}
        cracker.crack_bruteforce = resumed_bruteforce
        resumed = client.post("/resume-checkpoint")
        deadline = time.time() + 3
        final_state = None
        while time.time() < deadline:
            final_state = client.get("/status").get_json()
            if final_state and final_state.get("state") in ("done", "error", "aborted"):
                break
            time.sleep(0.01)
        check("dashboard resumes brute-force from exact global offset",
              resumed.status_code == 200 and resumed_calls == [2]
              and final_state.get("state") == "done"
              and final_state.get("plaintext") == "ba")
    webapp._CHECKPOINT_PATH = original_path
    cracker.crack_bruteforce = original_bruteforce
    webapp.storage.AuditDB = original_audit_db
    webapp._job.clear()
    webapp._job.update(original_job if original_job else {"state": "idle"})



def t_export_and_clear_history():
    print("- Phase 5: CLI audit export and transactional history clearing")
    import json
    from contextlib import redirect_stdout
    from io import StringIO
    from hashcrypt import cli

    with tempfile.TemporaryDirectory() as directory:
        db_path = os.path.join(directory, "export-audit.db")
        wordlist_path = os.path.join(directory, "sample-wordlist.txt")
        with open(wordlist_path, "w", encoding="utf-8") as handle:
            handle.write("demo\n")

        db = storage.AuditDB(db_path, store_plaintext=True)
        db.log_wordlist(wordlist_path, 1)
        db.log_session(storage.AuditRecord(
            algorithm="md5", target_hash="a" * 32, method="dictionary",
            found=True, plaintext="sensitive-demo", attempts=1,
            total_candidates=1, elapsed_sec=0.01, rate_hps=100.0,
            workers=1, engine="sequential",
            user_note="=HYPERLINK(\"https://example.invalid\",\"click\")",
        ))
        db.log_session(storage.AuditRecord(
            algorithm="sha256", target_hash="b" * 64, method="dictionary",
            found=False, plaintext=None, attempts=4, total_candidates=4,
            elapsed_sec=0.02, rate_hps=200.0, workers=1,
            engine="sequential",
        ))
        db.close()

        json_path = os.path.join(directory, "history.json")
        output = StringIO()
        with redirect_stdout(output):
            export_code = cli.main([
                "export", "--db", db_path, "--format", "json",
                "--output", json_path,
            ])
        with open(json_path, encoding="utf-8") as handle:
            safe_payload = json.load(handle)
        check("CLI JSON export works without banner noise",
              export_code == 0 and output.getvalue() == ""
              and safe_payload["count"] == 2)
        check("CLI export excludes recovered plaintext by default",
              all("plaintext" not in row for row in safe_payload["history"])
              and "sensitive-demo" not in open(json_path, encoding="utf-8").read())

        csv_path = os.path.join(directory, "history.csv")
        with redirect_stdout(StringIO()):
            csv_code = cli.main([
                "export", "--db", db_path, "--format", "csv",
                "--include-plaintext", "--output", csv_path,
                "--status", "recovered",
            ])
        with open(csv_path, encoding="utf-8", newline="") as handle:
            csv_rows = list(csv.DictReader(handle))
        check("CLI CSV export supports status filters and explicit plaintext opt-in",
              csv_code == 0 and len(csv_rows) == 1
              and csv_rows[0]["plaintext"] == "sensitive-demo"
              and csv_rows[0]["found"] == "recovered")
        check("CLI CSV export neutralizes spreadsheet formulas",
              csv_rows[0]["user_note"].startswith("'="))

        db = storage.AuditDB(db_path)
        cleared = db.clear_history()
        remaining = db.history(limit=None)
        stats = db.stats()
        db.close()
        check("SQLite clear_history deletes all sessions and wordlist metadata atomically",
              cleared == {"sessions_deleted": 2, "wordlists_deleted": 1}
              and remaining == [] and stats["wordlists_tracked"] == 0)


def t_dashboard_formats_and_clear_history():
    print("- Phase 5: format catalog and dashboard clear-history API")
    from hashcrypt import webapp
    if webapp.Flask is None:
        check("format catalog and clear-history API require optional Flask", True)
        return

    original_audit_db = webapp.storage.AuditDB
    original_job = dict(webapp._job)
    with tempfile.TemporaryDirectory() as directory:
        db_path = os.path.join(directory, "dashboard-audit.db")
        seed_db = original_audit_db(db_path)
        seed_db.log_session(storage.AuditRecord(
            algorithm="md5", target_hash="c" * 32, method="dictionary",
            found=False, plaintext=None, attempts=2, total_candidates=2,
            elapsed_sec=0.01, rate_hps=200.0, workers=1,
            engine="sequential",
        ))
        seed_db.close()

        def isolated_audit_db(*args, **kwargs):
            return original_audit_db(db_path, **kwargs)

        webapp.storage.AuditDB = isolated_audit_db
        client = webapp.app.test_client()
        try:
            response = client.get("/api/formats", base_url="http://127.0.0.1")
            payload = response.get_json() or {}
            names = {item.get("name") for item in payload.get("formats", [])}
            check("formats API exposes dynamic digest, salted, and adaptive formats",
                  response.status_code == 200 and payload.get("backend") == "python"
                  and {"md5", "sha256_pass_salt", "bcrypt"}.issubset(names))

            v1_response = client.get("/api/v1/formats", base_url="http://127.0.0.1")
            v1_payload = v1_response.get_json() or {}
            v1_names = {item.get("name") for item in v1_payload.get("formats", [])}
            check("v1 formats API exposes versioned catalog envelope",
                  v1_response.status_code == 200
                  and v1_payload.get("api_version") == 1
                  and v1_payload.get("backend") == "python"
                  and {"md5", "sha256_pass_salt", "bcrypt"}.issubset(v1_names))

            v1_formats = {
                item.get("name"): item for item in v1_payload.get("formats", [])
            }
            encoded_format = v1_formats.get("pbkdf2_sha256", {})
            check("v1 catalog separates candidate search from digest generation",
                  encoded_format.get("identifiable") is True
                  and encoded_format.get("candidate_search") is True
                  and encoded_format.get("supports_hashing") is False
                  and encoded_format.get("supports_hashlist") is False
                  and encoded_format.get("hashlist_target_limit") is None
                  and encoded_format.get("candidate_limit")
                  == cracker.MAX_ADAPTIVE_CANDIDATES)
            recognition_only = {
                name: v1_formats.get(name, {})
                for name in (
                    "yescrypt", "apr1", "scram_sha256", "ms_cache2", "mysql41",
                    "ntlm_hash_pair",
                )
            }
            check("Python catalog exposes recognition-only formats without search or hashing",
                  all(item.get("mode") == "identify"
                      and item.get("identifiable") is True
                      and item.get("candidate_search") is False
                      and item.get("supports_hashing") is False
                      and item.get("supports_hashlist") is False
                      and item.get("hashlist_target_limit") is None
                      and item.get("candidate_limit") is None
                      for item in recognition_only.values())
                  and len(recognition_only) == 6
                  and all(item for item in recognition_only.values()))
            kerberos_formats = {
                name: v1_formats.get(name, {})
                for name in ("krb5tgs", "krb5asrep")
            }
            check("Python catalog advertises bounded Kerberos candidate search without digest generation",
                  all(item.get("mode") == "adaptive"
                      and item.get("candidate_search") is True
                      and item.get("supports_hashing") is False
                      and item.get("supports_hashlist") is False
                      and item.get("candidate_limit") == cracker.MAX_ADAPTIVE_CANDIDATES
                      for item in kerberos_formats.values())
                  and len(kerberos_formats) == 2 and all(kerberos_formats.values()))
            salted_format = v1_formats.get("sha256_pass_salt", {})
            check("Python catalog advertises supported single-format salted hashlists",
                  salted_format.get("identifiable") is False
                  and salted_format.get("candidate_search") is True
                  and salted_format.get("supports_hashing") is True
                  and salted_format.get("supports_hashlist") is True
                  and salted_format.get("hashlist_target_limit") == hashlist.MAX_HASHES
                  and salted_format.get("candidate_limit") is None)
            adaptive_format = v1_formats.get("bcrypt", {})
            check("Python catalog keeps unsupported adaptive hashlists disabled",
                  adaptive_format.get("candidate_search") is True
                  and adaptive_format.get("supports_hashlist") is False
                  and adaptive_format.get("hashlist_target_limit") is None
                  and adaptive_format.get("candidate_limit") == cracker.MAX_ADAPTIVE_CANDIDATES)

            webapp._job.clear()
            webapp._job.update({"state": "running"})
            headers = {"Origin": "http://127.0.0.1"}
            blocked = client.post(
                "/history/clear", base_url="http://127.0.0.1",
                headers=headers,
            )
            check("dashboard refuses to clear audit history while a job is active",
                  blocked.status_code == 409)

            webapp._job.clear()
            webapp._job.update({"state": "idle"})
            cleared = client.post(
                "/history/clear", base_url="http://127.0.0.1",
                headers=headers,
            )
            check("dashboard clear-history API is same-origin and returns deleted counts",
                  cleared.status_code == 200
                  and cleared.get_json().get("sessions_deleted") == 1)
            verify_db = original_audit_db(db_path)
            no_rows = verify_db.history(limit=None)
            verify_db.close()
            check("dashboard clear-history API removes records from SQLite",
                  no_rows == [])

            v1_seed = original_audit_db(db_path)
            v1_seed.log_session(storage.AuditRecord(
                algorithm="sha256", target_hash="d" * 64, method="dictionary",
                found=True, plaintext=None, attempts=1, total_candidates=1,
                elapsed_sec=0.01, rate_hps=100.0, workers=1,
                engine="sequential",
            ))
            v1_seed.close()

            webapp._job.clear()
            webapp._job.update({"state": "running"})
            v1_blocked = client.post(
                "/api/v1/history/clear", base_url="http://127.0.0.1",
                headers=headers,
            )
            check("versioned clear-history API rejects active jobs with a v1 error envelope",
                  v1_blocked.status_code == 409
                  and v1_blocked.get_json().get("api_version") == 1)

            webapp._job.clear()
            webapp._job.update({"state": "idle"})
            v1_cleared = client.post(
                "/api/v1/history/clear", base_url="http://127.0.0.1",
                headers=headers,
            )
            v1_payload = v1_cleared.get_json() or {}
            check("versioned clear-history API returns no-store deletion counts",
                  v1_cleared.status_code == 200
                  and v1_cleared.headers.get("Cache-Control", "").find("no-store") >= 0
                  and v1_cleared.headers.get("X-Content-Type-Options") == "nosniff"
                  and v1_payload.get("api_version") == 1
                  and v1_payload.get("backend") == "python"
                  and v1_payload.get("sessions_deleted") == 1
                  and v1_payload.get("wordlists_deleted") == 0)
            verify_v1_db = original_audit_db(db_path)
            v1_no_rows = verify_v1_db.history(limit=None)
            verify_v1_db.close()
            check("versioned clear-history API removes audit rows from SQLite",
                  v1_no_rows == [])

            # Hold the database clear after it enters the critical section. A new
            # session request must remain blocked until the clear commits; its
            # audit row must then be written after the clear rather than erased.
            original_clear_history = original_audit_db.clear_history
            clear_entered = threading.Event()
            release_clear = threading.Event()
            start_finished = threading.Event()
            clear_outcome = {}
            start_outcome = {}
            race_target = hashlib.sha256(b"a").hexdigest()

            def blocking_clear_history(db_instance):
                clear_entered.set()
                if not release_clear.wait(5):
                    raise RuntimeError("test did not release the blocked History clear")
                return original_clear_history(db_instance)

            def clear_worker():
                with webapp.app.test_client() as worker_client:
                    response = worker_client.post(
                        "/api/v1/history/clear",
                        base_url="http://127.0.0.1",
                        headers=headers,
                    )
                    clear_outcome["status"] = response.status_code
                    clear_outcome["payload"] = response.get_json() or {}

            def start_worker():
                with webapp.app.test_client() as worker_client:
                    response = worker_client.post(
                        "/api/v1/session/start",
                        base_url="http://127.0.0.1",
                        headers=headers,
                        json={
                            "hash": race_target,
                            "algorithm": "sha256",
                            "charset": "a",
                            "min_length": 1,
                            "max_length": 1,
                            "max_candidates": 1,
                            "threads": 1,
                        },
                    )
                    start_outcome["status"] = response.status_code
                    start_outcome["payload"] = response.get_json() or {}
                start_finished.set()

            original_audit_db.clear_history = blocking_clear_history
            clear_thread = threading.Thread(target=clear_worker, daemon=True)
            start_thread = threading.Thread(target=start_worker, daemon=True)
            try:
                clear_thread.start()
                clear_entered_ok = clear_entered.wait(5)
                if clear_entered_ok:
                    start_thread.start()
                    start_finished_during_clear = start_finished.wait(0.35)
                else:
                    start_finished_during_clear = True
                release_clear.set()
                clear_thread.join(5)
                if start_thread.ident is not None:
                    start_thread.join(5)

                deadline = time.monotonic() + 5
                race_rows = []
                while time.monotonic() < deadline:
                    race_db = original_audit_db(db_path)
                    try:
                        race_rows = race_db.history(limit=None)
                    finally:
                        race_db.close()
                    if any(
                        (row.get("target_hash") if isinstance(row, dict)
                         else getattr(row, "target_hash", None)) == race_target
                        for row in race_rows
                    ):
                        break
                    time.sleep(0.02)

                race_record_exists = any(
                    (row.get("target_hash") if isinstance(row, dict)
                     else getattr(row, "target_hash", None)) == race_target
                    for row in race_rows
                )

                # The start endpoint returns after registering the background
                # worker, not after that worker has closed its SQLite handle.
                # Wait for the worker's terminal state before TemporaryDirectory
                # cleanup; Windows refuses to remove a database still held open.
                session_state = None
                session_deadline = time.monotonic() + 5
                while time.monotonic() < session_deadline:
                    with webapp._job_lock:
                        session_state = webapp._job.get("state")
                    if session_state in {"done", "aborted", "error"}:
                        break
                    time.sleep(0.01)

                check(
                    "versioned History clear serializes with a concurrently starting Python session",
                    clear_entered_ok
                    and not start_finished_during_clear
                    and clear_outcome.get("status") == 200
                    and start_outcome.get("status") == 202
                    and race_record_exists
                    and session_state == "done",
                    f"clear={clear_outcome!r}, start={start_outcome!r}, "
                    f"start_during_clear={start_finished_during_clear}, "
                    f"row={race_record_exists}, session_state={session_state!r}",
                )
            finally:
                release_clear.set()
                clear_thread.join(5)
                if start_thread.ident is not None:
                    start_thread.join(5)
                original_audit_db.clear_history = original_clear_history

        finally:
            webapp.storage.AuditDB = original_audit_db
            webapp._job.clear()
            webapp._job.update(original_job if original_job else {"state": "idle"})


def t_cli_candidate_budget():
    print("- Phase 5: CLI candidate budget")
    from hashcrypt import cli
    from contextlib import redirect_stdout
    from io import StringIO

    with tempfile.TemporaryDirectory() as directory:
        wordlist = os.path.join(directory, "budget-words.txt")
        with open(wordlist, "w", encoding="utf-8") as handle:
            handle.write("dragon\n")
        target = hashlib.md5(b"dragon").hexdigest()

        output = StringIO()
        with redirect_stdout(output):
            rejected = cli.main([
                "crack", target, "--algo", "md5", "-w", wordlist,
                "--brute", "ab", "--lengths", "1", "3",
                "--max-candidates", "10", "--no-log",
            ])
        check("CLI rejects a planned workload above the configured candidate budget",
              rejected == 2 and "15 > 10" in output.getvalue())

        output = StringIO()
        with redirect_stdout(output):
            accepted = cli.main([
                "crack", target, "--algo", "md5", "-w", wordlist,
                "--brute", "ab", "--lengths", "1", "3",
                "--max-candidates", "15", "--no-log",
            ])
        check("CLI accepts a workload exactly at the configured budget",
              accepted == 0 and "PASSWORD" in output.getvalue())

        output = StringIO()
        with redirect_stdout(output):
            hard_limit = cli.main([
                "crack", target, "--algo", "md5", "-w", wordlist,
                "--max-candidates", "10000001", "--no-log",
            ])
        check("CLI enforces the ten-million hard candidate budget",
              hard_limit == 2 and "10,000,000" in output.getvalue())


def t_dashboard_input_uploads():
    print("- Phase 5: private Dashboard wordlist and hashlist uploads")
    from io import BytesIO
    from hashcrypt import webapp, hashlist as hashlist_module, cracker
    from passlib.hash import (
        bcrypt as passlib_bcrypt, md5_crypt, sha256_crypt, sha512_crypt, phpass,
    )
    if webapp.Flask is None:
        check("dashboard file uploads require Flask", True)
        return

    original_data_dir = os.environ.get("HASHCRYPT_DATA_DIR")
    with tempfile.TemporaryDirectory() as directory:
        os.environ["HASHCRYPT_DATA_DIR"] = os.path.join(directory, "app-data")
        client = webapp.app.test_client()
        origin = {"Origin": "http://localhost"}

        def wait_for_python_session(timeout=15.0, cleanup_timeout=10.0):
            """Wait for a session to finish; stop timed-out work to isolate later checks."""
            terminal_states = {"completed", "cancelled", "failed", "aborted", "error", "idle"}

            def read_session():
                response = client.get("/api/v1/session", headers=origin)
                payload = response.get_json(silent=True) or {}
                return payload.get("session", {})

            deadline = time.monotonic() + timeout
            session = {}
            while time.monotonic() < deadline:
                session = read_session()
                if session.get("status") in terminal_states:
                    return session
                time.sleep(0.05)

            # A slow CI worker must not leave the shared dashboard job active and
            # make the following hashlist assertions fail with a secondary 409.
            client.post("/stop", headers=origin)
            cleanup_deadline = time.monotonic() + cleanup_timeout
            while time.monotonic() < cleanup_deadline:
                session = read_session()
                if session.get("status") in terminal_states:
                    break
                time.sleep(0.05)
            return session

        try:
            wordlist_payload = b"alpha\nbeta\ngamma\n"
            response = client.post(
                "/upload/wordlist",
                data={"file": (BytesIO(wordlist_payload), "my-words.txt")},
                headers=origin,
                content_type="multipart/form-data",
            )
            wordlist_result = response.get_json() or {}
            resolved_wordlist = (
                webapp._resolve_wordlist(wordlist_result.get("filename"))
                if wordlist_result.get("filename") else None
            )
            check("wordlist upload stores a validated file in trusted app data",
                  response.status_code == 200 and wordlist_result.get("ok") is True
                  and wordlist_result.get("entries") == 3
                  and resolved_wordlist is not None
                  and cracker.load_wordlist(resolved_wordlist) == ["alpha", "beta", "gamma"],
                  f"status={response.status_code}, body={response.get_data(as_text=True)!r}")

            if resolved_wordlist and os.name == "posix":
                permissions = os.stat(resolved_wordlist).st_mode & 0o777
                check("uploaded wordlists are owner-readable only",
                      permissions == 0o600)

            md5_target = hashlib.md5(b"alpha").hexdigest()
            sha_target = hashlib.sha256(b"gamma").hexdigest()
            hashlist_payload = (
                f"md5:{md5_target}\nsha256:{sha_target}\n".encode("ascii")
            )
            response = client.post(
                "/upload/hashlist",
                data={"file": (BytesIO(hashlist_payload), "targets.txt")},
                headers=origin,
                content_type="multipart/form-data",
            )
            hashlist_result = response.get_json() or {}
            resolved_hashlist = (
                webapp._resolve_wordlist(hashlist_result.get("filename"))
                if hashlist_result.get("filename") else None
            )
            parsed_targets = (
                hashlist_module.load_mixed_hashlist(resolved_hashlist)
                if resolved_hashlist else []
            )
            check("hashlist upload preserves mixed algorithm targets",
                  response.status_code == 200 and hashlist_result.get("ok") is True
                  and hashlist_result.get("entries") == 2
                  and parsed_targets == [("md5", md5_target), ("sha256", sha_target)],
                  f"status={response.status_code}, body={response.get_data(as_text=True)!r}")

            response = client.post(
                "/upload/wordlist",
                data={"file": (BytesIO(b"bad-\xff-text"), "invalid.txt")},
                headers=origin,
                content_type="multipart/form-data",
            )
            check("upload rejects non-UTF-8 input",
                  response.status_code == 400
                  and "UTF-8" in response.get_json().get("error", ""),
                  f"status={response.status_code}, body={response.get_data(as_text=True)!r}")

            response = client.post(
                "/upload/wordlist",
                data={"file": (BytesIO(b""), "empty.txt")},
                headers=origin,
                content_type="multipart/form-data",
            )
            check("upload rejects empty input",
                  response.status_code == 400,
                  f"status={response.status_code}, body={response.get_data(as_text=True)!r}")

            response = client.post(
                "/upload/hashlist",
                data={"file": (BytesIO(b"# only a comment\n"), "empty-hashes.txt")},
                headers=origin,
                content_type="multipart/form-data",
            )
            check("upload rejects files with no usable entries",
                  response.status_code == 400,
                  f"status={response.status_code}, body={response.get_data(as_text=True)!r}")

            response = client.post(
                "/upload/wordlist",
                data={"file": (BytesIO(b"a" * (10 * 1024 * 1024 + 1)), "large.txt")},
                headers=origin,
                content_type="multipart/form-data",
            )
            check("upload enforces the 10 MiB per-file limit",
                  response.status_code == 413,
                  f"status={response.status_code}, body={response.get_data(as_text=True)!r}")

            response = client.post(
                "/api/v1/wordlists",
                json={"name": "../../team words.txt", "content": "# approved\nalpha\nbeta\n"},
                headers=origin,
            )
            saved = response.get_json() or {}
            check("v1 wordlist library persists a sanitized UTF-8 list",
                  response.status_code == 201 and saved.get("api_version") == 1
                  and saved.get("name") == "team-words.txt" and saved.get("entries") == 2,
                  f"status={response.status_code}, body={response.get_data(as_text=True)!r}")

            listed = client.get("/api/v1/wordlists", headers=origin)
            listed_items = (listed.get_json() or {}).get("wordlists", [])
            check("v1 wordlist library lists stored metadata without file paths",
                  listed.status_code == 200 and len(listed_items) == 1
                  and listed_items[0].get("id") == saved.get("id")
                  and "path" not in listed_items[0],
                  f"status={listed.status_code}, body={listed.get_data(as_text=True)!r}")

            detail = client.get(f"/api/v1/wordlists/{saved.get('id')}", headers=origin)
            detail_payload = detail.get_json() or {}
            check("v1 wordlist library retrieves saved content by opaque id",
                  detail.status_code == 200 and detail_payload.get("content") == "# approved\nalpha\nbeta\n"
                  and detail_payload.get("entries") == 2 and "path" not in detail_payload,
                  f"status={detail.status_code}, body={detail.get_data(as_text=True)!r}")

            stored_path = os.path.join(
                webapp._dashboard_upload_root(),
                f"wordlist-{saved.get('id')}.txt",
            )
            if os.name == "posix" and os.path.exists(stored_path):
                check("v1 wordlist library stores files with private permissions",
                      os.stat(stored_path).st_mode & 0o777 == 0o600)

            # Rust stores the same opaque ID in a legacy-compatible filename;
            # Python must continue to list, read and delete that shared record.
            rust_shared_id = "b" * 32
            rust_shared_path = os.path.join(
                webapp._dashboard_upload_root(),
                f"wordlist-{rust_shared_id}-Rust-Shared.txt",
            )
            with open(rust_shared_path, "w", encoding="utf-8") as stream:
                stream.write("alpha\nbeta\n")
            rust_shared_list = client.get("/api/v1/wordlists", headers=origin)
            rust_shared_items = (rust_shared_list.get_json() or {}).get("wordlists", [])
            check("Python wordlist API recognizes Rust shared-library filenames",
                  rust_shared_list.status_code == 200
                  and any(item.get("id") == rust_shared_id
                          and item.get("name") == "Rust-Shared.txt"
                          for item in rust_shared_items))
            rust_shared_detail = client.get(
                f"/api/v1/wordlists/{rust_shared_id}", headers=origin,
            )
            check("Python wordlist API reads Rust shared-library content",
                  rust_shared_detail.status_code == 200
                  and rust_shared_detail.get_json().get("content") == "alpha\nbeta\n")
            rust_shared_deleted = client.delete(
                f"/api/v1/wordlists/{rust_shared_id}", headers=origin,
            )
            check("Python wordlist API deletes Rust shared-library files",
                  rust_shared_deleted.status_code == 204
                  and not os.path.exists(rust_shared_path))

            original_job = dict(webapp._job)
            webapp._job.clear()
            webapp._job.update({"state": "idle"})
            try:
                started = client.post(
                    "/api/v1/session/start",
                    json={
                        "hash": hashlib.md5(b"alpha").hexdigest(),
                        "algorithm": "md5",
                        "wordlist_id": saved.get("id"),
                        "threads": 1,
                    },
                    headers=origin,
                )
                started_payload = started.get_json() or {}
                live_session = wait_for_python_session()
                check("v1 Python session starts from an opaque trusted wordlist id",
                      started.status_code == 202
                      and started_payload.get("api_version") == 1
                      and started_payload.get("backend") == "python"
                      and started_payload.get("started") is True
                      and live_session.get("status") == "completed"
                      and live_session.get("found") is True
                      and live_session.get("target_count") == 1
                      and live_session.get("match_count") == 1,
                      f"start={started.status_code}, session={live_session!r}")
                rejected = client.post(
                    "/api/v1/session/start",
                    json={"hash": hashlib.md5(b"alpha").hexdigest(),
                          "algorithm": "md5", "wordlist_id": "../../outside"},
                    headers=origin,
                )
                check("v1 Python session rejects path-like wordlist identifiers",
                      rejected.status_code == 404
                      and rejected.get_json().get("api_version") == 1)

                
                append_salted_target = hashlib.sha256(b"alpha" + b"known-salt").hexdigest()
                append_salted_start = client.post(
                    "/api/v1/session/start",
                    json={
                        "hash": append_salted_target,
                        "algorithm": "sha256",
                        "wordlist_id": saved.get("id"),
                        "salt": "known-salt",
                        "salt_pos": "append",
                        "threads": 1,
                    },
                    headers=origin,
                )
                append_salted_session = wait_for_python_session()
                check("v1 Python dictionary session honors append salt position",
                      append_salted_start.status_code == 202
                      and append_salted_session.get("status") == "completed"
                      and append_salted_session.get("found") is True,
                      f"start={append_salted_start.status_code}, session={append_salted_session!r}")

                prepend_salted_target = hashlib.sha256(b"known-salt" + b"alpha").hexdigest()
                prepend_salted_start = client.post(
                    "/api/v1/session/start",
                    json={
                        "hash": prepend_salted_target,
                        "algorithm": "sha256",
                        "wordlist_id": saved.get("id"),
                        "salt": "known-salt",
                        "salt_pos": "prepend",
                        "threads": 1,
                    },
                    headers=origin,
                )
                prepend_salted_session = wait_for_python_session()
                check("v1 Python dictionary session honors prepend salt position",
                      prepend_salted_start.status_code == 202
                      and prepend_salted_session.get("status") == "completed"
                      and prepend_salted_session.get("found") is True,
                      f"start={prepend_salted_start.status_code}, session={prepend_salted_session!r}")

                phpass_validation_target = phpass.using(rounds=13, salt="apisalt1").hash("alpha")
                check("phpass validation accepts a canonical bounded-cost target",
                      cracker.validate_hash_target(phpass_validation_target, "phpass"))
                phpass_over_cost_target = phpass.using(rounds=14, salt="apisalt1").hash("alpha")
                phpass_default_cost_target = phpass.hash("alpha")
                check("phpass validation rejects cost markers above the safe limit",
                      not cracker.validate_hash_target(phpass_over_cost_target, "phpass"))
                check("phpass validation rejects the higher default cost",
                      not cracker.validate_hash_target(phpass_default_cost_target, "phpass"))

                adaptive_api_cases = [
                    ("bcrypt", passlib_bcrypt.using(rounds=4).hash("alpha")),
                    ("md5crypt", md5_crypt.using(salt="apisalt1").hash("alpha")),
                    ("sha256crypt", sha256_crypt.using(salt="apisalt1", rounds=1000).hash("alpha")),
                    ("sha512crypt", sha512_crypt.using(salt="apisalt1", rounds=1000).hash("alpha")),
                    ("phpass", phpass.using(rounds=13, salt="apisalt1").hash("alpha")),
                    ("lm", cracker.compute_digest("alpha", "lm")[:16]),
                ]
                for adaptive_algorithm, adaptive_target in adaptive_api_cases:
                    adaptive_started = client.post(
                        "/api/v1/session/start",
                        json={
                            "hash": adaptive_target,
                            "algorithm": adaptive_algorithm,
                            "wordlist_id": saved.get("id"),
                            "threads": 1,
                        },
                        headers=origin,
                    )
                    adaptive_payload = adaptive_started.get_json() or {}
                    adaptive_session = wait_for_python_session()
                    valid_adaptive_target = cracker.validate_hash_target(
                        adaptive_target, adaptive_algorithm)
                    check(
                        f"v1 Python single-target {adaptive_algorithm} adaptive search recovers a saved candidate",
                        valid_adaptive_target
                        and adaptive_started.status_code == 202
                        and adaptive_payload.get("started") is True
                        and adaptive_session.get("status") == "completed"
                        and adaptive_session.get("found") is True
                        and adaptive_session.get("target_count") == 1,
                        f"valid={valid_adaptive_target}, start={adaptive_started.status_code}, payload={adaptive_payload!r}, session={adaptive_session!r}",
                    )

                brute_prepend_target = hashlib.sha256(b"known-salt" + b"ab").hexdigest()
                brute_prepend_start = client.post(
                    "/api/v1/session/start",
                    json={
                        "hash": brute_prepend_target,
                        "algorithm": "sha256",
                        "charset": "ab",
                        "min_length": 2,
                        "max_length": 2,
                        "max_candidates": 4,
                        "salt": "known-salt",
                        "salt_pos": "prepend",
                        "threads": 1,
                    },
                    headers=origin,
                )
                brute_prepend_session = wait_for_python_session()
                check("v1 Python brute-force session honors prepend salt position",
                      brute_prepend_start.status_code == 202
                      and brute_prepend_session.get("status") == "completed"
                      and brute_prepend_session.get("found") is True,
                      f"start={brute_prepend_start.status_code}, session={brute_prepend_session!r}")

                invalid_salt_position = client.post(
                    "/api/v1/session/start",
                    json={
                        "hash": append_salted_target,
                        "algorithm": "sha256",
                        "wordlist_id": saved.get("id"),
                        "salt": "known-salt",
                        "salt_pos": "middle",
                    },
                    headers=origin,
                )
                invalid_salt_position_payload = invalid_salt_position.get_json() or {}
                check("v1 Python session rejects an invalid salt position",
                      invalid_salt_position.status_code == 400
                      and invalid_salt_position_payload.get("api_version") == 1
                      and "salt_pos" in invalid_salt_position_payload.get("error", ""))


                hashlist_saved_response = client.post(
                    "/api/v1/wordlists",
                    json={"name": "targets.txt",
                          "content": (
                              "md5:" + hashlib.md5(b"alpha").hexdigest() + "\n"
                              + "sha256:" + hashlib.sha256(b"beta").hexdigest() + "\n"
                          )},
                    headers=origin,
                )
                hashlist_saved = hashlist_saved_response.get_json() or {}
                candidate_saved_response = client.post(
                    "/api/v1/wordlists",
                    json={"name": "candidate-words.txt", "content": "alpha\nbeta\n"},
                    headers=origin,
                )
                candidate_saved = candidate_saved_response.get_json() or {}
                hashlist_started = client.post(
                    "/api/v1/session/hashlist/start",
                    json={
                        "hashlist_wordlist_id": hashlist_saved.get("id"),
                        "wordlist_id": candidate_saved.get("id"),
                    },
                    headers=origin,
                )
                hashlist_payload = hashlist_started.get_json() or {}
                hashlist_session = wait_for_python_session()
                check("v1 Python hashlist session starts from two opaque saved ids",
                      hashlist_saved_response.status_code == 201
                      and hashlist_started.status_code == 202
                      and hashlist_payload.get("api_version") == 1
                      and hashlist_payload.get("backend") == "python"
                      and hashlist_payload.get("target_count") == 2
                      and hashlist_payload.get("algorithms") == ["md5", "sha256"]
                      and hashlist_session.get("mode") == "hashlist"
                      and hashlist_session.get("status") == "completed"
                      and hashlist_session.get("found") is True
                      and hashlist_session.get("target_count") == 2
                      and hashlist_session.get("match_count") == 2,
                      f"start={hashlist_started.status_code}, session={hashlist_session!r}")

                malformed_hashlist_response = client.post(
                    "/api/v1/wordlists",
                    json={"name": "malformed-targets.txt", "content": "sha256:not-a-digest\n"},
                    headers=origin,
                )
                malformed_hashlist = malformed_hashlist_response.get_json() or {}
                malformed_start = client.post(
                    "/api/v1/session/hashlist/start",
                    json={"hashlist_wordlist_id": malformed_hashlist.get("id"),
                          "wordlist_id": candidate_saved.get("id")},
                    headers=origin,
                )
                session_after_malformed = (client.get(
                    "/api/v1/session", headers=origin).get_json() or {}).get("session", {})
                check("v1 Python hashlist start rejects malformed mixed-format digests without replacing the completed session",
                      malformed_hashlist_response.status_code == 201
                      and malformed_start.status_code == 400
                      and session_after_malformed.get("status") == "completed"
                      and session_after_malformed.get("match_count") == 2)

                adaptive_hashlist_response = client.post(
                    "/api/v1/wordlists",
                    json={"name": "adaptive-targets.txt", "content": "not-a-bcrypt-target\n"},
                    headers=origin,
                )
                adaptive_hashlist = adaptive_hashlist_response.get_json() or {}
                adaptive_start = client.post(
                    "/api/v1/session/hashlist/start",
                    json={"hashlist_wordlist_id": adaptive_hashlist.get("id"),
                          "wordlist_id": candidate_saved.get("id"),
                          "algorithm": "bcrypt"},
                    headers=origin,
                )
                check("v1 Python hashlist start rejects adaptive targets",
                      adaptive_hashlist_response.status_code == 201
                      and adaptive_start.status_code == 400)

                salted_target = hashlib.sha1(b"known-saltbeta").hexdigest()
                salted_hashlist_response = client.post(
                    "/api/v1/wordlists",
                    json={"name": "salted-targets.txt", "content": salted_target + "\n"},
                    headers=origin,
                )
                salted_hashlist = salted_hashlist_response.get_json() or {}
                salted_start = client.post(
                    "/api/v1/session/hashlist/start",
                    json={"hashlist_wordlist_id": salted_hashlist.get("id"),
                          "wordlist_id": candidate_saved.get("id"),
                          "algorithm": "sha1_salt_pass",
                          "salt": "known-salt", "salt_pos": "prepend"},
                    headers=origin,
                )
                salted_payload = salted_start.get_json() or {}
                salted_session = wait_for_python_session()
                check("v1 Python hashlist session supports a single-format salted target list",
                      salted_hashlist_response.status_code == 201
                      and salted_start.status_code == 202
                      and salted_payload.get("target_count") == 1
                      and salted_session.get("status") == "completed"
                      and salted_session.get("target_count") == 1
                      and salted_session.get("match_count") == 1)

                lm_target = cracker.compute_digest("alpha", "lm")[:16]
                lm_hashlist_response = client.post(
                    "/api/v1/wordlists",
                    json={"name": "lm-targets.txt", "content": lm_target + "\n"},
                    headers=origin,
                )
                lm_hashlist = lm_hashlist_response.get_json() or {}
                many_candidate_content = "\n".join(
                    f"candidate-{index}" for index in range(cracker.MAX_ADAPTIVE_CANDIDATES + 1)
                ) + "\n"
                many_candidates_response = client.post(
                    "/api/v1/wordlists",
                    json={"name": "many-candidates.txt", "content": many_candidate_content},
                    headers=origin,
                )
                many_candidates = many_candidates_response.get_json() or {}
                lm_over_limit = client.post(
                    "/api/v1/session/hashlist/start",
                    json={"hashlist_wordlist_id": lm_hashlist.get("id"),
                          "wordlist_id": many_candidates.get("id"),
                          "algorithm": "lm"},
                    headers=origin,
                )
                check("v1 Python LM hashlist enforces the slow-format candidate cap",
                      lm_hashlist_response.status_code == 201
                      and many_candidates_response.status_code == 201
                      and lm_over_limit.status_code == 400)

                same_input = client.post(
                    "/api/v1/session/hashlist/start",
                    json={"hashlist_wordlist_id": saved.get("id"),
                          "wordlist_id": saved.get("id")},
                    headers=origin,
                )
                check("v1 Python hashlist start rejects reusing one file for both inputs",
                      same_input.status_code == 400
                      and same_input.get_json().get("api_version") == 1)
                missing_hashlist = client.post(
                    "/api/v1/session/hashlist/start",
                    json={"hashlist_wordlist_id": "../../outside",
                          "wordlist_id": saved.get("id")},
                    headers=origin,
                )
                check("v1 Python hashlist start rejects path-like input ids",
                      missing_hashlist.status_code == 400
                      and missing_hashlist.get_json().get("api_version") == 1)
            finally:
                webapp._job.clear()
                webapp._job.update(original_job if original_job else {"state": "idle"})

            hashlist_deleted = client.delete(
                f"/api/v1/wordlists/{hashlist_saved.get('id')}", headers=origin)
            candidates_deleted = client.delete(
                f"/api/v1/wordlists/{candidate_saved.get('id')}", headers=origin)
            malformed_deleted = client.delete(
                f"/api/v1/wordlists/{malformed_hashlist.get('id')}", headers=origin)
            adaptive_deleted = client.delete(
                f"/api/v1/wordlists/{adaptive_hashlist.get('id')}", headers=origin)
            salted_deleted = client.delete(
                f"/api/v1/wordlists/{salted_hashlist.get('id')}", headers=origin)
            lm_deleted = client.delete(
                f"/api/v1/wordlists/{lm_hashlist.get('id')}", headers=origin)
            many_candidates_deleted = client.delete(
                f"/api/v1/wordlists/{many_candidates.get('id')}", headers=origin)
            response = client.delete(f"/api/v1/wordlists/{saved.get('id')}", headers=origin)
            after_delete = client.get("/api/v1/wordlists", headers=origin).get_json() or {}
            check("v1 wordlist library deletes only the selected opaque ids",
                  hashlist_deleted.status_code == 204
                  and candidates_deleted.status_code == 204
                  and malformed_deleted.status_code == 204
                  and adaptive_deleted.status_code == 204
                  and salted_deleted.status_code == 204
                  and lm_deleted.status_code == 204
                  and many_candidates_deleted.status_code == 204
                  and response.status_code == 204
                  and after_delete.get("wordlists") == [])

            invalid = client.post(
                "/api/v1/wordlists",
                json={"name": "bad.txt", "content": "x" * 4097 + "\n"},
                headers=origin,
            )
            nul = client.post(
                "/api/v1/wordlists",
                json={"name": "binary.txt", "content": "alpha\u0000beta"},
                headers=origin,
            )
            check("v1 wordlist library rejects oversized entries and NUL data",
                  invalid.status_code == 400 and nul.status_code == 400)

            bad_delete = client.delete("/api/v1/wordlists/../../escape", headers=origin)
            check("v1 wordlist library rejects path-like delete identifiers",
                  bad_delete.status_code == 404 or bad_delete.status_code == 400)

            response = client.post(
                "/upload/wordlist",
                data={"file": (BytesIO(b"alpha\n"), "cross-origin.txt")},
                headers={"Origin": "http://attacker.example"},
                content_type="multipart/form-data",
            )
            check("upload rejects cross-origin mutations",
                  response.status_code == 403)
        finally:
            if original_data_dir is None:
                os.environ.pop("HASHCRYPT_DATA_DIR", None)
            else:
                os.environ["HASHCRYPT_DATA_DIR"] = original_data_dir


def t_hashlist_pause_resume():
    print("- Phase 8: hashlist pause and resume")
    from hashcrypt.hashlist import search_hashlist, search_mixed_hashlist

    single_target = cracker.compute_digest("resume-word", "sha256")
    pause = threading.Event()
    pause.set()
    stopped = threading.Event()
    completed = threading.Event()
    result_holder = {}

    def run_paused_search():
        result_holder["single"] = search_hashlist(
            [single_target], "sha256",
            ["first", "second", "resume-word"],
            pause_event=pause, stop=stopped,
        )
        completed.set()

    worker = threading.Thread(target=run_paused_search, daemon=True)
    worker.start()
    stayed_paused = not completed.wait(0.15)
    pause.clear()
    worker.join(timeout=2)
    single = result_holder.get("single", {})
    check("single-format hashlist waits while paused then resumes",
          stayed_paused and not worker.is_alive()
          and single.get("matches", {}).get(single_target) == "resume-word"
          and single.get("candidate_offset") == 3)

    mixed_targets = [
        ("md5", cracker.compute_digest("gamma", "md5")),
        ("sha256", cracker.compute_digest("beta", "sha256")),
    ]
    mixed = search_mixed_hashlist(
        mixed_targets, ["skip", "beta", "gamma"], start_index=1,
    )
    check("mixed hashlist resumes from an exact candidate offset",
          mixed.get("matches", {}).get(mixed_targets[0]) == "gamma"
          and mixed.get("matches", {}).get(mixed_targets[1]) == "beta"
          and mixed.get("candidate_offset") == 3
          and mixed.get("attempts") == 2)

    pause = threading.Event()
    pause.set()
    stop = threading.Event()
    stop.set()
    stopped_result = search_mixed_hashlist(
        mixed_targets, ["first", "second"], stop=stop, pause_event=pause,
    )
    check("stopping a paused hashlist exits without consuming another candidate",
          stopped_result.get("aborted") is True
          and stopped_result.get("attempts") == 0
          and stopped_result.get("candidate_offset") == 0)

    try:
        search_mixed_hashlist(mixed_targets, ["one"], start_index=2)
        invalid_offset_rejected = False
    except ValueError:
        invalid_offset_rejected = True
    check("hashlist search rejects resume offsets outside the wordlist",
          invalid_offset_rejected)


def t_webapp_hashlist_pause_resume():
    print("- Phase 5: dashboard hashlist pause and resume controls")
    from hashcrypt import webapp, hashlist as hashlist_module
    if webapp.Flask is None:
        check("dashboard hashlist pause/resume requires Flask", False)
        return

    original_checkpoint_path = webapp._CHECKPOINT_PATH
    original_resolve = webapp._resolve_wordlist
    original_search = hashlist_module.search_mixed_hashlist
    original_audit_db = webapp.storage.AuditDB
    started = threading.Event()
    release = threading.Event()

    with tempfile.TemporaryDirectory() as directory:
        wordlist_path = os.path.join(directory, "pause-words.txt")
        hashlist_path = os.path.join(directory, "pause-targets.txt")
        db_path = os.path.join(directory, "pause-audit.db")
        webapp._CHECKPOINT_PATH = os.path.join(directory, "pause-checkpoint.json")
        with open(wordlist_path, "w", encoding="utf-8") as handle:
            handle.write("first\nsecond\nthird\n")
        target = cracker.compute_digest("third", "sha256")
        with open(hashlist_path, "w", encoding="utf-8") as handle:
            handle.write(f"sha256:{target}\n")

        def gate_search(targets, words, **kwargs):
            started.set()
            if not release.wait(5):
                raise RuntimeError("test release gate timed out")
            return original_search(targets, words, **kwargs)

        webapp._resolve_wordlist = lambda path: (
            path if isinstance(path, str) and os.path.isfile(path) else None
        )
        hashlist_module.search_mixed_hashlist = gate_search
        webapp.storage.AuditDB = lambda: original_audit_db(db_path)
        webapp._job.clear()
        webapp._job.update({"state": "idle"})
        client = webapp.app.test_client()
        origin = {"Origin": "http://localhost"}
        try:
            response = client.post("/hashlist", data={
                "hashlist": hashlist_path, "wordlist": wordlist_path,
            }, headers=origin)
            launched = response.status_code == 200 and started.wait(2)
            pause_response = client.post("/pause", headers=origin) if launched else None
            paused_status = client.get("/status").get_json() if launched else {}
            paused_checkpoint = client.get("/checkpoint").get_json() if launched else {}
            resume_response = client.post("/resume", headers=origin) if launched else None
            resumed_status = client.get("/status").get_json() if launched else {}
            release.set()

            deadline = time.time() + 4
            final_state = None
            while time.time() < deadline:
                final_state = client.get("/status").get_json()
                if final_state.get("state") in ("done", "error", "aborted"):
                    break
                time.sleep(0.01)

            check("dashboard hashlist jobs can be paused and resumed through the API",
                  launched and pause_response is not None
                  and pause_response.status_code == 200
                  and paused_status.get("state") == "paused"
                  and paused_checkpoint.get("available") is True
                  and paused_checkpoint.get("phase") == "hashlist"
                  and resume_response is not None
                  and resume_response.status_code == 200
                  and resumed_status.get("state") == "running")
            check("resumed dashboard hashlist finishes and records the target",
                  final_state is not None and final_state.get("state") == "done"
                  and final_state.get("match_count") == 1
                  and final_state.get("matches", [{}])[0].get("plaintext") == "third")
        finally:
            release.set()
            webapp._CHECKPOINT_PATH = original_checkpoint_path
            webapp._resolve_wordlist = original_resolve
            hashlist_module.search_mixed_hashlist = original_search
            webapp.storage.AuditDB = original_audit_db
            webapp._job.clear()
            webapp._job.update({"state": "idle"})


def t_dashboard_hashlist_checkpoint_resume():
    print("- Phase 14: dashboard hashlist checkpoint restart and resume")
    from hashcrypt import webapp, hashlist as hashlist_module, checkpoint as checkpoint_store
    if webapp.Flask is None:
        check("dashboard hashlist checkpoint resume requires Flask", False)
        return

    original_path = webapp._CHECKPOINT_PATH
    original_resolve = webapp._resolve_wordlist
    original_search = hashlist_module.search_mixed_hashlist
    original_audit_db = webapp.storage.AuditDB
    original_job = dict(webapp._job)
    with tempfile.TemporaryDirectory() as directory:
        wordlist_path = os.path.join(directory, "resume-hashlist-words.txt")
        hashlist_path = os.path.join(directory, "resume-hashlist-targets.txt")
        checkpoint_path = os.path.join(directory, "hashlist-checkpoint.json")
        db_path = os.path.join(directory, "hashlist-resume-audit.db")
        words = ["alpha", "beta", "gamma", "delta"]
        with open(wordlist_path, "w", encoding="utf-8") as handle:
            handle.write("\n".join(words) + "\n")
        first_target = cracker.compute_digest("alpha", "md5")
        second_target = cracker.compute_digest("delta", "sha256")
        targets = [("md5", first_target), ("sha256", second_target)]
        with open(hashlist_path, "w", encoding="utf-8") as handle:
            for algorithm, target in targets:
                handle.write(f"{algorithm}:{target}\n")

        webapp._CHECKPOINT_PATH = checkpoint_path
        webapp._resolve_wordlist = lambda path: (
            path if isinstance(path, str) and os.path.isfile(path) else None
        )
        webapp.storage.AuditDB = lambda: original_audit_db(db_path)
        client = webapp.app.test_client()

        def interrupted_search(active_targets, active_words, **kwargs):
            match_callback = kwargs.get("match_callback")
            if match_callback:
                match_callback("md5", first_target, "alpha", 0)
            progress = kwargs.get("progress_callback")
            if progress:
                progress(2, len(active_words))
            return {
                "matches": {("md5", first_target): "alpha"},
                "unmatched": {("sha256", second_target)},
                "attempts": 2, "total_candidates": len(active_words),
                "candidate_offset": 2, "elapsed": 0.02, "rate": 100.0,
                "aborted": True, "workers": 1, "engine": "sequential",
            }

        hashlist_module.search_mixed_hashlist = interrupted_search
        webapp._job.clear()
        webapp._job.update({"state": "idle"})
        started = client.post("/hashlist", data={
            "hashlist": hashlist_path, "wordlist": wordlist_path,
        })
        deadline = time.time() + 3
        state = None
        while time.time() < deadline:
            state = client.get("/status").get_json()
            if state and state.get("state") in ("aborted", "error", "done"):
                break
            time.sleep(0.01)

        saved_state = client.get("/checkpoint").get_json()
        raw_checkpoint = checkpoint_store.load_checkpoint(checkpoint_path)
        raw_text = open(checkpoint_path, encoding="utf-8").read()
        no_plaintext = (
            "plaintext" not in raw_text.lower()
            and "alpha" not in raw_text
            and raw_checkpoint is not None
            and raw_checkpoint.get("matches") == [{
                "algorithm": "md5", "target": first_target,
                "candidate_index": 0,
            }]
        )
        check("aborted hashlist stores an exact checkpoint without plaintext",
              started.status_code == 200 and state.get("state") == "aborted"
              and saved_state.get("available") is True
              and saved_state.get("phase") == "hashlist"
              and saved_state.get("candidate_index") == 2
              and no_plaintext)

        webapp._job.clear()
        webapp._job.update({"state": "idle"})
        resume_calls = []

        def resumed_search(active_targets, active_words, **kwargs):
            resume_calls.append({
                "offset": kwargs.get("start_index"),
                "targets": list(active_targets),
            })
            match_callback = kwargs.get("match_callback")
            if match_callback:
                match_callback("sha256", second_target, "delta", 3)
            progress = kwargs.get("progress_callback")
            if progress:
                progress(4, len(active_words))
            return {
                "matches": {("sha256", second_target): "delta"},
                "unmatched": set(), "attempts": 2,
                "total_candidates": len(active_words), "candidate_offset": 4,
                "elapsed": 0.02, "rate": 100.0, "aborted": False,
                "workers": 1, "engine": "sequential",
            }

        hashlist_module.search_mixed_hashlist = resumed_search
        resumed = client.post("/resume-checkpoint")
        deadline = time.time() + 3
        final_state = None
        while time.time() < deadline:
            final_state = client.get("/status").get_json()
            if final_state and final_state.get("state") in ("done", "error", "aborted"):
                break
            time.sleep(0.01)
        check("reopened dashboard resumes only unmatched targets at the saved offset",
              resumed.status_code == 200 and len(resume_calls) == 1
              and resume_calls[0]["offset"] == 2
              and resume_calls[0]["targets"] == [("sha256", second_target)]
              and final_state.get("state") == "done"
              and final_state.get("match_count") == 2
              and {row.get("plaintext") for row in final_state.get("matches", [])}
                  == {"alpha", "delta"})
        check("completed resumed hashlist removes the saved checkpoint",
              client.get("/checkpoint").get_json().get("available") is False)

    webapp._CHECKPOINT_PATH = original_path
    webapp._resolve_wordlist = original_resolve
    hashlist_module.search_mixed_hashlist = original_search
    webapp.storage.AuditDB = original_audit_db
    webapp._job.clear()
    webapp._job.update(original_job if original_job else {"state": "idle"})


def t_shared_digest_parity_vectors():
    print("- Phase 15: shared Python/Rust digest parity vectors")
    import json
    from pathlib import Path

    fixture_path = Path(__file__).resolve().parents[1] / "test-vectors" / "hash-digests.json"
    try:
        fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
        valid = fixture.get("schema_version") == 1
        raw_vectors = fixture.get("raw", [])
        salted_vectors = fixture.get("salted", [])
        for vector in raw_vectors:
            algorithm = vector["algorithm"]
            actual = cracker.compute_digest(vector["password"], algorithm)
            check(f"shared raw digest vector: {algorithm}",
                  actual == vector["digest"],
                  f"expected={vector['digest']} actual={actual}")
        for vector in salted_vectors:
            algorithm = vector["algorithm"]
            position = cracker.salt_position_for_algorithm(algorithm)
            candidate = cracker._salted(vector["password"], vector["salt"], position)
            actual = cracker.compute_digest(candidate, algorithm)
            check(f"shared salted digest vector: {algorithm}",
                  actual == vector["digest"],
                  f"expected={vector['digest']} actual={actual}")
        adaptive_vectors = fixture.get("adaptive", [])
        for vector in adaptive_vectors:
            algorithm = vector["algorithm"]
            actual = cracker.verify_candidate(
                vector["password"], vector["target"], algorithm)
            check(f"shared adaptive known-answer vector: {algorithm}",
                  actual, f"target={vector['target']}")
        encoded_vectors = fixture.get("encoded", [])
        for vector in encoded_vectors:
            algorithm = vector["algorithm"]
            valid_target = cracker.validate_hash_target(vector["target"], algorithm)
            actual = valid_target and cracker.verify_candidate(
                vector["password"], vector["target"], algorithm)
            check(f"shared encoded candidate-search vector: {algorithm}",
                  actual, f"target={vector['target']}")
        check("shared digest fixture schema and vector coverage",
              valid and len(raw_vectors) >= 16 and len(salted_vectors) == 8
              and len(adaptive_vectors) == 6 and len(encoded_vectors) == 20)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        check("shared digest fixture loads and validates", False, repr(exc))


def t_cli_gen_privacy_and_local_csrf():
    print("- Phase 15: CLI gen fallbacks, env-passphrase privacy, and local CSRF")
    from contextlib import redirect_stdout
    from io import StringIO
    from hashcrypt import cli, webapp

    # 1. cmd_gen must work with MD4, RIPEMD-160, NTLM, and salted formats without OpenSSL crashes
    out = StringIO()
    with redirect_stdout(out):
        code = cli.cmd_gen(SimpleNamespace(
            word="dragon", algorithms=["md5", "md4", "ntlm", "ripemd160", "sha256"], salt=None))
    check("cmd_gen supports md4, ripemd160, ntlm, md5, sha256 via portable fallbacks",
          code == 0
          and cracker.compute_digest("dragon", "md4") in out.getvalue()
          and cracker.compute_digest("dragon", "ripemd160") in out.getvalue()
          and cracker.compute_digest("dragon", "ntlm") in out.getvalue(),
          out.getvalue())

    out_salted = StringIO()
    with redirect_stdout(out_salted):
        code_salted = cli.cmd_gen(SimpleNamespace(
            word="dragon", algorithms=["sha256_pass_salt", "sha256_salt_pass"], salt="pepper"))
    check("cmd_gen supports explicit salted formats with --salt",
          code_salted == 0
          and hashlib.sha256(b"dragonpepper").hexdigest() in out_salted.getvalue()
          and hashlib.sha256(b"pepperdragon").hexdigest() in out_salted.getvalue(),
          out_salted.getvalue())

    out_missing_salt = StringIO()
    with redirect_stdout(out_missing_salt):
        code_missing = cli.cmd_gen(SimpleNamespace(
            word="dragon", algorithms=["sha256_pass_salt"], salt=None))
    check("cmd_gen rejects salted formats without --salt", code_missing == 2)

    out_adaptive = StringIO()
    with redirect_stdout(out_adaptive):
        code_adaptive = cli.cmd_gen(SimpleNamespace(
            word="dragon", algorithms=["bcrypt"], salt=None))
    check("cmd_gen rejects adaptive formats cleanly without traceback", code_adaptive == 2)

    # 2. Candidate-budget error must never print literal {RESET}
    with tempfile.TemporaryDirectory() as d:
        wl = os.path.join(d, "w.txt")
        with open(wl, "w", encoding="utf-8") as fh:
            fh.write("a\nb\nc\n")
        out_budget = StringIO()
        with redirect_stdout(out_budget):
            code_budget = cli.cmd_crack(SimpleNamespace(
                hash=hashlib.md5(b"a").hexdigest(), algo="md5", wordlist=wl,
                brute=None, lengths=(1, 1), threads=1, processes=False,
                salt=None, salt_pos="append", db=os.path.join(d, "b.db"),
                no_log=True, store_plaintext=False, encrypt_plaintext=False,
                max_candidates=1, note=None, rules=None))
        check("candidate-budget error formats cleanly without literal {RESET}",
              code_budget == 2 and "{RESET}" not in out_budget.getvalue(),
              out_budget.getvalue())

    # 3. CLI history/export/crack must NOT silently decrypt or encrypt from env passphrase without opt-in flags
    old_pass = os.environ.get("HASHCRYPT_ENCRYPTION_PASSPHRASE")
    try:
        with tempfile.TemporaryDirectory() as d:
            db_path = os.path.join(d, "privacy.db")
            wl = os.path.join(d, "words.txt")
            with open(wl, "w", encoding="utf-8") as fh:
                fh.write("topsecret-value\n")
            target = hashlib.sha256(b"topsecret-value").hexdigest()
            os.environ["HASHCRYPT_ENCRYPTION_PASSPHRASE"] = "env-passphrase-should-not-auto-apply"

            # Without --encrypt-plaintext, crack must not store encrypted plaintext from env
            out_crack = StringIO()
            with redirect_stdout(out_crack):
                code_c = cli.cmd_crack(SimpleNamespace(
                    hash=target, algo="sha256", wordlist=wl, brute=None,
                    lengths=(1, 1), threads=1, processes=False, salt=None,
                    salt_pos="append", db=db_path, no_log=False,
                    store_plaintext=False, encrypt_plaintext=False,
                    note=None, rules=None))
            db = storage.AuditDB(db_path, use_env_passphrase=False)
            rows = db.history(limit=10)
            db.close()
            check("CLI crack without --encrypt-plaintext does not retain plaintext from env passphrase",
                  code_c == 0 and len(rows) == 1
                  and rows[0]["plaintext"] is None
                  and rows[0]["plaintext_encrypted"] is False)

            # Store one encrypted row explicitly, then verify history without --decrypt-plaintext stays redacted
            db_enc = storage.AuditDB(
                db_path, encryption_passphrase=os.environ["HASHCRYPT_ENCRYPTION_PASSPHRASE"],
                use_env_passphrase=False)
            db_enc.log_session(storage.AuditRecord(
                algorithm="sha256", target_hash=target, method="dictionary",
                found=True, plaintext="topsecret-value", attempts=1,
                total_candidates=1, elapsed_sec=0.01, rate_hps=100.0,
                workers=1, engine="sequential"))
            db_enc.close()

            out_hist = StringIO()
            with redirect_stdout(out_hist):
                code_h = cli.cmd_history(SimpleNamespace(
                    db=db_path, limit=10, found_only=False, algo=None,
                    decrypt_plaintext=False))
            check("CLI history without --decrypt-plaintext stays redacted even when env passphrase is set",
                  code_h == 0 and "topsecret-value" not in out_hist.getvalue()
                  and "[encrypted]" in out_hist.getvalue(),
                  out_hist.getvalue())

            export_file = os.path.join(d, "exp.json")
            os.environ["HASHCRYPT_ENCRYPTION_PASSPHRASE"] = "wrong-env-passphrase-must-be-ignored"
            code_e = cli.cmd_export(SimpleNamespace(
                db=db_path, format="json", output=export_file, algo=None,
                status="all", query=None, date_from=None, date_to=None,
                include_plaintext=False, decrypt_plaintext=False))
            check("CLI export without --decrypt-plaintext ignores unrelated env passphrase",
                  code_e == 0 and "topsecret-value" not in open(export_file, encoding="utf-8").read())
    finally:
        if old_pass is None:
            os.environ.pop("HASHCRYPT_ENCRYPTION_PASSPHRASE", None)
        else:
            os.environ["HASHCRYPT_ENCRYPTION_PASSPHRASE"] = old_pass

    # 4. Local Flask mode must block cross-origin DELETE and emit security headers
    if webapp.Flask is not None:
        client = webapp.app.test_client()
        with client.delete(
            "/api/v1/wordlists/" + "a" * 32,
            headers={"Origin": "https://evil.example"},
        ) as resp:
            check("local Flask mode rejects cross-origin DELETE requests with 403",
                  resp.status_code == 403)
        with client.get("/healthz") as resp:
            check("Flask emits Permissions-Policy and frame-ancestors CSP headers",
                  "camera=()" in resp.headers.get("Permissions-Policy", "")
                  and "frame-ancestors 'none'" in resp.headers.get("Content-Security-Policy", ""))
        with client.get("/status") as resp:
            status_payload = resp.get_json() or {}
            check("/status omits internal path fields and marks no-store",
                  resp.status_code == 200
                  and "resume_payload" not in status_payload
                  and "hashlist_path" not in status_payload
                  and "no-store" in resp.headers.get("Cache-Control", ""))

    # 5. Windows UTF-8 BOM handling, default benchmark, adaptive case preservation,
    #    boundary resume, CLI stats redaction, and Start-HashCrypt.bat safety
    from hashcrypt import hashlist as hl_mod, benchmark as bench_mod
    with tempfile.TemporaryDirectory() as d:
        bom_wl = os.path.join(d, "bom-words.txt")
        with open(bom_wl, "w", encoding="utf-8-sig") as fh:
            fh.write("alpha\nbeta\n")
        loaded_wl = cracker.load_wordlist(bom_wl)
        check("load_wordlist strips leading UTF-8 BOM from first entry",
              loaded_wl == ["alpha", "beta"], repr(loaded_wl))

        h_alpha = cracker.compute_digest("alpha", "md5")
        bom_hl = os.path.join(d, "bom-hashes.txt")
        with open(bom_hl, "w", encoding="utf-8-sig") as fh:
            fh.write(f"md5:{h_alpha}\n")
        mixed = hl_mod.load_mixed_hashlist(bom_hl)
        check("load_mixed_hashlist strips leading UTF-8 BOM from line 1",
              mixed == [("md5", h_alpha)], repr(mixed))

        bom_single = os.path.join(d, "bom-single.txt")
        with open(bom_single, "w", encoding="utf-8-sig") as fh:
            fh.write(f"{h_alpha}\n")
        single = hl_mod.load_hashlist(bom_single, "md5")
        check("load_hashlist strips leading UTF-8 BOM from line 1",
              single == [h_alpha], repr(single))

        stats_db_path = os.path.join(d, "stats-redact.db")
        sdb = storage.AuditDB(stats_db_path, store_plaintext=True, use_env_passphrase=False)
        sdb.log_session(storage.AuditRecord(
            algorithm="md5", target_hash=h_alpha, method="dictionary",
            found=True, plaintext="do-not-print-in-stats", attempts=1,
            total_candidates=1, elapsed_sec=0.01, rate_hps=100.0,
            workers=1, engine="sequential",
        ))
        sdb.close()
        out_stats = StringIO()
        with redirect_stdout(out_stats):
            rc_stats = cli.cmd_stats(SimpleNamespace(db=stats_db_path))
        check("CLI stats redacts stored plaintext from summary output",
              rc_stats == 0 and "do-not-print-in-stats" not in out_stats.getvalue(),
              out_stats.getvalue())

    bench_default = bench_mod.run_benchmark(None, seconds=0.01)
    check("run_benchmark(None) runs raw digest algorithms without error",
          len(bench_default) >= 15 and all(r["candidates"] >= 0 for r in bench_default))

    res_end = cracker.crack_dictionary(
        cracker.compute_digest("alpha", "md5"), "md5", ["alpha"], start_index=1)
    check("crack_dictionary handles start_index == len(words) without ValueError",
          res_end["found"] is False and res_end["candidate_offset"] == 1)

    try:
        from passlib.hash import bcrypt as _bcrypt_h
        bh = _bcrypt_h.using(rounds=4).hash("CaseSecret123")
        res_bc = cracker.crack(bh, "bcrypt", words=["CaseSecret123"])
        check("cracker.crack preserves case for adaptive bcrypt targets",
              res_bc["found"] is True and res_bc["plaintext"] == "CaseSecret123")
        check("validate_hash_target rejects truncated bcrypt targets",
              cracker.validate_hash_target("$2b$04$abc", "bcrypt") is False)
    except ImportError:
        pass

    bat_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "Start-HashCrypt.bat")
    if os.path.isfile(bat_path):
        bat_text = open(bat_path, encoding="utf-8").read()
        check("Start-HashCrypt.bat avoids unquoted %~dp0 interpolation inside cmd /k",
              '""%~dp0hashcrypt.exe"' not in bat_text
              and 'cmd /k "hashcrypt.exe web --host 127.0.0.1 --port 5000"' in bat_text)

    if webapp.Flask is not None:
        from hashcrypt import checkpoint as _cp_store
        orig_cp = webapp._CHECKPOINT_PATH
        orig_dirs = os.environ.get("HASHCRYPT_WEB_WORDLIST_DIRS")
        try:
            with tempfile.TemporaryDirectory() as alias_base:
                real_dir = os.path.join(alias_base, "real_words")
                os.makedirs(real_dir, exist_ok=True)
                real_wl = os.path.join(real_dir, "words.txt")
                with open(real_wl, "w", encoding="utf-8") as fh:
                    fh.write("alpha\nbeta\n")
                if os.name == "nt":
                    alias_dir = real_dir[0].swapcase() + real_dir[1:]
                else:
                    alias_dir = os.path.join(alias_base, "alias_words")
                    os.symlink(real_dir, alias_dir)
                alias_wl = os.path.join(alias_dir, "words.txt")
                os.environ["HASHCRYPT_WEB_WORDLIST_DIRS"] = alias_dir
                webapp._CHECKPOINT_PATH = os.path.join(alias_base, "cp.json")
                _cp_store.save_checkpoint(webapp._CHECKPOINT_PATH, {
                    "config": {
                        "hash": hashlib.sha256(b"target").hexdigest(),
                        "algo": "sha256", "threads": 1, "wordlist": alias_wl,
                        "charset": "", "minlen": 1, "maxlen": 2,
                    },
                    "phase": "dictionary", "algorithm_index": 0,
                    "candidate_index": 1, "total_candidates": 2, "attempts": 1,
                    "wordlist_signature": webapp._wordlist_signature(alias_wl),
                })
                c_alias = webapp.app.test_client()
                resp_alias = c_alias.get("/api/v1/session/checkpoint")
                check("checkpoint validation accepts non-canonical trusted alias spellings",
                      resp_alias.status_code == 200
                      and (resp_alias.get_json() or {}).get("checkpoint", {}).get("available") is True,
                      str(resp_alias.get_json()))
        finally:
            webapp._CHECKPOINT_PATH = orig_cp
            if orig_dirs is None:
                os.environ.pop("HASHCRYPT_WEB_WORDLIST_DIRS", None)
            else:
                os.environ["HASHCRYPT_WEB_WORDLIST_DIRS"] = orig_dirs


if __name__ == "__main__":
    print("HashCrypt self-tests")

    t_identifier()
    t_engines()
    t_shared_digest_parity_vectors()
    t_salted_and_adaptive_formats()
    t_kerberos_etype23_formats()
    t_md4_fallback()
    t_storage()
    t_cli_database_errors()
    t_cli_candidate_budget()
    t_export_and_clear_history()
    t_dashboard_formats_and_clear_history()
    t_dashboard_input_uploads()
    t_cli_encrypted_audit()
    t_cli_multi_algorithm_audit()
    t_cli_input_validation()
    t_cli_wordlist_errors()
    t_webapp()
    t_history_unlock_api()
    t_webapp_estimate_and_stats()
    t_webapp_history_filters_and_export()
    t_webapp_benchmark()
    t_webapp_reports()
    t_webapp_multi_algorithm_audit()
    t_webapp_hashlist_pause_resume()
    t_benchmark()
    t_mutations()
    t_hashlist()
    t_hashlist_pause_resume()
    t_dictionary_resume_offset()
    t_bruteforce_resume_offset()
    t_checkpoint_storage()
    t_webapp_checkpoint_api()
    t_dashboard_checkpoint_restart_resume()
    t_dashboard_hashlist_checkpoint_resume()
    t_dashboard_bruteforce_checkpoint_resume()
    t_cli_gen_privacy_and_local_csrf()

    print(f"\n{PASS} passed, {FAIL} failed")

    raise SystemExit(1 if FAIL else 0)
