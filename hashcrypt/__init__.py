"""
HashCrypt — multi-algorithm hash identification & credential-cracking toolkit.

Modules:
    identifier  : hash algorithm identification & structure analysis
    cracker     : multi-threaded / multi-process dictionary + brute-force engine
    storage     : SQLite result storage & audit history
    cli         : command line interface
    webapp      : local Flask API serving the Astro dashboard

Dual-use security tooling — the operator assumes full responsibility for use.
"""

__version__ = "2.5.0"
