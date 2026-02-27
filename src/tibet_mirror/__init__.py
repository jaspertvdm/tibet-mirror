"""
tibet-mirror — Verified Package Mirror with TIBET Provenance
=============================================================

Enterprise-grade package mirror (PyPI, npm) with supply chain attack
detection. Every mirrored package gets a TIBET token proving: when it
was mirrored, from where, and its hash at mirror time.

If the upstream registry silently replaces a package (supply chain
attack), the hash mismatch breaks the TIBET chain and the mirror
refuses the package.

Usage::

    from tibet_mirror import MirrorEngine, MirrorPolicy

    engine = MirrorEngine(mirror_node="mirror-eu-01")

    record = engine.mirror_package(
        name="requests",
        version="2.31.0",
        source_url="https://pypi.org/simple/requests/",
        package_hash="abc123def456...",
    )

    integrity = engine.check_integrity("requests")
    if integrity.drift_detected:
        print("Supply chain attack detected!")

Authors: J. van de Meent & R. AI (Root AI)
License: MIT — Humotica AI Lab 2025-2026
"""

from .engine import MirrorEngine, MirrorRecord, PackageIntegrity, MirrorPolicy
from .provenance import MirrorProvenance

__version__ = "0.1.0"

__all__ = [
    "MirrorEngine",
    "MirrorRecord",
    "PackageIntegrity",
    "MirrorPolicy",
    "MirrorProvenance",
]
