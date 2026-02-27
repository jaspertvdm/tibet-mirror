"""
tibet-mirror CLI — Verified Package Mirror with TIBET Provenance.

Usage::

    tibet-mirror info       Concept overview and supply chain scenario
    tibet-mirror demo       Demo: mirror packages, detect attack
    tibet-mirror policies   Show default mirror policies
    tibet-mirror status     Mirror status and statistics
"""

import argparse
import json
import sys

from .engine import MirrorEngine, MirrorPolicy


def cmd_info(args: argparse.Namespace) -> int:
    print()
    print("=" * 64)
    print("  TIBET-MIRROR -- Verified Package Mirror with TIBET Provenance")
    print("=" * 64)
    print()
    print("The Problem: Supply Chain Attacks")
    print("  Package registries (PyPI, npm) are high-value targets.")
    print("  An attacker replaces a package upstream, and your mirror")
    print("  pulls the malicious version without knowing.")
    print()
    print("  The Attack Scenario:")
    print("  +---------------------+     +--------------------+")
    print("  | Upstream PyPI        |     | Your Mirror        |")
    print("  | requests==2.31.0     |     | requests==2.31.0   |")
    print("  | hash: abc123...      |     | mirror_hash: abc.. |")
    print("  +---------------------+     | tibet_token: jis:.. |")
    print("           |                  +--------------------+")
    print("           v                           |")
    print("  ATTACKER replaces package!   tibet-mirror compares:")
    print("  hash: def456... (malware)      source != mirror hash")
    print("           |                     TIBET chain BROKEN")
    print("           v                           |")
    print("  Mirror pulls update...       --> QUARANTINE. Alert.")
    print()
    print("How tibet-mirror works:")
    print("  1. Package is downloaded from upstream (PyPI/npm)")
    print("  2. SHA-256 hash recorded at mirror time")
    print("  3. TIBET token created: who, when, from where, hash")
    print("  4. On every sync: compare upstream hash with mirror hash")
    print("  5. If hashes diverge: TIBET chain breaks, package quarantined")
    print()
    print("  Other mirrors check: 'Did the download succeed?'")
    print("  tibet-mirror checks: 'Is this the SAME package")
    print("    that we mirrored before, with the SAME hash,")
    print("    from the SAME source, with unbroken provenance?'")
    print()
    print("=" * 64)
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    print()
    print("  tibet-mirror Demo: Supply Chain Attack Detection")
    print()

    engine = MirrorEngine(mirror_node="demo-mirror-eu-01")

    # Step 1: Mirror some packages
    print("  Step 1: Mirror packages from PyPI\n")

    packages = [
        ("requests", "2.31.0", "https://pypi.org/simple/requests/",
         "a30b6747e609bda244e0e7d1eaa4e8db52f227b0dc21ab36afb08bfc653c8c4e", 77520),
        ("requests", "2.32.0", "https://pypi.org/simple/requests/",
         "ee5b1f72b31e5c5e3e64e812df34a7f93a7a36f5e65b28478c8f4a8c3ed3b095", 78100),
        ("django", "5.0.1", "https://pypi.org/simple/django/",
         "f2f1b76c1cb72e1caffe63f41cef1d1db8e7b4a09c55789a35b1b7327c1ad4c5", 10245000),
        ("flask", "3.0.0", "https://pypi.org/simple/flask/",
         "d4bc1a17ef2370a0e4b85e18c95bf0b96a68c2f8b9b312faace7e2bd7506d52a", 101200),
        ("numpy", "1.26.3", "https://pypi.org/simple/numpy/",
         "8c7fa8bf7098ae48e3e9f8ac577c1e3d7eb8fe0945af1a3c7e04e9eafc9e0dd0", 18500000),
    ]

    for name, version, url, hash_, size in packages:
        record = engine.mirror_package(
            name=name,
            version=version,
            source_url=url,
            package_hash=hash_,
            size_bytes=size,
        )
        token_short = record.tibet_token_id[:12] + "..."
        print(f"    Mirrored: {name}=={version}")
        print(f"      hash:  {record.source_hash[:24]}...")
        print(f"      token: {token_short}")
        print(f"      verified: {record.verified}")
        print()

    # Step 2: Verify — everything clean
    print("  Step 2: Verify all packages (should be clean)\n")

    for name, version, _, _, _ in packages:
        ok = engine.verify_package(name, version)
        status = "OK" if ok else "DRIFT DETECTED"
        print(f"    {name}=={version}: {status}")
    print()

    # Step 3: Simulate supply chain attack
    print("  Step 3: Simulate supply chain attack on requests==2.31.0\n")
    print("    Attacker replaces upstream package with malicious version...")
    print("    Original hash: a30b6747e609bda2...")
    print("    Malicious hash: DEADBEEF01234567...")
    print()

    engine.simulate_attack(
        "requests", "2.31.0",
        "DEADBEEF01234567890abcdef0123456789abcdef0123456789abcdef01234567",
    )

    # Step 4: Verify again — attack detected
    print("  Step 4: Verify again (attack should be detected)\n")

    for name, version, _, _, _ in packages:
        ok = engine.verify_package(name, version)
        if ok:
            print(f"    {name}=={version}: OK")
        else:
            print(f"    {name}=={version}: *** DRIFT DETECTED — SUPPLY CHAIN ATTACK ***")
    print()

    # Step 5: Full integrity check
    print("  Step 5: Full integrity check on 'requests'\n")

    integrity = engine.check_integrity("requests")
    print(f"    Package:          {integrity.package_name}")
    print(f"    Versions checked: {integrity.versions_checked}")
    print(f"    Valid:            {integrity.versions_valid}")
    print(f"    Tampered:         {integrity.versions_tampered}")
    print(f"    Drift detected:   {integrity.drift_detected}")
    for detail in integrity.details:
        v = detail.get("version", "?")
        s = detail.get("status", "?")
        print(f"      {v}: {s}")
    print()

    # Summary
    status = engine.stats()
    print("  Mirror Status:")
    print(f"    Node:             {status['mirror_node']}")
    print(f"    Packages mirrored:{status['packages_mirrored']}")
    print(f"    Verified:         {status['verified']}")
    print(f"    Tampered:         {status['tampered']}")
    print(f"    TIBET tokens:     {status['tibet_tokens']}")
    print()
    return 0


def cmd_policies(args: argparse.Namespace) -> int:
    policies = [
        MirrorPolicy(
            name="verify-on-sync",
            action="MIRROR",
            conditions={"verify_hash": True},
            description="Always verify hash before accepting upstream update",
        ),
        MirrorPolicy(
            name="block-known-cves",
            action="BLOCK",
            conditions={"has_cve": True, "severity": "critical"},
            description="Refuse packages with known critical CVEs",
        ),
        MirrorPolicy(
            name="quarantine-new",
            action="QUARANTINE",
            conditions={"first_mirror": True},
            description="Hold first-time packages for manual review",
        ),
        MirrorPolicy(
            name="block-typosquat",
            action="BLOCK",
            conditions={"typosquat_score": ">0.8"},
            description="Refuse packages with names similar to popular packages",
        ),
        MirrorPolicy(
            name="block-yanked",
            action="BLOCK",
            conditions={"yanked": True},
            description="Refuse packages that have been yanked from upstream",
        ),
        MirrorPolicy(
            name="quarantine-major-update",
            action="QUARANTINE",
            conditions={"major_version_bump": True},
            description="Hold major version updates for review before mirroring",
        ),
    ]

    if args.json:
        data = [p.to_dict() for p in policies]
        print(json.dumps(data, indent=2))
    else:
        print()
        print(f"  {'Policy':<24} {'Action':<14} {'Description'}")
        print("  " + "-" * 80)
        for p in policies:
            print(f"  {p.name:<24} {p.action:<14} {p.description}")
        print()

    return 0


def cmd_status(args: argparse.Namespace) -> int:
    engine = MirrorEngine(mirror_node="tibet-mirror-local")

    status = engine.stats()

    if args.json:
        print(json.dumps(status, indent=2))
    else:
        print()
        print("  tibet-mirror Status")
        print("  " + "-" * 40)
        print(f"    Mirror node:       {status['mirror_node']}")
        print(f"    Packages mirrored: {status['packages_mirrored']}")
        print(f"    Unique packages:   {status['unique_packages']}")
        print(f"    Verified:          {status['verified']}")
        print(f"    Tampered:          {status['tampered']}")
        print(f"    Blocked:           {status['blocked']}")
        print(f"    Quarantined:       {status['quarantined']}")
        print(f"    Active policies:   {status['policies_active']}")
        print(f"    TIBET tokens:      {status['tibet_tokens']}")
        print()
        print("  Note: This shows a fresh engine. In production, the")
        print("  mirror would persist state and show accumulated stats.")
        print()

    return 0


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="tibet-mirror",
        description="Verified Package Mirror with TIBET Provenance",
    )
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("info", help="Concept overview")
    sub.add_parser("demo", help="Supply chain attack detection demo")
    p_pol = sub.add_parser("policies", help="Show default mirror policies")
    p_pol.add_argument("-j", "--json", action="store_true")
    p_stat = sub.add_parser("status", help="Mirror status")
    p_stat.add_argument("-j", "--json", action="store_true")

    args = parser.parse_args()
    if not args.command:
        parser.print_help()
        sys.exit(0)

    commands = {
        "info": cmd_info,
        "demo": cmd_demo,
        "policies": cmd_policies,
        "status": cmd_status,
    }
    sys.exit(commands[args.command](args))
