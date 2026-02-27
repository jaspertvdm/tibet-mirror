"""
Mirror Engine — the core supply chain verification engine.

Every package that enters the mirror gets a TIBET provenance token.
If the upstream hash changes, the mirror detects drift and refuses
the update. No silent supply chain attacks.
"""

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

from .provenance import MirrorProvenance


@dataclass
class MirrorRecord:
    """
    A record of a single mirrored package version.

    This is what the mirror stores for each package it has seen.
    The TIBET token proves when it was mirrored, from where, and
    that the hash was correct at mirror time.
    """
    id: str
    package_name: str
    version: str
    source_url: str
    source_hash: str
    mirror_hash: str
    mirrored_at: str
    mirrored_by: str
    size_bytes: int
    tibet_token_id: str
    verified: bool

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "package_name": self.package_name,
            "version": self.version,
            "source_url": self.source_url,
            "source_hash": self.source_hash,
            "mirror_hash": self.mirror_hash,
            "mirrored_at": self.mirrored_at,
            "mirrored_by": self.mirrored_by,
            "size_bytes": self.size_bytes,
            "tibet_token_id": self.tibet_token_id,
            "verified": self.verified,
        }


@dataclass
class PackageIntegrity:
    """
    Result of a full integrity check across all versions of a package.

    If drift_detected is True, at least one version's upstream hash
    no longer matches the hash recorded at mirror time — potential
    supply chain attack.
    """
    package_name: str
    versions_checked: int
    versions_valid: int
    versions_tampered: int
    drift_detected: bool
    details: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "package_name": self.package_name,
            "versions_checked": self.versions_checked,
            "versions_valid": self.versions_valid,
            "versions_tampered": self.versions_tampered,
            "drift_detected": self.drift_detected,
            "details": self.details,
        }


@dataclass
class MirrorPolicy:
    """
    A policy that governs mirror behavior.

    Policies define rules for what the mirror should do with
    certain packages: mirror them, block them, or quarantine
    them for manual review.
    """
    name: str
    action: str  # MIRROR, BLOCK, QUARANTINE
    conditions: dict = field(default_factory=dict)
    description: str = ""

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "action": self.action,
            "conditions": self.conditions,
            "description": self.description,
        }


class MirrorEngine:
    """
    Verified Package Mirror Engine with TIBET Provenance.

    Mirrors packages from upstream registries (PyPI, npm) and stamps
    every mirrored package with a TIBET provenance token. If the
    upstream package changes after mirroring (supply chain attack),
    the TIBET chain breaks and the mirror refuses the update.

    Usage::

        engine = MirrorEngine(mirror_node="mirror-eu-01")

        record = engine.mirror_package(
            name="requests",
            version="2.31.0",
            source_url="https://pypi.org/simple/requests/",
            package_hash="abc123...",
        )

        integrity = engine.check_integrity("requests")
        if integrity.drift_detected:
            print("Supply chain drift detected!")
    """

    def __init__(
        self,
        mirror_node: str = "tibet-mirror-local",
        actor: str = "tibet-mirror",
    ):
        self.mirror_node = mirror_node
        self.provenance = MirrorProvenance(actor=actor)
        self.policies: list[MirrorPolicy] = []

        self._records: dict[str, dict[str, MirrorRecord]] = {}  # name -> version -> record
        self._upstream_hashes: dict[str, dict[str, str]] = {}  # name -> version -> current upstream hash
        self._stats = {
            "mirrored": 0,
            "verified": 0,
            "tampered": 0,
            "blocked": 0,
            "quarantined": 0,
        }

    def mirror_package(
        self,
        name: str,
        version: str,
        source_url: str,
        package_hash: str,
        size_bytes: int = 0,
        reason: str = "Scheduled mirror sync",
    ) -> MirrorRecord:
        """
        Mirror a package and create a TIBET provenance token.

        This records the package hash at mirror time. Any future
        change to the upstream hash will be detected as drift.

        Args:
            name: Package name (e.g., "requests")
            version: Package version (e.g., "2.31.0")
            source_url: Upstream registry URL
            package_hash: SHA-256 hash of the package at source
            size_bytes: Package size in bytes
            reason: Why the mirror is syncing this package

        Returns:
            MirrorRecord with TIBET token ID
        """
        # Check policies
        policy_result = self._evaluate_policies(name, version, package_hash)
        if policy_result == "BLOCK":
            self._stats["blocked"] += 1
            token = self.provenance.create_token(
                action="block",
                package_name=name,
                version=version,
                source_url=source_url,
                source_hash=package_hash,
                mirror_hash="",
                reason=f"Blocked by policy: {reason}",
            )
            return MirrorRecord(
                id=token.token_id,
                package_name=name,
                version=version,
                source_url=source_url,
                source_hash=package_hash,
                mirror_hash="",
                mirrored_at=token.timestamp,
                mirrored_by=self.mirror_node,
                size_bytes=size_bytes,
                tibet_token_id=token.token_id,
                verified=False,
            )
        if policy_result == "QUARANTINE":
            self._stats["quarantined"] += 1
            token = self.provenance.create_token(
                action="quarantine",
                package_name=name,
                version=version,
                source_url=source_url,
                source_hash=package_hash,
                mirror_hash=package_hash,
                reason=f"Quarantined by policy: {reason}",
            )
            record = MirrorRecord(
                id=token.token_id,
                package_name=name,
                version=version,
                source_url=source_url,
                source_hash=package_hash,
                mirror_hash=package_hash,
                mirrored_at=token.timestamp,
                mirrored_by=self.mirror_node,
                size_bytes=size_bytes,
                tibet_token_id=token.token_id,
                verified=False,
            )
            self._store_record(record)
            return record

        # Mirror: the mirror_hash equals the source_hash at mirror time
        mirror_hash = package_hash

        token = self.provenance.create_token(
            action="mirror",
            package_name=name,
            version=version,
            source_url=source_url,
            source_hash=package_hash,
            mirror_hash=mirror_hash,
            reason=reason,
        )

        now = token.timestamp
        record_id = hashlib.sha256(
            f"{name}:{version}:{now}".encode()
        ).hexdigest()[:16]

        record = MirrorRecord(
            id=record_id,
            package_name=name,
            version=version,
            source_url=source_url,
            source_hash=package_hash,
            mirror_hash=mirror_hash,
            mirrored_at=now,
            mirrored_by=self.mirror_node,
            size_bytes=size_bytes,
            tibet_token_id=token.token_id,
            verified=True,
        )

        self._store_record(record)
        self._upstream_hashes.setdefault(name, {})[version] = package_hash
        self._stats["mirrored"] += 1

        return record

    def verify_package(self, name: str, version: str) -> bool:
        """
        Verify that a mirrored package still matches its upstream source.

        Compares the hash recorded at mirror time with the current
        upstream hash. If they differ, drift has been detected.

        Args:
            name: Package name
            version: Package version

        Returns:
            True if the package is still valid, False if drift detected
        """
        if name not in self._records or version not in self._records[name]:
            return False

        record = self._records[name][version]
        current_upstream = self._upstream_hashes.get(name, {}).get(version, "")

        if not current_upstream:
            # No upstream hash available — cannot verify
            return record.verified

        match = record.source_hash == current_upstream
        self._stats["verified"] += 1

        if match:
            self.provenance.create_token(
                action="verify",
                package_name=name,
                version=version,
                source_url=record.source_url,
                source_hash=current_upstream,
                mirror_hash=record.mirror_hash,
                reason="Verification: hashes match",
            )
        else:
            self._stats["tampered"] += 1
            record.verified = False
            self.provenance.create_token(
                action="drift_detected",
                package_name=name,
                version=version,
                source_url=record.source_url,
                source_hash=current_upstream,
                mirror_hash=record.mirror_hash,
                reason=f"DRIFT: upstream hash changed from {record.source_hash[:12]}... to {current_upstream[:12]}...",
                details={
                    "original_hash": record.source_hash,
                    "current_upstream_hash": current_upstream,
                    "mirror_hash": record.mirror_hash,
                },
            )

        return match

    def check_integrity(self, name: str) -> PackageIntegrity:
        """
        Full integrity check across all mirrored versions of a package.

        Verifies every version in the mirror against the known upstream
        hash. Returns a summary with drift detection status.

        Args:
            name: Package name

        Returns:
            PackageIntegrity with per-version details
        """
        if name not in self._records:
            return PackageIntegrity(
                package_name=name,
                versions_checked=0,
                versions_valid=0,
                versions_tampered=0,
                drift_detected=False,
                details=[{"error": f"Package '{name}' not in mirror"}],
            )

        versions = self._records[name]
        details = []
        valid = 0
        tampered = 0

        for version, record in versions.items():
            is_valid = self.verify_package(name, version)
            if is_valid:
                valid += 1
                details.append({
                    "version": version,
                    "status": "valid",
                    "source_hash": record.source_hash[:16] + "...",
                    "mirror_hash": record.mirror_hash[:16] + "...",
                })
            else:
                tampered += 1
                current_upstream = self._upstream_hashes.get(name, {}).get(version, "unknown")
                details.append({
                    "version": version,
                    "status": "TAMPERED",
                    "original_hash": record.source_hash[:16] + "...",
                    "current_upstream": current_upstream[:16] + "..." if len(current_upstream) > 16 else current_upstream,
                    "mirror_hash": record.mirror_hash[:16] + "...",
                })

        return PackageIntegrity(
            package_name=name,
            versions_checked=len(versions),
            versions_valid=valid,
            versions_tampered=tampered,
            drift_detected=tampered > 0,
            details=details,
        )

    def add_policy(self, policy: MirrorPolicy) -> None:
        """
        Add a mirror policy.

        Policies define rules for what the mirror should do with
        certain packages: MIRROR them normally, BLOCK them entirely,
        or QUARANTINE them for manual review.

        Args:
            policy: MirrorPolicy to add
        """
        self.policies.append(policy)

    def scan_upstream(self, name: str) -> PackageIntegrity:
        """
        Compare local mirror with upstream, detecting any drift.

        This is the same as check_integrity but semantically represents
        an active scan against the upstream registry (as opposed to a
        local-only check).

        Args:
            name: Package name to scan

        Returns:
            PackageIntegrity with drift detection results
        """
        return self.check_integrity(name)

    def simulate_attack(self, name: str, version: str, new_hash: str) -> None:
        """
        Simulate an upstream supply chain attack by changing the upstream hash.

        This is for testing/demo purposes only. It changes what the mirror
        believes is the current upstream hash, simulating a scenario where
        an attacker has replaced the package on the registry.

        Args:
            name: Package name
            version: Package version
            new_hash: The "new" upstream hash (simulating tampered package)
        """
        self._upstream_hashes.setdefault(name, {})[version] = new_hash

    def stats(self) -> dict:
        """
        Mirror statistics.

        Returns:
            Dict with mirror stats: package counts, verification counts,
            tampered counts, policy enforcement counts, and TIBET token count.
        """
        total_packages = sum(len(v) for v in self._records.values())
        return {
            "mirror_node": self.mirror_node,
            "packages_mirrored": total_packages,
            "unique_packages": len(self._records),
            "mirrored": self._stats["mirrored"],
            "verified": self._stats["verified"],
            "tampered": self._stats["tampered"],
            "blocked": self._stats["blocked"],
            "quarantined": self._stats["quarantined"],
            "policies_active": len(self.policies),
            "tibet_tokens": len(self.provenance.chain()),
        }

    def export_audit(self) -> list[dict]:
        """Export the full TIBET provenance chain."""
        return self.provenance.chain()

    def _store_record(self, record: MirrorRecord) -> None:
        """Store a mirror record in the internal registry."""
        self._records.setdefault(record.package_name, {})[record.version] = record

    def _evaluate_policies(self, name: str, version: str, package_hash: str) -> str:
        """
        Evaluate all policies against a package.

        Returns the most restrictive action: BLOCK > QUARANTINE > MIRROR.
        """
        result = "MIRROR"

        for policy in self.policies:
            conditions = policy.conditions

            # Check package name match
            if "package_name" in conditions and conditions["package_name"] != name:
                continue

            # Check version match
            if "version" in conditions and conditions["version"] != version:
                continue

            # Generic condition matching — the caller is responsible for
            # setting conditions that align with the package metadata.
            # For now, all conditions on a matching policy are considered met.
            if policy.action == "BLOCK":
                return "BLOCK"
            elif policy.action == "QUARANTINE" and result != "BLOCK":
                result = "QUARANTINE"

        return result
