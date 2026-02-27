"""
TIBET provenance for mirrored packages.

Every package mirrored, every integrity check, every drift detection
is recorded as a TIBET token. The chain is the supply chain audit trail.
"""

import hashlib
import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional


@dataclass
class MirrorToken:
    """
    A TIBET provenance token for a mirrored package.

    Each token records the four TIBET layers for a mirror event:
    who mirrored what, from where, when, and why.
    """
    token_id: str
    timestamp: str
    action: str
    package_name: str
    version: str
    erin: dict = field(default_factory=dict)
    eraan: dict = field(default_factory=dict)
    eromheen: dict = field(default_factory=dict)
    erachter: dict = field(default_factory=dict)
    parent_id: Optional[str] = None
    content_hash: str = ""

    def to_dict(self) -> dict:
        return {
            "token_id": self.token_id,
            "timestamp": self.timestamp,
            "type": "mirror_provenance",
            "action": self.action,
            "package_name": self.package_name,
            "version": self.version,
            "erin": self.erin,
            "eraan": self.eraan,
            "eromheen": self.eromheen,
            "erachter": self.erachter,
            "parent_id": self.parent_id,
            "content_hash": self.content_hash,
        }


class MirrorProvenance:
    """
    TIBET provenance chain for package mirror operations.

    Maintains an ordered chain of MirrorTokens. Each token links
    to its parent, creating an immutable audit trail of everything
    that entered (or was blocked from) the mirror.
    """

    def __init__(self, actor: str = "tibet-mirror"):
        self.actor = actor
        self.tokens: list[MirrorToken] = []
        self._last_id: str | None = None

    def create_token(
        self,
        action: str,
        package_name: str,
        version: str,
        source_url: str = "",
        source_hash: str = "",
        mirror_hash: str = "",
        reason: str = "Scheduled mirror sync",
        details: dict | None = None,
    ) -> MirrorToken:
        """
        Create a TIBET provenance token for a mirror event.

        Args:
            action: What happened (mirror, verify, drift_detected, block, quarantine)
            package_name: The package being mirrored
            version: Package version
            source_url: Upstream registry URL
            source_hash: Hash from the source registry
            mirror_hash: Hash of the package in the local mirror
            reason: Why this mirror event happened
            details: Additional context

        Returns:
            MirrorToken with all four TIBET layers populated
        """
        now = datetime.now(timezone.utc).isoformat()

        # ERIN — what is inside: package identity and hashes
        erin = {
            "package_name": package_name,
            "version": version,
            "source_hash": source_hash,
            "mirror_hash": mirror_hash,
            "hashes_match": source_hash == mirror_hash if source_hash and mirror_hash else None,
            "details": details or {},
        }

        # ERAAN — what it connects to: upstream source
        eraan = {
            "source_url": source_url,
            "upstream_hash": source_hash,
            "parent_token": self._last_id,
            "package_jis": f"jis:mirror:{package_name}:{version}",
        }

        # EROMHEEN — the context: mirror node and timestamp
        eromheen = {
            "mirror_node": os.uname().nodename,
            "timestamp": now,
            "actor": self.actor,
        }

        # ERACHTER — the intent: why this was mirrored
        erachter = {
            "reason": reason,
            "action": action,
            "supply_chain_verified": source_hash == mirror_hash if source_hash and mirror_hash else False,
        }

        content = json.dumps({"erin": erin}, sort_keys=True)
        token_id = hashlib.sha256(
            f"{package_name}:{version}:{now}".encode()
        ).hexdigest()[:16]
        content_hash = hashlib.sha256(content.encode()).hexdigest()[:32]

        token = MirrorToken(
            token_id=token_id,
            timestamp=now,
            action=action,
            package_name=package_name,
            version=version,
            erin=erin,
            eraan=eraan,
            eromheen=eromheen,
            erachter=erachter,
            parent_id=self._last_id,
            content_hash=content_hash,
        )
        self.tokens.append(token)
        self._last_id = token.token_id
        return token

    def chain(self) -> list[dict]:
        """Return the full provenance chain as a list of dicts."""
        return [t.to_dict() for t in self.tokens]
