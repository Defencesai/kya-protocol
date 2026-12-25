"""Cryptographic Agent Identity (did:kya:<org>:<agent_id>), pluggable signers, and revocation registry."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

DID_PATTERN = re.compile(r"^did:kya:([a-z0-9][a-z0-9_-]{0,62}):([a-z0-9][a-z0-9._-]{0,62})$")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def validate_did(did: str) -> tuple[str, str]:
    """Validate and parse a `did:kya:<org>:<agent_id>` identifier."""
    match = DID_PATTERN.match(did)
    if not match:
        raise ValueError(
            f"Invalid KYA DID {did!r}. Expected format 'did:kya:<org>:<agent_id>' (lowercase alphanumeric/._-)."
        )
    return match.group(1), match.group(2)


@runtime_checkable
class Signer(Protocol):
    """Pluggable cryptographic signer interface (stdlib HMAC-SHA256 default; Ed25519/HSM-compatible)."""

    @property
    def algorithm(self) -> str: ...

    @property
    def key_id(self) -> str: ...

    def sign(self, message: bytes) -> bytes: ...

    def verify(self, message: bytes, signature: bytes) -> bool: ...


class HmacSha256Signer:
    """Zero-dependency stdlib HMAC-SHA256 signer with constant-time verification."""

    def __init__(self, secret: bytes, key_id: str | None = None) -> None:
        if len(secret) < 16:
            raise ValueError("Secret key must be at least 16 bytes.")
        self._secret = secret
        self._key_id = key_id or f"kid-{hashlib.sha256(secret).hexdigest()[:12]}"

    @classmethod
    def generate(cls, key_id: str | None = None) -> "HmacSha256Signer":
        return cls(secrets.token_bytes(32), key_id=key_id)

    @property
    def algorithm(self) -> str:
        return "HS256"

    @property
    def key_id(self) -> str:
        return self._key_id

    @property
    def secret_b64(self) -> str:
        return base64.urlsafe_b64encode(self._secret).decode("ascii")

    @classmethod
    def from_b64(cls, secret_b64: str, key_id: str | None = None) -> "HmacSha256Signer":
        return cls(base64.urlsafe_b64decode(secret_b64.encode("ascii")), key_id=key_id)

    def sign(self, message: bytes) -> bytes:
        return hmac.new(self._secret, message, hashlib.sha256).digest()

    def verify(self, message: bytes, signature: bytes) -> bool:
        expected = self.sign(message)
        return hmac.compare_digest(expected, signature)


@dataclass(frozen=True)
class AgentIdentity:
    """Deterministic decentralized identity document for an autonomous agent."""

    did: str
    org: str
    agent_id: str
    key_id: str
    algorithm: str
    created_at: str
    rotated_from: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def create(
        cls,
        org: str,
        agent_id: str,
        secret: bytes | None = None,
        key_id: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> tuple["AgentIdentity", HmacSha256Signer]:
        did = f"did:kya:{org.lower()}:{agent_id.lower()}"
        parsed_org, parsed_agent = validate_did(did)
        signer = (
            HmacSha256Signer(secret, key_id=key_id)
            if secret is not None
            else HmacSha256Signer.generate(key_id=key_id)
        )
        identity = cls(
            did=did,
            org=parsed_org,
            agent_id=parsed_agent,
            key_id=signer.key_id,
            algorithm=signer.algorithm,
            created_at=_utc_now_iso(),
            rotated_from=None,
            metadata=dict(metadata or {}),
        )
        return identity, signer

    def rotate_key(
        self,
        new_secret: bytes | None = None,
        new_key_id: str | None = None,
    ) -> tuple["AgentIdentity", HmacSha256Signer]:
        """Rotate signing key while preserving cryptographic lineage via `rotated_from`."""
        signer = (
            HmacSha256Signer(new_secret, key_id=new_key_id)
            if new_secret is not None
            else HmacSha256Signer.generate(key_id=new_key_id)
        )
        rotated = AgentIdentity(
            did=self.did,
            org=self.org,
            agent_id=self.agent_id,
            key_id=signer.key_id,
            algorithm=signer.algorithm,
            created_at=_utc_now_iso(),
            rotated_from=self.key_id,
            metadata=dict(self.metadata),
        )
        return rotated, signer

    def to_dict(self) -> dict[str, Any]:
        return {
            "did": self.did,
            "org": self.org,
            "agent_id": self.agent_id,
            "key_id": self.key_id,
            "algorithm": self.algorithm,
            "created_at": self.created_at,
            "rotated_from": self.rotated_from,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AgentIdentity":
        validate_did(str(data["did"]))
        return cls(
            did=str(data["did"]),
            org=str(data["org"]),
            agent_id=str(data["agent_id"]),
            key_id=str(data["key_id"]),
            algorithm=str(data["algorithm"]),
            created_at=str(data["created_at"]),
            rotated_from=data.get("rotated_from"),
            metadata=dict(data.get("metadata") or {}),
        )


class RevocationRegistry:
    """In-memory and JSON-serializable revocation registry for compromised DIDs and token JTIs."""

    def __init__(self) -> None:
        self._revoked_dids: dict[str, dict[str, str]] = {}
        self._revoked_jtis: dict[str, dict[str, str]] = {}

    def revoke_did(self, did: str, reason: str = "compromised") -> None:
        self._revoked_dids[did] = {"revoked_at": _utc_now_iso(), "reason": reason}

    def revoke_jti(self, jti: str, reason: str = "revoked") -> None:
        self._revoked_jtis[jti] = {"revoked_at": _utc_now_iso(), "reason": reason}

    def is_did_revoked(self, did: str) -> bool:
        return did in self._revoked_dids

    def is_jti_revoked(self, jti: str) -> bool:
        return jti in self._revoked_jtis

    def save(self, path: str | Path) -> None:
        dest = Path(path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(
            json.dumps(
                {"revoked_dids": self._revoked_dids, "revoked_jtis": self._revoked_jtis},
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

    @classmethod
    def load(cls, path: str | Path) -> "RevocationRegistry":
        reg = cls()
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        reg._revoked_dids = dict(data.get("revoked_dids") or {})
        reg._revoked_jtis = dict(data.get("revoked_jtis") or {})
        return reg
