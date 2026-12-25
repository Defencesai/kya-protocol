"""Signed, time-bounded, least-privilege Capability Tokens with strict attenuation enforcement."""

from __future__ import annotations

import base64
import json
import secrets
import time
from dataclasses import dataclass
from typing import Any

from .identity import AgentIdentity, RevocationRegistry, Signer, validate_did


class TokenVerificationError(Exception):
    """Base error for capability token verification failures."""


class TokenSignatureError(TokenVerificationError):
    """Raised when a token's cryptographic signature or encoding is invalid."""


class TokenExpiredError(TokenVerificationError):
    """Raised when a capability token has passed its expiration timestamp."""


class TokenRevokedError(TokenVerificationError):
    """Raised when a token's JTI, issuer DID, or subject DID has been revoked."""


class CapabilityViolationError(TokenVerificationError):
    """Raised when a requested runtime action exceeds the token's granted scope."""


class PrivilegeEscalationError(TokenVerificationError):
    """Raised when a sub-delegation attempts to widen capabilities beyond the parent token."""


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode((encoded + padding).encode("ascii"))


@dataclass(frozen=True)
class CapabilityScope:
    """Explicit least-privilege permissions bound to a KYA capability token."""

    tools: tuple[str, ...]
    max_spend_usd: float
    allowed_domains: tuple[str, ...]
    delegation_depth: int = 0

    def __post_init__(self) -> None:
        if self.max_spend_usd < 0:
            raise ValueError("max_spend_usd cannot be negative.")
        if self.delegation_depth < 0:
            raise ValueError("delegation_depth cannot be negative.")

    def to_dict(self) -> dict[str, Any]:
        return {
            "tools": sorted(set(self.tools)),
            "max_spend_usd": float(self.max_spend_usd),
            "allowed_domains": sorted({d.lower() for d in self.allowed_domains}),
            "delegation_depth": int(self.delegation_depth),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "CapabilityScope":
        return cls(
            tools=tuple(data.get("tools") or ()),
            max_spend_usd=float(data.get("max_spend_usd", 0.0)),
            allowed_domains=tuple(d.lower() for d in (data.get("allowed_domains") or ())),
            delegation_depth=int(data.get("delegation_depth", 0)),
        )


@dataclass(frozen=True)
class CapabilityToken:
    """Decoded and verified KYA capability token."""

    jti: str
    issuer_did: str
    subject_did: str
    scope: CapabilityScope
    iat: int
    exp: int
    key_id: str
    parent_jti: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "jti": self.jti,
            "iss": self.issuer_did,
            "sub": self.subject_did,
            "scope": self.scope.to_dict(),
            "iat": self.iat,
            "exp": self.exp,
            "kid": self.key_id,
            "parent_jti": self.parent_jti,
        }


def mint_token(
    *,
    issuer: AgentIdentity,
    signer: Signer,
    subject_did: str,
    scope: CapabilityScope,
    ttl_seconds: int = 300,
    parent_jti: str | None = None,
    now: int | None = None,
) -> str:
    """Mint a signed, compact URL-safe KYA capability token."""
    validate_did(issuer.did)
    validate_did(subject_did)
    if ttl_seconds <= 0:
        raise ValueError("ttl_seconds must be positive.")

    issued_at = int(time.time()) if now is None else int(now)
    header = {"typ": "KYA+CAP", "alg": signer.algorithm, "kid": signer.key_id}
    payload = {
        "jti": f"kya-{secrets.token_hex(12)}",
        "iss": issuer.did,
        "sub": subject_did,
        "scope": scope.to_dict(),
        "iat": issued_at,
        "exp": issued_at + int(ttl_seconds),
        "parent_jti": parent_jti,
    }
    h_b64 = _b64url_encode(json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64url_encode(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    sig_b64 = _b64url_encode(signer.sign(signing_input))
    return f"{h_b64}.{p_b64}.{sig_b64}"


def verify_token(
    token_str: str,
    signer: Signer,
    *,
    revocation_registry: RevocationRegistry | None = None,
    required_tool: str | None = None,
    requested_spend_usd: float | None = None,
    target_domain: str | None = None,
    now: int | None = None,
) -> CapabilityToken:
    """Verify cryptographic signature, expiration, revocation status, and optional runtime scope."""
    parts = token_str.strip().split(".")
    if len(parts) != 3:
        raise TokenSignatureError("Malformed capability token: expected 3 dot-separated segments.")

    h_b64, p_b64, sig_b64 = parts
    try:
        header = json.loads(_b64url_decode(h_b64).decode("utf-8"))
        payload = json.loads(_b64url_decode(p_b64).decode("utf-8"))
        signature = _b64url_decode(sig_b64)
    except Exception as exc:
        raise TokenSignatureError(f"Failed to decode capability token: {exc}") from exc

    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    if not signer.verify(signing_input, signature):
        raise TokenSignatureError("Cryptographic signature verification failed.")

    current_ts = int(time.time()) if now is None else int(now)
    exp = int(payload["exp"])
    if current_ts >= exp:
        raise TokenExpiredError(f"Capability token expired at {exp} (now={current_ts}).")

    jti = str(payload["jti"])
    issuer_did = str(payload["iss"])
    subject_did = str(payload["sub"])

    if revocation_registry is not None:
        if revocation_registry.is_jti_revoked(jti):
            raise TokenRevokedError(f"Token JTI {jti!r} has been revoked.")
        if revocation_registry.is_did_revoked(issuer_did):
            raise TokenRevokedError(f"Issuer DID {issuer_did!r} has been revoked.")
        if revocation_registry.is_did_revoked(subject_did):
            raise TokenRevokedError(f"Subject DID {subject_did!r} has been revoked.")

    scope = CapabilityScope.from_dict(payload["scope"])
    if required_tool is not None and required_tool not in scope.tools:
        raise CapabilityViolationError(
            f"Tool {required_tool!r} is not permitted by token scope {list(scope.tools)}."
        )
    if requested_spend_usd is not None and requested_spend_usd > scope.max_spend_usd:
        raise CapabilityViolationError(
            f"Requested spend ${requested_spend_usd:.2f} exceeds token ceiling ${scope.max_spend_usd:.2f}."
        )
    if target_domain is not None and target_domain.lower() not in scope.allowed_domains:
        raise CapabilityViolationError(
            f"Domain {target_domain!r} is not in allowed_domains {list(scope.allowed_domains)}."
        )

    return CapabilityToken(
        jti=jti,
        issuer_did=issuer_did,
        subject_did=subject_did,
        scope=scope,
        iat=int(payload["iat"]),
        exp=exp,
        key_id=str(header.get("kid", "")),
        parent_jti=payload.get("parent_jti"),
    )


def delegate_token(
    *,
    parent_token_str: str,
    parent_signer: Signer,
    delegator_identity: AgentIdentity,
    delegator_signer: Signer,
    delegatee_did: str,
    child_scope: CapabilityScope,
    ttl_seconds: int | None = None,
    revocation_registry: RevocationRegistry | None = None,
    now: int | None = None,
) -> str:
    """Strictly attenuate a parent capability token for a downstream sub-agent.

    Mathematically enforces least-privilege attenuation: child tools, domains, spend cap,
    delegation depth, and TTL can NEVER exceed the parent token.
    """
    current_ts = int(time.time()) if now is None else int(now)
    parent = verify_token(
        parent_token_str,
        parent_signer,
        revocation_registry=revocation_registry,
        now=current_ts,
    )

    if parent.subject_did != delegator_identity.did:
        raise PrivilegeEscalationError(
            f"Delegator {delegator_identity.did!r} is not the subject ({parent.subject_did!r}) of the parent token."
        )

    if parent.scope.delegation_depth < 1:
        raise PrivilegeEscalationError(
            "Parent token has delegation_depth=0 and cannot be sub-delegated."
        )

    if child_scope.delegation_depth >= parent.scope.delegation_depth:
        raise PrivilegeEscalationError(
            f"Child delegation_depth ({child_scope.delegation_depth}) must be strictly less than "
            f"parent delegation_depth ({parent.scope.delegation_depth})."
        )

    extra_tools = set(child_scope.tools) - set(parent.scope.tools)
    if extra_tools:
        raise PrivilegeEscalationError(
            f"Privilege escalation blocked: child requested unauthorized tools {sorted(extra_tools)}."
        )

    if child_scope.max_spend_usd > parent.scope.max_spend_usd:
        raise PrivilegeEscalationError(
            f"Privilege escalation blocked: child max_spend_usd (${child_scope.max_spend_usd:.2f}) "
            f"exceeds parent ceiling (${parent.scope.max_spend_usd:.2f})."
        )

    extra_domains = {d.lower() for d in child_scope.allowed_domains} - set(parent.scope.allowed_domains)
    if extra_domains:
        raise PrivilegeEscalationError(
            f"Privilege escalation blocked: child requested unauthorized domains {sorted(extra_domains)}."
        )

    remaining_parent_ttl = parent.exp - current_ts
    effective_ttl = remaining_parent_ttl if ttl_seconds is None else int(ttl_seconds)
    if effective_ttl > remaining_parent_ttl:
        raise PrivilegeEscalationError(
            f"Privilege escalation blocked: child TTL ({effective_ttl}s) exceeds parent remaining TTL ({remaining_parent_ttl}s)."
        )

    return mint_token(
        issuer=delegator_identity,
        signer=delegator_signer,
        subject_did=delegatee_did,
        scope=child_scope,
        ttl_seconds=effective_ttl,
        parent_jti=parent.jti,
        now=current_ts,
    )
