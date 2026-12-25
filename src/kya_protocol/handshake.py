"""Mutual Agent-to-Agent (A2A) challenge-response trust handshake with replay protection."""

from __future__ import annotations

import base64
import json
import secrets
import time
from dataclasses import dataclass

from .identity import AgentIdentity, RevocationRegistry, Signer, validate_did
from .tokens import CapabilityToken, verify_token


class HandshakeError(Exception):
    """Base error for A2A mutual trust handshake failures."""


class ReplayAttackError(HandshakeError):
    """Raised when a challenge nonce is replayed."""


class ImpersonationError(HandshakeError):
    """Raised when the responder fails to prove possession of its declared DID signing key."""


@dataclass(frozen=True)
class HandshakeChallenge:
    challenge_id: str
    initiator_did: str
    nonce: str
    issued_at: int
    expires_at: int


@dataclass(frozen=True)
class HandshakeResponse:
    challenge_id: str
    responder_did: str
    responder_nonce: str
    capability_token: str
    signature_b64: str


@dataclass(frozen=True)
class HandshakeResult:
    verified: bool
    initiator_did: str
    responder_did: str
    token: CapabilityToken
    session_id: str


class NonceCache:
    """Tracks consumed challenge nonces with automatic expiry pruning to block replay attacks."""

    def __init__(self) -> None:
        self._seen: dict[str, int] = {}

    def consume(self, nonce: str, expires_at: int, now: int | None = None) -> None:
        current = int(time.time()) if now is None else int(now)
        # Prune expired entries
        expired = [k for k, exp in self._seen.items() if exp <= current]
        for k in expired:
            del self._seen[k]
        if nonce in self._seen:
            raise ReplayAttackError(f"Challenge nonce {nonce[:12]}... has already been consumed.")
        self._seen[nonce] = expires_at


def _canonical_transcript(
    challenge: HandshakeChallenge,
    responder_did: str,
    responder_nonce: str,
    capability_token: str,
) -> bytes:
    doc = {
        "challenge_id": challenge.challenge_id,
        "initiator_did": challenge.initiator_did,
        "initiator_nonce": challenge.nonce,
        "responder_did": responder_did,
        "responder_nonce": responder_nonce,
        "capability_token": capability_token,
    }
    return json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("utf-8")


def initiate_handshake(
    initiator_did: str,
    *,
    ttl_seconds: int = 60,
    now: int | None = None,
) -> HandshakeChallenge:
    """Initiator agent creates a fresh cryptographic challenge for a peer agent."""
    validate_did(initiator_did)
    ts = int(time.time()) if now is None else int(now)
    return HandshakeChallenge(
        challenge_id=f"hs-{secrets.token_hex(8)}",
        initiator_did=initiator_did,
        nonce=secrets.token_hex(24),
        issued_at=ts,
        expires_at=ts + int(ttl_seconds),
    )


def respond_handshake(
    challenge: HandshakeChallenge,
    responder_identity: AgentIdentity,
    responder_signer: Signer,
    capability_token: str,
) -> HandshakeResponse:
    """Responder agent proves identity possession and binds its capability token to the challenge."""
    responder_nonce = secrets.token_hex(24)
    transcript = _canonical_transcript(
        challenge,
        responder_identity.did,
        responder_nonce,
        capability_token,
    )
    sig = responder_signer.sign(transcript)
    return HandshakeResponse(
        challenge_id=challenge.challenge_id,
        responder_did=responder_identity.did,
        responder_nonce=responder_nonce,
        capability_token=capability_token,
        signature_b64=base64.urlsafe_b64encode(sig).decode("ascii"),
    )


def verify_handshake(
    challenge: HandshakeChallenge,
    response: HandshakeResponse,
    *,
    responder_signer: Signer,
    token_signer: Signer,
    nonce_cache: NonceCache,
    revocation_registry: RevocationRegistry | None = None,
    required_tool: str | None = None,
    requested_spend_usd: float | None = None,
    target_domain: str | None = None,
    now: int | None = None,
) -> HandshakeResult:
    """Verify A2A handshake: blocks replay attacks, expired challenges, impersonation, and scope violations."""
    current = int(time.time()) if now is None else int(now)
    if response.challenge_id != challenge.challenge_id:
        raise HandshakeError("Challenge ID mismatch.")
    if current >= challenge.expires_at:
        raise HandshakeError(f"Handshake challenge expired at {challenge.expires_at}.")

    nonce_cache.consume(challenge.nonce, challenge.expires_at, now=current)

    transcript = _canonical_transcript(
        challenge,
        response.responder_did,
        response.responder_nonce,
        response.capability_token,
    )
    try:
        sig_bytes = base64.urlsafe_b64decode(response.signature_b64.encode("ascii"))
    except Exception as exc:
        raise ImpersonationError(f"Invalid signature encoding: {exc}") from exc

    if not responder_signer.verify(transcript, sig_bytes):
        raise ImpersonationError(
            f"Responder {response.responder_did!r} failed cryptographic proof of possession."
        )

    token = verify_token(
        response.capability_token,
        token_signer,
        revocation_registry=revocation_registry,
        required_tool=required_tool,
        requested_spend_usd=requested_spend_usd,
        target_domain=target_domain,
        now=current,
    )

    if token.subject_did != response.responder_did:
        raise ImpersonationError(
            f"Token subject {token.subject_did!r} does not match responder DID {response.responder_did!r}."
        )

    return HandshakeResult(
        verified=True,
        initiator_did=challenge.initiator_did,
        responder_did=response.responder_did,
        token=token,
        session_id=f"a2a-{secrets.token_hex(8)}",
    )
