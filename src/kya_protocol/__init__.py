"""kya-protocol: Know Your Agent (KYA) cryptographic identity, capability tokens, and A2A handshakes."""

from .handshake import (
    HandshakeChallenge,
    HandshakeError,
    HandshakeResponse,
    HandshakeResult,
    ImpersonationError,
    NonceCache,
    ReplayAttackError,
    initiate_handshake,
    respond_handshake,
    verify_handshake,
)
from .identity import (
    AgentIdentity,
    HmacSha256Signer,
    RevocationRegistry,
    Signer,
    validate_did,
)
from .tokens import (
    CapabilityScope,
    CapabilityToken,
    CapabilityViolationError,
    PrivilegeEscalationError,
    TokenExpiredError,
    TokenRevokedError,
    TokenSignatureError,
    TokenVerificationError,
    delegate_token,
    mint_token,
    verify_token,
)

__all__ = [
    "AgentIdentity",
    "HmacSha256Signer",
    "RevocationRegistry",
    "Signer",
    "validate_did",
    "CapabilityScope",
    "CapabilityToken",
    "CapabilityViolationError",
    "PrivilegeEscalationError",
    "TokenExpiredError",
    "TokenRevokedError",
    "TokenSignatureError",
    "TokenVerificationError",
    "delegate_token",
    "mint_token",
    "verify_token",
    "HandshakeChallenge",
    "HandshakeError",
    "HandshakeResponse",
    "HandshakeResult",
    "ImpersonationError",
    "NonceCache",
    "ReplayAttackError",
    "initiate_handshake",
    "respond_handshake",
    "verify_handshake",
]
__version__ = "0.1.0"
