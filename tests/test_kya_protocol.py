"""Comprehensive test suite for kya-protocol."""

from __future__ import annotations

from pathlib import Path

import pytest

from kya_protocol import (
    AgentIdentity,
    CapabilityScope,
    CapabilityViolationError,
    ImpersonationError,
    NonceCache,
    PrivilegeEscalationError,
    ReplayAttackError,
    RevocationRegistry,
    TokenExpiredError,
    TokenRevokedError,
    TokenSignatureError,
    delegate_token,
    initiate_handshake,
    mint_token,
    respond_handshake,
    verify_handshake,
    verify_token,
)
from kya_protocol.cli import main as cli_main


def test_identity_creation_and_key_rotation() -> None:
    ident, signer1 = AgentIdentity.create("Defences", "Agent-01")
    assert ident.did == "did:kya:defences:agent-01"
    assert ident.rotated_from is None

    rotated, signer2 = ident.rotate_key()
    assert rotated.did == ident.did
    assert rotated.rotated_from == ident.key_id
    assert rotated.key_id != signer1.key_id
    assert signer2.key_id == rotated.key_id


def test_mint_and_verify_token_and_runtime_checks() -> None:
    issuer, signer = AgentIdentity.create("acme", "orchestrator")
    scope = CapabilityScope(
        tools=("search_docs", "create_ticket"),
        max_spend_usd=25.0,
        allowed_domains=("api.acme.internal",),
        delegation_depth=1,
    )
    tok = mint_token(
        issuer=issuer,
        signer=signer,
        subject_did="did:kya:acme:worker-1",
        scope=scope,
        ttl_seconds=120,
        now=1000,
    )

    verified = verify_token(
        tok,
        signer,
        required_tool="search_docs",
        requested_spend_usd=10.0,
        target_domain="api.acme.internal",
        now=1050,
    )
    assert verified.subject_did == "did:kya:acme:worker-1"

    with pytest.raises(CapabilityViolationError):
        verify_token(tok, signer, required_tool="delete_db", now=1050)

    with pytest.raises(CapabilityViolationError):
        verify_token(tok, signer, requested_spend_usd=100.0, now=1050)

    with pytest.raises(CapabilityViolationError):
        verify_token(tok, signer, target_domain="evil.example", now=1050)


def test_token_expiration_tamper_and_revocation() -> None:
    issuer, signer = AgentIdentity.create("acme", "root")
    _, wrong_signer = AgentIdentity.create("acme", "rogue")
    scope = CapabilityScope(tools=("read",), max_spend_usd=5.0, allowed_domains=("a.internal",))
    tok = mint_token(issuer=issuer, signer=signer, subject_did="did:kya:acme:sub", scope=scope, ttl_seconds=60, now=2000)

    with pytest.raises(TokenExpiredError):
        verify_token(tok, signer, now=2060)

    with pytest.raises(TokenSignatureError):
        verify_token(tok, wrong_signer, now=2010)

    parsed = verify_token(tok, signer, now=2010)
    reg = RevocationRegistry()
    reg.revoke_jti(parsed.jti, reason="leaked")
    with pytest.raises(TokenRevokedError):
        verify_token(tok, signer, revocation_registry=reg, now=2010)

    reg2 = RevocationRegistry()
    reg2.revoke_did("did:kya:acme:sub", reason="decommissioned")
    with pytest.raises(TokenRevokedError):
        verify_token(tok, signer, revocation_registry=reg2, now=2010)


def test_strict_attenuation_blocks_privilege_escalation() -> None:
    root, root_signer = AgentIdentity.create("acme", "root")
    agent_a, a_signer = AgentIdentity.create("acme", "agent-a")
    parent_tok = mint_token(
        issuer=root,
        signer=root_signer,
        subject_did=agent_a.did,
        scope=CapabilityScope(
            tools=("read", "write"),
            max_spend_usd=100.0,
            allowed_domains=("erp.internal", "crm.internal"),
            delegation_depth=1,
        ),
        ttl_seconds=300,
        now=5000,
    )

    # Valid strictly narrower delegation succeeds
    child_tok = delegate_token(
        parent_token_str=parent_tok,
        parent_signer=root_signer,
        delegator_identity=agent_a,
        delegator_signer=a_signer,
        delegatee_did="did:kya:acme:agent-b",
        child_scope=CapabilityScope(
            tools=("read",),
            max_spend_usd=20.0,
            allowed_domains=("erp.internal",),
            delegation_depth=0,
        ),
        ttl_seconds=100,
        now=5010,
    )
    verified_child = verify_token(child_tok, a_signer, now=5050)
    assert verified_child.scope.tools == ("read",)
    assert verified_child.scope.max_spend_usd == 20.0

    # Escalation 1: adding an unauthorized tool
    with pytest.raises(PrivilegeEscalationError, match="unauthorized tools"):
        delegate_token(
            parent_token_str=parent_tok,
            parent_signer=root_signer,
            delegator_identity=agent_a,
            delegator_signer=a_signer,
            delegatee_did="did:kya:acme:agent-b",
            child_scope=CapabilityScope(
                tools=("read", "admin_exec"),
                max_spend_usd=10.0,
                allowed_domains=("erp.internal",),
                delegation_depth=0,
            ),
            now=5010,
        )

    # Escalation 2: raising spend cap
    with pytest.raises(PrivilegeEscalationError, match="max_spend_usd"):
        delegate_token(
            parent_token_str=parent_tok,
            parent_signer=root_signer,
            delegator_identity=agent_a,
            delegator_signer=a_signer,
            delegatee_did="did:kya:acme:agent-b",
            child_scope=CapabilityScope(
                tools=("read",),
                max_spend_usd=500.0,
                allowed_domains=("erp.internal",),
                delegation_depth=0,
            ),
            now=5010,
        )

    # Escalation 3: widening domains
    with pytest.raises(PrivilegeEscalationError, match="unauthorized domains"):
        delegate_token(
            parent_token_str=parent_tok,
            parent_signer=root_signer,
            delegator_identity=agent_a,
            delegator_signer=a_signer,
            delegatee_did="did:kya:acme:agent-b",
            child_scope=CapabilityScope(
                tools=("read",),
                max_spend_usd=10.0,
                allowed_domains=("erp.internal", "public.evil"),
                delegation_depth=0,
            ),
            now=5010,
        )

    # Escalation 4: exceeding parent TTL
    with pytest.raises(PrivilegeEscalationError, match="TTL"):
        delegate_token(
            parent_token_str=parent_tok,
            parent_signer=root_signer,
            delegator_identity=agent_a,
            delegator_signer=a_signer,
            delegatee_did="did:kya:acme:agent-b",
            child_scope=CapabilityScope(
                tools=("read",),
                max_spend_usd=10.0,
                allowed_domains=("erp.internal",),
                delegation_depth=0,
            ),
            ttl_seconds=999,
            now=5010,
        )


def test_a2a_handshake_impersonation_and_replay_rejection() -> None:
    gateway, gw_signer = AgentIdentity.create("defences", "gateway")
    peer, peer_signer = AgentIdentity.create("defences", "billing-bot")
    _, attacker_signer = AgentIdentity.create("defences", "attacker")

    tok = mint_token(
        issuer=gateway,
        signer=gw_signer,
        subject_did=peer.did,
        scope=CapabilityScope(tools=("read_invoice",), max_spend_usd=10.0, allowed_domains=("billing.internal",)),
        ttl_seconds=120,
        now=9000,
    )

    cache = NonceCache()
    challenge = initiate_handshake(gateway.did, ttl_seconds=60, now=9000)
    response = respond_handshake(challenge, peer, peer_signer, tok)

    res = verify_handshake(
        challenge,
        response,
        responder_signer=peer_signer,
        token_signer=gw_signer,
        nonce_cache=cache,
        required_tool="read_invoice",
        now=9010,
    )
    assert res.verified is True
    assert res.responder_did == peer.did

    # Replay must fail
    with pytest.raises(ReplayAttackError):
        verify_handshake(
            challenge,
            response,
            responder_signer=peer_signer,
            token_signer=gw_signer,
            nonce_cache=cache,
            now=9011,
        )

    # Impersonation with wrong responder signer must fail
    challenge2 = initiate_handshake(gateway.did, ttl_seconds=60, now=9020)
    forged_resp = respond_handshake(challenge2, peer, attacker_signer, tok)
    with pytest.raises(ImpersonationError):
        verify_handshake(
            challenge2,
            forged_resp,
            responder_signer=peer_signer,
            token_signer=gw_signer,
            nonce_cache=cache,
            now=9021,
        )


def test_cli_end_to_end(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    keyfile = tmp_path / "root.json"
    assert cli_main(["keygen", "--org", "defences", "--agent", "root", "--out", str(keyfile)]) == 0
    capsys.readouterr()

    assert cli_main([
        "mint", "--keyfile", str(keyfile), "--subject", "did:kya:defences:root",
        "--tools", "search,read", "--max-spend", "50", "--domains", "api.internal", "--depth", "1",
    ]) == 0
    token = capsys.readouterr().out.strip()

    assert cli_main(["verify", "--keyfile", str(keyfile), "--token", token, "--tool", "search"]) == 0
    capsys.readouterr()

    assert cli_main(["verify", "--keyfile", str(keyfile), "--token", token, "--tool", "wire_funds"]) == 1
    capsys.readouterr()

    assert cli_main([
        "delegate", "--parent-keyfile", str(keyfile), "--token", token,
        "--subject", "did:kya:defences:sub", "--tools", "search",
        "--max-spend", "10", "--domains", "api.internal", "--depth", "0",
    ]) == 0
    capsys.readouterr()

    assert cli_main(["handshake-demo"]) == 0
