"""Command-line interface for kya-protocol."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .handshake import (
    NonceCache,
    ReplayAttackError,
    initiate_handshake,
    respond_handshake,
    verify_handshake,
)
from .identity import AgentIdentity, HmacSha256Signer
from .tokens import (
    CapabilityScope,
    PrivilegeEscalationError,
    TokenVerificationError,
    delegate_token,
    mint_token,
    verify_token,
)


def _load_keyfile(path: str | Path) -> tuple[AgentIdentity, HmacSha256Signer]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    identity = AgentIdentity.from_dict(data["identity"])
    signer = HmacSha256Signer.from_b64(data["secret_b64"], key_id=identity.key_id)
    return identity, signer


def cmd_keygen(args: argparse.Namespace) -> int:
    identity, signer = AgentIdentity.create(args.org, args.agent)
    bundle = {"identity": identity.to_dict(), "secret_b64": signer.secret_b64}
    if args.out:
        dest = Path(args.out)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")
        print(f"[KEYGEN] Created {identity.did} (kid={identity.key_id}) -> {args.out}")
    else:
        print(json.dumps(bundle, indent=2))
    return 0


def cmd_mint(args: argparse.Namespace) -> int:
    issuer, signer = _load_keyfile(args.keyfile)
    scope = CapabilityScope(
        tools=tuple(t.strip() for t in args.tools.split(",") if t.strip()),
        max_spend_usd=args.max_spend,
        allowed_domains=tuple(d.strip() for d in args.domains.split(",") if d.strip()),
        delegation_depth=args.depth,
    )
    tok = mint_token(
        issuer=issuer,
        signer=signer,
        subject_did=args.subject,
        scope=scope,
        ttl_seconds=args.ttl,
    )
    print(tok)
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    _, signer = _load_keyfile(args.keyfile)
    try:
        tok = verify_token(
            args.token,
            signer,
            required_tool=args.tool,
            requested_spend_usd=args.spend,
            target_domain=args.domain,
        )
    except TokenVerificationError as exc:
        print(f"[DENIED] {exc}", file=sys.stderr)
        return 1
    print(json.dumps(tok.to_dict(), indent=2))
    return 0


def cmd_delegate(args: argparse.Namespace) -> int:
    parent_id, parent_signer = _load_keyfile(args.parent_keyfile)
    delegator_id, delegator_signer = (
        _load_keyfile(args.delegator_keyfile) if args.delegator_keyfile else (parent_id, parent_signer)
    )
    child_scope = CapabilityScope(
        tools=tuple(t.strip() for t in args.tools.split(",") if t.strip()),
        max_spend_usd=args.max_spend,
        allowed_domains=tuple(d.strip() for d in args.domains.split(",") if d.strip()),
        delegation_depth=args.depth,
    )
    try:
        child_tok = delegate_token(
            parent_token_str=args.token,
            parent_signer=parent_signer,
            delegator_identity=delegator_id,
            delegator_signer=delegator_signer,
            delegatee_did=args.subject,
            child_scope=child_scope,
            ttl_seconds=args.ttl,
        )
    except TokenVerificationError as exc:
        print(f"[BLOCKED] {exc}", file=sys.stderr)
        return 1
    print(child_tok)
    return 0


def cmd_handshake_demo(_args: argparse.Namespace) -> int:
    org_root, root_signer = AgentIdentity.create("defences", "orchestrator")
    worker_a, worker_a_signer = AgentIdentity.create("defences", "procurement-agent")
    worker_b, worker_b_signer = AgentIdentity.create("defences", "vendor-lookup-agent")

    parent_scope = CapabilityScope(
        tools=("search_vendors", "create_po", "read_invoices"),
        max_spend_usd=500.0,
        allowed_domains=("api.stripe.com", "erp.internal"),
        delegation_depth=2,
    )
    parent_tok = mint_token(
        issuer=org_root,
        signer=root_signer,
        subject_did=worker_a.did,
        scope=parent_scope,
        ttl_seconds=300,
    )
    print(f"[1] Minted root token for {worker_a.did} (max_spend=$500, depth=2)")

    # Strict attenuation to worker_b
    child_scope = CapabilityScope(
        tools=("search_vendors",),
        max_spend_usd=50.0,
        allowed_domains=("erp.internal",),
        delegation_depth=0,
    )
    child_tok = delegate_token(
        parent_token_str=parent_tok,
        parent_signer=root_signer,
        delegator_identity=worker_a,
        delegator_signer=worker_a_signer,
        delegatee_did=worker_b.did,
        child_scope=child_scope,
        ttl_seconds=120,
    )
    print(f"[2] Delegated attenuated token to {worker_b.did} (tools=['search_vendors'], max_spend=$50, depth=0)")

    # Attempt privilege escalation (must be blocked)
    try:
        delegate_token(
            parent_token_str=parent_tok,
            parent_signer=root_signer,
            delegator_identity=worker_a,
            delegator_signer=worker_a_signer,
            delegatee_did=worker_b.did,
            child_scope=CapabilityScope(
                tools=("search_vendors", "wire_funds"),
                max_spend_usd=5000.0,
                allowed_domains=("erp.internal",),
                delegation_depth=1,
            ),
        )
    except PrivilegeEscalationError as exc:
        print(f"[3] Escalation Blocked: {exc}")

    # Mutual A2A handshake
    cache = NonceCache()
    challenge = initiate_handshake(org_root.did)
    response = respond_handshake(challenge, worker_b, worker_b_signer, child_tok)
    result = verify_handshake(
        challenge,
        response,
        responder_signer=worker_b_signer,
        token_signer=worker_a_signer,
        nonce_cache=cache,
        required_tool="search_vendors",
        requested_spend_usd=25.0,
        target_domain="erp.internal",
    )
    print(f"[4] A2A Handshake Verified: session={result.session_id} peer={result.responder_did}")

    # Replay attempt (must be blocked)
    try:
        verify_handshake(
            challenge,
            response,
            responder_signer=worker_b_signer,
            token_signer=worker_a_signer,
            nonce_cache=cache,
        )
    except ReplayAttackError as exc:
        print(f"[5] Replay Blocked: {exc}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kya",
        description="Know Your Agent (KYA) identity, capability tokens, and A2A handshake CLI.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_kg = sub.add_parser("keygen", help="Generate a new did:kya identity and signing keyfile.")
    p_kg.add_argument("--org", required=True)
    p_kg.add_argument("--agent", required=True)
    p_kg.add_argument("--out", default=None)
    p_kg.set_defaults(func=cmd_keygen)

    p_m = sub.add_parser("mint", help="Mint a scoped capability token.")
    p_m.add_argument("--keyfile", required=True)
    p_m.add_argument("--subject", required=True)
    p_m.add_argument("--tools", required=True)
    p_m.add_argument("--max-spend", type=float, default=0.0)
    p_m.add_argument("--domains", default="")
    p_m.add_argument("--depth", type=int, default=0)
    p_m.add_argument("--ttl", type=int, default=300)
    p_m.set_defaults(func=cmd_mint)

    p_v = sub.add_parser("verify", help="Verify a capability token and optional runtime scope.")
    p_v.add_argument("--keyfile", required=True)
    p_v.add_argument("--token", required=True)
    p_v.add_argument("--tool", default=None)
    p_v.add_argument("--spend", type=float, default=None)
    p_v.add_argument("--domain", default=None)
    p_v.set_defaults(func=cmd_verify)

    p_d = sub.add_parser("delegate", help="Strictly attenuate a parent token for a sub-agent.")
    p_d.add_argument("--parent-keyfile", required=True)
    p_d.add_argument("--delegator-keyfile", default=None)
    p_d.add_argument("--token", required=True)
    p_d.add_argument("--subject", required=True)
    p_d.add_argument("--tools", required=True)
    p_d.add_argument("--max-spend", type=float, default=0.0)
    p_d.add_argument("--domains", default="")
    p_d.add_argument("--depth", type=int, default=0)
    p_d.add_argument("--ttl", type=int, default=None)
    p_d.set_defaults(func=cmd_delegate)

    p_hs = sub.add_parser("handshake-demo", help="Run a live A2A mutual trust handshake demo.")
    p_hs.set_defaults(func=cmd_handshake_demo)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
