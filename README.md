# kya-protocol

**Know Your Agent (KYA) — Cryptographic Agent Identity, Strictly Attenuated Capability Tokens, & Mutual A2A Trust Handshakes.**

Built by [Defences.ai](https://defences.ai) — zero external runtime dependencies, pure Python standard library.

---

## Why `kya-protocol`?

As autonomous agents begin calling other agents across organizational boundaries (Agent-to-Agent / A2A), static API keys break down. `kya-protocol` introduces zero-trust cryptographic identity and least-privilege capability delegation for multi-agent ecosystems:

- **Deterministic Decentralized Agent Identity (`did:kya:<org>:<agent_id>`):** Pluggable `Signer` protocol (zero-dependency HMAC-SHA256 default; drop-in compatible with Ed25519 / KMS / HSM signers), key rotation lineage (`rotated_from`), and DID/JTI `RevocationRegistry`.
- **Strictly Attenuated Capability Tokens:** Signed, time-bounded tokens encoding exact allowed `tools`, `max_spend_usd`, `allowed_domains`, and `delegation_depth`. When Agent A delegates to Agent B, `delegate_token()` mathematically enforces **strict attenuation** — Agent B can only receive a *narrower* subset of capabilities, never wider.
- **Mutual A2A Challenge-Response Handshake:** Cryptographic nonces (`NonceCache`) and signed transcripts bind a peer agent's identity key to its capability token, blocking both **impersonation** and **replay attacks**.

---

## A2A Mutual Trust Sequence

```mermaid
sequenceDiagram
    participant Root as Orchestrator (did:kya:defences:orchestrator)
    participant A as Procurement Agent (did:kya:defences:procurement-agent)
    participant B as Vendor Lookup Agent (did:kya:defences:vendor-lookup-agent)

    Root->>A: mint_token(tools=[search,po,invoices], max_spend=$500, depth=2)
    A->>B: delegate_token(tools=[search], max_spend=$50, depth=0) [Strictly Attenuated]
    Root->>B: initiate_handshake(challenge_id, nonce, ttl=60s)
    B->>Root: respond_handshake(signed_transcript + attenuated_token)
    Root->>Root: verify_handshake(nonce_cache, signature, token_scope, revocation)
    Root-->>B: HandshakeResult(verified=True, session_id=a2a-...)
```

---

## Quick Start

```bash
pip install -e .
kya handshake-demo
```

### Real CLI Output

```text
[1] Minted root token for did:kya:defences:procurement-agent (max_spend=$500, depth=2)
[2] Delegated attenuated token to did:kya:defences:vendor-lookup-agent (tools=['search_vendors'], max_spend=$50, depth=0)
[3] Escalation Blocked: Privilege escalation blocked: child requested unauthorized tools ['wire_funds'].
[4] A2A Handshake Verified: session=a2a-c002a3db01cdf61b peer=did:kya:defences:vendor-lookup-agent
[5] Replay Blocked: Challenge nonce 1ed0e695df24... has already been consumed.
```

### CLI Commands

```bash
kya keygen --org defences --agent orchestrator --out root.json
kya mint --keyfile root.json --subject did:kya:defences:orchestrator \
  --tools search_vendors,create_po --max-spend 500 --domains erp.internal --depth 2
kya verify --keyfile root.json --token <TOKEN> --tool search_vendors --spend 25 --domain erp.internal
kya delegate --parent-keyfile root.json --token <TOKEN> --subject did:kya:defences:sub \
  --tools search_vendors --max-spend 50 --domains erp.internal --depth 0
kya handshake-demo
```

---

## Running Tests & Demo

```bash
PYTHONPATH=src pytest -v
PYTHONPATH=src python3 examples/a2a_trust_demo.py
```

---

## License

Apache-2.0 — Copyright 2026 [Defences.ai](https://defences.ai).

---

## Enterprise, Nexus Pro Packs & Compliance

This repository ships the **Apache-2.0 open-core single-node engine**. For production multi-agent fleets and regulated enterprises, **Defences.ai** offers:

- **Nexus Runtime Pro:** Fleet-wide policy orchestration, distributed kill-switches, RBAC/SSO, and real-time SIEM/SOAR streaming.
- **Compliance & Audit Export Packs:** Automated evidence bundles mapped to **SOC2, ISO 42001, NIST AI RMF, and the EU AI Act**.
- **Enterprise Threat & Red-Team Feeds:** 250+ adversarial OWASP Agentic attack probes and continuous prompt/MCP threat signatures.

**Explore Defences.ai:** [https://defences.ai](https://defences.ai) · **Enterprise & Security Lab:** [info@defences.ai](mailto:info@defences.ai)
