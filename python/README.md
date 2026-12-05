# entros-verify (Python SDK)

MIT-licensed Python SDK for verifying Entros `VoiceLivenessVerdict` JWS tokens, `Entros-Agent-Permit-v2` single-use action permits, `Policy v2` contracts, zero-CBOR WebAuthn P-256 assertions, RFC 9449 DPoP proofs, and IETF SCITT (`RFC 9943`) `COSE_Sign1` receipts.

## Scope

A `VoiceLivenessVerdict` describes a scored audio window under a named model version and codec profile.
The application supplies caller identity through its authenticated session.
The passkey verifier checks user verification and the challenge bound to the exact requested action.
Hardware provenance requires a separate attestation policy.

## Install from source

This SDK and its adapters are unpublished developer-preview source in this repository. Use Python 3.11 or newer.
Run this command from the repository root.

```bash
python -m pip install ./python
```

To add MCP and LangGraph adapters, install the optional dependencies from the same checkout.

```bash
python -m pip install "./python[mcp,langgraph]"
```

Install the voice adapters from their source directories.

```bash
python -m pip install ./python ./python/plugins/livekit-plugins-entros ./python/plugins/pipecat-entros
```

- `livekit-plugins-entros` contains a LiveKit raw audio subscriber and tool approval decorator.
- `pipecat-entros` contains an audio tap and function-call approval processor.

## Quick verification example

```python
from entros_verify import (
    InMemoryPermitNonceStoreV2,
    PolicyV2,
    verify_agent_permit_v2,
)

policy = PolicyV2(
    policy_id="wire-transfer-high-v2",
    allowed_assurance_tiers=["voice_plus_passkey", "passkey_webauthn_uv"],
    required_modalities=["webauthn_uv"],
    max_evidence_age_seconds=120,
    max_permit_lifetime_seconds=300,
)

# Single-process store for local tests. Replace with a shared Redis or SQL
# PermitNonceStoreV2 implementation across multi-worker deployments.
nonce_store = InMemoryPermitNonceStoreV2()
result = verify_agent_permit_v2(
    permit_jws,
    policy=policy,
    expected_audience="https://mcp.acme-bank.example/v1/mcp",
    jwks=jwks_cache,
    action={
        "kind": "mcp.tool_call",
        "server": "treasury-mcp",
        "tool": "transfer_funds",
        "arguments": {"amount": 250, "currency": "USD", "recipient": "acct_9942"},
    },
    nonce_store=nonce_store,
)
assert result.ok and result.decision == "allow"
```

Always pass `nonce_store` on enforcement calls. `InMemoryPermitNonceStoreV2` enforces single-use consumption within one process only. Multi-worker services must pass a shared atomic `PermitNonceStoreV2` and share `request_state_secret` across workers when using MCP MRTR.

## Development checks

Run these commands from the `python/` directory.

```bash
cd python
pytest -v
mypy --strict src plugins/livekit-plugins-entros/src plugins/pipecat-entros/src scripts
ruff check src plugins scripts tests
python scripts/check_python_licenses.py
```
