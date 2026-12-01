# `@entros/verify` and `entros-verify`

[![npm version](https://img.shields.io/npm/v/@entros/verify.svg)](https://www.npmjs.com/package/@entros/verify)

Entros is building a voice and consent firewall for AI agents.
This repository contains MIT-licensed TypeScript and Python SDK source for verifying voice evidence and approving sensitive actions.

## Release status

| Version | Availability | Intended use |
| --- | --- | --- |
| `@entros/verify@0.7.0` | [Published on npm](https://www.npmjs.com/package/@entros/verify/v/0.7.0) | Maintained Solana devnet popup and v1 interfaces |
| `@entros/verify@1.0.0` | Source on `develop` | Local developer preview for voice evidence and action approvals |
| `entros-verify` and Python voice adapters | Source on `develop` | Local development from the [Python source](python/README.md) |

Use the package registry for published versions. The [GitHub Releases](https://github.com/entros-protocol/entros-verify/releases) page contains earlier release records.
The v2 examples require a source build and a compatible development runtime.

Source: [github.com/entros-protocol/entros-verify](https://github.com/entros-protocol/entros-verify) | Docs and product: [entros.io](https://entros.io)

## What this package does

The v2 SDK verifies exact-action permits backed by signed voice evidence or user-verified passkey approval. It supports signed decision receipts and adapters for MCP and voice agents.

- **Headless 2-dependency pure-MIT core:** `@noble/curves` and `@noble/hashes`. Zero GPL, AGPL, LGPL, or MPL runtime dependencies (`npm run check-licenses -- --clean-room`).
- **React is optional:** `react` and `react-dom` are optional peers isolated strictly under `@entros/verify/react`. Node.js, Bun, Deno, Cloudflare Workers, and Vercel Edge runtimes import `.`, `./voice`, `./permit`, `./mcp`, `./browser-signals`, `./solana`, `./policy`, and `./agent-permit` without React.
- **No wallets or tokens required for v2:** Enterprise Voice-AI and MCP deployments use standard HTTPS APIs, Ed25519 JWKS, OIDC/OAuth 2.1, and WebAuthn Passkeys. Preserved v1 Solana devnet readers and v1 wallet permits remain available under `@entros/verify/solana`, `@entros/verify/policy`, and `@entros/verify/agent-permit`.

## Scope and assurance boundary

- **Voice evidence:** A signed `VoiceLivenessVerdict` describes a scored audio window under a named model version and codec profile. The application supplies caller identity through its existing authenticated session.
- **Detection scope:** Detection performance depends on the deployed model and codec. A policy can request passkey approval when audio is suspicious or insufficient.
- **Passkey approval:** The verifier checks the signed presence and user verification flags, expected origin, and challenge bound to the exact action. Hardware provenance requires a separate attestation policy.
- **Passive browser telemetry:** `@entros/verify/browser-signals` produces additive telemetry tagged `assurance_tier: "passive_browser_risk"` and `standalone_consent: false`. It never satisfies voice or cryptographic Passkey policies.

## Build the developer preview from source

Use the Node.js version in [`.nvmrc`](.nvmrc). Run these commands in the repository root on `develop`.

```bash
npm ci
npm run build
```

Use the [local examples](examples/starters/README.md) for a passkey approval and signed receipt.
For Python installation from this checkout, follow the [Python source guide](python/README.md).

## Migrate a devnet integration to 1.0

- Keep `@entros/verify@0.7.0` for current popup deployments.
- When `1.0.0` is published, import `EntrosVerify` from `@entros/verify/react`. The package root provides the headless SDK.
- Keep existing devnet reads and wallet permits on `./solana`, `./policy`, and `./agent-permit`.
- Test the popup and its policy result before changing the version pin.

## Subpath exports (`@entros/verify`)

| Subpath | Purpose | React required |
| --- | --- | --- |
| `@entros/verify` | Headless v2 root (`EntrosClient`, `verifyAgentPermitV2`, `verifyVoiceLivenessVerdict`, `evaluatePolicyV2`, JCS, WebAuthn, SCITT, types) | No |
| `@entros/verify/voice` | Voice Liveness REST (`POST /v1/voice/analyze`) and WebSocket (`GET /v1/voice/stream`) clients plus offline `VoiceLivenessVerdict` verifier | No |
| `@entros/verify/permit` | Zero-dep `RFC 8785` JCS, strict `zip215: false` EdDSA JWS verifier, `Policy v2`, zero-CBOR P-256 WebAuthn verifier (`lowS: false`), `RFC 9449` DPoP, zero-dep CBOR-subset `IETF SCITT` verifier, bounded Ed25519 JWKS cache, and `/v1/permits/*` client | No |
| `@entros/verify/mcp` | `MCP 2026-07-28` stateless `InputRequiredResult` (MRTR), `MCP 2025-11-25` `SEP-1036` URL-Mode Elicitation, HTTP `403 insufficient_scope`, OpenAI Responses v2, Vercel AI SDK `toolApproval`, LiveKit/Vapi/Retell webhook guards, atomic `PermitNonceStoreV2`, and preserved v1 helpers | No |
| `@entros/verify/browser-signals` | Optional additive `passive_browser_risk` telemetry helper (never standalone consent) | No |
| `@entros/verify/solana` | Preserved pure-MIT Solana devnet chain readers | No |
| `@entros/verify/policy` | Preserved v1 Integrator Policy evaluator | No |
| `@entros/verify/agent-permit` | Preserved v1 Agent Operator Permit evaluator | No |
| `@entros/verify/react` | Optional React components (`EntrosPasskeyApprove` and legacy `EntrosVerify`) with `"use client"` | Yes |

## Quickstart: Verify an `Entros-Agent-Permit-v2` offline

```ts
import {
  createJwksCache,
  InMemoryPermitNonceStoreV2,
  verifyAgentPermitV2,
  type PolicyV2,
} from "@entros/verify";

const jwks = createJwksCache({
  jwksUrl: "https://firewall.example/.well-known/jwks.json",
  ttlSeconds: 300,
  negativeCacheSeconds: 10,
});
const nonceStore = new InMemoryPermitNonceStoreV2();

const policy: PolicyV2 = {
  policy_id: "wire-transfer-high-v2",
  version: 2,
  allowed_assurance_tiers: ["voice_plus_passkey", "passkey_webauthn_uv"],
  required_modalities: ["webauthn_uv"],
  max_evidence_age_seconds: 120,
  max_permit_lifetime_seconds: 300,
  require_continuity: true,
  require_dpop: true,
  require_scitt_receipt: true,
};

const result = await verifyAgentPermitV2({
  permitJws,
  policy,
  expectedAudience: "https://mcp.acme-bank.example/v1/mcp",
  action: {
    kind: "mcp.tool_call",
    server: "treasury-mcp",
    tool: "transfer_funds",
    arguments: { amount: 250, currency: "USD", recipient: "acct_9942" },
  },
  jwks,
  dpop: { proof: dpopHeader, htm: "POST", htu: "https://mcp.acme-bank.example/v1/mcp" },
  nonceStore,
});

if (result.decision !== "allow") {
  throw new Error(`Denied: ${result.reason}`);
}
```

All non-mutating cryptographic, expiry, digest, policy, voice, WebAuthn, DPoP, and SCITT checks run before `nonceStore.consume()` is invoked. Failed probes never burn valid pending nonces.

## Quickstart: MCP `2026-07-28` Stateless MRTR Gate

```ts
import { createStatelessMcpApprovalGate } from "@entros/verify/mcp";

const gate = createStatelessMcpApprovalGate({
  audience: "https://mcp.acme-bank.example/v1/mcp",
  policy,
  jwks,
  stateSecret: process.env.ENTROS_MRTR_SECRET!,
});

// Round 1: return InputRequiredResult without exposing credentials to the LLM.
const challenge = await gate.createInputRequiredResult({
  action: {
    kind: "mcp.tool_call",
    server: "treasury-mcp",
    tool: "transfer_funds",
    arguments: { amount: 250, currency: "USD", recipient: "acct_9942" },
  },
});

// Round 2: any stateless replica verifies requestState HMAC + permit + atomic jti.
const verification = await gate.verifyInputResponse({
  action: retriedAction,
  requestState: retriedRequestState,
  inputResponses: retriedInputResponses,
});
```

For `MCP 2025-11-25` clients, use `createUrlElicitationChallenge` (`SEP-1036`, `mode: "url"`) and `formatInsufficientScopeHeader` (`HTTP 403` scope-union). For Vercel AI SDK tools, use `createVercelToolApprovalGate` targeting `toolApproval: "user-approval"`.

## Quickstart: Voice-AI Webhook Guards (LiveKit, Vapi, Retell)

```ts
import { createLiveKitToolGuard } from "@entros/verify/mcp";

const guard = createLiveKitToolGuard({
  server: "voice-banking",
  audience: "https://mcp.acme-bank.example/v1/mcp",
  policy,
  jwks,
});

const verdict = await guard.guardToolCall({
  roomName: "bank_room_8831",
  participantIdentity: "caller_01",
  sessionId: "lk_room_bank_8831_caller_01",
  toolName: "transfer_funds",
  args: { amount: 250, currency: "USD" },
  voiceVerdictJws: latestSessionVerdictJws,
});
```

Raw un-denoised audio should always be streamed to `/v1/voice/stream` before any neural denoiser or STT stage. When a session verdict returns `suspicious` or `insufficient_signal`, the guard returns `status: "step_up_required"` to request passkey approval.

## Verify passkey approvals (`@entros/verify/permit` and `@entros/verify/react`)

`verifyWebAuthnAssertionV2` verifies DER-encoded ECDSA P-256 signatures and requires the signed presence and user verification flags. It accepts both low-S and high-S WebAuthn signatures.

In React apps, render `<EntrosPasskeyApprove>` from `@entros/verify/react`:

```tsx
import { EntrosPasskeyApprove } from "@entros/verify/react";

<EntrosPasskeyApprove
  jti={challenge.metadata.jti}
  requestDigest={challenge.metadata.request_digest}
  rpId="approve.example"
  onApproved={(assertion) => submitAssertion(assertion)}
/>;
```

## Preserved v1 Solana Devnet and Browser Popup Surfaces

- `@entros/verify/solana` provides zero-GPL Solana devnet chain readers (`readIntegratorEvidence`, `readAgentState`, `verifyEntrosAttestation`, `findLatestVerificationTransaction`).
- `@entros/verify/policy` and `@entros/verify/agent-permit` remain byte-compatible with v1 devnet integrators.
- `@entros/verify/react` retains `<EntrosVerify>` for the legacy devnet popup flow; `evaluateWarmPolicyReuse` stays exported from the headless root.
- Legacy HumanLayer v1 exports in `@entros/verify/mcp` remain exported for backwards compatibility and are marked `@deprecated` following upstream discontinuation.

## Shared Cross-Language Parity Suite

Deterministic fixtures under `spec/vectors/agent-permit-v2/` (excluded from npm tarballs) validate identical digests, signatures, and refusal codes across TypeScript (`vitest`), Python (`pytest`), and Rust (`cargo test`):

- `jcs-vectors.json`: `RFC 8785` UTF-16 sorting (`U+1D11E` before `U+E000`), ES6 floats, lone-surrogate and depth-33 rejections.
- `jws-eddsa-vectors.json`: Strict `zip215: false` EdDSA JWS checks, small-order key rejection, `S >= L` scalar rejection, forbidden headers, unknown/revoked `kid`, and `retention: "memory_only"`.
- `webauthn-p256-vectors.json`: Low-S and high-S DER P-256 assertions, `UP`/`UV` flags, `rpIdHash`, origin, challenge, and `signCount` rollback checks.
- `scitt-receipt-vectors.json`: Definite-length CBOR Tag `18` `COSE_Sign1` receipts (`headers 1, 4, 395, 396`) and `RFC 9162` Merkle inclusion proofs.
- `policy-v2-vectors.json`: All 7 `assurance_tier` values, anti-downgrade refusals, freshness monotonicity, partial-spoof spans, consistency drift, DPoP `cnf.jkt`, non-mutating prechecks, and 32-way concurrent `jti` replay races.

## Development and Verification

```bash
npm run typecheck
npm test
npm run check-licenses -- --clean-room
npm run build
npm run verify-publish-contents
npm audit --omit=dev --audit-level=high
```

## License

MIT.
