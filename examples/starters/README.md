# Run the local developer preview

Standalone SDK verification, the cross-language parity vectors in `spec/vectors/agent-permit-v2/`, and the standalone Passkey approval preview run directly from this repository with Node.js 24 and no external checkout.

From the SDK checkout, install the locked dependencies and build the local SDK.

```sh
npm ci
npm run build
```

## Passkey approval (self-serve standalone)

Run the browser Passkey consent preview directly with an in-process ephemeral Ed25519 issuer, single-use nonce store, and `COSE_Sign1` SCITT receipt encoder:

```sh
node examples/starters/mcp-passkey-consent-server/server.mjs --standalone
```

Open [the passkey preview](http://localhost:3219). Create a preview passkey and approve access to the sample report. The preview verifies the P-256 assertion (`lowS: false`), consumes the single-use permit, verifies the signed RFC 9162 SCITT decision receipt with `@entros/verify/permit`, and records one simulated execution. Press Ctrl-C to stop the server. Restart it to reset the sample action.

Without `--standalone`, the server uses a local `entros-firewall-api` binary automatically when built in a sibling `entros-validation` checkout (or `ENTROS_VALIDATION_DIR`), and falls back to standalone mode otherwise. Set `ENTROS_PASSKEY_RUNTIME=firewall-api` to require the Rust binary.

The browser or authenticator stores the passkey. Standalone mode keeps the ephemeral signing key, credential counter, and permit nonce state in process memory for single-process local evaluation only. Production deployments must supply trusted credential enrollment, durable shared nonce storage, and managed signing keys.

## Local audio (requires Firewall API checkout)

The local audio starters below run against a development `entros-firewall-api` checkout on loopback using the development voice model without a hosted account. The Firewall API checkout and development model require access from Entros.

Build the development API from its checkout.

```sh
cargo build --locked -p entros-b2b-api --bin entros-firewall-api \
  --no-default-features --features vpc-sidecar,cpu-int8,v2-fallback-harness
```

```sh
node examples/starters/livekit-openai-voice-banking/local.mjs
node examples/starters/telephony-vpc-sidecar-bridge/local.mjs
```

Each example sends a silent sample to the development scorer and verifies the signed `insufficient_signal` verdict. The 16 kHz mode uses PCM. The 8 kHz mode uses G.711 μ-law. The samples exercise the format and response path. Live media-provider connections and spoof detection benchmarks are separate work.
