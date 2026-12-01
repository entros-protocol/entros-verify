# Run the local developer preview

Run the preview with Node.js 24 and a development Firewall API checkout. The examples start the API on loopback with an ephemeral signing key and a process-local permit store. They use the development voice model and run without a hosted account.

Build the development API from its checkout.

```sh
cargo build --locked -p entros-b2b-api --bin entros-firewall-api \
  --no-default-features --features vpc-sidecar,cpu-int8,v2-fallback-harness
```

From the SDK checkout, install the locked dependencies and build the local SDK.

```sh
npm ci
npm run build
```

The examples look for the development API in the sibling `entros-validation` checkout. Set `ENTROS_VALIDATION_DIR` to the checkout to use a different location. The Firewall API checkout and development model require access from Entros.

## Passkey approval

```sh
node examples/starters/mcp-passkey-consent-server/server.mjs
```

Open [the passkey preview](http://localhost:3219). Create a preview passkey and approve access to the sample report. The API consumes the permit. The example verifies the signed decision receipt and records one simulated execution. Press Ctrl-C to stop the server. Restart it to reset the sample action.

The browser or authenticator stores the passkey. The server keeps the public key in memory. An integrator must supply trusted enrollment and session management for a production service.

## Local audio

```sh
node examples/starters/livekit-openai-voice-banking/local.mjs
node examples/starters/telephony-vpc-sidecar-bridge/local.mjs
```

Each example sends a silent sample to the development scorer and verifies the signed `insufficient_signal` verdict. The 16 kHz mode uses PCM. The 8 kHz mode uses G.711 μ-law. The samples exercise the format and response path. Live media-provider connections and spoof detection benchmarks are separate work.
