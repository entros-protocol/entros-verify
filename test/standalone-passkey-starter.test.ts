import { p256 } from "@noble/curves/nist.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { describe, expect, it } from "vitest";
import {
  base64UrlEncode,
  concatBytes,
  utf8Encoder,
} from "../src/permit/encoding";

const P256_ORDER =
  0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const HALF_ORDER = P256_ORDER / 2n;

function makeDerAssertion(opts: {
  secretKey: Uint8Array;
  credentialId: string;
  challenge: string;
  rpId: string;
  origin: string;
  signCount: number;
  highS: boolean;
}) {
  const rpIdHash = sha256(utf8Encoder.encode(opts.rpId));
  const counter = Uint8Array.of(
    (opts.signCount >>> 24) & 0xff,
    (opts.signCount >>> 16) & 0xff,
    (opts.signCount >>> 8) & 0xff,
    opts.signCount & 0xff,
  );
  const authData = concatBytes(rpIdHash, Uint8Array.of(0x05), counter);
  const clientData = utf8Encoder.encode(
    JSON.stringify({
      type: "webauthn.get",
      challenge: opts.challenge,
      origin: opts.origin,
      crossOrigin: false,
    }),
  );
  const signedData = concatBytes(authData, sha256(clientData));
  const rawDer = p256.sign(signedData, opts.secretKey, {
    format: "der",
    lowS: true,
    prehash: true,
  });
  let parsed = p256.Signature.fromBytes(rawDer, "der");
  if (opts.highS && parsed.s <= HALF_ORDER) {
    parsed = new p256.Signature(parsed.r, P256_ORDER - parsed.s);
  }
  expect(parsed.s > HALF_ORDER).toBe(opts.highS);
  return {
    credential_id: opts.credentialId,
    authenticator_data: base64UrlEncode(authData),
    client_data_json: base64UrlEncode(clientData),
    signature: base64UrlEncode(parsed.toBytes("der")),
  };
}

describe("Standalone self-serve Passkey starter runtime", () => {
  it("completes v2 (low-S) and v2.1 (high-S) approvals, verifies multi-leaf SCITT receipts, rejects replay and signCount rollback", async () => {
    const { startStandaloneRuntime } = (await import(
      // @ts-expect-error ESM starter script has no separate declaration file.
      "../examples/starters/standalone-runtime.mjs"
    )) as {
      startStandaloneRuntime: (opts?: { issuerUri?: string }) => Promise<{
        mode: string;
        client: {
          permits: {
            createStepUp: (req: Record<string, unknown>) => Promise<{
              jti: string;
              challenge_b64url: string;
              challenge_version: string;
              expires_at: number;
            }>;
            completeStepUp: (req: Record<string, unknown>) => Promise<{
              jti: string;
              permit_jws: string;
              scitt_receipt: string;
            }>;
            verifyPermitOnline: (req: Record<string, unknown>) => Promise<{
              ok: boolean;
              verified: boolean;
              decision: string;
              reason: string | null;
              jti: string | null;
              consumed_at: number | null;
            }>;
          };
          fetchScittReceipt: (jti: string) => Promise<{
            leaf_index: number;
            tree_size: number;
            verifiedReceipt: {
              statement: {
                jti: string;
                decision: string;
                policy_id: string;
                aud: string;
              };
            };
          }>;
        };
        stop: () => Promise<void>;
        closed: Promise<number>;
      }>;
    };

    const runtime = await startStandaloneRuntime({
      issuerUri: "http://127.0.0.1:3219",
    });
    expect(runtime.mode).toBe("standalone");

    const secretKey = p256.utils.randomSecretKey();
    const pubUncompressed = p256.getPublicKey(secretKey, false);
    const pubJwk = {
      kty: "EC",
      crv: "P-256",
      x: base64UrlEncode(pubUncompressed.subarray(1, 33)),
      y: base64UrlEncode(pubUncompressed.subarray(33, 65)),
    };
    const credentialId = base64UrlEncode(
      utf8Encoder.encode("standalone-preview-cred"),
    );
    const rpId = "localhost";
    const origin = "http://localhost:3219";
    const aud = "http://127.0.0.1:3219/sample-action";
    const action = {
      kind: "mcp.tool_call",
      server: "sample-reports",
      tool: "grant_access",
      arguments: { report: "sample-report" },
    };
    const policy = {
      policy_id: "sample-report-passkey",
      version: 2,
      allowed_assurance_tiers: ["passkey_webauthn_uv"],
      required_modalities: ["webauthn_uv"],
      max_evidence_age_seconds: 120,
      max_permit_lifetime_seconds: 120,
      require_continuity: false,
      require_dpop: false,
      require_scitt_receipt: true,
    };

    // 1. v2 low-S approval, verification, replay denial, and 1-leaf SCITT receipt.
    const step1 = await runtime.client.permits.createStepUp({
      protocol: "mcp_mrtr",
      sub: "local-operator",
      actor: { id: "spiffe://preview.example/agent" },
      aud,
      policy_id: policy.policy_id,
      action,
      ttl_seconds: 120,
    });
    const assertion1 = makeDerAssertion({
      secretKey,
      credentialId,
      challenge: step1.challenge_b64url,
      rpId,
      origin,
      signCount: 5,
      highS: false,
    });
    const completed1 = await runtime.client.permits.completeStepUp({
      jti: step1.jti,
      webauthn_assertion: assertion1,
      public_key: pubJwk,
      expected_rp_id: rpId,
      expected_origin: origin,
    });
    const allow1 = await runtime.client.permits.verifyPermitOnline({
      permit_jws: completed1.permit_jws,
      expected_aud: aud,
      action,
      policy,
      webauthn: {
        ...assertion1,
        public_key: pubJwk,
        expected_rp_id: rpId,
        expected_origin: origin,
      },
    });
    expect(allow1.decision).toBe("allow");
    expect(allow1.verified).toBe(true);
    expect(allow1.consumed_at).not.toBeNull();

    const replay1 = await runtime.client.permits.verifyPermitOnline({
      permit_jws: completed1.permit_jws,
      expected_aud: aud,
      action,
      policy,
    });
    expect(replay1.decision).toBe("deny");
    expect(replay1.reason).toBe("nonce_replayed");

    const receipt1 = await runtime.client.fetchScittReceipt(step1.jti);
    expect(receipt1.tree_size).toBe(1);
    expect(receipt1.verifiedReceipt.statement.decision).toBe("allow");

    // 2. v2.1 high-S approval: reject signCount rollback (5), accept signCount=6, verify 2-leaf receipt.
    const step2 = await runtime.client.permits.createStepUp({
      protocol: "mcp_mrtr",
      sub: "local-operator",
      actor: { id: "spiffe://preview.example/agent" },
      aud,
      policy_id: policy.policy_id,
      action,
      ttl_seconds: 120,
      challenge_version: "v2.1",
      rp_id: rpId,
    });
    expect(step2.challenge_version).toBe("v2.1");

    const rollbackAssertion = makeDerAssertion({
      secretKey,
      credentialId,
      challenge: step2.challenge_b64url,
      rpId,
      origin,
      signCount: 5,
      highS: true,
    });
    await expect(
      runtime.client.permits.completeStepUp({
        jti: step2.jti,
        webauthn_assertion: rollbackAssertion,
        public_key: pubJwk,
        expected_rp_id: rpId,
        expected_origin: origin,
      }),
    ).rejects.toThrow(/webauthn_assertion_invalid/);

    const assertion2 = makeDerAssertion({
      secretKey,
      credentialId,
      challenge: step2.challenge_b64url,
      rpId,
      origin,
      signCount: 6,
      highS: true,
    });
    const completed2 = await runtime.client.permits.completeStepUp({
      jti: step2.jti,
      webauthn_assertion: assertion2,
      public_key: pubJwk,
      expected_rp_id: rpId,
      expected_origin: origin,
    });
    const allow2 = await runtime.client.permits.verifyPermitOnline({
      permit_jws: completed2.permit_jws,
      expected_aud: aud,
      action,
      policy,
      webauthn: {
        ...assertion2,
        public_key: pubJwk,
        expected_rp_id: rpId,
        expected_origin: origin,
      },
    });
    expect(allow2.decision).toBe("allow");

    const receipt2 = await runtime.client.fetchScittReceipt(step2.jti);
    expect(receipt2.tree_size).toBe(2);
    expect(receipt2.leaf_index).toBe(1);
    expect(receipt2.verifiedReceipt.statement.jti).toBe(step2.jti);

    await runtime.stop();
    await expect(runtime.closed).resolves.toBe(0);
  });
});
