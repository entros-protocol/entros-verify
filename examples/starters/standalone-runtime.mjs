import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import {
  AGENT_PERMIT_V2_TYP,
  base64UrlEncode,
  canonicalizeJcs,
  deriveWebAuthnChallengeV2,
  deriveWebAuthnChallengeV2Bound,
  hashActionV2,
  verifyAgentPermitV2,
  verifyScittReceipt,
  verifyWebAuthnAssertionV2,
} from "@entros/verify/permit";
import { createInMemoryPermitNonceStoreV2 } from "@entros/verify";

const utf8 = new TextEncoder();

function sha256(bytes) {
  return new Uint8Array(createHash("sha256").update(bytes).digest());
}

function concatBytes(...parts) {
  let total = 0;
  for (const part of parts) total += part.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function encodeCborHead(major, value) {
  const m = major << 5;
  if (value < 24) return Uint8Array.of(m | value);
  if (value < 0x100) return Uint8Array.of(m | 24, value);
  if (value < 0x10000) {
    return Uint8Array.of(m | 25, (value >>> 8) & 0xff, value & 0xff);
  }
  if (value < 0x100000000) {
    return Uint8Array.of(
      m | 26,
      (value >>> 24) & 0xff,
      (value >>> 16) & 0xff,
      (value >>> 8) & 0xff,
      value & 0xff,
    );
  }
  const big = BigInt(value);
  const out = new Uint8Array(9);
  out[0] = m | 27;
  for (let i = 0; i < 8; i += 1) {
    out[8 - i] = Number((big >> BigInt(i * 8)) & 0xffn);
  }
  return out;
}

function encodeCborInt(value) {
  if (!Number.isSafeInteger(value)) {
    throw new Error("CBOR integer must be a safe integer");
  }
  return value >= 0 ? encodeCborHead(0, value) : encodeCborHead(1, -1 - value);
}

function encodeCborBytes(bytes) {
  return concatBytes(encodeCborHead(2, bytes.length), bytes);
}

function encodeCborText(text) {
  const bytes = utf8.encode(text);
  return concatBytes(encodeCborHead(3, bytes.length), bytes);
}

function encodeCborArray(items) {
  return concatBytes(encodeCborHead(4, items.length), ...items);
}

function encodeCborMap(entries) {
  const encoded = [];
  for (const [k, v] of entries) {
    encoded.push(k, v);
  }
  return concatBytes(encodeCborHead(5, entries.length), ...encoded);
}

function encodeCborTag(tag, encodedValue) {
  return concatBytes(encodeCborHead(6, tag), encodedValue);
}

function largestPowerOfTwoLessThan(n) {
  let k = 1;
  while (k << 1 < n) k <<= 1;
  return k;
}

function merkleSubtreeHash(leaves, start, end) {
  const span = end - start;
  if (span === 1) return leaves[start];
  const k = largestPowerOfTwoLessThan(span);
  const left = merkleSubtreeHash(leaves, start, start + k);
  const right = merkleSubtreeHash(leaves, start + k, end);
  return sha256(concatBytes(Uint8Array.of(0x01), left, right));
}

function merkleAuditPath(leaves, leafIndex, start, end) {
  const span = end - start;
  if (span <= 1) return [];
  const k = largestPowerOfTwoLessThan(span);
  if (leafIndex < start + k) {
    return [
      ...merkleAuditPath(leaves, leafIndex, start, start + k),
      merkleSubtreeHash(leaves, start + k, end),
    ];
  }
  return [
    ...merkleAuditPath(leaves, leafIndex, start + k, end),
    merkleSubtreeHash(leaves, start, start + k),
  ];
}

function randomNonZeroHex32() {
  for (;;) {
    const buf = randomBytes(32);
    if (buf.some((b) => b !== 0)) return buf.toString("hex");
  }
}

/**
 * Starts a self-contained single-process Passkey and SCITT preview runtime using
 * Node.js crypto and `@entros/verify/permit` with no sibling Firewall API checkout.
 *
 * Keys, step-up sessions, credential counters, and nonce state stay in process memory
 * for local developer evaluation only.
 */
export async function startStandaloneRuntime(options = {}) {
  const issuerUri = options.issuerUri ?? "http://127.0.0.1:3219";
  const kid = options.kid ?? "entros-local-preview-1";
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pubJwk = publicKey.export({ format: "jwk" });
  if (typeof pubJwk.x !== "string") {
    throw new Error("Failed to export ephemeral Ed25519 public key");
  }
  const jwks = {
    keys: [
      {
        kty: "OKP",
        crv: "Ed25519",
        use: "sig",
        alg: "EdDSA",
        kid,
        x: pubJwk.x,
      },
    ],
  };

  const nonceStore = createInMemoryPermitNonceStoreV2();
  const sessions = new Map();
  const receipts = new Map();
  const credentialCounters = new Map();
  const merkleLeaves = [];

  let resolveClosed;
  const closed = new Promise((resolve) => {
    resolveClosed = resolve;
  });
  let stopped = false;
  const stop = async () => {
    if (!stopped) {
      stopped = true;
      resolveClosed(0);
    }
  };

  function signCompactJws(header, payload) {
    const h = base64UrlEncode(utf8.encode(JSON.stringify(header)));
    const p = base64UrlEncode(utf8.encode(JSON.stringify(payload)));
    const signingInput = `${h}.${p}`;
    const signature = new Uint8Array(sign(null, Buffer.from(signingInput, "ascii"), privateKey));
    return `${signingInput}.${base64UrlEncode(signature)}`;
  }

  function appendScittReceipt(statement) {
    const payloadBytes = utf8.encode(canonicalizeJcs(statement));
    const leafHash = sha256(concatBytes(Uint8Array.of(0x00), payloadBytes));
    const leafIndex = merkleLeaves.length;
    merkleLeaves.push(leafHash);
    const treeSize = merkleLeaves.length;
    const auditPath = merkleAuditPath(merkleLeaves, leafIndex, 0, treeSize);
    const merkleRoot = merkleSubtreeHash(merkleLeaves, 0, treeSize);

    const protectedBstr = encodeCborMap([
      [encodeCborInt(1), encodeCborInt(-8)],
      [encodeCborInt(4), encodeCborBytes(utf8.encode(kid))],
      [encodeCborInt(395), encodeCborInt(1)],
    ]);
    const vdpMap = encodeCborMap([
      [
        encodeCborInt(-1),
        encodeCborArray([
          encodeCborInt(treeSize),
          encodeCborInt(leafIndex),
          encodeCborArray(auditPath.map(encodeCborBytes)),
        ]),
      ],
    ]);
    const unprotectedMap = encodeCborMap([[encodeCborInt(396), vdpMap]]);

    const sigStructure = encodeCborArray([
      encodeCborText("Signature1"),
      encodeCborBytes(protectedBstr),
      encodeCborBytes(new Uint8Array(0)),
      encodeCborBytes(merkleRoot),
    ]);
    const signature = new Uint8Array(sign(null, Buffer.from(sigStructure), privateKey));

    const coseBytes = encodeCborTag(
      18,
      encodeCborArray([
        encodeCborBytes(protectedBstr),
        unprotectedMap,
        encodeCborBytes(payloadBytes),
        encodeCborBytes(signature),
      ]),
    );
    const receiptB64Url = base64UrlEncode(coseBytes);
    receipts.set(statement.jti, {
      jti: statement.jti,
      scitt_receipt: receiptB64Url,
      leaf_index: leafIndex,
      tree_size: treeSize,
    });
    return receiptB64Url;
  }

  const client = {
    permits: {
      async createStepUp(req) {
        const now = Math.floor(Date.now() / 1000);
        const ttl = req.ttl_seconds ?? 120;
        if (!Number.isSafeInteger(ttl) || ttl < 30 || ttl > 900) {
          throw new Error("ttl_seconds must be between 30 and 900");
        }
        const requestDigest =
          req.request_digest ?? hashActionV2(req.action).requestDigest;
        const jti = randomNonZeroHex32();
        const expiresAt = now + ttl;
        const challengeVersion = req.challenge_version ?? "v2";
        const derived =
          challengeVersion === "v2.1"
            ? deriveWebAuthnChallengeV2Bound({
                jti,
                requestDigest,
                aud: req.aud,
                policyId: req.policy_id,
                rpId: req.rp_id,
                exp: expiresAt,
              })
            : deriveWebAuthnChallengeV2(jti, requestDigest);

        const session = {
          jti,
          protocol: req.protocol ?? "mcp_mrtr",
          sub: req.sub,
          actor: req.actor,
          aud: req.aud,
          policyId: req.policy_id,
          requestDigest,
          challengeVersion,
          rpId: req.rp_id ?? null,
          challengeBase64Url: derived.challengeBase64Url,
          ttlSeconds: ttl,
          expiresAt,
          sessionId: req.session_id ?? `stepup_${jti.slice(0, 16)}`,
          completed: null,
        };
        sessions.set(jti, session);
        return {
          jti,
          protocol: session.protocol,
          approval_url: `${issuerUri}/${jti}`,
          challenge_b64url: derived.challengeBase64Url,
          challenge_version: challengeVersion,
          expires_at: expiresAt,
        };
      },

      async completeStepUp(req) {
        const now = Math.floor(Date.now() / 1000);
        const session = sessions.get(req.jti);
        if (!session) throw new Error("Step-up session not found");
        if (session.completed) throw new Error("Step-up session already settled");
        if (now >= session.expiresAt) throw new Error("Step-up session has expired");

        if (
          session.challengeVersion === "v2.1" &&
          session.rpId !== req.expected_rp_id
        ) {
          throw new Error("WebAuthn rp_id does not match bound v2.1 challenge");
        }

        const credId =
          typeof req.webauthn_assertion.credential_id === "string"
            ? req.webauthn_assertion.credential_id
            : base64UrlEncode(req.webauthn_assertion.credential_id);
        const storedCounter = credentialCounters.has(credId)
          ? credentialCounters.get(credId)
          : req.stored_sign_count;

        const waRes = verifyWebAuthnAssertionV2({
          assertion: req.webauthn_assertion,
          publicKey: req.public_key,
          expectedRpId: req.expected_rp_id,
          expectedOrigin: req.expected_origin,
          expectedChallenge: session.challengeBase64Url,
          storedSignCount: storedCounter,
          allowCrossOrigin: req.allow_cross_origin === true,
        });
        if (!waRes.ok) {
          throw new Error(`WebAuthn verification failed: ${waRes.reason} (${waRes.detail})`);
        }
        credentialCounters.set(credId, waRes.signCount);

        const exp = now + session.ttlSeconds;
        const statement = {
          schema: "entros-scitt-permit-v2",
          jti: session.jti,
          request_digest: session.requestDigest,
          policy_id: session.policyId,
          aud: session.aud,
          decision: "allow",
          reason: "accepted",
          assurance_tier: "passkey_webauthn_uv",
          modality: ["webauthn_uv"],
          freshness_verified_at: now,
          evaluated_at: now,
          model_version: null,
          retention: "memory_only",
        };
        const scittReceipt = appendScittReceipt(statement);

        const claims = {
          iss: issuerUri,
          sub: session.sub,
          actor: session.actor,
          aud: session.aud,
          jti: session.jti,
          iat: now,
          exp,
          request_digest: session.requestDigest,
          assurance_tier: "passkey_webauthn_uv",
          modality: ["webauthn_uv"],
          freshness_verified_at: now,
          continuity: {
            session_id: session.sessionId,
            mode: "step_up_only",
            step_up_triggered: true,
          },
          uniqueness_status: "unmeasured",
          voice_verdict_jws: null,
          webauthn_assertion_digest: waRes.assertionDigest,
          policy_id: session.policyId,
          scitt_receipt: scittReceipt,
        };
        const permitJws = signCompactJws(
          { alg: "EdDSA", typ: AGENT_PERMIT_V2_TYP, kid },
          claims,
        );
        const response = {
          jti: session.jti,
          request_digest: session.requestDigest,
          assurance_tier: "passkey_webauthn_uv",
          freshness_verified_at: now,
          expires_at: exp,
          webauthn_assertion_digest: waRes.assertionDigest,
          permit_jws: permitJws,
          scitt_receipt: scittReceipt,
        };
        session.completed = response;
        return response;
      },

      async verifyPermitOnline(req) {
        const now = Math.floor(Date.now() / 1000);
        const session = req.webauthn
          ? Array.from(sessions.values()).find(
              (s) => s.completed?.permit_jws === req.permit_jws,
            )
          : undefined;
        const verified = await verifyAgentPermitV2({
          permitJws: req.permit_jws,
          policy: req.policy,
          expectedAudience: req.expected_aud,
          action: req.action,
          jwks,
          scittJwks: jwks,
          nonceStore,
          nowSeconds: now,
          ...(req.webauthn
            ? {
                webauthn: {
                  assertion: {
                    credential_id: req.webauthn.credential_id,
                    authenticator_data: req.webauthn.authenticator_data,
                    client_data_json: req.webauthn.client_data_json,
                    signature: req.webauthn.signature,
                  },
                  publicKey: req.webauthn.public_key,
                  expectedRpId: req.webauthn.expected_rp_id,
                  expectedOrigin: req.webauthn.expected_origin,
                  allowCrossOrigin: req.webauthn.allow_cross_origin === true,
                  challengeVersion:
                    req.webauthn.challenge_version ??
                    session?.challengeVersion ??
                    "v2",
                  challengeExp:
                    req.webauthn.challenge_exp ?? session?.expiresAt,
                },
              }
            : {}),
        });
        if (verified.decision !== "allow") {
          return {
            ok: false,
            verified: false,
            decision: verified.decision,
            reason: verified.reason,
            refusal_code: verified.reason,
            jti: verified.permit?.jti ?? null,
            assurance_tier: verified.permit?.assurance_tier ?? null,
            freshness_verified_at: verified.permit?.freshness_verified_at ?? null,
            consumed_at: null,
            scitt_receipt: null,
          };
        }
        return {
          ok: true,
          verified: true,
          decision: "allow",
          reason: null,
          refusal_code: null,
          jti: verified.permit.jti,
          assurance_tier: verified.permit.assurance_tier,
          freshness_verified_at: verified.permit.freshness_verified_at,
          consumed_at: verified.evaluatedAt,
          scitt_receipt: verified.permit.scitt_receipt,
        };
      },
    },

    async fetchScittReceipt(jti) {
      const stored = receipts.get(jti);
      if (!stored) throw new Error("SCITT receipt not found");
      const check = await verifyScittReceipt({
        receipt: stored.scitt_receipt,
        jwks,
        expectedJti: jti,
      });
      if (!check.ok) {
        throw new Error(`SCITT receipt verification failed: ${check.detail}`);
      }
      return {
        ...stored,
        verifiedReceipt: check.receipt,
      };
    },
  };

  return {
    mode: "standalone",
    baseUrl: issuerUri,
    jwks,
    client,
    stop,
    closed,
  };
}
