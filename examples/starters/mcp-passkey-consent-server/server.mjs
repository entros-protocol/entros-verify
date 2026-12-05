import { createPublicKey, randomBytes } from "node:crypto";
import { once } from "node:events";
import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { hashActionV2 } from "@entros/verify/permit";
import { startLocalRuntime } from "../local-runtime.mjs";
import { startStandaloneRuntime } from "../standalone-runtime.mjs";

const port = 3219;
const host = `localhost:${port}`;
const origin = `http://${host}`;
const rpId = "localhost";
const audience = `http://127.0.0.1:${port}/sample-action`;
const action = {
  kind: "mcp.tool_call",
  server: "sample-reports",
  tool: "grant_access",
  arguments: { report: "sample-report" },
};
const { requestDigest } = hashActionV2(action);
const sampleReport = {
  title: "Sample access report",
  summary: "One agent received access to this example report.",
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

const [html, script, style] = await Promise.all(
  ["index.html", "browser.js", "style.css"].map((file) => readFile(new URL(file, import.meta.url))),
);
const assets = new Map([
  ["/", ["text/html; charset=utf-8", html]],
  ["/browser.js", ["text/javascript; charset=utf-8", script]],
  ["/style.css", ["text/css; charset=utf-8", style]],
]);
async function selectRuntime() {
  const mode = process.argv.includes("--standalone")
    ? "standalone"
    : (process.env.ENTROS_PASSKEY_RUNTIME ?? "auto").trim().toLowerCase();
  if (mode === "standalone") {
    return startStandaloneRuntime({ issuerUri: `http://127.0.0.1:${port}` });
  }
  const defaultValidation = fileURLToPath(
    new URL("../../../../entros-validation/", import.meta.url),
  );
  const checkout = resolve(process.env.ENTROS_VALIDATION_DIR ?? defaultValidation);
  const binaryPath = join(checkout, "target/debug/entros-firewall-api");
  if (mode === "firewall-api" || existsSync(binaryPath)) {
    const rt = await startLocalRuntime();
    return { ...rt, mode: "firewall-api" };
  }
  if (mode !== "auto") {
    throw new Error(
      `Unsupported ENTROS_PASSKEY_RUNTIME '${mode}' (expected 'auto', 'standalone', or 'firewall-api')`,
    );
  }
  return startStandaloneRuntime({ issuerUri: `http://127.0.0.1:${port}` });
}

const runtime = await selectRuntime();
const { client } = runtime;
const csrf = randomBytes(32).toString("base64url");
const enrollmentChallenge = randomBytes(32).toString("base64url");
const userId = randomBytes(32).toString("base64url");
let enrollment;
let pending;
let executionCount = 0;
let receipt;
let report;

function reply(res, status, data) {
  res.writeHead(status, { "content-type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(data));
}

async function body(req) {
  const chunks = [];
  let length = 0;
  for await (const chunk of req) {
    length += chunk.length;
    if (length > 8192) throw new Error("Request is too large");
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
}

function b64url(value, maxLength) {
  if (
    typeof value !== "string" ||
    value.length > maxLength ||
    !/^[A-Za-z0-9_-]+$/.test(value) ||
    Buffer.from(value, "base64url").toString("base64url") !== value
  ) {
    throw new Error("Invalid passkey data");
  }
  return value;
}

async function handle(req, res) {
  res.setHeader("cache-control", "no-store");
  res.setHeader("x-content-type-options", "nosniff");
  res.setHeader("content-security-policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'");

  if (req.headers.host !== host) return reply(res, 421, { error: "Open the localhost preview URL." });
  const { pathname } = new URL(req.url, origin);
  if (req.method === "GET") {
    const asset = assets.get(pathname);
    if (asset) {
      res.writeHead(200, { "content-type": asset[0] });
      return res.end(asset[1]);
    }
    if (pathname === "/state") {
      return reply(res, 200, {
        csrf,
        enrollmentChallenge,
        userId,
        enrolled: Boolean(enrollment),
        executionCount,
        receipt,
        report,
      });
    }
  }

  if (req.method !== "POST") return reply(res, 404, { error: "Page unavailable." });
  if (
    req.headers.origin !== origin ||
    req.headers["x-preview-csrf"] !== csrf ||
    req.headers["content-type"] !== "application/json"
  ) {
    return reply(res, 403, { error: "Reload the local preview and try again." });
  }

  if (pathname === "/register") {
    if (enrollment) return reply(res, 409, { error: "A preview passkey is already registered." });
    const data = await body(req);
    const credentialId = b64url(data.credentialId, 2048);
    const raw = Buffer.from(b64url(data.publicKey, 512), "base64url");
    const key = createPublicKey({ key: raw, type: "spki", format: "der" }).export({ format: "jwk" });
    const clientData = JSON.parse(Buffer.from(b64url(data.clientData, 2048), "base64url"));
    if (
      key.kty !== "EC" || key.crv !== "P-256" ||
      clientData.type !== "webauthn.create" ||
      clientData.challenge !== enrollmentChallenge ||
      clientData.origin !== origin || clientData.crossOrigin === true
    ) {
      throw new Error("Invalid local passkey enrollment");
    }
    if (enrollment) return reply(res, 409, { error: "A preview passkey is already registered." });
    enrollment = { credentialId, key };
    return reply(res, 201, { enrolled: true });
  }

  if (pathname === "/challenge") {
    if (!enrollment || executionCount !== 0) {
      return reply(res, 409, { error: "Register a passkey for the pending sample action." });
    }
    if (pending === "creating" || pending?.processing) {
      return reply(res, 409, { error: "An approval is in progress." });
    }
    if (pending && pending.expires_at * 1000 <= Date.now()) pending = undefined;
    if (!pending) {
      pending = "creating";
      try {
        pending = await client.permits.createStepUp({
          protocol: "mcp_mrtr",
          sub: "local-operator",
          actor: { id: "spiffe://preview.example/agent" },
          aud: audience,
          policy_id: policy.policy_id,
          action,
          ttl_seconds: 120,
          summary: "Grant access to the sample report",
        });
      } catch (error) {
        pending = undefined;
        throw error;
      }
    }
    return reply(res, 200, {
      challenge: pending.challenge_b64url,
      jti: pending.jti,
      credentialId: enrollment.credentialId,
    });
  }

  if (pathname === "/approve") {
    const data = await body(req);
    if (!enrollment || !pending || pending.jti !== data.jti || pending.processing || executionCount !== 0) {
      return reply(res, 409, { error: "Request approval for the pending sample action." });
    }
    const assertion = {
      credential_id: b64url(data.credentialId, 2048),
      authenticator_data: b64url(data.authenticatorData, 2048),
      client_data_json: b64url(data.clientData, 2048),
      signature: b64url(data.signature, 512),
    };
    if (assertion.credential_id !== enrollment.credentialId) throw new Error("Use the registered passkey");

    const verification = {
      public_key: enrollment.key,
      expected_rp_id: rpId,
      expected_origin: origin,
    };
    const jti = pending.jti;
    pending.processing = true;
    try {
      const completed = await client.permits.completeStepUp({
        jti,
        webauthn_assertion: assertion,
        ...verification,
      });
      const result = await client.permits.verifyPermitOnline({
        permit_jws: completed.permit_jws,
        expected_aud: audience,
        action,
        policy,
        webauthn: { ...assertion, ...verification },
      });
      if (result.decision !== "allow" || result.verified !== true || result.jti !== jti || result.consumed_at === null) {
        throw new Error("The firewall did not authorize the sample action");
      }
      const { verifiedReceipt } = await client.fetchScittReceipt(jti);
      const resultStatement = verifiedReceipt?.statement;
      if (
        resultStatement?.jti !== jti ||
        resultStatement.request_digest !== requestDigest ||
        resultStatement.aud !== audience ||
        resultStatement.policy_id !== policy.policy_id ||
        resultStatement.decision !== "allow"
      ) {
        throw new Error("The signed receipt does not match the sample action");
      }
      report = sampleReport;
      executionCount += 1;
      receipt = { decision: resultStatement.decision, digest: requestDigest, signature: "verified" };
      return reply(res, 200, { executionCount, receipt, report });
    } finally {
      pending = undefined;
    }
  }

  return reply(res, 404, { error: "Page unavailable." });
}

const server = createServer({ requestTimeout: 15_000 }, (req, res) => {
  handle(req, res).catch((error) => {
    console.error(`Preview request failed (${error.name}${error.status ? ` HTTP ${error.status}` : ""})`);
    if (!res.headersSent) {
      reply(res, 400, { error: "The preview could not verify the request. Try again with the registered passkey." });
    }
  });
});
server.listen(port, "127.0.0.1");
try {
  await once(server, "listening");
} catch (error) {
  await runtime.stop();
  throw error;
}
console.log(
  runtime.mode === "standalone"
    ? `Passkey preview at ${origin} (standalone ephemeral runtime, no external checkout required)`
    : `Passkey preview at ${origin} (local firewall API runtime)`,
);

async function stop() {
  server.close();
  await runtime.stop();
}
process.once("SIGINT", stop);
process.once("SIGTERM", stop);
await runtime.closed;
server.close();
