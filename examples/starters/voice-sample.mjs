import { randomUUID } from "node:crypto";
import { startLocalRuntime } from "./local-runtime.mjs";

export async function verifySample({ codec, operatingProfile, audio }) {
  const runtime = await startLocalRuntime(3221);
  try {
    const sessionId = randomUUID();
    const response = await runtime.client.voice.analyze({
      audio,
      codec,
      operatingProfile,
      sessionId,
      verifyWithJwks: runtime.client.jwks,
    });
    const verdict = response.verdict;
    if (
      verdict?.iss !== runtime.baseUrl ||
      verdict.session_id !== sessionId ||
      verdict.operating_profile !== operatingProfile ||
      verdict.retention !== "memory_only" ||
      verdict.verdict !== "insufficient_signal"
    ) {
      throw new Error("Expected a signed insufficient-signal result for the silent sample");
    }
    console.log(JSON.stringify({
      profile: operatingProfile,
      sample: "silence",
      decision: verdict.verdict,
      signature: "verified",
    }, null, 2));
  } finally {
    await runtime.stop();
  }
}
