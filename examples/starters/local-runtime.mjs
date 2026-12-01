import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { EntrosClient } from "@entros/verify";

const defaultValidation = fileURLToPath(new URL("../../../entros-validation/", import.meta.url));
const modelHash = "08a7eae8368960da7f0251f7f29bfea35298a3da0b6154780eb76e8c819369af";

export async function startLocalRuntime(apiPort = 3220) {
  const checkout = resolve(process.env.ENTROS_VALIDATION_DIR ?? defaultValidation);
  const apiKey = randomBytes(32).toString("base64url");
  const baseUrl = `http://127.0.0.1:${apiPort}`;
  const child = spawn(
    join(checkout, "target/debug/entros-firewall-api"),
    [],
    {
      cwd: checkout,
      stdio: ["ignore", "inherit", "inherit"],
      env: {
        PATH: process.env.PATH ?? "/usr/bin:/bin",
        ...(process.env.DYLD_LIBRARY_PATH && { DYLD_LIBRARY_PATH: process.env.DYLD_LIBRARY_PATH }),
        ...(process.env.LD_LIBRARY_PATH && { LD_LIBRARY_PATH: process.env.LD_LIBRARY_PATH }),
        ENVIRONMENT: "dev",
        ENTROS_BIND_ADDR: `127.0.0.1:${apiPort}`,
        ENTROS_DEPLOYMENT_TIER: "vpc_sidecar",
        ENTROS_ISSUER_URI: baseUrl,
        ENTROS_APPROVAL_BASE_URL: baseUrl,
        ENTROS_SIDECAR_SHARED_SECRET: apiKey,
        ENTROS_VOICE_ALLOW_V2_FALLBACK: "true",
        ENTROS_VOICE_MODEL_PATH: "resources/antispoof-aasist-l-entros-v2.onnx",
        ENTROS_VOICE_MODEL_SHA256: modelHash,
        RUST_LOG: "warn",
      },
    },
  );

  const closed = new Promise((resolve) => {
    child.once("close", resolve);
  });
  const stop = async () => {
    child.kill("SIGTERM");
    await closed;
  };

  try {
    await once(child, "spawn");
    const client = new EntrosClient({
      baseUrl,
      apiKey,
      fetch(url, options) {
        if (new URL(url).origin !== baseUrl) throw new Error("Expected the local firewall API");
        return fetch(url, { ...options, redirect: "error" });
      },
    });

    for (let attempt = 0; attempt < 50; attempt += 1) {
      if (child.exitCode !== null || child.signalCode !== null) {
        throw new Error("Local firewall API exited during startup");
      }
      const result = await fetch(`${baseUrl}/readyz`, {
        redirect: "error",
        signal: AbortSignal.timeout(600),
      }).catch(() => null);
      const ready = result?.ok;
      await result?.body?.cancel();
      if (ready) return { client, baseUrl, stop, closed };
      await delay(200);
    }

    throw new Error("Local firewall API did not become ready");
  } catch (error) {
    await stop();
    throw error;
  }
}
