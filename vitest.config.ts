import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

const rootDir = dirname(fileURLToPath(import.meta.url));

export default defineConfig({
  resolve: {
    alias: [
      {
        find: "@noble/curves/ed25519",
        replacement: resolve(rootDir, "src/compat/noble-ed25519-v1.ts"),
      },
      {
        find: "@noble/hashes/sha2",
        replacement: "@noble/hashes/sha2.js",
      },
      {
        find: /^@entros\/verify\/permit$/,
        replacement: resolve(rootDir, "src/permit/index.ts"),
      },
      {
        find: /^@entros\/verify$/,
        replacement: resolve(rootDir, "src/index.ts"),
      },
    ],
  },
  test: {
    globals: true,
    environment: "jsdom",
    testTimeout: 10000,
    setupFiles: ["./test/setup.ts"],
  },
});
