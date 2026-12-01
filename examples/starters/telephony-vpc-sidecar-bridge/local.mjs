import { verifySample } from "../voice-sample.mjs";

await verifySample({
  codec: "mulaw_8k",
  operatingProfile: "telephony_8k",
  audio: new Uint8Array(8_000 * 3).fill(0xff),
});
