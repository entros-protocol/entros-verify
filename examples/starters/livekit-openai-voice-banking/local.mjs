import { verifySample } from "../voice-sample.mjs";

await verifySample({
  codec: "pcm16_16k",
  operatingProfile: "webrtc_16k",
  audio: new Uint8Array(16_000 * 2 * 3),
});
