const button = document.querySelector("#submit");
const status = document.querySelector("#status");
let state;

function decode(value) {
  return Uint8Array.fromBase64(value, { alphabet: "base64url" });
}

function encode(value) {
  return new Uint8Array(value).toBase64({ alphabet: "base64url", omitPadding: true });
}

async function request(path, payload) {
  const response = await fetch(path, payload === undefined ? {} : {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "x-preview-csrf": state.csrf,
    },
    body: JSON.stringify(payload),
  });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error);
  return result;
}

function render() {
  button.disabled = state.executionCount > 0;
  button.textContent = state.enrolled ? "Approve with passkey" : "Create a preview passkey";
  if (state.executionCount > 0) {
    document.querySelector("#execution").textContent = "Executed once";
    document.querySelector("#receipt").textContent = "Signature verified";
    document.querySelector("#digest").textContent = state.receipt.digest;
    document.querySelector("#receipt-details").hidden = false;
    button.hidden = true;
    document.querySelector("#report-title").textContent = state.report.title;
    document.querySelector("#report-summary").textContent = state.report.summary;
    document.querySelector("#report").hidden = false;
  }
}

async function enroll() {
  const credential = await navigator.credentials.create({
    publicKey: {
      challenge: decode(state.enrollmentChallenge),
      user: {
        id: decode(state.userId),
        name: "entros-preview",
        displayName: "Entros preview",
      },
      rp: { id: "localhost", name: "Entros preview" },
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      authenticatorSelection: { userVerification: "required" },
      attestation: "none",
      timeout: 60_000,
    },
  });
  if (!credential) throw new Error("Passkey creation was canceled.");
  await request("/register", {
    credentialId: encode(credential.rawId),
    publicKey: encode(credential.response.getPublicKey()),
    clientData: encode(credential.response.clientDataJSON),
  });
  state.enrolled = true;
  status.textContent = "Passkey ready.";
}

async function approve() {
  const pending = await request("/challenge", {});
  const credential = await navigator.credentials.get({
    publicKey: {
      challenge: decode(pending.challenge),
      rpId: "localhost",
      allowCredentials: [{ id: decode(pending.credentialId), type: "public-key" }],
      userVerification: "required",
      timeout: 60_000,
    },
  });
  if (!credential) throw new Error("Approval was canceled.");
  Object.assign(state, await request("/approve", {
    jti: pending.jti,
    credentialId: encode(credential.rawId),
    authenticatorData: encode(credential.response.authenticatorData),
    clientData: encode(credential.response.clientDataJSON),
    signature: encode(credential.response.signature),
  }));
  status.textContent = "Sample action approved.";
}

button.addEventListener("click", async () => {
  button.disabled = true;
  status.textContent = state.enrolled ? "Waiting for passkey approval…" : "Waiting for passkey creation…";
  try {
    if (state.enrolled) await approve();
    else await enroll();
  } catch (error) {
    status.textContent = error.name === "NotAllowedError"
      ? "The passkey request ended. Use your device or security key to try again."
      : error.message;
  } finally {
    render();
  }
});

try {
  state = await request("/state");
  if (!window.PublicKeyCredential || !Uint8Array.fromBase64) {
    throw new Error("Open this preview in a current browser with passkey support.");
  }
  render();
} catch (error) {
  status.textContent = error.message;
}
