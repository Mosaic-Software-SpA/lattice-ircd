// Browser-side registration flow. Keys exist only in WASM memory and Blob
// URLs created after a successful registration; nothing is persisted.

import init, { AccountKey, solve_pow } from "./pkg/registrar_ui.js";

const state = {
  ircServer: "irc.mosiac.software:6697",
  termsVersion: "2026-12-07",
  registrationEnabled: true,
  key: null,
  account: "",
  urls: [],
};

const form = document.querySelector("#register-form");
const accountInput = document.querySelector("#account");
const termsInput = document.querySelector("#terms");
const termsVersion = document.querySelector("#terms-version");
const websiteInput = document.querySelector("#website");
const submit = document.querySelector("#submit");
const status = document.querySelector("#status");
const result = document.querySelector("#result");
const instructions = document.querySelector("#instructions");
const serverName = document.querySelector("#server-name");
const fingerprint = document.querySelector("#fingerprint");
const downloadCert = document.querySelector("#download-cert");
const downloadKey = document.querySelector("#download-key");
const downloadCa = document.querySelector("#download-ca");
const copyButton = document.querySelector("#copy");

function setStatus(message, kind = "") {
  status.textContent = message;
  status.className = `status ${kind}`.trim();
}

function sleep(milliseconds) {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

async function post(path, body) {
  const response = await fetch(path, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
    credentials: "omit",
    cache: "no-store",
  });
  let payload = {};
  try {
    payload = await response.json();
  } catch {
    payload = {};
  }
  if (!response.ok) {
    throw new Error(payload.error || `request failed (${response.status})`);
  }
  return payload;
}

function setDownload(link, contents, filename, type) {
  const url = URL.createObjectURL(new Blob([contents], { type }));
  state.urls.push(url);
  link.href = url;
  link.download = filename;
}

function buildInstructions(account) {
  return [
    "lattice-client import \\",
    `  --account ${account} \\`,
    `  --server ${state.ircServer} \\`,
    "  --registrar " + window.location.origin + "/register \\",
    `  --cert ${account}.pem \\`,
    `  --key ${account}-key.pem \\`,
    "  --ca ca.pem",
    "",
    "lattice-client run",
    "",
    "# Then point your IRC client at 127.0.0.1:6667 with TLS disabled.",
    "# The bridge keeps the certificate renewed automatically.",
  ].join("\n");
}

function resetDownloads() {
  for (const url of state.urls) {
    URL.revokeObjectURL(url);
  }
  state.urls = [];
}

function validAccount(value) {
  return /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(value);
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  setStatus("");
  result.hidden = true;

  const account = accountInput.value.trim();
  if (!validAccount(account)) {
    setStatus("Account names use 1–64 letters, digits, '.', '-', or '_', and must not start with '.' or '-'.", "error");
    accountInput.focus();
    return;
  }
  if (websiteInput.value !== "") {
    setStatus("The request could not be accepted.", "error");
    return;
  }
  if (!termsInput.checked) {
    setStatus("You must accept the acceptable use policy.", "error");
    termsInput.focus();
    return;
  }
  if (!globalThis.crypto?.getRandomValues) {
    setStatus("This page needs a secure browser context (HTTPS) to generate keys.", "error");
    return;
  }
  if (!state.registrationEnabled) {
    setStatus("Registration is currently closed.", "error");
    return;
  }

  submit.disabled = true;
  resetDownloads();
  state.key = null;

  try {
    setStatus("Requesting a challenge…");
    const challenge = await post("/register/api/challenge", { account });
    await sleep(2_200);

    setStatus("Solving the bot-deterrence challenge…");
    await sleep(30);
    const solution = solve_pow(account, challenge.nonce, challenge.difficulty);

    setStatus("Generating your ML-DSA-65 key in this browser…");
    await sleep(30);
    const seed = crypto.getRandomValues(new Uint8Array(32));
    const key = new AccountKey(seed);
    const spki = key.spki_pem();
    const spkiHash = key.spki_sha256_hex();
    const message = `lattice-register-v1\n${account}\n${challenge.nonce}\n${spkiHash}`;
    const signature = key.sign_hex(message);

    setStatus("Requesting your certificate…");
    const issued = await post("/register/api/register", {
      account,
      spki_pem: spki,
      signature,
      nonce: challenge.nonce,
      pow_solution: solution,
      accepted_terms: true,
      terms_version: state.termsVersion,
      website: "",
    });

    if (issued.account !== account) {
      throw new Error("The registration service returned a certificate for another account.");
    }
    if (typeof issued.certificate_pem !== "string" ||
        !issued.certificate_pem.startsWith("-----BEGIN CERTIFICATE-----")) {
      throw new Error("The registration service returned an invalid certificate.");
    }
    if (typeof issued.fingerprint !== "string" ||
        !/^sha256:[0-9a-f]{64}$/.test(issued.fingerprint)) {
      throw new Error("The registration service returned an invalid fingerprint.");
    }

    state.key = key;
    state.account = account;
    setDownload(downloadCert, issued.certificate_pem, `${account}.pem`, "application/x-pem-file");
    setDownload(downloadKey, key.private_pem(), `${account}-key.pem`, "application/x-pem-file");
    setDownload(downloadCa, issued.ca_pem, "ca.pem", "application/x-pem-file");

    fingerprint.textContent = `SHA-256 ${issued.fingerprint}`;
    serverName.textContent = state.ircServer;
    instructions.textContent = buildInstructions(account);
    result.hidden = false;
    result.scrollIntoView({ behavior: "smooth", block: "start" });
    setStatus("Certificate issued. Download all three files, then keep the private key safe.", "ok");
  } catch (error) {
    setStatus(error instanceof Error ? error.message : "Registration failed.", "error");
  } finally {
    submit.disabled = false;
  }
});

copyButton.addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(instructions.textContent || "");
    setStatus("Instructions copied.", "ok");
  } catch {
    setStatus("Could not copy automatically; select the text instead.", "error");
  }
});

window.addEventListener("beforeunload", () => {
  resetDownloads();
});

async function boot() {
  try {
    await init();
    const config = await fetch("/register/api/config", { cache: "no-store" }).then((response) => response.json());
    state.ircServer = config.irc_server || state.ircServer;
    state.termsVersion = config.terms_version || state.termsVersion;
    state.registrationEnabled = Boolean(config.registration_enabled);
    termsVersion.textContent = state.termsVersion;
    serverName.textContent = state.ircServer;
    if (!state.registrationEnabled) {
      submit.disabled = true;
      setStatus("Registration is currently closed.", "error");
    }
  } catch {
    setStatus("The registration service is unavailable.", "error");
    submit.disabled = true;
  }
}

boot();
