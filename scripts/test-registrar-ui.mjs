// Smoke test for the built registrar UI WASM package.
//
// Usage: node scripts/test-registrar-ui.mjs <pkg-dir>
// The package must be built with `wasm-pack build --target nodejs`.

import { createRequire } from "node:module";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { spawnSync } from "node:child_process";

const packageDirectory = resolve(process.argv[2] ?? "");
if (!process.argv[2]) {
  console.error("usage: node scripts/test-registrar-ui.mjs <pkg-dir>");
  process.exit(2);
}

const require = createRequire(import.meta.url);
const ui = require(join(packageDirectory, "registrar_ui.js"));

const key = new ui.AccountKey(new Uint8Array(32).fill(7));
const spki = key.spki_pem();
const digest = key.spki_sha256_hex();
const message = `lattice-register-v1\nalice\n${"a".repeat(64)}\n${digest}`;
const signature = key.sign_hex(message);
const solution = ui.solve_pow("alice", "a".repeat(64), 8);

if (!spki.includes("BEGIN PUBLIC KEY")) throw new Error("missing SPKI PEM");
if (digest.length !== 64) throw new Error("bad SPKI digest length");
if (signature.length !== 6618) throw new Error("bad signature length");
if (!/^[0-9a-f]+$/.test(solution)) throw new Error("bad PoW solution");

// Cross-check the browser signature with OpenSSL when the local OpenSSL has
// ML-DSA (3.5+). The Rust signer/issuer tests separately verify the same
// signature profile; this extra check is a development guard, not the only
// coverage of the browser output.
const algorithms = spawnSync("openssl", ["list", "-signature-algorithms"], { encoding: "utf8" });
if (algorithms.status === 0 && algorithms.stdout.includes("ML-DSA-65")) {
  // Cross-check the browser signature with OpenSSL, proving the WASM output is a
  // real ML-DSA-65 signature over the exact message the signer expects.
  const directory = mkdtempSync(join(tmpdir(), "lattice-ui-test-"));
  try {
    const spkiPath = join(directory, "spki.pem");
    const messagePath = join(directory, "message");
    const signaturePath = join(directory, "signature");
    writeFileSync(spkiPath, spki);
    writeFileSync(messagePath, message);
    writeFileSync(signaturePath, Buffer.from(signature, "hex"));
    const verified = spawnSync(
      "openssl",
      ["pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", spkiPath, "-in", messagePath, "-sigfile", signaturePath],
      { encoding: "utf8" },
    );
    if (verified.status !== 0) {
      throw new Error(`OpenSSL rejected the signature: ${verified.stderr || verified.stdout}`);
    }
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
} else {
  console.warn("SKIP: OpenSSL without ML-DSA; Rust tests cover the signature profile");
}

console.log("registrar UI WASM: keygen, SPKI, signature, and PoW OK");
