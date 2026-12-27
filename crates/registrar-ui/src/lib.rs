//! Browser-side ML-DSA-65 credentials for the Lattice registration form.
//!
//! The browser supplies 32 bytes from `crypto.getRandomValues`, which the
//! module turns into an ML-DSA-65 keypair. The private key exists only in this
//! WASM instance until the user downloads it. The server receives only the
//! public key and a possession signature.

use ml_dsa::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
use ml_dsa::{Keypair, MlDsa65, Signer, SigningKey};
use sha2::{Digest, Sha256};
use wasm_bindgen::prelude::*;

/// Maximum proof-of-work difficulty handled by the browser solver.
const MAX_DIFFICULTY: u32 = 28;

/// An in-memory ML-DSA-65 account key.
#[wasm_bindgen]
pub struct AccountKey {
    key: SigningKey<MlDsa65>,
}

impl std::fmt::Debug for AccountKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("AccountKey").finish_non_exhaustive()
    }
}

#[wasm_bindgen]
impl AccountKey {
    /// Derive an ML-DSA-65 keypair from exactly 32 random bytes.
    ///
    /// # Errors
    ///
    /// Returns a JavaScript exception when the seed length is wrong.
    #[wasm_bindgen(constructor)]
    pub fn new(seed: &[u8]) -> Result<AccountKey, JsValue> {
        let seed: [u8; 32] = seed
            .try_into()
            .map_err(|_| JsValue::from_str("the account seed must be exactly 32 bytes"))?;
        Ok(Self {
            key: SigningKey::<MlDsa65>::from_seed(&seed.into()),
        })
    }

    /// Canonical PEM SubjectPublicKeyInfo.
    ///
    /// # Errors
    ///
    /// Returns a JavaScript exception if encoding fails.
    pub fn spki_pem(&self) -> Result<String, JsValue> {
        self.key
            .verifying_key()
            .to_public_key_pem(LineEnding::LF)
            .map_err(|_| JsValue::from_str("cannot encode the public key"))
    }

    /// PKCS#8 PEM private key for the one-time download.
    ///
    /// # Errors
    ///
    /// Returns a JavaScript exception if encoding fails.
    pub fn private_pem(&self) -> Result<String, JsValue> {
        self.key
            .to_pkcs8_pem(LineEnding::LF)
            .map(|pem| pem.to_string())
            .map_err(|_| JsValue::from_str("cannot encode the private key"))
    }

    /// SHA-256 of the DER SubjectPublicKeyInfo, lowercase hexadecimal.
    ///
    /// # Errors
    ///
    /// Returns a JavaScript exception if encoding fails.
    pub fn spki_sha256_hex(&self) -> Result<String, JsValue> {
        let der = self
            .key
            .verifying_key()
            .to_public_key_der()
            .map_err(|_| JsValue::from_str("cannot encode the public key"))?;
        Ok(hex(&Sha256::digest(der.as_bytes())))
    }

    /// Sign a UTF-8 challenge message and return lowercase hexadecimal.
    ///
    /// # Errors
    ///
    /// Returns a JavaScript exception if signing fails.
    pub fn sign_hex(&self, message: &str) -> Result<String, JsValue> {
        self.key
            .try_sign(message.as_bytes())
            .map(|signature| hex(signature.encode().as_slice()))
            .map_err(|_| JsValue::from_str("cannot sign the challenge"))
    }
}

/// Solve `SHA-256(account:nonce:solution)` with the requested leading zero bits.
///
/// # Errors
///
/// Returns a JavaScript exception for unsupported difficulties.
#[wasm_bindgen]
pub fn solve_pow(account: &str, nonce: &str, difficulty: u32) -> Result<String, JsValue> {
    check_difficulty(difficulty).map_err(JsValue::from_str)?;
    let mut counter = 0_u64;
    loop {
        let solution = format!("{counter:x}");
        let mut hasher = Sha256::new();
        hasher.update(account.as_bytes());
        hasher.update(b":");
        hasher.update(nonce.as_bytes());
        hasher.update(b":");
        hasher.update(solution.as_bytes());
        let digest = hasher.finalize();
        if leading_zero_bits(&digest) >= difficulty {
            return Ok(solution);
        }
        counter = counter.wrapping_add(1);
    }
}

/// Refuse a difficulty the solver would never finish or that proves nothing.
///
/// Kept apart from [`solve_pow`] so the rule is testable on the host: a
/// `JsValue` error can only be built inside a WebAssembly runtime.
fn check_difficulty(difficulty: u32) -> Result<(), &'static str> {
    if difficulty == 0 || difficulty > MAX_DIFFICULTY {
        return Err("unsupported proof-of-work difficulty");
    }
    Ok(())
}

/// The compiled UI version.
#[wasm_bindgen]
#[must_use]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

fn leading_zero_bits(digest: &[u8]) -> u32 {
    let mut count = 0;
    for byte in digest {
        if *byte == 0 {
            count += 8;
        } else {
            count += byte.leading_zeros();
            break;
        }
    }
    count
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(char::from(DIGITS[usize::from(byte >> 4)]));
        output.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    output
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use ml_dsa::Verifier;
    use ml_dsa::pkcs8::DecodePublicKey;

    use super::*;

    #[test]
    fn a_browser_seed_produces_a_public_key_private_key_and_verifiable_signature() {
        let key = AccountKey::new(&[7_u8; 32]).unwrap();
        let spki = key.spki_pem().unwrap();
        let private = key.private_pem().unwrap();
        assert!(spki.contains("PUBLIC KEY"));
        assert!(private.contains("PRIVATE KEY"));
        assert_eq!(key.spki_sha256_hex().unwrap().len(), 64);
        let signature = key
            .sign_hex("lattice-register-v1\nalice\nnonce\nhash")
            .unwrap();
        let signature_bytes = hex_decode(&signature);
        let parsed = ml_dsa::VerifyingKey::<MlDsa65>::from_public_key_pem(&spki).unwrap();
        parsed
            .verify(
                b"lattice-register-v1\nalice\nnonce\nhash",
                &ml_dsa::Signature::<MlDsa65>::try_from(signature_bytes.as_slice()).unwrap(),
            )
            .unwrap();
    }

    #[test]
    fn the_browser_solver_finds_a_solution_the_server_accepts() {
        let nonce = "a".repeat(64);
        let solution = solve_pow("alice", &nonce, 8).unwrap();
        let mut hasher = Sha256::new();
        hasher.update("alice:");
        hasher.update(nonce.as_bytes());
        hasher.update(b":");
        hasher.update(solution.as_bytes());
        assert!(leading_zero_bits(&hasher.finalize()) >= 8);
    }

    #[test]
    fn unsupported_difficulties_are_rejected() {
        assert!(check_difficulty(0).is_err());
        assert!(check_difficulty(MAX_DIFFICULTY + 1).is_err());
        assert!(check_difficulty(u32::MAX).is_err());
        assert!(check_difficulty(1).is_ok());
        assert!(check_difficulty(MAX_DIFFICULTY).is_ok());
    }

    fn hex_decode(value: &str) -> Vec<u8> {
        value
            .as_bytes()
            .chunks(2)
            .map(|pair| {
                let text = std::str::from_utf8(pair).unwrap();
                u8::from_str_radix(text, 16).unwrap()
            })
            .collect()
    }
}
