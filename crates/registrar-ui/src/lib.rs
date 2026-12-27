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
        let seed = parse_seed(seed).map_err(JsValue::from_str)?;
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
    find_solution(account, nonce, difficulty).map_err(JsValue::from_str)
}

/// The host-testable body of [`solve_pow`].
fn find_solution(account: &str, nonce: &str, difficulty: u32) -> Result<String, &'static str> {
    check_difficulty(difficulty)?;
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

/// Require exactly 32 seed bytes.
fn parse_seed(seed: &[u8]) -> Result<[u8; 32], &'static str> {
    seed.try_into()
        .map_err(|_| "the account seed must be exactly 32 bytes")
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

    #[test]
    fn a_seed_that_is_not_exactly_32_bytes_is_refused() {
        for length in [0, 1, 31, 33, 64] {
            assert_eq!(
                parse_seed(&vec![7; length]),
                Err("the account seed must be exactly 32 bytes"),
                "{length}"
            );
        }
        assert_eq!(parse_seed(&[7; 32]), Ok([7; 32]));
    }

    #[test]
    fn the_solver_refuses_a_difficulty_it_cannot_serve_instead_of_looping() {
        for difficulty in [0, MAX_DIFFICULTY + 1, 256, u32::MAX] {
            assert_eq!(
                find_solution("alice", "nonce", difficulty),
                Err("unsupported proof-of-work difficulty")
            );
        }
        // Account and nonce are opaque to the solver; the server judges them.
        for (account, nonce) in [("", ""), ("älice", "\0\r\n"), ("a:b", "c")] {
            assert!(find_solution(account, nonce, 1).is_ok());
        }
    }

    #[test]
    fn leading_zero_bits_are_counted_across_bytes_and_for_degenerate_digests() {
        for (digest, bits) in [
            (&[][..], 0),
            (&[0xff], 0),
            (&[0x80, 0], 0),
            (&[0x01, 0], 7),
            (&[0, 0x7f], 9),
            (&[0, 0], 16),
        ] {
            assert_eq!(leading_zero_bits(digest), bits, "{digest:?}");
        }
    }

    #[test]
    fn empty_and_boundary_bytes_are_hex_encoded_with_both_digits() {
        assert_eq!(hex(&[]), "");
        assert_eq!(hex(&[0x00, 0x0f, 0xf0, 0xff]), "000ff0ff");
    }

    #[test]
    fn an_empty_non_ascii_or_control_character_message_is_still_signed_verifiably() {
        let key = AccountKey::new(&[7; 32]).unwrap();
        let public = key.key.verifying_key();
        for message in ["", "\0\r\n", "nöñce"] {
            let signature = hex_decode(&key.sign_hex(message).unwrap());
            let signature = ml_dsa::Signature::<MlDsa65>::try_from(signature.as_slice()).unwrap();
            public.verify(message.as_bytes(), &signature).unwrap();
            assert!(public.verify(b"another", &signature).is_err());
        }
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
