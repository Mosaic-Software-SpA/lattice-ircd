//! Wire types and validation shared by the public web service and the signer.
//!
//! Every request is strict (`deny_unknown_fields`) and bounded. The signer
//! re-validates everything the web service validates so a compromised web
//! process cannot bypass account or key checks.

use anyhow::{Context, Result, bail};
use ml_dsa::{MlDsa65, Signature, Signer, Verifier, VerifyingKey};
use pkcs8::{DecodePublicKey, EncodePublicKey, LineEnding};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::hex;

/// Domain separation for registration possession proofs.
pub const REGISTER_DOMAIN: &str = "lattice-register-v1";
/// Domain separation for renewal possession proofs.
pub const RENEW_DOMAIN: &str = "lattice-renew-v1";
/// Maximum accepted SubjectPublicKeyInfo PEM size.
pub const MAX_SPKI_PEM: usize = 16_384;
/// ML-DSA-65 signature length in bytes.
pub const SIGNATURE_LEN: usize = 3309;
/// ML-DSA-65 signature length in lowercase hexadecimal.
pub const SIGNATURE_HEX_LEN: usize = SIGNATURE_LEN * 2;

/// Names that only an administrator may seed directly.
pub const RESERVED_ACCOUNTS: &[&str] = &[
    "admin",
    "administrator",
    "root",
    "oper",
    "ircd",
    "server",
    "services",
    "nickserv",
    "chanserv",
    "operserv",
    "global",
    "staff",
];

/// Challenge purpose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Purpose {
    /// New account registration.
    Register,
    /// Existing certificate renewal.
    Renew,
}

/// A validated ML-DSA-65 public key supplied by a client.
#[derive(Debug, Clone)]
pub struct PublicKey {
    /// Canonical PEM SubjectPublicKeyInfo.
    pub pem: String,
    /// Raw ML-DSA-65 public key bytes.
    pub raw: Vec<u8>,
    /// SHA-256 of the canonical DER SubjectPublicKeyInfo, lowercase hex.
    pub spki_sha256: String,
}

/// Parse and canonicalize an ML-DSA-65 SubjectPublicKeyInfo PEM.
///
/// # Errors
///
/// Returns an error when the PEM is too large, malformed, or not ML-DSA-65.
pub fn parse_spki_pem(pem: &str) -> Result<PublicKey> {
    if pem.is_empty() || pem.len() > MAX_SPKI_PEM {
        bail!("public key PEM has an invalid size");
    }
    let key = VerifyingKey::<MlDsa65>::from_public_key_pem(pem)
        .context("public key is not an ML-DSA-65 SubjectPublicKeyInfo")?;
    let der = key
        .to_public_key_der()
        .context("cannot canonicalize the public key")?;
    let digest = Sha256::digest(der.as_bytes());
    Ok(PublicKey {
        pem: key
            .to_public_key_pem(LineEnding::LF)
            .context("cannot encode the public key")?,
        raw: key.encode().to_vec(),
        spki_sha256: hex::encode(digest),
    })
}

/// Rebuild a verifying key from stored raw bytes.
///
/// # Errors
///
/// Returns an error when the stored key is not a valid ML-DSA-65 key.
pub fn verifying_key(raw: &[u8]) -> Result<VerifyingKey<MlDsa65>> {
    let encoded = ml_dsa::EncodedVerifyingKey::<MlDsa65>::try_from(raw)
        .map_err(|_| anyhow::anyhow!("stored public key has the wrong length"))?;
    Ok(VerifyingKey::<MlDsa65>::decode(&encoded))
}

/// Validate an account grammar shared with the certificate tool.
///
/// # Errors
///
/// Returns an error for empty, overlong, or unsafe names.
pub fn validate_account(account: &str) -> Result<()> {
    if account.is_empty() || account.len() > 64 {
        bail!("account must contain between 1 and 64 characters");
    }
    if !account
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        bail!("account may only contain ASCII letters, digits, '.', '-', and '_'");
    }
    if account.starts_with('.') || account.starts_with('-') {
        bail!("account must not start with '.' or '-'");
    }
    Ok(())
}

/// Return whether a name is reserved from public registration.
#[must_use]
pub fn is_reserved(account: &str) -> bool {
    RESERVED_ACCOUNTS
        .iter()
        .any(|reserved| reserved.eq_ignore_ascii_case(account))
}

/// Validate and decode a hexadecimal ML-DSA-65 signature.
///
/// # Errors
///
/// Returns an error unless the value is exactly one ML-DSA-65 signature in
/// lowercase or uppercase hexadecimal.
pub fn parse_signature(value: &str) -> Result<Vec<u8>> {
    if value.len() != SIGNATURE_HEX_LEN {
        bail!("signature has the wrong length");
    }
    if !value.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("signature is not hexadecimal");
    }
    let bytes = hex::decode(value).context("signature is not hexadecimal")?;
    Signature::<MlDsa65>::try_from(bytes.as_slice())
        .map_err(|_| anyhow::anyhow!("signature encoding is invalid"))?;
    Ok(bytes)
}

/// Validate a challenge nonce: exactly 32 bytes in lowercase hexadecimal.
///
/// # Errors
///
/// Returns an error for any other shape.
pub fn validate_nonce(nonce: &str) -> Result<()> {
    if nonce.len() != 64 || !nonce.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')) {
        bail!("challenge nonce is invalid");
    }
    Ok(())
}

/// Validate a proof-of-work solution: 1 to 32 hexadecimal characters.
///
/// # Errors
///
/// Returns an error for empty, overlong, or non-hexadecimal solutions.
pub fn validate_pow_solution(solution: &str) -> Result<()> {
    if solution.is_empty() || solution.len() > 32 {
        bail!("proof-of-work solution has an invalid length");
    }
    if !solution.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("proof-of-work solution is not hexadecimal");
    }
    Ok(())
}

/// Registration possession message.
#[must_use]
pub fn registration_message(account: &str, nonce: &str, spki_sha256: &str) -> String {
    format!("{REGISTER_DOMAIN}\n{account}\n{nonce}\n{spki_sha256}")
}

/// Renewal possession message.
#[must_use]
pub fn renewal_message(account: &str, nonce: &str) -> String {
    format!("{RENEW_DOMAIN}\n{account}\n{nonce}")
}

/// Verify a possession proof against a raw ML-DSA-65 public key.
///
/// # Errors
///
/// Returns an error when the key or signature is malformed, or verification
/// fails.
pub fn verify_possession(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    let key = verifying_key(public_key)?;
    let signature = Signature::<MlDsa65>::try_from(signature)
        .map_err(|_| anyhow::anyhow!("signature encoding is invalid"))?;
    key.verify(message, &signature)
        .map_err(|_| anyhow::anyhow!("possession signature verification failed"))
}

/// Sign a message with a test key.
///
/// This is exposed for the registrar's own unit and integration tests.
///
/// # Errors
///
/// Returns an error if signing fails.
pub fn sign_with_key(key: &ml_dsa::SigningKey<MlDsa65>, message: &[u8]) -> Result<Vec<u8>> {
    key.try_sign(message)
        .map(|signature| signature.encode().to_vec())
        .map_err(|_| anyhow::anyhow!("signing failed"))
}

/// Public challenge request.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChallengeRequest {
    /// Account name.
    pub account: String,
}

/// Challenge returned by the signer and web service.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChallengeResponse {
    /// One-time nonce.
    pub nonce: String,
    /// Proof-of-work difficulty in leading zero bits.
    pub difficulty: u8,
    /// Expiry as a Unix timestamp.
    pub expires_at: i64,
}

/// Registration request accepted by the signer.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterRequest {
    /// Account name.
    pub account: String,
    /// ML-DSA-65 SubjectPublicKeyInfo PEM.
    pub spki_pem: String,
    /// Possession signature, hexadecimal.
    pub signature: String,
    /// Challenge nonce.
    pub nonce: String,
    /// Proof-of-work solution.
    pub pow_solution: String,
}

/// Renewal request accepted by the signer.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenewRequest {
    /// Account name.
    pub account: String,
    /// Challenge nonce.
    pub nonce: String,
    /// Possession signature, hexadecimal.
    pub signature: String,
}

/// Certificate issued by the signer.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuedCertificate {
    /// Account name.
    pub account: String,
    /// Client certificate PEM.
    pub certificate_pem: String,
    /// Lattice CA certificate PEM.
    pub ca_pem: String,
    /// `sha256:<hex>` fingerprint.
    pub fingerprint: String,
    /// Expiry as a Unix timestamp.
    pub expires_at: i64,
}

/// Error categories returned over the signer socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// The request was malformed or failed validation.
    BadRequest,
    /// The account exists or a global cap was reached.
    Conflict,
    /// A rate or interval limit was hit.
    RateLimited,
    /// The service is temporarily unavailable.
    Unavailable,
    /// An internal failure occurred.
    Internal,
}

/// Request sent from the web service to the signer over a Unix socket.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum SignerRequest {
    /// Request a one-time challenge.
    Challenge {
        /// Account name.
        account: String,
        /// Challenge purpose.
        purpose: Purpose,
    },
    /// Register a new account.
    Register {
        /// Account name.
        account: String,
        /// ML-DSA-65 SPKI PEM.
        spki_pem: String,
        /// Possession signature, hexadecimal.
        signature: String,
        /// Challenge nonce.
        nonce: String,
        /// Proof-of-work solution.
        pow_solution: String,
    },
    /// Renew an existing account.
    Renew {
        /// Account name.
        account: String,
        /// Challenge nonce.
        nonce: String,
        /// Possession signature, hexadecimal.
        signature: String,
    },
    /// Liveness check. Written with braces because serde ignores unknown
    /// fields on a unit variant despite `deny_unknown_fields`.
    Health {},
}

impl SignerRequest {
    /// Convert a registration request into a socket message.
    #[must_use]
    pub fn register(request: &RegisterRequest) -> Self {
        Self::Register {
            account: request.account.clone(),
            spki_pem: request.spki_pem.clone(),
            signature: request.signature.clone(),
            nonce: request.nonce.clone(),
            pow_solution: request.pow_solution.clone(),
        }
    }

    /// Convert a renewal request into a socket message.
    #[must_use]
    pub fn renew(request: &RenewRequest) -> Self {
        Self::Renew {
            account: request.account.clone(),
            nonce: request.nonce.clone(),
            signature: request.signature.clone(),
        }
    }
}

/// Response returned by the signer.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum SignerResponse {
    /// Challenge issued.
    Challenge {
        /// Challenge payload.
        challenge: ChallengeResponse,
    },
    /// Certificate issued.
    Issued {
        /// Issued certificate.
        certificate: IssuedCertificate,
    },
    /// Liveness response; braces for the same reason as
    /// [`SignerRequest::Health`].
    Healthy {},
    /// Error response.
    Error {
        /// Error category.
        code: ErrorCode,
        /// Safe, non-sensitive explanation.
        message: String,
    },
}

/// Public registration payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebRegisterRequest {
    /// Account name.
    pub account: String,
    /// ML-DSA-65 SubjectPublicKeyInfo PEM.
    pub spki_pem: String,
    /// Possession signature, hexadecimal.
    pub signature: String,
    /// Challenge nonce.
    pub nonce: String,
    /// Proof-of-work solution.
    pub pow_solution: String,
    /// Terms acceptance.
    pub accepted_terms: bool,
    /// Version of the terms the user accepted.
    pub terms_version: String,
    /// Honeypot field; must be empty.
    #[serde(default)]
    pub website: String,
}

impl WebRegisterRequest {
    /// Convert to the signer request.
    #[must_use]
    pub fn signer_request(&self) -> SignerRequest {
        SignerRequest::Register {
            account: self.account.clone(),
            spki_pem: self.spki_pem.clone(),
            signature: self.signature.clone(),
            nonce: self.nonce.clone(),
            pow_solution: self.pow_solution.clone(),
        }
    }
}

/// Public renewal payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebRenewRequest {
    /// Account name.
    pub account: String,
    /// Challenge nonce.
    pub nonce: String,
    /// Possession signature, hexadecimal.
    pub signature: String,
}

impl WebRenewRequest {
    /// Convert to the signer request.
    #[must_use]
    pub fn signer_request(&self) -> SignerRequest {
        SignerRequest::Renew {
            account: self.account.clone(),
            nonce: self.nonce.clone(),
            signature: self.signature.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use ml_dsa::{Keypair, SigningKey};

    #[test]
    fn a_reserved_administrative_name_is_not_publicly_registerable() {
        assert!(is_reserved("admin"));
        assert!(is_reserved("Admin"));
        assert!(!is_reserved("alice"));
    }

    #[test]
    fn an_account_with_path_or_subject_metacharacters_is_rejected() {
        assert!(validate_account("../../etc/passwd").is_err());
        assert!(validate_account("ali/ce").is_err());
        assert!(validate_account("alice").is_ok());
    }

    #[test]
    fn an_spki_is_canonicalized_and_hashed_without_the_private_key() {
        let key = SigningKey::<MlDsa65>::from_seed(&[3_u8; 32].into());
        let pem = key
            .verifying_key()
            .to_public_key_pem(LineEnding::LF)
            .unwrap();
        let parsed = parse_spki_pem(&pem).unwrap();
        assert_eq!(parsed.raw.len(), 1952);
        assert_eq!(parsed.spki_sha256.len(), 64);
        assert!(parsed.pem.contains("BEGIN PUBLIC KEY"));
    }

    #[test]
    fn a_possession_proof_verifies_only_for_the_exact_domain_separated_message() {
        let key = SigningKey::<MlDsa65>::from_seed(&[4_u8; 32].into());
        let public = key.verifying_key().encode().to_vec();
        let message = registration_message("alice", "abcd", "0011");
        let signature = sign_with_key(&key, message.as_bytes()).unwrap();
        verify_possession(&public, message.as_bytes(), &signature).unwrap();
        assert!(verify_possession(&public, b"lattice-renew-v1\nalice\nabcd", &signature).is_err());
    }

    #[test]
    fn a_malformed_signature_length_is_rejected_before_decoding() {
        assert!(parse_signature("00").is_err());
        assert!(parse_signature(&"zz".repeat(SIGNATURE_LEN)).is_err());
    }

    fn assert_refused<T: std::fmt::Debug>(result: Result<T>, reason: &str, case: &str) {
        let error = result.expect_err(case);
        assert!(error.to_string().contains(reason), "{case}: {error}");
    }

    fn public_pem() -> String {
        SigningKey::<MlDsa65>::from_seed(&[3_u8; 32].into())
            .verifying_key()
            .to_public_key_pem(LineEnding::LF)
            .unwrap()
    }

    #[test]
    fn every_malformed_account_name_is_refused_with_its_reason() {
        let length = "between 1 and 64";
        let grammar = "may only contain ASCII";
        let start = "must not start with";
        for (account, reason) in [
            (String::new(), length),
            ("a".repeat(65), length),
            // 33 two-byte characters: the limit counts bytes.
            ("\u{e9}".repeat(33), length),
            // Cyrillic look-alike of `alice`.
            ("\u{430}lice".to_owned(), grammar),
            (".alice".to_owned(), start),
            ("-alice".to_owned(), start),
            ("..".to_owned(), start),
        ] {
            assert_refused(validate_account(&account), reason, &account);
        }
        for account in ["a", "_a", "a.-_Z9", &"a".repeat(64)] {
            assert!(validate_account(account).is_ok(), "{account}");
        }
    }

    #[test]
    fn only_the_documented_characters_are_accepted_in_an_account_name() {
        for byte in 0_u8..=255 {
            let character = char::from(byte);
            let accepted =
                character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_');
            let result = validate_account(&format!("a{character}b"));
            assert_eq!(result.is_ok(), accepted, "{character:?}");
        }
    }

    #[test]
    fn every_reserved_name_is_matched_in_any_case_but_near_misses_are_not() {
        for name in RESERVED_ACCOUNTS {
            assert!(is_reserved(name));
            assert!(is_reserved(&name.to_ascii_uppercase()));
            assert!(!is_reserved(&format!("{name}1")));
        }
        assert!(!is_reserved(""));
        assert!(!is_reserved(" admin"));
    }

    #[test]
    fn a_public_key_that_is_not_one_ml_dsa_65_spki_pem_is_refused() {
        let size = "invalid size";
        let kind = "not an ML-DSA-65 SubjectPublicKeyInfo";
        let valid = public_pem();
        let weaker = SigningKey::<ml_dsa::MlDsa44>::from_seed(&[3_u8; 32].into())
            .verifying_key()
            .to_public_key_pem(LineEnding::LF)
            .unwrap();
        let other = SigningKey::<ml_dsa::MlDsa87>::from_seed(&[3_u8; 32].into())
            .verifying_key()
            .to_public_key_pem(LineEnding::LF)
            .unwrap();
        let ed25519 = "-----BEGIN PUBLIC KEY-----\n\
             MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=\n\
             -----END PUBLIC KEY-----\n";
        let mut truncated: Vec<&str> = valid.lines().collect();
        truncated.remove(3);
        for (case, pem, reason) in [
            ("empty", String::new(), size),
            ("one byte too large", "a".repeat(MAX_SPKI_PEM + 1), size),
            ("garbage of maximum size", "a".repeat(MAX_SPKI_PEM), kind),
            (
                "another label",
                valid.replace("PUBLIC KEY", "PRIVATE KEY"),
                kind,
            ),
            (
                "no footer",
                valid.replace("-----END PUBLIC KEY-----", ""),
                kind,
            ),
            ("a missing line", truncated.join("\n"), kind),
            ("not base64", valid.replacen("MII", "M!I", 1), kind),
            ("an embedded NUL", valid.replacen("MII", "M\0I", 1), kind),
            ("non-ASCII", valid.replacen("MII", "M\u{e9}", 1), kind),
            ("two keys", format!("{valid}{valid}"), kind),
            ("ML-DSA-44", weaker, kind),
            ("ML-DSA-87", other, kind),
            ("Ed25519", ed25519.to_owned(), kind),
        ] {
            assert_refused(parse_spki_pem(&pem), reason, case);
        }
        assert!(parse_spki_pem(&valid).is_ok());
    }

    #[test]
    fn a_stored_key_of_any_other_length_is_refused() {
        for length in [0, 1, 1312, 1951, 1953, 2592] {
            let error = verifying_key(&vec![0_u8; length]).err().unwrap();
            assert!(error.to_string().contains("wrong length"), "{length}");
        }
        assert!(verifying_key(&[0_u8; 1952]).is_ok());
    }

    #[test]
    fn every_malformed_signature_text_is_refused_with_its_reason() {
        let length = "wrong length";
        let hexadecimal = "not hexadecimal";
        for (case, value, reason) in [
            ("empty", String::new(), length),
            ("one digit short", "0".repeat(SIGNATURE_HEX_LEN - 1), length),
            ("one digit long", "0".repeat(SIGNATURE_HEX_LEN + 1), length),
            ("non-hex", "g".repeat(SIGNATURE_HEX_LEN), hexadecimal),
            (
                "a trailing newline",
                format!("{}\n", "0".repeat(SIGNATURE_HEX_LEN - 1)),
                hexadecimal,
            ),
            (
                "an embedded NUL",
                format!("\0{}", "0".repeat(SIGNATURE_HEX_LEN - 1)),
                hexadecimal,
            ),
            ("non-ASCII", "\u{e9}".repeat(SIGNATURE_LEN), hexadecimal),
            (
                "impossible hint encoding",
                "f".repeat(SIGNATURE_HEX_LEN),
                "encoding is invalid",
            ),
        ] {
            assert_refused(parse_signature(&value), reason, case);
        }
        let key = SigningKey::<MlDsa65>::from_seed(&[4_u8; 32].into());
        let valid = hex::encode(sign_with_key(&key, b"message").unwrap());
        assert!(parse_signature(&valid).is_ok());
        assert!(parse_signature(&valid.to_ascii_uppercase()).is_ok());
    }

    #[test]
    fn a_nonce_that_is_not_64_lowercase_hexadecimal_digits_is_refused() {
        for nonce in [
            String::new(),
            "a".repeat(63),
            "a".repeat(65),
            "A".repeat(64),
            "g".repeat(64),
            "\u{e9}".repeat(32),
            format!("{}\n", "a".repeat(63)),
            format!("{}\0", "a".repeat(63)),
            format!(" {}", "a".repeat(63)),
        ] {
            assert_refused(validate_nonce(&nonce), "nonce is invalid", &nonce);
        }
        assert!(validate_nonce(&"0123456789abcdef".repeat(4)).is_ok());
    }

    #[test]
    fn a_proof_of_work_solution_outside_its_grammar_is_refused() {
        for (solution, reason) in [
            (String::new(), "invalid length"),
            ("0".repeat(33), "invalid length"),
            ("g".to_owned(), "not hexadecimal"),
            ("\u{e9}".to_owned(), "not hexadecimal"),
            ("0\r\n".to_owned(), "not hexadecimal"),
            ("\0".to_owned(), "not hexadecimal"),
        ] {
            assert_refused(validate_pow_solution(&solution), reason, &solution);
        }
        assert!(validate_pow_solution("0").is_ok());
        assert!(validate_pow_solution(&"fF".repeat(16)).is_ok());
    }

    #[test]
    fn a_possession_proof_with_a_wrong_key_message_or_signature_is_refused() {
        let key = SigningKey::<MlDsa65>::from_seed(&[4_u8; 32].into());
        let public = key.verifying_key().encode().to_vec();
        let other = SigningKey::<MlDsa65>::from_seed(&[5_u8; 32].into())
            .verifying_key()
            .encode()
            .to_vec();
        let signature = sign_with_key(&key, b"message").unwrap();
        let mut flipped = signature.clone();
        flipped[0] ^= 1;
        let mut long = signature.clone();
        long.push(0);
        let failed = "verification failed";
        let encoding = "encoding is invalid";
        for (case, public, message, signature, reason) in [
            (
                "another key",
                &other[..],
                &b"message"[..],
                &signature[..],
                failed,
            ),
            (
                "a short key",
                &public[1..],
                b"message",
                &signature,
                "wrong length",
            ),
            ("no key", &[], b"message", &signature, "wrong length"),
            ("another message", &public, b"massage", &signature, failed),
            ("an empty message", &public, b"", &signature, failed),
            ("a flipped bit", &public, b"message", &flipped, failed),
            ("no signature", &public, b"message", &[], encoding),
            (
                "a short signature",
                &public,
                b"message",
                &signature[1..],
                encoding,
            ),
            ("a long signature", &public, b"message", &long, encoding),
        ] {
            assert_refused(verify_possession(public, message, signature), reason, case);
        }
        verify_possession(&public, b"message", &signature).unwrap();
    }

    fn assert_json_refused<T: serde::de::DeserializeOwned + std::fmt::Debug>(
        cases: &[(&str, &str)],
    ) {
        for (text, reason) in cases {
            let error = serde_json::from_str::<T>(text).expect_err(text);
            assert!(error.to_string().contains(reason), "{text}: {error}");
        }
    }

    #[test]
    fn public_payloads_with_missing_unknown_repeated_or_mistyped_fields_are_refused() {
        assert_json_refused::<ChallengeRequest>(&[
            ("", "EOF"),
            ("{", "EOF"),
            ("null", "invalid type"),
            ("{}", "missing field `account`"),
            (r#"{"account":1}"#, "invalid type"),
            (r#"{"account":null}"#, "invalid type"),
            (r#"{"account":"a","x":1}"#, "unknown field `x`"),
            (r#"{"account":"a","account":"b"}"#, "duplicate field"),
            (r#"{"account":"a"} {}"#, "trailing characters"),
            (r#"{"account":"\ud800"}"#, "hex escape"),
        ]);
        assert!(serde_json::from_str::<ChallengeRequest>(r#"{"account":"a"}"#).is_ok());

        assert_json_refused::<WebRenewRequest>(&[
            (
                r#"{"account":"a","nonce":"n"}"#,
                "missing field `signature`",
            ),
            (
                r#"{"account":"a","nonce":"n","signature":"s","purpose":"renew"}"#,
                "unknown field `purpose`",
            ),
            (
                r#"{"account":"a","nonce":["n"],"signature":"s"}"#,
                "invalid type",
            ),
        ]);

        let valid = serde_json::json!({
            "account": "a", "spki_pem": "p", "signature": "s", "nonce": "n",
            "pow_solution": "0", "accepted_terms": true, "terms_version": "1",
        });
        assert!(serde_json::from_value::<WebRegisterRequest>(valid.clone()).is_ok());
        for field in valid.as_object().unwrap().keys() {
            let mut missing = valid.clone();
            missing.as_object_mut().unwrap().remove(field);
            let error = serde_json::from_value::<WebRegisterRequest>(missing).unwrap_err();
            assert!(error.to_string().contains("missing field"), "{field}");
            let mut mistyped = valid.clone();
            mistyped[field] = serde_json::json!(1);
            let error = serde_json::from_value::<WebRegisterRequest>(mistyped).unwrap_err();
            assert!(error.to_string().contains("invalid type"), "{field}");
        }
        let mut unknown = valid;
        unknown["days"] = serde_json::json!(3650);
        let error = serde_json::from_value::<WebRegisterRequest>(unknown).unwrap_err();
        assert!(error.to_string().contains("unknown field `days`"));
    }

    #[test]
    fn signer_requests_outside_the_protocol_are_refused() {
        assert_json_refused::<SignerRequest>(&[
            ("{}", "missing field `op`"),
            (r#"{"op":"revoke","account":"a"}"#, "unknown variant"),
            (r#"{"op":"Health"}"#, "unknown variant"),
            (r#"{"op":"health","x":1}"#, "unknown field `x`"),
            (
                r#"{"op":"challenge","account":"a"}"#,
                "missing field `purpose`",
            ),
            (
                r#"{"op":"challenge","account":"a","purpose":"revoke"}"#,
                "unknown variant",
            ),
            (
                r#"{"op":"renew","account":"a","nonce":"n","signature":"s","days":1}"#,
                "unknown field `days`",
            ),
            (r#"{"op":"register","account":"a"}"#, "missing field"),
        ]);
        assert!(serde_json::from_str::<SignerRequest>(r#"{"op":"health"}"#).is_ok());
        assert_eq!(
            serde_json::to_string(&SignerRequest::Health {}).unwrap(),
            r#"{"op":"health"}"#
        );
    }

    #[test]
    fn signer_responses_outside_the_protocol_are_refused() {
        assert_json_refused::<SignerResponse>(&[
            ("{}", "missing field `status`"),
            (r#"{"status":"ok"}"#, "unknown variant"),
            (r#"{"status":"healthy","x":1}"#, "unknown field `x`"),
            (r#"{"status":"issued"}"#, "missing field `certificate`"),
            (
                r#"{"status":"error","code":"fatal","message":"m"}"#,
                "unknown variant",
            ),
            (
                r#"{"status":"challenge","challenge":{"nonce":"n","difficulty":256,"expires_at":1}}"#,
                "invalid value",
            ),
            (
                r#"{"status":"challenge","challenge":{"nonce":"n","difficulty":-1,"expires_at":1}}"#,
                "invalid value",
            ),
            (
                r#"{"status":"challenge","challenge":{"nonce":"n","difficulty":1,"expires_at":9223372036854775808}}"#,
                "invalid value",
            ),
            (
                r#"{"status":"challenge","challenge":{"nonce":"n","difficulty":1,"expires_at":1.5}}"#,
                "invalid type",
            ),
        ]);
        assert_eq!(
            serde_json::to_string(&SignerResponse::Healthy {}).unwrap(),
            r#"{"status":"healthy"}"#
        );
        assert!(serde_json::from_str::<SignerResponse>(r#"{"status":"healthy"}"#).is_ok());
    }
}
