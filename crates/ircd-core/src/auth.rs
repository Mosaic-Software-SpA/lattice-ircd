//! Password hashing and verification for operator credentials.
//!
//! Operator passwords are stored as Argon2id PHC strings. Verification is
//! delegated to the password-hash implementation, which compares the derived
//! key in constant time.

use argon2::Argon2;
use argon2::password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash};
use thiserror::Error;

/// Errors produced while hashing or verifying operator passwords.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum AuthError {
    /// The caller supplied an empty password.
    #[error("password must not be empty")]
    EmptyPassword,
    /// The password could not be hashed (for example, entropy failure).
    #[error("password hashing failed")]
    HashingFailed,
    /// The stored hash is not a valid PHC string.
    #[error("stored password hash is malformed")]
    MalformedHash,
}

/// Hash an operator password with Argon2id and a fresh random salt.
///
/// # Errors
///
/// Returns [`AuthError::EmptyPassword`] for an empty password and
/// [`AuthError::HashingFailed`] if the hash could not be produced.
pub fn hash_password(password: &str) -> Result<String, AuthError> {
    if password.is_empty() {
        return Err(AuthError::EmptyPassword);
    }
    Argon2::default()
        .hash_password(password.as_bytes())
        .map(|hash| hash.to_string())
        .map_err(|_| AuthError::HashingFailed)
}

/// Minimum Argon2id memory cost accepted from configuration: 19 MiB.
const MIN_MEMORY_COST_KIB: u32 = 19 * 1024;
/// Minimum Argon2id time cost accepted from configuration.
const MIN_TIME_COST: u32 = 2;
/// Minimum Argon2id parallelism accepted from configuration.
const MIN_PARALLELISM: u32 = 1;

/// Return whether `encoded_hash` is an acceptable Argon2id PHC hash.
///
/// This is used at configuration load time. It rejects malformed strings, other
/// Argon2 variants, and Argon2id hashes whose cost parameters were edited below
/// the OWASP baseline, so a hand-written configuration cannot silently weaken
/// operator password storage.
#[must_use]
pub fn is_valid_hash(encoded_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(encoded_hash) else {
        return false;
    };
    if parsed.algorithm.as_str() != "argon2id" {
        return false;
    }
    let Ok(params) = argon2::Params::try_from(&parsed) else {
        return false;
    };
    params.m_cost() >= MIN_MEMORY_COST_KIB
        && params.t_cost() >= MIN_TIME_COST
        && params.p_cost() >= MIN_PARALLELISM
}

/// Verify a password against a stored Argon2id PHC string.
///
/// Returns `Ok(false)` for a well-formed hash that does not match, and an
/// error only when the stored hash itself is unusable. A malformed hash is
/// never treated as a successful authentication.
///
/// # Errors
///
/// Returns [`AuthError::MalformedHash`] when `encoded_hash` is not a valid
/// PHC password hash.
pub fn verify_password(password: &str, encoded_hash: &str) -> Result<bool, AuthError> {
    let parsed = PasswordHash::new(encoded_hash).map_err(|_| AuthError::MalformedHash)?;
    match Argon2::default().verify_password(password.as_bytes(), &parsed) {
        Ok(()) => Ok(true),
        Err(argon2::password_hash::Error::PasswordInvalid) => Ok(false),
        Err(_) => Err(AuthError::MalformedHash),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hash with chosen costs; the values are cheap unless a test needs more.
    fn encoded(algorithm: &str, m: u32, t: u32, p: u32) -> String {
        format!(
            "${algorithm}$v=19$m={m},t={t},p={p}$c29tZXNhbHRzb21lc2FsdA$\
             MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE"
        )
    }

    #[test]
    fn an_empty_password_is_never_hashed() {
        assert_eq!(hash_password(""), Err(AuthError::EmptyPassword));
    }

    #[test]
    fn hashes_that_are_malformed_too_weak_or_not_argon2id_are_not_valid() {
        assert!(is_valid_hash(&encoded("argon2id", 19 * 1024, 2, 1)));
        let good = encoded("argon2id", 19 * 1024, 2, 1);
        for bad in [
            String::new(),
            "plaintext".to_owned(),
            "$".to_owned(),
            "$argon2id$".to_owned(),
            "5f4dcc3b5aa765d61d8327deb882cf99".to_owned(),
            "$2b$12$abcdefghijklmnopqrstuv".to_owned(),
            encoded("argon2i", 19 * 1024, 2, 1),
            encoded("argon2d", 19 * 1024, 2, 1),
            encoded("sha256", 19 * 1024, 2, 1),
            encoded("argon2id", 19 * 1024 - 1, 2, 1),
            encoded("argon2id", 19 * 1024, 1, 1),
            encoded("argon2id", 19 * 1024, 2, 0),
            encoded("argon2id", 0, 0, 0),
            good.replace("m=19456", "m=99999999999"),
            good.replace("m=19456", "m=abc"),
            format!(" {good}"),
            format!("{good}\n"),
            format!("{good}\0"),
            good.replace('$', "\u{ff04}"),
        ] {
            assert!(!is_valid_hash(&bad), "{bad:?} must not be accepted");
        }
    }

    #[test]
    fn verification_separates_a_wrong_password_from_a_broken_hash() {
        let hash = hash_password("correct horse").unwrap();
        assert_eq!(verify_password("correct horse", &hash), Ok(true));
        for wrong in [
            "",
            "Correct horse",
            "correct horse ",
            "correct horse\0",
            "\u{fffd}",
        ] {
            assert_eq!(verify_password(wrong, &hash), Ok(false), "{wrong:?}");
        }
        for broken in [
            "",
            "correct horse",
            "$argon2id$",
            "$argon2id$v=19$m=8,t=1,p=1",
        ] {
            assert_ne!(
                verify_password("correct horse", broken),
                Ok(true),
                "{broken:?}"
            );
        }
        assert_eq!(
            verify_password("x", "not a hash"),
            Err(AuthError::MalformedHash)
        );
    }
}
