//! Human-readable acceptance tests for operator password storage.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use ircd_core::auth::{hash_password, is_valid_hash, verify_password};

/// Replace one `$`-separated field of a PHC string.
fn with_field(hash: &str, index: usize, value: &str) -> String {
    let mut parts: Vec<&str> = hash.split('$').collect();
    parts[index] = value;
    parts.join("$")
}

#[test]
fn argon2id_hash_verifies_the_correct_password() {
    let hash = hash_password("correct horse battery staple").unwrap();
    assert!(hash.starts_with("$argon2id$"));
    assert!(verify_password("correct horse battery staple", &hash).unwrap());
}

#[test]
fn argon2id_hash_rejects_a_wrong_password() {
    let hash = hash_password("correct horse battery staple").unwrap();
    assert!(!verify_password("Tr0ub4dor&3", &hash).unwrap());
}

#[test]
fn hashes_are_salted_and_differ_between_calls() {
    let first = hash_password("same password").unwrap();
    let second = hash_password("same password").unwrap();
    assert_ne!(
        first, second,
        "a fixed salt would make rainbow tables cheap"
    );
    assert!(verify_password("same password", &first).unwrap());
    assert!(verify_password("same password", &second).unwrap());
}

#[test]
fn malformed_hash_is_reported_as_an_error_not_a_panic() {
    assert!(verify_password("anything", "not-a-phc-string").is_err());
    assert!(verify_password("anything", "$argon2id$v=19$bogus").is_err());
}

#[test]
fn empty_password_is_rejected_before_hashing() {
    assert!(hash_password("").is_err());
}

#[test]
fn a_configuration_hash_must_keep_argon2id_cost_parameters_above_the_floor() {
    let hash = hash_password("correct horse battery staple").unwrap();
    assert!(
        is_valid_hash(&hash),
        "the generated hash must be acceptable"
    );

    for weak in ["m=8,t=2,p=1", "m=19456,t=1,p=1", "m=19456,t=2,p=0"] {
        assert!(
            !is_valid_hash(&with_field(&hash, 3, weak)),
            "weak parameters {weak} must fail closed"
        );
    }
}

#[test]
fn a_configuration_hash_must_use_argon2id_not_another_argon2_variant() {
    let hash = hash_password("correct horse battery staple").unwrap();
    assert!(
        !is_valid_hash(&with_field(&hash, 1, "argon2i")),
        "a non-Argon2id PHC identifier must be rejected"
    );
}
