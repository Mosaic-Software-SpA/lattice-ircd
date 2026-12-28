//! Proof-of-work challenge generation and verification.

use anyhow::{Result, bail};
use sha2::{Digest, Sha256};

use crate::hex;
use crate::protocol::validate_pow_solution;

/// Maximum supported difficulty in leading zero bits.
pub const MAX_DIFFICULTY: u8 = 28;

/// Generate a 32-byte random nonce in lowercase hexadecimal.
///
/// # Errors
///
/// Returns an error when the operating system cannot supply randomness.
pub fn generate_nonce() -> Result<String> {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes)
        .map_err(|error| anyhow::anyhow!("cannot read randomness: {error}"))?;
    Ok(hex::encode(bytes))
}

/// Hash the account, nonce, and solution for proof of work.
#[must_use]
pub fn pow_digest(account: &str, nonce: &str, solution: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(account.as_bytes());
    hasher.update(b":");
    hasher.update(nonce.as_bytes());
    hasher.update(b":");
    hasher.update(solution.as_bytes());
    hasher.finalize().into()
}

/// Count leading zero bits in a digest.
#[must_use]
pub fn leading_zero_bits(digest: &[u8]) -> u32 {
    let mut count = 0_u32;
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

/// Verify a proof-of-work solution.
///
/// # Errors
///
/// Returns an error when the difficulty is unsupported or the solution is
/// malformed.
pub fn verify(account: &str, nonce: &str, solution: &str, difficulty: u8) -> Result<bool> {
    if difficulty > MAX_DIFFICULTY {
        bail!("proof-of-work difficulty is unsupported");
    }
    validate_pow_solution(solution)?;
    Ok(leading_zero_bits(&pow_digest(account, nonce, solution)) >= u32::from(difficulty))
}

/// Find a solution at `difficulty`; used by tests and tooling.
///
/// # Errors
///
/// Returns an error when the difficulty is unsupported.
pub fn solve(account: &str, nonce: &str, difficulty: u8) -> Result<String> {
    if difficulty > MAX_DIFFICULTY {
        bail!("proof-of-work difficulty is unsupported");
    }
    for counter in 0_u64..=u64::MAX {
        let solution = format!("{counter:x}");
        if leading_zero_bits(&pow_digest(account, nonce, &solution)) >= u32::from(difficulty) {
            return Ok(solution);
        }
    }
    bail!("no proof-of-work solution found")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn a_solution_found_by_the_solver_is_accepted_and_a_different_solution_is_not_guaranteed() {
        let nonce = "a".repeat(64);
        let solution = solve("alice", &nonce, 8).unwrap();
        assert!(verify("alice", &nonce, &solution, 8).unwrap());
        assert!(!verify("mallory", &nonce, &solution, 8).unwrap_or(false));
    }

    #[test]
    fn leading_zero_bits_are_counted_across_byte_boundaries() {
        assert_eq!(leading_zero_bits(&[0, 0, 0x0f, 0xff]), 20);
        assert_eq!(leading_zero_bits(&[0x80]), 0);
    }

    #[test]
    fn malformed_solutions_and_unsupported_difficulties_are_rejected() {
        assert!(verify("alice", &"a".repeat(64), "", 8).is_err());
        assert!(verify("alice", &"a".repeat(64), "zz", 8).is_err());
        assert!(verify("alice", &"a".repeat(64), "ff", 29).is_err());
    }

    #[test]
    fn generated_nonces_are_32_random_bytes_in_hexadecimal() {
        let first = generate_nonce().unwrap();
        let second = generate_nonce().unwrap();
        assert_eq!(first.len(), 64);
        assert_ne!(first, second);
        assert!(first.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn every_malformed_solution_or_unsupported_difficulty_is_refused_with_its_reason() {
        let nonce = "a".repeat(64);
        let long = "a".repeat(33);
        let cases = [
            ("", 8, "invalid length"),
            (long.as_str(), 8, "invalid length"),
            ("g", 8, "not hexadecimal"),
            ("0x1", 8, "not hexadecimal"),
            (" 1", 8, "not hexadecimal"),
            ("-1", 8, "not hexadecimal"),
            ("1\0", 8, "not hexadecimal"),
            ("1\r\n", 8, "not hexadecimal"),
            ("\u{e9}", 8, "not hexadecimal"),
            ("\u{ff11}", 8, "not hexadecimal"),
            ("1", MAX_DIFFICULTY + 1, "difficulty is unsupported"),
            ("1", u8::MAX, "difficulty is unsupported"),
        ];
        for (solution, difficulty, reason) in cases {
            let error = verify("alice", &nonce, solution, difficulty).unwrap_err();
            assert!(
                error.to_string().contains(reason),
                "{solution:?} at {difficulty}: {error}"
            );
        }
        assert!(verify("alice", &nonce, &"a".repeat(32), 0).unwrap());
        assert!(verify("alice", &nonce, "1", MAX_DIFFICULTY).is_ok());
    }

    #[test]
    fn a_solution_with_too_little_work_is_refused() {
        let nonce = "a".repeat(64);
        let solution = solve("alice", &nonce, 8).unwrap();
        let bits = leading_zero_bits(&pow_digest("alice", &nonce, &solution));
        let exact = u8::try_from(bits).unwrap();
        assert!(verify("alice", &nonce, &solution, exact).unwrap());
        assert!(!verify("alice", &nonce, &solution, exact + 1).unwrap());
    }

    #[test]
    fn a_solution_is_worthless_for_another_account_or_nonce() {
        let nonce = "a".repeat(64);
        let solution = solve("alice", &nonce, 12).unwrap();
        assert!(verify("alice", &nonce, &solution, 12).unwrap());
        assert!(!verify("Alice", &nonce, &solution, 12).unwrap());
        assert!(!verify("alice", &"b".repeat(64), &solution, 12).unwrap());
    }

    #[test]
    fn the_solver_refuses_an_unsupported_difficulty_instead_of_searching_forever() {
        for difficulty in [MAX_DIFFICULTY + 1, u8::MAX] {
            let error = solve("alice", "nonce", difficulty).unwrap_err();
            assert!(error.to_string().contains("difficulty is unsupported"));
        }
    }

    #[test]
    fn an_empty_or_all_zero_digest_has_a_defined_bit_count() {
        assert_eq!(leading_zero_bits(&[]), 0);
        assert_eq!(leading_zero_bits(&[0; 32]), 256);
    }
}
