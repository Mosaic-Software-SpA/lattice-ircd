//! Proof-of-work challenge generation and verification.

use anyhow::{Result, bail};
use sha2::{Digest, Sha256};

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
}
