//! Proof of work for creating a transfer.
//!
//! The server issues a challenge, and the client searches for an 8-byte nonce such that
//! `SHA-256("runedrop/v1/pow" ‖ 0x00 ‖ challenge ‖ nonce)` starts with at least `difficulty` zero
//! bits. Solving takes about 2^`difficulty` hashes on average and verifying takes one. A single
//! upload hardly notices the cost, but it adds up for anyone creating transfers in bulk.
//!
//! This protects the service from abuse and plays no part in protecting files. The server picks
//! the difficulty; it is not fixed by the protocol version.

use sha2::{Digest, Sha256};

/// Length of a solution, in bytes.
pub const NONCE_LEN: usize = 8;

/// Highest difficulty that [`solve`] attempts and [`verify`] accepts. 2^32 hashes already take
/// minutes; anything higher is a misconfiguration or an attempt to drain the client's battery.
pub const MAX_DIFFICULTY: u8 = 32;

const LABEL: &[u8] = b"runedrop/v1/pow\0";

/// Number of leading zero bits in `digest`.
fn zero_bits(digest: &[u8]) -> u32 {
    let mut bits = 0;
    for byte in digest {
        bits += byte.leading_zeros();
        if *byte != 0 {
            break;
        }
    }
    bits
}

/// Hasher state after the label and the challenge.
fn keyed(challenge: &[u8]) -> Sha256 {
    Sha256::new().chain_update(LABEL).chain_update(challenge)
}

/// Returns whether `nonce` solves `challenge` at `difficulty`. Always false above
/// [`MAX_DIFFICULTY`].
pub fn verify(challenge: &[u8], nonce: &[u8; NONCE_LEN], difficulty: u8) -> bool {
    difficulty <= MAX_DIFFICULTY
        && zero_bits(&keyed(challenge).chain_update(nonce).finalize()) >= u32::from(difficulty)
}

/// Finds the first nonce, counting up from zero, that solves `challenge`.
///
/// Returns `None` if `difficulty` is above [`MAX_DIFFICULTY`], so a server cannot make the
/// client work without bound.
pub fn solve(challenge: &[u8], difficulty: u8) -> Option<[u8; NONCE_LEN]> {
    if difficulty > MAX_DIFFICULTY {
        return None;
    }
    let base = keyed(challenge);
    (0u64..).map(u64::to_be_bytes).find(|nonce| {
        zero_bits(&base.clone().chain_update(nonce).finalize()) >= u32::from(difficulty)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_leading_zero_bits() {
        assert_eq!(zero_bits(&[0x80, 0]), 0);
        assert_eq!(zero_bits(&[0x01, 0]), 7);
        assert_eq!(zero_bits(&[0, 0x10, 0]), 11);
        assert_eq!(zero_bits(&[0, 0]), 16);
    }

    #[test]
    fn a_solution_verifies_and_is_bound_to_its_challenge() {
        for difficulty in [0, 1, 8, 12] {
            let nonce = solve(b"challenge", difficulty).unwrap();
            assert!(verify(b"challenge", &nonce, difficulty));
        }
        let nonce = solve(b"challenge", 12).unwrap();
        // It shouldn't also solve another challenge (a 1 in 4096 chance).
        assert!(!verify(b"another challenge", &nonce, 12));
        // Nor a much higher difficulty.
        assert!(!verify(b"challenge", &nonce, 32));
    }

    #[test]
    fn the_work_is_bounded() {
        assert_eq!(solve(b"challenge", MAX_DIFFICULTY + 1), None);
        assert!(!verify(b"challenge", &[0; 8], MAX_DIFFICULTY + 1));
        assert!(!verify(b"challenge", &[0; 8], 255));
    }

    #[test]
    fn known_answer() {
        // Pins SHA-256("runedrop/v1/pow" ‖ 0x00 ‖ challenge ‖ nonce), with nonces tried from
        // zero upwards as 8-byte big-endian integers.
        assert_eq!(solve(b"runedrop", 16), Some(KNOWN));
        assert!(verify(b"runedrop", &KNOWN, 16));
    }

    /// Computed independently with Python's hashlib, not with this code.
    const KNOWN: [u8; 8] = [0, 0, 0, 0, 0, 0, 8, 177];
}
