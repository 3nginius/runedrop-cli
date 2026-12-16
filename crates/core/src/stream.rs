//! File content encryption: a stream of 1 MiB chunks, each sealed with AES-256-GCM, following the
//! STREAM construction of Hoang, Reyhanitabar, Rogaway and Vizár.
//!
//! A chunk's nonce encodes its position and whether it is the final chunk:
//!
//! ```text
//! nonce (12 bytes) = chunk index, 11 bytes big-endian ‖ 0x01 if last else 0x00
//! ```
//!
//! This makes the stream tamper-evident as a whole, not just per chunk. A chunk moved to another
//! position, a missing chunk, a truncated stream or data appended after the end all fail to
//! decrypt. Nonces never repeat because each content key encrypts exactly one stream and each
//! position is sealed once.
//!
//! **Never seal the same position twice with different data.** A retry must resend the bytes
//! already produced, and a restarted upload must start a new transfer with a new key.
//!
//! In the browser, bulk encryption uses WebCrypto's hardware-accelerated AES-GCM with keys and
//! nonces from this module. The functions here are the reference implementation it is tested
//! against, and what native code uses.

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead, Payload};

use crate::Error;
use crate::kdf::KEY_LEN;
use crate::sealed::{self, NONCE_LEN, TAG_LEN};

/// Plaintext bytes in every chunk except the last (1 MiB).
pub const CHUNK_SIZE: usize = 1 << 20;
/// Stored size of a full chunk: the plaintext plus the 16-byte tag.
pub const SEALED_CHUNK_SIZE: usize = CHUNK_SIZE + TAG_LEN;
/// Protocol limit on a transfer's plaintext size (100 GiB). The server may enforce a lower
/// limit, for example for accounts without a paid plan.
pub const MAX_PLAINTEXT_BYTES: u64 = 100 << 30;
/// Largest plaintext uploaded in parts of [`CHUNKS_PER_PART`] chunks (50 GiB, or 6400 parts).
///
/// Larger transfers use parts twice that size, so 100 GiB is also 6400 parts, within the
/// 10,000-part limit of the object store's multipart upload. Transfers up to this size keep the
/// part size they had before larger transfers were allowed, so an upload started by a page
/// loaded before that change still lines up.
pub const SMALL_PARTS_UP_TO: u64 = 50 << 30;
/// Sealed chunks per upload part, for transfers up to [`SMALL_PARTS_UP_TO`].
pub const CHUNKS_PER_PART: usize = 8;

/// Size in bytes of every upload part except the last, for a transfer whose stored size is
/// `sealed`. Multipart uploads require all parts but the last to be the same size.
pub const fn part_size(sealed: u64) -> u64 {
    let small = SMALL_PARTS_UP_TO + SMALL_PARTS_UP_TO / CHUNK_SIZE as u64 * TAG_LEN as u64;
    let chunks = if sealed <= small {
        CHUNKS_PER_PART
    } else {
        2 * CHUNKS_PER_PART
    };
    (chunks * SEALED_CHUNK_SIZE) as u64
}

/// Number of chunks for a plaintext of `plaintext_len` bytes. An empty plaintext is one empty
/// chunk, so even an empty stream carries an authentication tag.
pub fn chunk_count(plaintext_len: u64) -> u64 {
    plaintext_len.div_ceil(CHUNK_SIZE as u64).max(1)
}

/// Stored size of a plaintext of `plaintext_len` bytes. Fails above [`MAX_PLAINTEXT_BYTES`].
pub fn sealed_len(plaintext_len: u64) -> Result<u64, Error> {
    if plaintext_len > MAX_PLAINTEXT_BYTES {
        return Err(Error::TooLarge);
    }
    Ok(plaintext_len + chunk_count(plaintext_len) * TAG_LEN as u64)
}

/// Inverse of [`sealed_len`]. Fails for lengths no valid stream can have.
pub fn plaintext_len(sealed_len: u64) -> Result<u64, Error> {
    let full = sealed_len / SEALED_CHUNK_SIZE as u64;
    let rest = sealed_len % SEALED_CHUNK_SIZE as u64;
    let plain = match (full, rest) {
        (0, r) if r == TAG_LEN as u64 => 0,
        (_, 0) if full > 0 => full * CHUNK_SIZE as u64,
        (_, r) if r > TAG_LEN as u64 => full * CHUNK_SIZE as u64 + r - TAG_LEN as u64,
        _ => return Err(Error::InvalidLength),
    };
    if plain > MAX_PLAINTEXT_BYTES {
        return Err(Error::TooLarge);
    }
    Ok(plain)
}

/// Nonce for the chunk at `index`. `last` marks the final chunk of the stream.
pub fn nonce(index: u64, last: bool) -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    nonce[3..11].copy_from_slice(&index.to_be_bytes());
    nonce[11] = u8::from(last);
    nonce
}

/// Seals and opens the chunks of one content stream.
pub struct ChunkCipher(Aes256Gcm);

impl ChunkCipher {
    pub fn new(content_key: &[u8; KEY_LEN]) -> Self {
        Self(sealed::cipher(content_key))
    }

    /// Seals the chunk at `index`.
    ///
    /// Every chunk except the last must be exactly [`CHUNK_SIZE`] bytes. The last holds the
    /// remainder, and may be empty only when the whole stream is (so only at index 0).
    pub fn seal(&self, index: u64, last: bool, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        check_len(index, last, plaintext.len(), 0)?;
        self.0
            .encrypt(
                &nonce(index, last).into(),
                Payload {
                    msg: plaintext,
                    aad: &[],
                },
            )
            .map_err(|_| Error::InvalidLength)
    }

    /// Opens the chunk at `index`.
    ///
    /// Fails if the chunk was sealed for another position, if `last` does not match how it was
    /// sealed, or if it was modified.
    pub fn open(&self, index: u64, last: bool, sealed: &[u8]) -> Result<Vec<u8>, Error> {
        check_len(index, last, sealed.len(), TAG_LEN)?;
        self.0
            .decrypt(
                &nonce(index, last).into(),
                Payload {
                    msg: sealed,
                    aad: &[],
                },
            )
            .map_err(|_| Error::Decrypt)
    }

    /// Seals a whole plaintext held in memory. Meant for small inputs and tests; transfers are
    /// sealed chunk by chunk.
    pub fn seal_all(&self, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        let total = sealed_len(plaintext.len() as u64)?;
        let mut out = Vec::with_capacity(total as usize);
        let count = chunk_count(plaintext.len() as u64);
        for index in 0..count {
            let start = index as usize * CHUNK_SIZE;
            let end = plaintext.len().min(start + CHUNK_SIZE);
            out.extend_from_slice(&self.seal(index, index + 1 == count, &plaintext[start..end])?);
        }
        Ok(out)
    }

    /// Opens a whole sealed stream held in memory.
    pub fn open_all(&self, sealed: &[u8]) -> Result<Vec<u8>, Error> {
        let total = plaintext_len(sealed.len() as u64)?;
        let mut out = Vec::with_capacity(total as usize);
        let count = chunk_count(total);
        for index in 0..count {
            let start = index as usize * SEALED_CHUNK_SIZE;
            let end = sealed.len().min(start + SEALED_CHUNK_SIZE);
            out.extend_from_slice(&self.open(index, index + 1 == count, &sealed[start..end])?);
        }
        Ok(out)
    }
}

/// Checks a chunk's length against its position, and that `index` is within the largest
/// possible stream. `overhead` is 0 for plaintext and [`TAG_LEN`] for sealed chunks.
fn check_len(index: u64, last: bool, len: usize, overhead: usize) -> Result<(), Error> {
    let Some(body) = len.checked_sub(overhead) else {
        return Err(Error::InvalidLength);
    };
    let ok = if last {
        body <= CHUNK_SIZE && (body > 0 || index == 0)
    } else {
        body == CHUNK_SIZE
    };
    if !ok || index >= chunk_count(MAX_PLAINTEXT_BYTES) {
        return Err(Error::InvalidLength);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; KEY_LEN] = [0x11; KEY_LEN];

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    #[test]
    fn parts_double_only_above_50_gib_and_never_pass_storage_s_limit() {
        let small = sealed_len(SMALL_PARTS_UP_TO).unwrap();
        let eight = (8 * SEALED_CHUNK_SIZE) as u64;
        // Up to 50 GiB, parts are 8 chunks.
        assert_eq!(part_size(0), eight);
        assert_eq!(part_size(small), eight);
        assert_eq!(small.div_ceil(eight), 6400);
        // Above that they are 16, and the largest transfer is again 6400 parts.
        assert_eq!(
            part_size(sealed_len(SMALL_PARTS_UP_TO + 1).unwrap()),
            2 * eight
        );
        let most = sealed_len(MAX_PLAINTEXT_BYTES).unwrap();
        assert_eq!(most.div_ceil(part_size(most)), 6400);
    }

    #[test]
    fn lengths_are_consistent() {
        let m = CHUNK_SIZE as u64;
        for (plain, chunks) in [
            (0, 1),
            (1, 1),
            (m - 1, 1),
            (m, 1),
            (m + 1, 2),
            (3 * m, 3),
            (3 * m + 5, 4),
        ] {
            assert_eq!(chunk_count(plain), chunks, "chunk_count({plain})");
            let sealed = sealed_len(plain).unwrap();
            assert_eq!(sealed, plain + chunks * 16);
            assert_eq!(plaintext_len(sealed), Ok(plain), "plaintext_len({sealed})");
        }
        assert_eq!(sealed_len(MAX_PLAINTEXT_BYTES + 1), Err(Error::TooLarge));
        assert_eq!(
            sealed_len(MAX_PLAINTEXT_BYTES).map(|n| n - MAX_PLAINTEXT_BYTES),
            Ok(102_400 * 16)
        );
        // Impossible lengths: shorter than a tag, or a final chunk with no plaintext.
        for bad in [
            0,
            15,
            SEALED_CHUNK_SIZE as u64 + 1,
            SEALED_CHUNK_SIZE as u64 + 16,
            2 * SEALED_CHUNK_SIZE as u64 + 7,
        ] {
            assert_eq!(
                plaintext_len(bad),
                Err(Error::InvalidLength),
                "plaintext_len({bad})"
            );
        }
    }

    #[test]
    fn nonce_layout() {
        assert_eq!(nonce(0, false), [0; 12]);
        assert_eq!(nonce(0, true), [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(nonce(0x0102, false), [0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 0]);
        assert_eq!(
            nonce(u64::MAX, true),
            [0, 0, 0, 255, 255, 255, 255, 255, 255, 255, 255, 1]
        );
    }

    #[test]
    fn round_trips_at_the_boundaries() {
        let cipher = ChunkCipher::new(&KEY);
        for len in [
            0,
            1,
            CHUNK_SIZE - 1,
            CHUNK_SIZE,
            CHUNK_SIZE + 1,
            2 * CHUNK_SIZE,
            2 * CHUNK_SIZE + 123,
        ] {
            let plain = pattern(len);
            let sealed = cipher.seal_all(&plain).unwrap();
            assert_eq!(sealed.len() as u64, sealed_len(len as u64).unwrap());
            assert_eq!(cipher.open_all(&sealed).unwrap(), plain, "length {len}");
        }
    }

    #[test]
    fn detects_every_kind_of_tampering() {
        let cipher = ChunkCipher::new(&KEY);
        let plain = pattern(2 * CHUNK_SIZE + 500);
        let sealed = cipher.seal_all(&plain).unwrap();
        let chunk = |i: usize| {
            &sealed[i * SEALED_CHUNK_SIZE..sealed.len().min((i + 1) * SEALED_CHUNK_SIZE)]
        };

        // A flipped bit in the ciphertext or in a tag.
        for position in [0, CHUNK_SIZE / 2, SEALED_CHUNK_SIZE - 1, sealed.len() - 1] {
            let mut bad = sealed.clone();
            bad[position] ^= 1;
            assert_eq!(
                cipher.open_all(&bad),
                Err(Error::Decrypt),
                "bit flip at {position}"
            );
        }
        // Two chunks swapped.
        let swapped = [chunk(1), chunk(0), chunk(2)].concat();
        assert_eq!(cipher.open_all(&swapped), Err(Error::Decrypt));
        // Truncated after a full chunk. The new final chunk was not sealed as last.
        assert_eq!(
            cipher.open_all(&sealed[..2 * SEALED_CHUNK_SIZE]),
            Err(Error::Decrypt)
        );
        assert_eq!(
            cipher.open_all(&sealed[..SEALED_CHUNK_SIZE]),
            Err(Error::Decrypt)
        );
        // Truncated inside the final chunk.
        assert_eq!(
            cipher.open_all(&sealed[..sealed.len() - 1]),
            Err(Error::Decrypt)
        );
        // An extra chunk after the end.
        let extended = [&sealed[..], chunk(2)].concat();
        assert!(cipher.open_all(&extended).is_err());
        // The wrong key.
        assert_eq!(
            ChunkCipher::new(&[0x12; KEY_LEN]).open_all(&sealed),
            Err(Error::Decrypt)
        );
        // A chunk opened at the wrong index, or with the wrong `last` flag.
        assert_eq!(cipher.open(1, false, chunk(0)), Err(Error::Decrypt));
        assert_eq!(cipher.open(2, false, chunk(2)), Err(Error::InvalidLength));
        assert!(cipher.open(0, false, chunk(0)).is_ok());
        assert_eq!(cipher.open(0, true, chunk(0)), Err(Error::Decrypt));
    }

    #[test]
    fn refuses_chunks_of_the_wrong_shape() {
        let cipher = ChunkCipher::new(&KEY);
        assert_eq!(cipher.seal(0, false, &[0; 10]), Err(Error::InvalidLength));
        assert_eq!(
            cipher.seal(0, true, &vec![0; CHUNK_SIZE + 1]),
            Err(Error::InvalidLength)
        );
        assert_eq!(cipher.seal(1, true, &[]), Err(Error::InvalidLength));
        assert!(cipher.seal(0, true, &[]).is_ok());
        assert_eq!(cipher.open(0, true, &[0; 15]), Err(Error::InvalidLength));
        assert_eq!(
            cipher.seal(chunk_count(MAX_PLAINTEXT_BYTES), true, &[1]),
            Err(Error::InvalidLength)
        );
    }
}
