//! Chunk and part offsets in a sealed stream (see "Content" in the protocol spec, PROTOCOL.md),
//! and the fingerprint an account uses to spot the same set of files being sent again.

use runedrop_core::encoding;
use runedrop_core::stream::{CHUNK_SIZE, SEALED_CHUNK_SIZE, chunk_count, part_size, sealed_len};
use sha2::{Digest, Sha256};

use crate::Error;

const CHUNK: u64 = CHUNK_SIZE as u64;
const SEALED_CHUNK: u64 = SEALED_CHUNK_SIZE as u64;

/// Sizes and counts for the sealed stream of a `plain`-byte plaintext. All sizes are in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    pub plain: u64,
    /// Length in storage, with a 16-byte tag per chunk.
    pub sealed: u64,
    /// At least 1: an empty plaintext is one empty chunk.
    pub chunks: u64,
    /// Size of every upload part but the last. Always a whole number of sealed chunks.
    pub part_size: u64,
    /// At least 1.
    pub parts: u64,
}

impl Layout {
    /// Fails if `plain` is over the protocol's limit of 100 GiB.
    pub fn of(plain: u64) -> Result<Self, Error> {
        let sealed = sealed_len(plain)
            .map_err(|_| Error::Local("That is more than may be sent at once.".to_owned()))?;
        let part_size = part_size(sealed);
        Ok(Self {
            plain,
            sealed,
            chunks: chunk_count(plain),
            part_size,
            parts: sealed.div_ceil(part_size).max(1),
        })
    }

    /// Chunks in each part. The last part may hold fewer.
    pub fn chunks_per_part(&self) -> u64 {
        self.part_size / SEALED_CHUNK
    }

    /// Chunk range of part `part` (1-based), as the first index and one past the last.
    pub fn part_chunks(&self, part: u64) -> (u64, u64) {
        let first = (part - 1) * self.chunks_per_part();
        (first, (first + self.chunks_per_part()).min(self.chunks))
    }

    /// Offset and length of part `part` (1-based) in the sealed stream.
    pub fn part_bytes(&self, part: u64) -> (u64, u64) {
        let from = (part - 1) * self.part_size;
        (from, self.part_size.min(self.sealed - from))
    }

    /// Offset and length of chunk `index` in the plaintext.
    pub fn chunk_plain(&self, index: u64) -> (u64, u64) {
        let from = index * CHUNK;
        (from, CHUNK.min(self.plain - from.min(self.plain)))
    }

    /// Offset and length of chunk `index` in the sealed stream.
    pub fn chunk_sealed(&self, index: u64) -> (u64, u64) {
        let from = index * SEALED_CHUNK;
        (from, SEALED_CHUNK.min(self.sealed - from))
    }

    /// Whether chunk `index` is the final one, which is sealed with the last-chunk flag set.
    pub fn is_last(&self, index: u64) -> bool {
        index + 1 == self.chunks
    }
}

/// Fingerprint of a set of files, each given as its size and the SHA-256 of its plaintext.
/// The order of `files` does not matter.
///
/// The result is the base64url SHA-256 of `runedrop/files/1`, a zero byte, and then each file
/// as its size (8 bytes, big-endian) followed by its 32-byte hash. Files are sorted by hash,
/// then by size. The site computes the same value.
pub fn set_fingerprint(files: &[(u64, [u8; 32])]) -> String {
    let mut sorted: Vec<&(u64, [u8; 32])> = files.iter().collect();
    // Sort on the base64url text of each hash, not the raw bytes, because the site does. The
    // two orders differ: base64url's alphabet is not in ASCII order.
    sorted.sort_by(|a, b| {
        encoding::encode(&a.1)
            .cmp(&encoding::encode(&b.1))
            .then(a.0.cmp(&b.0))
    });
    let mut hasher = Sha256::new();
    hasher.update(b"runedrop/files/1\0");
    for (size, digest) in sorted {
        hasher.update(size.to_be_bytes());
        hasher.update(digest);
    }
    encoding::encode(&hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parts_and_chunks_cover_the_stream_exactly() {
        for plain in [
            0,
            1,
            CHUNK - 1,
            CHUNK,
            CHUNK + 1,
            8 * CHUNK,
            8 * CHUNK + 5,
            40 * CHUNK + 3,
        ] {
            let layout = Layout::of(plain).unwrap();
            let mut at = 0;
            for part in 1..=layout.parts {
                let (from, length) = layout.part_bytes(part);
                assert_eq!(from, at);
                assert!(length > 0 && length <= layout.part_size);
                let (first, after) = layout.part_chunks(part);
                assert_eq!(layout.chunk_sealed(first).0, from);
                let (last_from, last_length) = layout.chunk_sealed(after - 1);
                assert_eq!(last_from + last_length, from + length);
                at += length;
            }
            assert_eq!(at, layout.sealed, "{plain}");
            let (from, length) = layout.chunk_plain(layout.chunks - 1);
            assert_eq!(from + length, plain);
        }
        assert_eq!(Layout::of(0).unwrap().parts, 1);
    }

    #[test]
    fn a_set_fingerprint_does_not_depend_on_order() {
        let a = (5, [1u8; 32]);
        let b = (7, [200u8; 32]);
        let c = (3, [1u8; 32]);
        assert_eq!(set_fingerprint(&[a, b, c]), set_fingerprint(&[c, b, a]));
        assert_ne!(set_fingerprint(&[a, b]), set_fingerprint(&[a, c]));
        assert_eq!(set_fingerprint(&[a]).len(), 43);
    }
}
