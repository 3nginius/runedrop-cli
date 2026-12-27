//! The files of a transfer that are sealed apart, and the list check that declares them.
//!
//! A transfer of several files whose sender lets others save them seals each file as a content
//! stream of its own, under a key of its own, so that one file can be kept and given on without
//! the others. The stored object is those streams one after another ([`crate::stream::places`]).
//! The sender declares every file at once in 32 bytes, the list check: the hash of 1024 leaves,
//! one for each position a manifest can have and some to spare.
//!
//! ```text
//! file key i = HKDF-SHA-512(content key), no salt, 32 bytes out,
//!              info = "runedrop/v1/file-content" ‖ 0x00 ‖ id ‖ i as 4 bytes
//! leaf i     = SHA-256("runedrop/v1/list-leaf" ‖ 0x00 ‖ i as 4 bytes ‖ begins as 8 bytes
//!                      ‖ stored size as 8 bytes ‖ key check of file key i)
//! list check = SHA-256("runedrop/v1/list" ‖ 0x00 ‖ leaf 0 ‖ leaf 1 ‖ … ‖ leaf 1023)
//! ```
//!
//! The content key seals nothing in such a transfer: it only makes the file keys. A file key
//! leads back neither to it nor to another file's key. See "Files sealed apart" and "The list
//! check" in the protocol spec (PROTOCOL.md).

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::Error;
use crate::kdf::{self, KEY_LEN};
use crate::link::{ID_LEN, TransferId};
use crate::stream::{self, ChunkCipher, Place};
use crate::transfer::{self, VERIFIER_LEN};

/// Leaves in every list: one for each of the 1000 positions a manifest can have, and 24 to
/// spare.
pub const LEAVES: usize = 1024;
/// Length of a leaf and of the list check, in bytes.
pub const LEAF_LEN: usize = 32;

/// The key of the file at `position` (from 0, in manifest order) of a transfer whose files are
/// sealed apart. `content_key` is the transfer's content key, which is never used for anything
/// else in such a transfer.
pub fn file_key(
    content_key: &[u8; KEY_LEN],
    id: &TransferId,
    position: u32,
) -> Zeroizing<[u8; KEY_LEN]> {
    let mut binding = [0u8; ID_LEN + 4];
    binding[..ID_LEN].copy_from_slice(id.as_bytes());
    binding[ID_LEN..].copy_from_slice(&position.to_be_bytes());
    kdf::derive_info(content_key, "file-content", &binding)
}

/// The leaf of one position: where its file's sealed stream begins in the object, its stored
/// size, and the key check of its file key ([`transfer::key_check`]).
///
/// The server makes this from what a saver sends about one file, and compares it with the leaf
/// at that position in the list the saver sent.
pub fn leaf(
    position: u32,
    begins: u64,
    stored: u64,
    key_check: &[u8; VERIFIER_LEN],
) -> [u8; LEAF_LEN] {
    let mut hash = Sha256::new();
    hash.update(b"runedrop/v1/list-leaf\0");
    hash.update(position.to_be_bytes());
    hash.update(begins.to_be_bytes());
    hash.update(stored.to_be_bytes());
    hash.update(key_check);
    hash.finalize().into()
}

/// All 1024 leaves of a list of files of these plaintext sizes, in manifest order.
///
/// A position where the manifest has no file gets a leaf too: it begins where the object ends
/// and has a stored size of 0, which no sealed stream has, and its file key is made like any
/// other. Fails as [`stream::places`] does: for fewer than two files, more than a manifest can
/// list, or more bytes than a transfer may hold.
pub fn leaves(
    content_key: &[u8; KEY_LEN],
    id: &TransferId,
    sizes: &[u64],
) -> Result<Vec<[u8; LEAF_LEN]>, Error> {
    let places = stream::places(sizes)?;
    let end = places.last().map_or(0, |last| last.begins + last.stored);
    let spare = Place {
        begins: end,
        stored: 0,
    };
    Ok((0..LEAVES as u32)
        .map(|position| {
            let place = places.get(position as usize).unwrap_or(&spare);
            let key = file_key(content_key, id, position);
            leaf(
                position,
                place.begins,
                place.stored,
                &transfer::key_check(&key),
            )
        })
        .collect())
}

/// The list check: the hash of all the leaves. `leaves` is exactly [`LEAVES`] leaves back to
/// back, 32 768 bytes; any other length is [`Error::InvalidLength`].
pub fn list_check(leaves: &[u8]) -> Result<[u8; LEAF_LEN], Error> {
    if leaves.len() != LEAVES * LEAF_LEN {
        return Err(Error::InvalidLength);
    }
    let mut hash = Sha256::new();
    hash.update(b"runedrop/v1/list\0");
    hash.update(leaves);
    Ok(hash.finalize().into())
}

/// Seals whole files held in memory as the object of a transfer sealed apart: each file's
/// stream under its own key, one after another. Meant for small inputs and tests; transfers
/// are sealed chunk by chunk.
pub fn seal_apart(
    content_key: &[u8; KEY_LEN],
    id: &TransferId,
    files: &[&[u8]],
) -> Result<Vec<u8>, Error> {
    let sizes: Vec<u64> = files.iter().map(|file| file.len() as u64).collect();
    let mut out = Vec::with_capacity(stream::apart_len(&sizes)? as usize);
    for (position, file) in files.iter().enumerate() {
        let key = file_key(content_key, id, position as u32);
        out.extend_from_slice(&ChunkCipher::new(&key).seal_all(file)?);
    }
    Ok(out)
}

/// Opens a whole object sealed apart, held in memory, into its files. `sizes` are the files'
/// plaintext sizes, as the manifest lists them.
///
/// An object whose stored size is not the sum of its files' stored sizes is refused with
/// [`Error::InvalidLength`] before anything is decrypted. Every file's stream is opened under
/// its own key, the single empty chunk of a file with no bytes included.
pub fn open_apart(
    content_key: &[u8; KEY_LEN],
    id: &TransferId,
    sizes: &[u64],
    sealed: &[u8],
) -> Result<Vec<Vec<u8>>, Error> {
    let places = stream::places(sizes)?;
    let end = places.last().map_or(0, |last| last.begins + last.stored);
    if sealed.len() as u64 != end {
        return Err(Error::InvalidLength);
    }
    places
        .iter()
        .enumerate()
        .map(|(position, place)| {
            let key = file_key(content_key, id, position as u32);
            let from = place.begins as usize;
            ChunkCipher::new(&key).open_all(&sealed[from..from + place.stored as usize])
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stream::{CHUNK_SIZE, SEALED_CHUNK_SIZE, sealed_len};

    const KEY: [u8; KEY_LEN] = [0x11; KEY_LEN];

    fn id() -> TransferId {
        TransferId::from_bytes([9; 16])
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    fn flat(leaves: &[[u8; LEAF_LEN]]) -> Vec<u8> {
        leaves.concat()
    }

    /// The values are pinned by `tests/vectors/v1-apart.json`. This checks that every input
    /// changes the key, and that a file key is not the key it was made from.
    #[test]
    fn a_file_key_is_its_position_s_alone() {
        let base = file_key(&KEY, &id(), 0);
        assert_ne!(*base, KEY);
        assert_eq!(*base, *file_key(&KEY, &id(), 0));
        assert_ne!(*base, *file_key(&KEY, &id(), 1));
        assert_ne!(*base, *file_key(&KEY, &id(), 1 << 8));
        assert_ne!(*base, *file_key(&KEY, &id(), 1 << 24));
        assert_ne!(*base, *file_key(&[0x12; KEY_LEN], &id(), 0));
        assert_ne!(*base, *file_key(&KEY, &TransferId::from_bytes([8; 16]), 0));
        // Not what the transfer's other keys are made as, whatever their label.
        assert_ne!(*base, *kdf::derive(&KEY, "file-content", &id()));
        assert_ne!(*base, *kdf::derive(&KEY, "content", &id()));
    }

    #[test]
    fn a_leaf_changes_with_each_of_its_parts() {
        let check = transfer::key_check(&file_key(&KEY, &id(), 3));
        let base = leaf(3, 100, 21, &check);
        assert_eq!(base, leaf(3, 100, 21, &check));
        assert_ne!(base, leaf(4, 100, 21, &check));
        assert_ne!(base, leaf(3, 101, 21, &check));
        assert_ne!(base, leaf(3, 100, 22, &check));
        // Where one number ends and the next begins is fixed, so bytes cannot move between
        // `begins` and the stored size.
        assert_ne!(leaf(3, 1, 0, &check), leaf(3, 0, 1 << 56, &check));
        let other = transfer::key_check(&file_key(&KEY, &id(), 4));
        assert_ne!(base, leaf(3, 100, 21, &other));
    }

    #[test]
    fn leaves_follow_the_files_and_then_stand_at_the_end() {
        let sizes = [5, 0, CHUNK_SIZE as u64 + 123, 33];
        let all = leaves(&KEY, &id(), &sizes).unwrap();
        assert_eq!(all.len(), LEAVES);
        let mut begins = 0;
        for (position, &size) in sizes.iter().enumerate() {
            let stored = sealed_len(size).unwrap();
            let check = transfer::key_check(&file_key(&KEY, &id(), position as u32));
            assert_eq!(
                all[position],
                leaf(position as u32, begins, stored, &check),
                "file {position}"
            );
            begins += stored;
        }
        assert_eq!(begins, stream::apart_len(&sizes).unwrap());
        // Every spare leaf: at the end of the object, no bytes, a key of its own.
        for position in [4, 5, 999, 1000, 1023] {
            let check = transfer::key_check(&file_key(&KEY, &id(), position));
            assert_eq!(
                all[position as usize],
                leaf(position, begins, 0, &check),
                "spare {position}"
            );
        }
        let distinct: std::collections::HashSet<_> = all.iter().collect();
        assert_eq!(distinct.len(), LEAVES);
    }

    #[test]
    fn the_list_check_holds_every_leaf_in_its_place() {
        let sizes = [5, 0, 33];
        let all = leaves(&KEY, &id(), &sizes).unwrap();
        let check = list_check(&flat(&all)).unwrap();
        assert_eq!(check, list_check(&flat(&all)).unwrap());

        // Any leaf changed, the first and the last spare one included.
        for position in [0, 1, 2, 3, 1023] {
            let mut changed = all.clone();
            changed[position][31] ^= 1;
            assert_ne!(check, list_check(&flat(&changed)).unwrap(), "{position}");
        }
        // Two leaves swapped.
        let mut swapped = all.clone();
        swapped.swap(0, 2);
        assert_ne!(check, list_check(&flat(&swapped)).unwrap());
        // Another size, another order, another key, another transfer.
        for other in [
            leaves(&KEY, &id(), &[5, 0, 34]).unwrap(),
            leaves(&KEY, &id(), &[0, 5, 33]).unwrap(),
            leaves(&KEY, &id(), &[5, 0, 33, 0]).unwrap(),
            leaves(&[0x12; KEY_LEN], &id(), &sizes).unwrap(),
            leaves(&KEY, &TransferId::from_bytes([8; 16]), &sizes).unwrap(),
        ] {
            assert_ne!(check, list_check(&flat(&other)).unwrap());
        }

        // Only a whole list has a check.
        let bytes = flat(&all);
        assert_eq!(list_check(&[]), Err(Error::InvalidLength));
        assert_eq!(
            list_check(&bytes[..bytes.len() - 1]),
            Err(Error::InvalidLength)
        );
        assert_eq!(
            list_check(&bytes[..bytes.len() - LEAF_LEN]),
            Err(Error::InvalidLength)
        );
        assert_eq!(
            list_check(&[&bytes[..], &[0u8; LEAF_LEN]].concat()),
            Err(Error::InvalidLength)
        );
        // Not the key check of anything, nor a leaf: the labels differ.
        assert_ne!(check, Sha256::digest(&bytes).as_slice());
    }

    #[test]
    fn a_list_is_of_two_files_at_least_and_of_no_more_than_a_transfer_holds() {
        assert_eq!(leaves(&KEY, &id(), &[]), Err(Error::InvalidLength));
        assert_eq!(leaves(&KEY, &id(), &[5]), Err(Error::InvalidLength));
        assert!(leaves(&KEY, &id(), &[0, 0]).is_ok());
        assert!(leaves(&KEY, &id(), &vec![1; 1000]).is_ok());
        assert_eq!(
            leaves(&KEY, &id(), &vec![1; 1001]),
            Err(Error::InvalidLength)
        );
        assert_eq!(
            leaves(&KEY, &id(), &[stream::MAX_PLAINTEXT_BYTES, 1]),
            Err(Error::TooLarge)
        );
        assert_eq!(leaves(&KEY, &id(), &[u64::MAX, 2]), Err(Error::TooLarge));
        assert!(leaves(&KEY, &id(), &[stream::MAX_PLAINTEXT_BYTES, 0]).is_ok());
    }

    #[test]
    fn an_object_sealed_apart_opens_file_by_file() {
        let files = [
            pattern(5),
            Vec::new(),
            pattern(CHUNK_SIZE + 123),
            pattern(CHUNK_SIZE),
            pattern(33),
        ];
        let parts: Vec<&[u8]> = files.iter().map(Vec::as_slice).collect();
        let sizes: Vec<u64> = files.iter().map(|file| file.len() as u64).collect();
        let sealed = seal_apart(&KEY, &id(), &parts).unwrap();
        assert_eq!(sealed.len() as u64, stream::apart_len(&sizes).unwrap());
        assert_eq!(open_apart(&KEY, &id(), &sizes, &sealed).unwrap(), files);

        // Each file is stored exactly as it would be in an object of its own, under its key.
        let places = stream::places(&sizes).unwrap();
        for (position, (file, place)) in files.iter().zip(&places).enumerate() {
            let key = file_key(&KEY, &id(), position as u32);
            let alone = ChunkCipher::new(&key).seal_all(file).unwrap();
            let from = place.begins as usize;
            assert_eq!(sealed[from..from + place.stored as usize], alone[..]);
        }
        // The content key itself opens none of it.
        let cipher = ChunkCipher::new(&KEY);
        assert_eq!(cipher.open(0, true, &sealed[..21]), Err(Error::Decrypt));
        assert_eq!(cipher.open_all(&sealed), Err(Error::Decrypt));
    }

    #[test]
    fn an_object_that_does_not_fit_its_list_is_refused() {
        let files = [
            pattern(5),
            Vec::new(),
            pattern(CHUNK_SIZE + 123),
            pattern(33),
        ];
        let parts: Vec<&[u8]> = files.iter().map(Vec::as_slice).collect();
        let sizes: Vec<u64> = files.iter().map(|file| file.len() as u64).collect();
        let sealed = seal_apart(&KEY, &id(), &parts).unwrap();
        let open = |sizes: &[u64], sealed: &[u8]| open_apart(&KEY, &id(), sizes, sealed);

        // A wrong stored size: cut short, or with more after the end.
        assert_eq!(
            open(&sizes, &sealed[..sealed.len() - 1]),
            Err(Error::InvalidLength)
        );
        assert_eq!(
            open(&sizes, &sealed[..sealed.len() - 49]),
            Err(Error::InvalidLength)
        );
        assert_eq!(
            open(&sizes, &[&sealed[..], &[0u8; 16]].concat()),
            Err(Error::InvalidLength)
        );
        // A list that lies about a size, with the same sum or another.
        assert_eq!(
            open(&[4, 1, sizes[2], 33], &sealed),
            Err(Error::Decrypt),
            "sizes moved between two files"
        );
        assert_eq!(
            open(&[6, 0, sizes[2], 33], &sealed),
            Err(Error::InvalidLength)
        );
        // A list that leaves the empty file out, or adds one: every position after it moves.
        assert_eq!(open(&[5, sizes[2], 33], &sealed), Err(Error::InvalidLength));
        assert_eq!(
            open(&[5, 0, sizes[2], 33, 0], &sealed),
            Err(Error::InvalidLength)
        );

        // Two files swapped in the object, of the same size: each opens only at its place.
        let same = [pattern(40), pattern(40)];
        let object = seal_apart(&KEY, &id(), &[&same[0], &same[1]]).unwrap();
        let swapped = [&object[56..], &object[..56]].concat();
        assert_eq!(open(&[40, 40], &object).unwrap(), same);
        assert_eq!(open(&[40, 40], &swapped), Err(Error::Decrypt));
        // The empty file's one chunk is checked like any other.
        let mut bad = sealed.clone();
        bad[21 + 15] ^= 1;
        assert_eq!(open(&sizes, &bad), Err(Error::Decrypt));
        // A chunk of the long file moved to the place of its other chunk.
        let long = stream::places(&sizes).unwrap()[2];
        let from = long.begins as usize;
        let mut moved = sealed.clone();
        moved[from..from + 139].copy_from_slice(&sealed[from + SEALED_CHUNK_SIZE..][..139]);
        assert_eq!(open(&sizes, &moved), Err(Error::Decrypt));
        // Another transfer's id, or another content key.
        assert_eq!(
            open_apart(&KEY, &TransferId::from_bytes([8; 16]), &sizes, &sealed),
            Err(Error::Decrypt)
        );
        assert_eq!(
            open_apart(&[0x12; KEY_LEN], &id(), &sizes, &sealed),
            Err(Error::Decrypt)
        );
    }

    /// Two files of exactly one chunk each are stored in as many bytes as their one stream
    /// would be, so only the keys tell the two ways of sealing from each other.
    #[test]
    fn one_stream_and_files_apart_never_open_as_each_other() {
        let files = [pattern(CHUNK_SIZE), pattern(CHUNK_SIZE)];
        let sizes = [CHUNK_SIZE as u64; 2];
        let together = [&files[0][..], &files[1][..]].concat();
        let apart = seal_apart(&KEY, &id(), &[&files[0], &files[1]]).unwrap();
        let as_one = ChunkCipher::new(&KEY).seal_all(&together).unwrap();
        assert_eq!(apart.len(), as_one.len());
        assert_eq!(ChunkCipher::new(&KEY).open_all(&apart), Err(Error::Decrypt));
        assert_eq!(
            open_apart(&KEY, &id(), &sizes, &as_one),
            Err(Error::Decrypt)
        );
    }
}
