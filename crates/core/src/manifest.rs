//! The manifest, which lists the files in a transfer.
//!
//! It is sealed with the transfer's meta key, so the server stores it without seeing any file
//! names. The sender may be hostile to the recipient, so [`Manifest::validate`] is strict and runs
//! on every manifest that is opened. It rejects paths that escape the download folder, sizes that
//! overflow or exceed the transfer limit, and lists or names beyond fixed bounds.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::link::TransferId;
use crate::stream::MAX_PLAINTEXT_BYTES;
use crate::{Error, encoding, sealed};

pub const MANIFEST_VERSION: u8 = 1;
pub const MAX_FILES: usize = 1000;
/// Longest path, in UTF-8 bytes.
pub const MAX_PATH_BYTES: usize = 1024;
/// Longest path segment (a file or folder name), in UTF-8 bytes.
pub const MAX_SEGMENT_BYTES: usize = 255;
/// Most segments in a path, counting the file name.
pub const MAX_PATH_DEPTH: usize = 16;
/// Largest sealed manifest accepted, in bytes.
pub const MAX_SEALED_BYTES: usize = 512 * 1024;
/// The plaintext is zero-padded to a multiple of this many bytes, so the sealed size reveals
/// little about the number of files or the length of their names.
pub const PADDING_BLOCK: usize = 256;

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub v: u8,
    /// Files in stream order: the content stream is their bytes concatenated. In a share link
    /// to several files, each file is a separate object instead, in this order, encrypted under
    /// its own [`FileEntry::key`].
    pub files: Vec<FileEntry>,
    /// Content key of the shared file, base64url. Set only in the manifest of a share link to a
    /// single file. The reader decrypts the content with this key instead of the one it derived.
    /// See "Sharing files" in the protocol spec (PROTOCOL.md).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    /// File name, or a relative path using `/` as the separator when a folder was sent.
    pub name: String,
    /// Plaintext size in bytes.
    pub size: u64,
    /// Media type as reported by the sender's system. Informational only; never act on it.
    #[serde(rename = "type", default, skip_serializing_if = "String::is_empty")]
    pub media_type: String,
    /// SHA-256 of the file's plaintext, base64url. Lets the recipient verify the file and tell
    /// whether they already have it.
    pub sha256: String,
    /// Last-modified time in milliseconds since the Unix epoch, if the sender included it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified: Option<u64>,
    /// Content key of this file, base64url. Set on every file of a share link to several files
    /// and on no other. Each such file is a separate object encrypted under its own key. See
    /// "Sharing files" in the protocol spec (PROTOCOL.md).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
}

impl Manifest {
    pub fn new(files: Vec<FileEntry>) -> Self {
        Self {
            v: MANIFEST_VERSION,
            files,
            key: None,
        }
    }

    /// Total plaintext size in bytes. Call [`Manifest::validate`] first, which rules out
    /// overflow.
    pub fn total_size(&self) -> u64 {
        self.files.iter().map(|f| f.size).sum()
    }

    /// Parses a manifest from JSON and validates it.
    pub fn from_json(json: &str) -> Result<Self, Error> {
        let manifest: Self = serde_json::from_str(json)
            .map_err(|_| Error::InvalidManifest("not valid manifest JSON"))?;
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("a manifest always serialises")
    }

    /// Checks the rules in the "Manifest" and "Sharing files" sections of the protocol spec
    /// (PROTOCOL.md).
    pub fn validate(&self) -> Result<(), Error> {
        let bad = Error::InvalidManifest;
        if self.v != MANIFEST_VERSION {
            return Err(bad("unknown manifest version"));
        }
        if self.files.is_empty() {
            return Err(bad("no files"));
        }
        if self.files.len() > MAX_FILES {
            return Err(bad("too many files"));
        }
        // Either no file has its own key (one content stream) or every file does (one object
        // per file). The top-level key is only allowed in the first form.
        let keyed = self.files.iter().filter(|file| file.key.is_some()).count();
        if keyed != 0 && (keyed != self.files.len() || self.key.is_some()) {
            return Err(bad("some files carry a key of their own and some do not"));
        }
        let keys = self
            .key
            .iter()
            .chain(self.files.iter().filter_map(|file| file.key.as_ref()));
        for key in keys {
            if encoding::decode_array::<32>(key).is_err() {
                return Err(bad("a content key is not 32 bytes of base64url"));
            }
        }
        let mut total: u64 = 0;
        let mut names = std::collections::HashSet::with_capacity(self.files.len());
        for file in &self.files {
            validate_name(&file.name)?;
            // Case-insensitive, because file systems on Windows and macOS usually are.
            if !names.insert(file.name.to_lowercase()) {
                return Err(bad("two files have the same name"));
            }
            total = total
                .checked_add(file.size)
                .filter(|t| *t <= MAX_PLAINTEXT_BYTES)
                .ok_or(Error::TooLarge)?;
            if file.media_type.len() > 255
                || !file.media_type.bytes().all(|b| (0x20..0x7F).contains(&b))
            {
                return Err(bad("a media type is not plain text"));
            }
            if encoding::decode_array::<32>(&file.sha256).is_err() {
                return Err(bad("a file fingerprint is not 32 bytes of base64url"));
            }
        }
        Ok(())
    }

    /// Validates, pads and seals the manifest with the meta key.
    ///
    /// `nonce` must be 12 fresh random bytes on every call. Fails if the result would be larger
    /// than [`MAX_SEALED_BYTES`].
    pub(crate) fn seal(
        &self,
        key: &[u8; 32],
        id: &TransferId,
        nonce: [u8; sealed::NONCE_LEN],
    ) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let json = Zeroizing::new(self.to_json());
        let padded_len = (4 + json.len()).next_multiple_of(PADDING_BLOCK);
        let mut plain = Zeroizing::new(Vec::with_capacity(padded_len));
        plain.extend_from_slice(&(json.len() as u32).to_be_bytes());
        plain.extend_from_slice(json.as_bytes());
        plain.resize(padded_len, 0);

        let out = sealed::seal(key, nonce, &aad(id), &plain);
        if out.len() > MAX_SEALED_BYTES {
            return Err(Error::InvalidManifest("the file list is too long"));
        }
        Ok(out)
    }

    /// Decrypts, unpads and validates a sealed manifest.
    pub(crate) fn open(
        key: &[u8; 32],
        id: &TransferId,
        sealed_bytes: &[u8],
    ) -> Result<Self, Error> {
        if sealed_bytes.len() > MAX_SEALED_BYTES {
            return Err(Error::InvalidLength);
        }
        let plain = sealed::open(key, &aad(id), sealed_bytes)?;
        let bad = Error::InvalidManifest("damaged padding");
        let (len, rest) = plain.split_first_chunk::<4>().ok_or(bad)?;
        let json = rest.get(..u32::from_be_bytes(*len) as usize).ok_or(bad)?;
        Self::from_json(core::str::from_utf8(json).map_err(|_| bad)?)
    }
}

/// AAD that binds the manifest to its transfer id, so a manifest copied onto another transfer
/// fails to decrypt.
fn aad(id: &TransferId) -> Vec<u8> {
    [b"runedrop/v1/manifest\0".as_slice(), id.as_bytes()].concat()
}

/// Checks a file name or relative path.
///
/// Rejects empty segments (so also absolute paths), `.` and `..`, backslashes, colons, control
/// characters and bidi control characters. These are unsafe on every platform. Code that writes
/// files still has to handle names its own file system refuses, such as `CON` on Windows.
fn validate_name(name: &str) -> Result<(), Error> {
    let bad = Error::InvalidManifest;
    if name.is_empty() || name.len() > MAX_PATH_BYTES {
        return Err(bad("a file name is empty or too long"));
    }
    let mut depth = 0;
    for segment in name.split('/') {
        depth += 1;
        if segment.is_empty() || segment.len() > MAX_SEGMENT_BYTES || depth > MAX_PATH_DEPTH {
            return Err(bad("a file path is malformed"));
        }
        if segment == "." || segment == ".." {
            return Err(bad("a file path tries to leave its folder"));
        }
        if segment.chars().any(|c| {
            c.is_control()
                || matches!(c, '\\' | ':' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
        }) {
            return Err(bad("a file name contains a character that is not allowed"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [3; 32];
    const NONCE: [u8; 12] = [5; 12];
    const EMPTY_SHA256: &str = "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU";

    fn id() -> TransferId {
        TransferId::from_bytes([9; 16])
    }

    fn file(name: &str, size: u64) -> FileEntry {
        FileEntry {
            name: name.into(),
            size,
            media_type: "text/plain".into(),
            sha256: EMPTY_SHA256.into(),
            modified: None,
            key: None,
        }
    }

    #[test]
    fn seals_and_opens() {
        let manifest = Manifest::new(vec![
            file("notes.txt", 12),
            file("photos/2026/été.jpg", 4_000_000),
        ]);
        let sealed = manifest.seal(&KEY, &id(), NONCE).unwrap();
        assert_eq!(Manifest::open(&KEY, &id(), &sealed).unwrap(), manifest);
        assert_eq!(manifest.total_size(), 4_000_012);
    }

    #[test]
    fn a_share_carries_a_content_key_of_32_bytes_and_nothing_else() {
        let mut manifest = Manifest::new(vec![file("report.pdf", 5)]);
        // Without a key the JSON has no `key` field, the same as before shares existed.
        assert!(!manifest.to_json().contains("key"));
        manifest.key = Some(crate::encoding::encode(&[7; 32]));
        let sealed = manifest.seal(&KEY, &id(), NONCE).unwrap();
        assert_eq!(Manifest::open(&KEY, &id(), &sealed).unwrap(), manifest);
        for wrong in [
            crate::encoding::encode(&[7; 31]),
            crate::encoding::encode(&[7; 33]),
            "not base64url!".into(),
            String::new(),
        ] {
            manifest.key = Some(wrong);
            assert!(manifest.validate().is_err());
        }
    }

    #[test]
    fn a_share_of_several_files_carries_a_key_in_every_file_and_nowhere_else() {
        let keyed = |name: &str, byte: u8| FileEntry {
            key: Some(crate::encoding::encode(&[byte; 32])),
            ..file(name, 5)
        };
        let manifest = Manifest::new(vec![keyed("a.txt", 1), keyed("photos/b.jpg", 2)]);
        let sealed = manifest.seal(&KEY, &id(), NONCE).unwrap();
        assert_eq!(Manifest::open(&KEY, &id(), &sealed).unwrap(), manifest);

        // Keyed and unkeyed files can't be mixed.
        let mixed = Manifest::new(vec![keyed("a.txt", 1), file("b.txt", 5)]);
        assert!(mixed.validate().is_err());
        // Nor can a top-level key be combined with per-file keys.
        let mut both = manifest.clone();
        both.key = Some(crate::encoding::encode(&[3; 32]));
        assert!(both.validate().is_err());
        for wrong in [crate::encoding::encode(&[7; 31]), "not base64url!".into()] {
            let mut bad = manifest.clone();
            bad.files[1].key = Some(wrong);
            assert!(bad.validate().is_err());
        }
    }

    #[test]
    fn sealed_size_hides_small_differences() {
        let short = Manifest::new(vec![file("a", 1)])
            .seal(&KEY, &id(), NONCE)
            .unwrap();
        let longer = Manifest::new(vec![file("a-rather-longer-name.txt", 1)])
            .seal(&KEY, &id(), NONCE)
            .unwrap();
        assert_eq!(short.len(), 12 + 256 + 16);
        assert_eq!(short.len(), longer.len());
    }

    #[test]
    fn does_not_open_with_the_wrong_key_transfer_or_bytes() {
        let sealed = Manifest::new(vec![file("a.txt", 1)])
            .seal(&KEY, &id(), NONCE)
            .unwrap();
        assert_eq!(
            Manifest::open(&[4; 32], &id(), &sealed),
            Err(Error::Decrypt)
        );
        assert_eq!(
            Manifest::open(&KEY, &TransferId::from_bytes([8; 16]), &sealed),
            Err(Error::Decrypt)
        );
        for position in [0, 12, sealed.len() - 1] {
            let mut changed = sealed.clone();
            changed[position] ^= 1;
            assert_eq!(Manifest::open(&KEY, &id(), &changed), Err(Error::Decrypt));
        }
        assert_eq!(
            Manifest::open(&KEY, &id(), &sealed[..20]),
            Err(Error::Decrypt)
        );
    }

    #[test]
    fn rejects_dangerous_or_malformed_names() {
        for name in [
            "",
            "..",
            "../etc/passwd",
            "a/../b",
            "/absolute",
            "trailing/",
            "a//b",
            "back\\slash",
            "C:evil",
            "new\nline",
            "nul\0",
            "rtl\u{202E}gpj.exe",
            "./a",
        ] {
            let result = Manifest::new(vec![file(name, 1)]).validate();
            assert!(
                matches!(result, Err(Error::InvalidManifest(_))),
                "{name:?} was accepted"
            );
        }
        let deep = vec!["d"; MAX_PATH_DEPTH + 1].join("/");
        assert!(Manifest::new(vec![file(&deep, 1)]).validate().is_err());
        assert!(
            Manifest::new(vec![file(&"x".repeat(MAX_SEGMENT_BYTES + 1), 1)])
                .validate()
                .is_err()
        );
        for name in [
            "a.txt",
            "folder/b.txt",
            "名前.txt",
            "with space (1).tar.gz",
            ".hidden",
            "...",
        ] {
            assert_eq!(
                Manifest::new(vec![file(name, 1)]).validate(),
                Ok(()),
                "{name:?} was refused"
            );
        }
    }

    #[test]
    fn rejects_inconsistent_lists() {
        assert!(Manifest::new(vec![]).validate().is_err());
        assert!(
            Manifest::new(vec![file("a", 1), file("A", 2)])
                .validate()
                .is_err()
        );
        assert_eq!(
            Manifest::new(vec![file("a", MAX_PLAINTEXT_BYTES), file("b", 1)]).validate(),
            Err(Error::TooLarge)
        );
        assert_eq!(
            Manifest::new(vec![file("a", u64::MAX), file("b", 2)]).validate(),
            Err(Error::TooLarge)
        );
        assert_eq!(
            Manifest::new(vec![file("a", MAX_PLAINTEXT_BYTES)]).validate(),
            Ok(())
        );
        let mut wrong_hash = file("a", 1);
        wrong_hash.sha256 = "AAAA".into();
        assert!(Manifest::new(vec![wrong_hash]).validate().is_err());
        let mut odd_type = file("a", 1);
        odd_type.media_type = "text/html\r\nX-Injected: 1".into();
        assert!(Manifest::new(vec![odd_type]).validate().is_err());
        let mut future = Manifest::new(vec![file("a", 1)]);
        future.v = 2;
        assert!(future.validate().is_err());
        let many = (0..=MAX_FILES).map(|i| file(&format!("f{i}"), 1)).collect();
        assert!(Manifest::new(many).validate().is_err());
    }

    #[test]
    fn json_shape_is_stable() {
        let mut entry = file("a.txt", 5);
        entry.modified = Some(1_765_350_000_000);
        let json = Manifest::new(vec![entry.clone()]).to_json();
        assert_eq!(
            json,
            format!(
                r#"{{"v":1,"files":[{{"name":"a.txt","size":5,"type":"text/plain","sha256":"{EMPTY_SHA256}","modified":1765350000000}}]}}"#
            )
        );
        assert_eq!(Manifest::from_json(&json).unwrap().files[0], entry);
        // Unknown fields are ignored, so adding an optional field later won't break old readers.
        let with_extra = json.replace(r#""v":1,"#, r#""v":1,"note":"hi","#);
        assert!(Manifest::from_json(&with_extra).is_ok());
        assert!(Manifest::from_json("{").is_err());
    }
}
