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

/// Version of a manifest whose files form one content stream, or are each an object of their
/// own: a transfer sealed as one stream, a share link, a file of My files.
pub const MANIFEST_VERSION: u8 = 1;
/// Version of the manifest of a transfer whose files are sealed apart: each a stream of its own
/// under a key of its own, one after another in one object ([`crate::list`]).
pub const MANIFEST_VERSION_APART: u8 = 2;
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
    /// [`MANIFEST_VERSION`] or [`MANIFEST_VERSION_APART`]. A reader goes by it alone to tell
    /// how the files were sealed.
    pub v: u8,
    /// Files in stream order: the content stream is their bytes concatenated. In a share link
    /// to several files, each file is a separate object instead, in this order, encrypted under
    /// its own [`FileEntry::key`]. In version 2 each file is a stream of its own in the one
    /// object, in this order, under the file key of its position.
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
    /// The sender meant to make a preview of this file: its slot is the number of marked files
    /// before it ([`Manifest::preview_slot`]). Only in the manifest of a transfer.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub preview: bool,
    /// Key of this file's preview, base64url. Only in the manifest of a share link that shows
    /// previews, on files whose content key is there too. See "Previews" in the protocol spec
    /// (PROTOCOL.md).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_key: Option<String>,
}

impl Manifest {
    pub fn new(files: Vec<FileEntry>) -> Self {
        Self {
            v: MANIFEST_VERSION,
            files,
            key: None,
        }
    }

    /// The manifest of a transfer whose files are sealed apart (version 2). It lists two
    /// files at least and carries no key.
    pub fn apart(files: Vec<FileEntry>) -> Self {
        Self {
            v: MANIFEST_VERSION_APART,
            files,
            key: None,
        }
    }

    /// Whether the files are sealed apart: each a stream of its own under its own file key.
    pub fn is_apart(&self) -> bool {
        self.v == MANIFEST_VERSION_APART
    }

    /// Refuses any version but 1. For where a version 2 manifest must not stand: a share link
    /// and a file of My files, which are never sealed apart. Only a transfer's own manifest
    /// may have version 2.
    pub fn require_v1(&self) -> Result<(), Error> {
        if self.v != MANIFEST_VERSION {
            return Err(Error::InvalidManifest(
                "only the manifest of a transfer may have version 2",
            ));
        }
        Ok(())
    }

    /// The slot of the preview of the file at `position`, for one that is marked to have one.
    pub fn preview_slot(&self, position: usize) -> Option<u32> {
        self.files.get(position).filter(|file| file.preview)?;
        let before = self.files[..position].iter().filter(|file| file.preview);
        Some(before.count() as u32)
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
        if self.v != MANIFEST_VERSION && self.v != MANIFEST_VERSION_APART {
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
        // Files sealed apart are two at least, and their keys come from the content key: a key
        // in the manifest would say that the content was sealed in another way as well.
        if self.is_apart() {
            if self.files.len() < 2 {
                return Err(bad("fewer than two files are sealed apart"));
            }
            if keyed != 0 || self.key.is_some() {
                return Err(bad("files sealed apart carry no key"));
            }
        }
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
        // A transfer marks the files that have a slot. A share link carries keys instead, each to
        // the preview of a file whose content the link opens anyway.
        let opens = keyed != 0 || self.key.is_some();
        for file in &self.files {
            if file.preview && opens {
                return Err(bad("only the files of a transfer are marked for a preview"));
            }
            if let Some(key) = &file.preview_key {
                if !opens {
                    return Err(bad("a preview key stands without the file's own"));
                }
                if encoding::decode_array::<32>(key).is_err() {
                    return Err(bad("a preview key is not 32 bytes of base64url"));
                }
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
            preview: false,
            preview_key: None,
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
    fn a_transfer_marks_files_and_a_share_carries_preview_keys() {
        let marked = |name: &str| FileEntry {
            preview: true,
            ..file(name, 5)
        };
        let key = |byte: u8| Some(crate::encoding::encode(&[byte; 32]));
        let files = vec![marked("a.jpg"), file("b.txt", 5), marked("c.mp4")];
        for manifest in [Manifest::new(files.clone()), Manifest::apart(files.clone())] {
            let sealed = manifest.seal(&KEY, &id(), NONCE).unwrap();
            let opened = Manifest::open(&KEY, &id(), &sealed).unwrap();
            assert_eq!(opened, manifest);
            assert_eq!(
                [0, 1, 2, 3].map(|position| opened.preview_slot(position)),
                [Some(0), None, Some(1), None]
            );
        }
        // A file without one says nothing about it, as before there were any.
        let json = Manifest::new(files.clone()).to_json();
        assert_eq!(json.matches("preview").count(), 2);
        assert!(
            !Manifest::new(vec![file("b.txt", 5)])
                .to_json()
                .contains("preview")
        );

        // A share of one file: the content key beside the list, the preview key on the file.
        let mut one = Manifest::new(vec![file("a.jpg", 5)]);
        one.files[0].preview_key = key(1);
        assert!(one.validate().is_err());
        one.key = key(2);
        assert_eq!(one.validate(), Ok(()));
        one.files[0].preview = true;
        assert!(one.validate().is_err());

        // A share of several, one of which has none.
        let mut several = Manifest::new(vec![file("a.jpg", 5), file("b.txt", 5)]);
        several.files.iter_mut().for_each(|file| file.key = key(3));
        several.files[0].preview_key = key(4);
        assert_eq!(several.validate(), Ok(()));
        for wrong in [crate::encoding::encode(&[7; 31]), "?".into(), String::new()] {
            let mut bad = several.clone();
            bad.files[1].preview_key = Some(wrong);
            assert!(bad.validate().is_err());
        }
        several.files[1].preview = true;
        assert!(several.validate().is_err());

        // A transfer carries no preview key, in either version.
        let mut both = Manifest::apart(files);
        both.files[0].preview_key = key(5);
        assert!(both.validate().is_err());
        both.v = MANIFEST_VERSION;
        assert!(both.validate().is_err());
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
        // A version nobody knows, with one file and with several.
        for v in [0, 3, 255] {
            let mut unknown = Manifest::new(vec![file("a", 1), file("b", 1)]);
            unknown.v = v;
            assert_eq!(
                unknown.validate(),
                Err(Error::InvalidManifest("unknown manifest version"))
            );
            unknown.files.truncate(1);
            assert!(unknown.validate().is_err());
        }
        let many = (0..=MAX_FILES).map(|i| file(&format!("f{i}"), 1)).collect();
        assert!(Manifest::new(many).validate().is_err());
    }

    #[test]
    fn version_2_lists_two_files_at_least_and_no_key_anywhere() {
        let manifest = Manifest::apart(vec![file("a.txt", 5), file("b.txt", 0)]);
        assert!(manifest.is_apart());
        assert_eq!(manifest.validate(), Ok(()));
        let json = manifest.to_json();
        assert!(json.starts_with(r#"{"v":2,"files":[{"name":"a.txt","#));
        assert!(!json.contains("key"));
        let sealed = manifest.seal(&KEY, &id(), NONCE).unwrap();
        let opened = Manifest::open(&KEY, &id(), &sealed).unwrap();
        assert_eq!(opened, manifest);
        assert!(opened.is_apart());
        let most = (0..MAX_FILES).map(|i| file(&format!("f{i}"), 1)).collect();
        assert_eq!(Manifest::apart(most).validate(), Ok(()));

        // One file, or none: such a transfer is one stream, and says so with version 1.
        let one = Manifest::apart(vec![file("a.txt", 5)]);
        assert_eq!(
            one.validate(),
            Err(Error::InvalidManifest(
                "fewer than two files are sealed apart"
            ))
        );
        assert!(one.seal(&KEY, &id(), NONCE).is_err());
        assert!(Manifest::from_json(&one.to_json()).is_err());
        assert!(Manifest::apart(vec![]).validate().is_err());

        // A key beside the list, on one file, or on every file.
        let no_key = Err(Error::InvalidManifest("files sealed apart carry no key"));
        let key = || Some(crate::encoding::encode(&[7; 32]));
        let mut beside = manifest.clone();
        beside.key = key();
        assert_eq!(beside.validate(), no_key);
        let mut on_one = manifest.clone();
        on_one.files[1].key = key();
        assert_eq!(on_one.validate(), no_key);
        let mut on_all = manifest.clone();
        on_all.files.iter_mut().for_each(|file| file.key = key());
        assert_eq!(on_all.validate(), no_key);
        assert!(on_all.seal(&KEY, &id(), NONCE).is_err());
        // The same lists are what a share link carries under version 1.
        on_all.v = MANIFEST_VERSION;
        assert_eq!(on_all.validate(), Ok(()));

        // Everything else is checked as in version 1.
        assert!(
            Manifest::apart(vec![file("a", 1), file("A", 2)])
                .validate()
                .is_err()
        );
        assert!(
            Manifest::apart(vec![file("a", 1), file("../b", 2)])
                .validate()
                .is_err()
        );
        assert_eq!(
            Manifest::apart(vec![file("a", MAX_PLAINTEXT_BYTES), file("b", 1)]).validate(),
            Err(Error::TooLarge)
        );
        let many = (0..=MAX_FILES).map(|i| file(&format!("f{i}"), 1)).collect();
        assert!(Manifest::apart(many).validate().is_err());
    }

    #[test]
    fn a_caller_can_insist_on_version_1() {
        let apart = Manifest::apart(vec![file("a.txt", 5), file("b.txt", 0)]);
        assert_eq!(apart.validate(), Ok(()));
        assert!(matches!(apart.require_v1(), Err(Error::InvalidManifest(_))));
        let mut one_stream = apart.clone();
        one_stream.v = MANIFEST_VERSION;
        assert!(!one_stream.is_apart());
        assert_eq!(one_stream.require_v1(), Ok(()));
        assert_eq!(Manifest::new(vec![file("a.txt", 5)]).require_v1(), Ok(()));
        // The version is inside what is sealed: changing it means sealing anew, with the key.
        let sealed = apart.seal(&KEY, &id(), NONCE).unwrap();
        assert!(Manifest::open(&KEY, &id(), &sealed).unwrap().is_apart());
    }

    /// The list of a share link as the site builds it: what each file's own list says of it,
    /// under the name the link gives it, with the file's content key and, where the link shows
    /// previews, its preview key. Every name has `name_bytes` bytes, and the sizes, types and
    /// times are as long as they come.
    fn shared(count: usize, name_bytes: usize, previews: bool) -> Manifest {
        // A name of so many bytes that no other file has; past the longest a name of its own can
        // be, a path with folders.
        let path = |n: usize, bytes: usize| -> String {
            let filler: String = (0..bytes - 9)
                .map(|at| if at % 200 == 199 { '/' } else { 'n' })
                .collect();
            format!("{n:04}{filler}.jpeg")
        };
        let key = |n: usize| Some(crate::encoding::encode(&[n as u8; 32]));
        let files = (0..count)
            .map(|n| FileEntry {
                name: path(n, name_bytes),
                // Together as much as one link holds: twelve digits each would be more.
                size: MAX_PLAINTEXT_BYTES / count as u64,
                media_type: "video/x-matroska".into(),
                sha256: EMPTY_SHA256.into(),
                modified: Some(1_765_350_000_000),
                key: key(n),
                preview: false,
                preview_key: if previews { key(n + 1) } else { None },
            })
            .collect();
        Manifest::new(files)
    }

    /// A link of as many files as a link holds, each with the longest name a file can have, its
    /// key and a preview key, fits what a sealed list may be. A preview key takes 60 bytes of a
    /// file's entry, and a thousand of them fit up to names of 277 bytes: more than a file's own
    /// name can be, so only paths with folders reach it. A list that is too long with the keys
    /// is made without them (`makeShare`), and then fits as it did before there were previews,
    /// up to 337 bytes a name.
    #[test]
    fn a_share_of_a_thousand_files_with_the_longest_names_and_preview_keys_fits() {
        let sealed = |manifest: &Manifest| manifest.seal(&KEY, &id(), NONCE);
        let too_long = |manifest: &Manifest| {
            sealed(manifest).err() == Some(Error::InvalidManifest("the file list is too long"))
        };
        let longest = shared(MAX_FILES, MAX_SEGMENT_BYTES, true);
        assert!(longest.files.iter().all(|file| file.name.len() == 255));
        let fits = sealed(&longest).unwrap();
        assert_eq!(fits.len(), 502_300);
        assert!(fits.len() <= MAX_SEALED_BYTES);
        assert_eq!(Manifest::open(&KEY, &id(), &fits).unwrap(), longest);

        // What the keys of the previews cost: sixty bytes a file.
        let with = shared(MAX_FILES, MAX_SEGMENT_BYTES, true).to_json().len();
        let without = shared(MAX_FILES, MAX_SEGMENT_BYTES, false).to_json().len();
        assert_eq!(with - without, 60 * MAX_FILES);

        // Where it ends, with them and without.
        assert!(sealed(&shared(MAX_FILES, 277, true)).is_ok());
        assert!(too_long(&shared(MAX_FILES, 278, true)));
        assert!(sealed(&shared(MAX_FILES, 278, false)).is_ok());
        assert!(sealed(&shared(MAX_FILES, 337, false)).is_ok());
        assert!(too_long(&shared(MAX_FILES, 338, false)));
        // The longest paths never fitted a list of a thousand, with previews or without.
        assert!(too_long(&shared(MAX_FILES, MAX_PATH_BYTES, false)));
        // Half as many files have room for much longer ones.
        assert!(sealed(&shared(500, 700, true)).is_ok());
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
        // A manifest says its version: none, or one that is not a small number, is refused.
        for v in [
            "",
            r#""v":"2","#,
            r#""v":2.0,"#,
            r#""v":-1,"#,
            r#""v":256,"#,
            r#""v":null,"#,
            r#""v":1,"v":2,"#,
            r#""v":2,"v":1,"#,
        ] {
            let odd = json.replace(r#""v":1,"#, v);
            assert!(Manifest::from_json(&odd).is_err(), "{v}");
        }
    }
}
