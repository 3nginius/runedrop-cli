//! Key schedule of a transfer.
//!
//! ```text
//! S  = 32 random bytes, the link secret
//! id = 16 random bytes, public
//! KDF(ikm, label) = HKDF-SHA-512(ikm, salt = none, info = "runedrop/v1/" ‖ label ‖ 0x00 ‖ id),
//!                   32 bytes of output
//!
//! auth token = KDF(S, "auth")             always; proves possession of the link
//!
//! without a password                      with a password
//! content key = KDF(S, "content")         salt           = KDF(S, "password-salt")[0..16]
//! meta key    = KDF(S, "meta")            P              = Argon2id(password, salt)
//!                                         password proof = KDF(S ‖ P, "password-proof")
//!                                         content key    = KDF(S ‖ P, "content+password")
//!                                         meta key       = KDF(S ‖ P, "meta+password")
//! ```
//!
//! The previews key ([`crate::preview`]) is made in the same two ways, under the labels "previews"
//! and "previews+password".
//!
//! The server stores only [`verifier`]s of the auth token and the password proof. It answers
//! nothing about a transfer until the auth token matches, and hands out neither the sealed
//! manifest nor a download address until the password proof matches as well. The Argon2id salt
//! is derived from the link secret, so a stolen database is no use for offline password guessing
//! without the link.

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::Error;
use crate::kdf::{self, KEY_LEN, PASSWORD_SALT_LEN};
use crate::link::{LinkSecret, TransferId};
use crate::manifest::Manifest;
use crate::preview::PreviewKeys;
use crate::sealed::NONCE_LEN;
use crate::stream::ChunkCipher;

/// Length of the auth token and the password proof, in bytes.
pub const TOKEN_LEN: usize = KEY_LEN;
/// Length of a [`verifier`], in bytes.
pub const VERIFIER_LEN: usize = 32;

/// All keys of one transfer, derived from its link and its password, if it has one.
pub struct TransferKeys {
    id: TransferId,
    auth: Zeroizing<[u8; KEY_LEN]>,
    content: Zeroizing<[u8; KEY_LEN]>,
    meta: Zeroizing<[u8; KEY_LEN]>,
    previews: PreviewKeys,
    password_proof: Option<Zeroizing<[u8; KEY_LEN]>>,
}

impl TransferKeys {
    /// Derives the keys of a transfer.
    ///
    /// With a password this runs Argon2id, which takes about a second and 64 MiB of memory.
    /// `password` must be NFKC-normalised UTF-8 (see [`kdf::stretch_password`]). An empty
    /// password is an error, not the same as no password.
    pub fn derive(
        id: &TransferId,
        secret: &LinkSecret,
        password: Option<&[u8]>,
    ) -> Result<Self, Error> {
        let s = secret.as_bytes();
        let auth = kdf::derive(s, "auth", id);
        let Some(password) = password else {
            return Ok(Self {
                id: *id,
                auth,
                content: kdf::derive(s, "content", id),
                meta: kdf::derive(s, "meta", id),
                previews: PreviewKeys::new(kdf::derive(s, "previews", id), *id),
                password_proof: None,
            });
        };
        if password.is_empty() {
            return Err(Error::EmptyPassword);
        }

        let mut salt = [0u8; PASSWORD_SALT_LEN];
        salt.copy_from_slice(&kdf::derive(s, "password-salt", id)[..PASSWORD_SALT_LEN]);
        let stretched = kdf::stretch_password(password, &salt);

        let mut ikm = Zeroizing::new([0u8; 2 * KEY_LEN]);
        ikm[..KEY_LEN].copy_from_slice(s);
        ikm[KEY_LEN..].copy_from_slice(&*stretched);
        Ok(Self {
            id: *id,
            auth,
            content: kdf::derive(&*ikm, "content+password", id),
            meta: kdf::derive(&*ikm, "meta+password", id),
            previews: PreviewKeys::new(kdf::derive(&*ikm, "previews+password", id), *id),
            password_proof: Some(kdf::derive(&*ikm, "password-proof", id)),
        })
    }

    pub fn id(&self) -> &TransferId {
        &self.id
    }

    /// Sent to the server with every request about this transfer.
    pub fn auth_token(&self) -> &[u8; TOKEN_LEN] {
        &self.auth
    }

    /// Sent to the server to unlock a password-protected transfer. `None` if the transfer has no
    /// password.
    pub fn password_proof(&self) -> Option<&[u8; TOKEN_LEN]> {
        self.password_proof.as_deref()
    }

    /// Raw AES-256-GCM key for the content stream. Exposed so the browser can import it into
    /// WebCrypto. Never store it or send it anywhere.
    pub fn content_key(&self) -> &[u8; KEY_LEN] {
        &self.content
    }

    /// Raw AES-256-GCM key for the manifest. Exposed for test vectors only.
    pub fn meta_key(&self) -> &[u8; KEY_LEN] {
        &self.meta
    }

    /// The keys of this transfer's previews, one for each slot.
    pub fn previews(&self) -> &PreviewKeys {
        &self.previews
    }

    /// A [`ChunkCipher`] for this transfer's content.
    pub fn chunk_cipher(&self) -> ChunkCipher {
        ChunkCipher::new(&self.content)
    }

    /// Seals the manifest. `nonce` must be 12 fresh random bytes on every call.
    pub fn seal_manifest(
        &self,
        manifest: &Manifest,
        nonce: [u8; NONCE_LEN],
    ) -> Result<Vec<u8>, Error> {
        manifest.seal(&self.meta, &self.id, nonce)
    }

    /// Opens and validates the manifest. A wrong password gives [`Error::Decrypt`].
    pub fn open_manifest(&self, sealed: &[u8]) -> Result<Manifest, Error> {
        Manifest::open(&self.meta, &self.id, sealed)
    }
}

/// Derives only the auth token, without running Argon2id. The token does not depend on the
/// password, so a recipient can use it before knowing whether the transfer has one.
pub fn auth_token(id: &TransferId, secret: &LinkSecret) -> Zeroizing<[u8; TOKEN_LEN]> {
    kdf::derive(secret.as_bytes(), "auth", id)
}

/// The hash the server stores in place of a token.
///
/// `verifier(token) = SHA-256("runedrop/v1/verifier" ‖ 0x00 ‖ token)`. A fast hash is enough:
/// the auth token is 32 uniformly random bytes, and the password proof is derived from the link
/// secret and Argon2id output, so a slow hash would add nothing.
pub fn verifier(token: &[u8]) -> [u8; VERIFIER_LEN] {
    let mut hash = Sha256::new();
    hash.update(b"runedrop/v1/verifier\0");
    hash.update(token);
    hash.finalize().into()
}

/// The check value of a content key, which the server keeps for an object that others may save.
///
/// `key_check(key) = SHA-256("runedrop/v1/object-key" ‖ 0x00 ‖ key)`. One object can be built to
/// open as different files under different keys, so it may be saved under one declared key only
/// (PROTOCOL.md, "The object's key check"). The value gives nothing away about the key, which is
/// 32 bytes no one can guess, and cannot be taken for a [`verifier`], whose label differs.
pub fn key_check(content_key: &[u8; KEY_LEN]) -> [u8; VERIFIER_LEN] {
    let mut hash = Sha256::new();
    hash.update(b"runedrop/v1/object-key\0");
    hash.update(content_key);
    hash.finalize().into()
}

/// Checks a presented token against a stored verifier in constant time.
pub fn verify(token: &[u8], stored: &[u8; VERIFIER_LEN]) -> bool {
    token.len() == TOKEN_LEN && bool::from(verifier(token).ct_eq(stored))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::FileEntry;

    fn id() -> TransferId {
        TransferId::from_bytes([1; 16])
    }

    fn secret() -> LinkSecret {
        LinkSecret::from_bytes([2; 32])
    }

    #[test]
    fn all_keys_differ() {
        let keys = TransferKeys::derive(&id(), &secret(), None).unwrap();
        assert!(keys.password_proof().is_none());
        assert_ne!(keys.auth_token(), keys.content_key());
        assert_ne!(keys.auth_token(), keys.meta_key());
        assert_ne!(keys.content_key(), keys.meta_key());
        assert_eq!(*auth_token(&id(), &secret()), *keys.auth_token());
    }

    #[test]
    fn a_password_changes_the_data_keys_but_not_the_auth_token() {
        let open = TransferKeys::derive(&id(), &secret(), None).unwrap();
        let locked = TransferKeys::derive(&id(), &secret(), Some(b"hunter2")).unwrap();
        let other = TransferKeys::derive(&id(), &secret(), Some(b"hunter3")).unwrap();
        assert_eq!(open.auth_token(), locked.auth_token());
        assert_ne!(open.content_key(), locked.content_key());
        assert_ne!(open.meta_key(), locked.meta_key());
        assert_ne!(locked.content_key(), other.content_key());
        assert_ne!(locked.password_proof(), other.password_proof());
        assert!(locked.password_proof().is_some());
        // Deterministic, so the recipient derives the same keys as the sender.
        let again = TransferKeys::derive(&id(), &secret(), Some(b"hunter2")).unwrap();
        assert_eq!(locked.content_key(), again.content_key());
        assert_eq!(locked.password_proof(), again.password_proof());
        assert_eq!(
            TransferKeys::derive(&id(), &secret(), Some(b"")).err(),
            Some(Error::EmptyPassword)
        );
    }

    #[test]
    fn a_wrong_password_cannot_open_the_manifest() {
        let file = FileEntry {
            name: "a.txt".into(),
            size: 3,
            media_type: String::new(),
            sha256: "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU".into(),
            modified: None,
            key: None,
            preview: false,
            preview_key: None,
        };
        let manifest = Manifest::new(vec![file]);
        let sender = TransferKeys::derive(&id(), &secret(), Some(b"right")).unwrap();
        let sealed = sender.seal_manifest(&manifest, [7; 12]).unwrap();

        let wrong = TransferKeys::derive(&id(), &secret(), Some(b"wrong")).unwrap();
        assert_eq!(wrong.open_manifest(&sealed), Err(Error::Decrypt));
        let none = TransferKeys::derive(&id(), &secret(), None).unwrap();
        assert_eq!(none.open_manifest(&sealed), Err(Error::Decrypt));
        let right = TransferKeys::derive(&id(), &secret(), Some(b"right")).unwrap();
        assert_eq!(right.open_manifest(&sealed), Ok(manifest));
    }

    #[test]
    fn verifier_accepts_only_the_exact_token() {
        let keys = TransferKeys::derive(&id(), &secret(), None).unwrap();
        let stored = verifier(keys.auth_token());
        assert!(verify(keys.auth_token(), &stored));
        let mut near = *keys.auth_token();
        near[31] ^= 1;
        assert!(!verify(&near, &stored));
        assert!(!verify(&keys.auth_token()[..31], &stored));
        assert!(!verify(&[], &stored));
        // A leaked verifier can't be used as a token.
        assert!(!verify(&stored, &stored));
    }
}
