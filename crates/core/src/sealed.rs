//! AES-256-GCM with a random nonce supplied by the caller, stored as `nonce ‖ ciphertext ‖ tag`.
//!
//! Used for small values: the manifest, wrapped vault keys, vault items and inbox notes. Every key
//! seals far fewer than 2^32 messages, the usual bound for random 96-bit nonces, so a repeated
//! nonce is not a practical concern. File content uses [`crate::stream`] instead.

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit};
use zeroize::Zeroizing;

use crate::Error;
use crate::kdf::KEY_LEN;

/// AES-GCM nonce length, in bytes.
pub const NONCE_LEN: usize = 12;
/// AES-GCM tag length, in bytes.
pub const TAG_LEN: usize = 16;

pub(crate) fn cipher(key: &[u8; KEY_LEN]) -> Aes256Gcm {
    Aes256Gcm::new(&(*key).into())
}

/// Returns `nonce ‖ ciphertext ‖ tag`. `nonce` must never repeat under the same key.
pub(crate) fn seal(
    key: &[u8; KEY_LEN],
    nonce: [u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Vec<u8> {
    let sealed = cipher(key)
        .encrypt(
            &nonce.into(),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("AES-GCM only fails on inputs far larger than any this crate passes");
    let mut out = Vec::with_capacity(NONCE_LEN + sealed.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&sealed);
    out
}

/// Opens the output of [`seal`]. Every failure, including input too short to hold a nonce and a
/// tag, is [`Error::Decrypt`].
pub(crate) fn open(
    key: &[u8; KEY_LEN],
    aad: &[u8],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    if sealed.len() < NONCE_LEN + TAG_LEN {
        return Err(Error::Decrypt);
    }
    let (nonce, body) = sealed.split_at(NONCE_LEN);
    let nonce: [u8; NONCE_LEN] = nonce.try_into().expect("split at NONCE_LEN");
    cipher(key)
        .decrypt(&nonce.into(), Payload { msg: body, aad })
        .map(Zeroizing::new)
        .map_err(|_| Error::Decrypt)
}
