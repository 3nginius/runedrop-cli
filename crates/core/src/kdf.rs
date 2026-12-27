//! Key derivation: HKDF-SHA-512 for every key, with Argon2id in front of it when the input is a
//! password.

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use sha2::Sha512;
use zeroize::Zeroizing;

use crate::link::TransferId;

/// Length in bytes of every derived key.
pub const KEY_LEN: usize = 32;
/// Length in bytes of an Argon2id salt.
pub const PASSWORD_SALT_LEN: usize = 16;

/// Argon2id cost for protocol v1: 64 MiB of memory, 3 passes, 1 lane.
///
/// One lane because WebAssembly in the browser runs on a single thread. More lanes would only
/// help an attacker with real threads. These values are compiled in and never taken from the
/// server.
pub const ARGON2_MEMORY_KIB: u32 = 64 * 1024;
pub const ARGON2_PASSES: u32 = 3;
pub const ARGON2_LANES: u32 = 1;

/// Prefix of every HKDF `info` string. It contains the protocol version, so a new version gives
/// different keys.
const INFO_PREFIX: &[u8] = b"runedrop/v1/";

/// Derives a 32-byte key bound to one transfer.
///
/// `info` is `"runedrop/v1/" ‖ label ‖ 0x00 ‖ id`. The label separates purposes, so a content
/// key can never equal a metadata key, and the id binds the key to one transfer. No salt is used
/// because the input is already uniformly random, which is the case where HKDF allows an empty
/// salt.
pub fn derive(ikm: &[u8], label: &str, id: &TransferId) -> Zeroizing<[u8; KEY_LEN]> {
    derive_bound(ikm, label, id.as_bytes())
}

/// Like [`derive()`], but bound to any 16 public bytes: a transfer id, an account id, or an
/// account's password salt. Each label is only ever used with one kind of binding. `label` must
/// not contain a NUL byte.
pub fn derive_bound(ikm: &[u8], label: &str, binding: &[u8; 16]) -> Zeroizing<[u8; KEY_LEN]> {
    derive_info(ikm, label, binding)
}

/// The derivation behind [`derive_bound`], for a binding of any length. Only a label whose
/// binding always has the same length may use it: `info` has no length fields, so two
/// bindings of different lengths under one label could otherwise run into each other.
pub(crate) fn derive_info(ikm: &[u8], label: &str, binding: &[u8]) -> Zeroizing<[u8; KEY_LEN]> {
    debug_assert!(!label.as_bytes().contains(&0));
    let mut info = Vec::with_capacity(INFO_PREFIX.len() + label.len() + 1 + binding.len());
    info.extend_from_slice(INFO_PREFIX);
    info.extend_from_slice(label.as_bytes());
    info.push(0);
    info.extend_from_slice(binding);

    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    Hkdf::<Sha512>::new(None, ikm)
        .expand(&info, &mut *out)
        .expect("32 bytes is a valid HKDF-SHA-512 output length");
    out
}

/// Stretches a password with Argon2id, using the fixed v1 parameters.
///
/// `password` must already be NFKC-normalised UTF-8. Otherwise the same password typed on two
/// systems can produce two different keys. The WebAssembly binding normalises for its callers.
/// Native callers have to do it themselves.
pub fn stretch_password(
    password: &[u8],
    salt: &[u8; PASSWORD_SALT_LEN],
) -> Zeroizing<[u8; KEY_LEN]> {
    let params = Params::new(
        ARGON2_MEMORY_KIB,
        ARGON2_PASSES,
        ARGON2_LANES,
        Some(KEY_LEN),
    )
    .expect("the fixed v1 parameters are valid");
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password, salt, &mut *out)
        .expect("fixed parameters, 16-byte salt and 32-byte output are valid");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    /// The Argon2id test vector in RFC 9106 §5.3 uses a secret and associated data, which this
    /// crate never does, so `stretch_password` can't reproduce it. This checks the underlying
    /// library against it instead, to catch a broken build of the dependency.
    #[test]
    fn argon2id_library_matches_rfc_9106() {
        let params = argon2::ParamsBuilder::new()
            .m_cost(32)
            .t_cost(3)
            .p_cost(4)
            .output_len(32)
            .data(argon2::AssociatedData::new(&[4; 12]).unwrap())
            .build()
            .unwrap();
        let mut out = [0u8; 32];
        Argon2::new_with_secret(&[3; 8], Algorithm::Argon2id, Version::V0x13, params)
            .unwrap()
            .hash_password_into(&[1; 32], &[2; 16], &mut out)
            .unwrap();
        assert_eq!(
            out.to_vec(),
            hex("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")
        );
    }

    /// The derived values are pinned by `tests/vectors/v1.json`. This only checks that the label,
    /// the id and the input key each change the output.
    #[test]
    fn labels_and_ids_separate_keys() {
        let id_a = TransferId::from_bytes([1; 16]);
        let id_b = TransferId::from_bytes([2; 16]);
        let ikm = [9u8; 32];
        let base = derive(&ikm, "content", &id_a);
        assert_ne!(*base, *derive(&ikm, "meta", &id_a));
        assert_ne!(*base, *derive(&ikm, "content", &id_b));
        assert_ne!(*base, *derive(&[8u8; 32], "content", &id_a));
        assert_eq!(*base, *derive(&ikm, "content", &id_a));
    }
}
