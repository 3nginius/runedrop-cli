//! Base64url without padding (RFC 4648 §5), the text encoding used in links and the manifest.
//!
//! The implementation is constant-time, so encoding a key doesn't leak it through timing.

use base64ct::{Base64UrlUnpadded, Encoding};

use crate::Error;

/// Encodes `bytes` as unpadded base64url.
pub fn encode(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

/// Decodes unpadded base64url. Only the canonical form is accepted: no padding and no stray
/// characters. Any failure is [`Error::InvalidLink`].
pub fn decode(text: &str) -> Result<Vec<u8>, Error> {
    Base64UrlUnpadded::decode_vec(text).map_err(|_| Error::InvalidLink)
}

/// Decodes into exactly `N` bytes. Any other length is [`Error::InvalidLink`].
pub fn decode_array<const N: usize>(text: &str) -> Result<[u8; N], Error> {
    let mut out = [0u8; N];
    let written = Base64UrlUnpadded::decode(text, &mut out).map_err(|_| Error::InvalidLink)?;
    if written.len() != N {
        return Err(Error::InvalidLink);
    }
    Ok(out)
}
