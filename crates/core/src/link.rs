//! The two halves of a share link, `https://runedrop.app/d/<id>#<key>`.
//!
//! - `<id>` names the transfer. The server sees it.
//! - `<key>` is the version byte followed by the 32-byte link secret. It is in the URL fragment,
//!   which browsers never send to a server.

use core::fmt;

use zeroize::Zeroizing;

use crate::{Error, PROTOCOL_VERSION, encoding};

pub const ID_LEN: usize = 16;
pub const SECRET_LEN: usize = 32;

/// The public id of a transfer: 16 random bytes, written as 22 base64url characters.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct TransferId([u8; ID_LEN]);

impl TransferId {
    pub fn from_bytes(bytes: [u8; ID_LEN]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; ID_LEN] {
        &self.0
    }

    pub fn parse(text: &str) -> Result<Self, Error> {
        encoding::decode_array(text).map(Self)
    }
}

impl fmt::Display for TransferId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&encoding::encode(&self.0))
    }
}

impl fmt::Debug for TransferId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TransferId({self})")
    }
}

/// The link secret: 32 random bytes from which every key of a transfer is derived.
#[derive(Clone)]
pub struct LinkSecret(Zeroizing<[u8; SECRET_LEN]>);

impl LinkSecret {
    pub fn from_bytes(bytes: [u8; SECRET_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; SECRET_LEN] {
        &self.0
    }

    /// Parses the link fragment, with or without the leading `#`. Fails with
    /// [`Error::UnsupportedVersion`] if the version byte isn't [`PROTOCOL_VERSION`].
    pub fn parse(fragment: &str) -> Result<Self, Error> {
        let text = fragment.strip_prefix('#').unwrap_or(fragment);
        let bytes = Zeroizing::new(encoding::decode_array::<{ 1 + SECRET_LEN }>(text)?);
        if bytes[0] != PROTOCOL_VERSION {
            return Err(Error::UnsupportedVersion(bytes[0]));
        }
        let mut secret = [0u8; SECRET_LEN];
        secret.copy_from_slice(&bytes[1..]);
        Ok(Self::from_bytes(secret))
    }

    /// Encodes the version byte and secret as the link fragment, without the `#`: 44 base64url
    /// characters.
    pub fn to_fragment(&self) -> Zeroizing<String> {
        let mut bytes = Zeroizing::new([0u8; 1 + SECRET_LEN]);
        bytes[0] = PROTOCOL_VERSION;
        bytes[1..].copy_from_slice(self.as_bytes());
        Zeroizing::new(encoding::encode(&*bytes))
    }
}

/// Redacted, so the secret can't end up in a log by accident.
impl fmt::Debug for LinkSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LinkSecret(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_round_trips() {
        let id = TransferId::from_bytes([0xA5; ID_LEN]);
        let text = id.to_string();
        assert_eq!(text.len(), 22);
        assert_eq!(TransferId::parse(&text), Ok(id));
    }

    #[test]
    fn secret_round_trips() {
        let secret = LinkSecret::from_bytes([7; SECRET_LEN]);
        let fragment = secret.to_fragment();
        assert_eq!(fragment.len(), 44);
        assert_eq!(
            LinkSecret::parse(&fragment).unwrap().as_bytes(),
            secret.as_bytes()
        );
        assert_eq!(
            LinkSecret::parse(&format!("#{}", *fragment))
                .unwrap()
                .as_bytes(),
            secret.as_bytes()
        );
    }

    #[test]
    fn rejects_damaged_links() {
        let fragment = LinkSecret::from_bytes([7; SECRET_LEN]).to_fragment();
        assert!(matches!(
            LinkSecret::parse(&fragment[..43]),
            Err(Error::InvalidLink)
        ));
        assert!(matches!(
            LinkSecret::parse(&format!("{}A", *fragment)),
            Err(Error::InvalidLink)
        ));
        assert!(matches!(
            LinkSecret::parse(&fragment.replace('B', "+")),
            Err(Error::InvalidLink)
        ));
        assert!(matches!(LinkSecret::parse(""), Err(Error::InvalidLink)));
        assert_eq!(TransferId::parse("short"), Err(Error::InvalidLink));
        assert_eq!(TransferId::parse(&"A".repeat(23)), Err(Error::InvalidLink));
    }

    #[test]
    fn rejects_other_versions() {
        let mut bytes = [0u8; 1 + SECRET_LEN];
        bytes[0] = 2;
        assert!(matches!(
            LinkSecret::parse(&encoding::encode(&bytes)),
            Err(Error::UnsupportedVersion(2))
        ));
        bytes[0] = 0;
        assert!(matches!(
            LinkSecret::parse(&encoding::encode(&bytes)),
            Err(Error::UnsupportedVersion(0))
        ));
    }

    #[test]
    fn debug_hides_the_secret() {
        let secret = LinkSecret::from_bytes([0x42; SECRET_LEN]);
        assert_eq!(format!("{secret:?}"), "LinkSecret(..)");
    }
}
