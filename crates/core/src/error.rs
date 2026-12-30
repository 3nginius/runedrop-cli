use core::fmt;

/// Errors returned by the core.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The text is not a valid link id or link key (wrong length or alphabet).
    InvalidLink,
    /// The link uses a protocol version this build doesn't support.
    UnsupportedVersion(u8),
    /// A password was given, but it is empty.
    EmptyPassword,
    /// A buffer has a length the protocol doesn't allow here.
    InvalidLength,
    /// The input is over a protocol size limit, such as the size of one transfer or one vault
    /// item.
    TooLarge,
    /// Authentication failed: wrong key, wrong password, or modified data. The three cases are
    /// deliberately indistinguishable.
    Decrypt,
    /// The manifest decrypted but breaks a rule. The message says which.
    InvalidManifest(&'static str),
    /// A preview is not one still WebP or JPEG picture of at most 512 pixels a side, or is too
    /// large to be sealed as one.
    InvalidPreview,
    /// The text is not a recovery code: wrong length, a character outside the alphabet, or
    /// non-zero spare bits.
    InvalidRecoveryCode,
    /// The text is not an API key. Either it isn't `rdk_` followed by 70 base64url characters,
    /// or its check bytes don't match (a mistyped or truncated key).
    InvalidApiKey,
    /// A low-order X25519 public key. Its shared secret with any key is all zeros, so it can't
    /// be an inbox key.
    InvalidPublicKey,
}

impl Error {
    /// A short, stable identifier. The site maps these to translated messages, so they are part
    /// of the interface. Don't rename them.
    pub fn code(&self) -> &'static str {
        match self {
            Error::InvalidLink => "invalid-link",
            Error::UnsupportedVersion(_) => "unsupported-version",
            Error::EmptyPassword => "empty-password",
            Error::InvalidLength => "invalid-length",
            Error::TooLarge => "too-large",
            Error::Decrypt => "decrypt",
            Error::InvalidManifest(_) => "invalid-manifest",
            Error::InvalidPreview => "invalid-preview",
            Error::InvalidRecoveryCode => "invalid-recovery-code",
            Error::InvalidApiKey => "invalid-api-key",
            Error::InvalidPublicKey => "invalid-public-key",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InvalidLink => f.write_str("not a valid RuneDrop link"),
            Error::UnsupportedVersion(v) => write!(
                f,
                "link uses protocol version {v}, which this build does not support"
            ),
            Error::EmptyPassword => f.write_str("the password is empty"),
            Error::InvalidLength => f.write_str("data has a length the protocol does not allow"),
            Error::TooLarge => f.write_str("more data than one transfer may hold"),
            Error::Decrypt => {
                f.write_str("could not decrypt: wrong key or password, or the data was changed")
            }
            Error::InvalidManifest(why) => write!(f, "invalid manifest: {why}"),
            Error::InvalidPreview => f.write_str("not a picture a preview may be"),
            Error::InvalidRecoveryCode => f.write_str("not a valid recovery code"),
            Error::InvalidApiKey => f.write_str("not a valid API key"),
            Error::InvalidPublicKey => {
                f.write_str("not a public key anyone could share a secret with")
            }
        }
    }
}

impl std::error::Error for Error {}
