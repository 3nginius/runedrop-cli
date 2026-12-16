//! Account keys: the keys derived from a password and from a recovery code, the vault they open,
//! and the copy of the vault key the service keeps for an account that has neither.
//!
//! ```text
//! A    = account id, 16 random bytes (public), made by the browser at sign-up
//! salt = password salt, 16 bytes (public). At sign-up it is the value the server returns for
//!        the email address. Every password change replaces it with fresh random bytes.
//! V    = vault key, 32 random bytes, made by the browser at sign-up
//! R    = recovery code, 32 random bytes, shown to the owner once as 52 base32 characters
//! S    = installation secret, 32 random bytes from the server's configuration
//!
//! KDF(ikm, label, ctx)     = HKDF-SHA-512(ikm), no salt, 32 bytes out,
//!                            info = "runedrop/v1/" ‖ label ‖ 0x00 ‖ ctx
//! seal(key, nonce, aad, m) = nonce (12 bytes) ‖ AES-256-GCM ciphertext ‖ tag (16 bytes)
//!
//! From the password:
//!   P            = Argon2id(password, salt)
//!   login proof  = KDF(P, "account-login", salt)
//!   password key = KDF(P, "account-password-key", salt)
//! From the recovery code:
//!   recovery key = KDF(R, "account-recovery-key", A)
//! From the installation secret, on the server only:
//!   kept key     = KDF(S, "account-kept-key", A)
//!
//! Wrapped copies of V, one per slot (0x01, 0x02, 0x03):
//!   password copy = seal(password key, nonce, "runedrop/v1/vault-key" ‖ 0x00 ‖ 0x01 ‖ A, V)
//!   recovery copy = seal(recovery key, nonce, "runedrop/v1/vault-key" ‖ 0x00 ‖ 0x02 ‖ A, V)
//!   kept copy     = seal(kept key,     nonce, "runedrop/v1/vault-key" ‖ 0x00 ‖ 0x03 ‖ A, V)
//!
//! Vault items:
//!   item key    = KDF(V, "vault-item", A)
//!   id key      = KDF(V, "vault-item-id", A)
//!   padded      = length (4 bytes) ‖ data ‖ zeros up to a multiple of 256 bytes
//!   sealed item = seal(item key, nonce, "runedrop/v1/vault-item" ‖ 0x00 ‖ A ‖ item id, padded)
//! ```
//!
//! API keys add a fourth slot, 0x04 (see [`crate::api_key`]).
//!
//! The server stores the salt, a [`verifier`](crate::transfer::verifier) of the login proof, the
//! wrapped copies of the vault key, and the sealed items. For an account with a password or a
//! recovery code, that is enough to check a login but not to read anything. The password and the
//! recovery code never leave the browser, the login proof reveals nothing about the password key,
//! and the vault key is only ever sent wrapped.
//!
//! An account created through an external sign-in has no password, so its vault key is kept in
//! one of two ways. By default the service keeps a copy ([`Keeper`]), wrapped under an
//! installation secret that is not in the database, and returns the vault key to any session
//! signed in to the account. Any browser can then open the vault, and so could the service. If
//! the owner turns on a recovery code, the service's copy is deleted. After that only the code,
//! or a browser the owner let remember the key, can open the vault. An account never has a
//! recovery code and a kept copy at the same time.

use core::fmt;

use zeroize::Zeroizing;

use crate::kdf::{self, KEY_LEN, PASSWORD_SALT_LEN};
use crate::link::{LinkSecret, TransferId};
use crate::sealed::{self, NONCE_LEN, TAG_LEN};
use crate::{Error, encoding};

pub const ACCOUNT_ID_LEN: usize = 16;
pub const ITEM_ID_LEN: usize = 16;
pub const RECOVERY_CODE_LEN: usize = 32;
/// Length of a wrapped vault key, `nonce ‖ ciphertext ‖ tag`: 60 bytes.
pub const WRAPPED_KEY_LEN: usize = NONCE_LEN + KEY_LEN + TAG_LEN;

/// Maximum plaintext size of one vault item, before padding (16 KiB).
pub const MAX_ITEM_BYTES: usize = 16 * 1024;
/// Padding block for vault items. The length prefix and plaintext are zero-padded to a multiple
/// of this, so the stored size reveals little about the content.
pub const ITEM_PADDING_BLOCK: usize = 256;
/// Size of the largest sealed item: nonce, padded maximum-size plaintext, tag.
pub const MAX_SEALED_ITEM_BYTES: usize =
    NONCE_LEN + (4 + MAX_ITEM_BYTES).next_multiple_of(ITEM_PADDING_BLOCK) + TAG_LEN;

/// Returns whether `len` is a possible length for a sealed item. The server can't decrypt items,
/// so it uses this to reject anything that can't be one.
pub fn is_sealed_item_len(len: usize) -> bool {
    let overhead = NONCE_LEN + TAG_LEN;
    (overhead + ITEM_PADDING_BLOCK..=MAX_SEALED_ITEM_BYTES).contains(&len)
        && (len - overhead).is_multiple_of(ITEM_PADDING_BLOCK)
}

/// Which secret a wrapped copy of the vault key is for. The slot byte is part of the AAD, so a
/// copy made for one secret can't be passed off as a copy for another.
#[derive(Clone, Copy)]
pub(crate) enum Slot {
    Password = 1,
    Recovery = 2,
    Kept = 3,
    /// The copy an API key opens (see [`crate::api_key`]).
    ApiKey = 4,
}

/// The public id of an account: 16 random bytes, written as 22 base64url characters.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct AccountId([u8; ACCOUNT_ID_LEN]);

impl AccountId {
    pub fn from_bytes(bytes: [u8; ACCOUNT_ID_LEN]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; ACCOUNT_ID_LEN] {
        &self.0
    }

    pub fn parse(text: &str) -> Result<Self, Error> {
        encoding::decode_array(text).map(Self)
    }
}

impl fmt::Display for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&encoding::encode(&self.0))
    }
}

impl fmt::Debug for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AccountId({self})")
    }
}

/// The vault key: 32 random bytes, generated in the browser. Every key used for the vault's
/// contents is derived from it.
#[derive(Clone)]
pub struct VaultKey(Zeroizing<[u8; KEY_LEN]>);

impl VaultKey {
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// The raw key bytes, for the WebAssembly binding and for keeping the key on a device.
    /// Anyone who has them can open the vault.
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

/// Never prints the key.
impl fmt::Debug for VaultKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VaultKey(..)")
    }
}

pub(crate) fn wrap(
    key: &[u8; KEY_LEN],
    slot: Slot,
    account: &AccountId,
    vault: &VaultKey,
    nonce: [u8; NONCE_LEN],
) -> Vec<u8> {
    sealed::seal(key, nonce, &wrap_aad(slot, account), vault.as_bytes())
}

pub(crate) fn unwrap(
    key: &[u8; KEY_LEN],
    slot: Slot,
    account: &AccountId,
    wrapped: &[u8],
) -> Result<VaultKey, Error> {
    if wrapped.len() != WRAPPED_KEY_LEN {
        return Err(Error::InvalidLength);
    }
    let plain = sealed::open(key, &wrap_aad(slot, account), wrapped)?;
    if plain.len() != KEY_LEN {
        return Err(Error::InvalidLength);
    }
    // Copied straight into wiped memory, with no plain array in between.
    let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
    bytes.copy_from_slice(&plain);
    Ok(VaultKey(bytes))
}

fn wrap_aad(slot: Slot, account: &AccountId) -> Vec<u8> {
    [
        b"runedrop/v1/vault-key\0".as_slice(),
        &[slot as u8],
        account.as_bytes(),
    ]
    .concat()
}

/// Keys derived from an account password: the login proof and the key that wraps the vault key.
pub struct PasswordKeys {
    login_proof: Zeroizing<[u8; KEY_LEN]>,
    password_key: Zeroizing<[u8; KEY_LEN]>,
}

impl PasswordKeys {
    /// Derives both keys. This runs Argon2id, which takes about a second and 64 MiB of memory.
    ///
    /// `password` must be NFKC-normalised UTF-8 (see [`kdf::stretch_password`]). `salt` is the
    /// account's current salt, which the server returns for the account's email address without
    /// authentication. Fails with [`Error::EmptyPassword`] for an empty password.
    pub fn derive(password: &[u8], salt: &[u8; PASSWORD_SALT_LEN]) -> Result<Self, Error> {
        if password.is_empty() {
            return Err(Error::EmptyPassword);
        }
        let stretched = kdf::stretch_password(password, salt);
        Ok(Self {
            login_proof: kdf::derive_bound(&*stretched, "account-login", salt),
            password_key: kdf::derive_bound(&*stretched, "account-password-key", salt),
        })
    }

    /// Sent to the server to log in. The server keeps only its verifier.
    pub fn login_proof(&self) -> &[u8; KEY_LEN] {
        &self.login_proof
    }

    /// Raw key that wraps the vault key. Exposed for test vectors only.
    pub fn password_key(&self) -> &[u8; KEY_LEN] {
        &self.password_key
    }

    /// Wrap the vault key for storage on the server. `nonce` must be 12 fresh random bytes.
    pub fn wrap_vault_key(
        &self,
        account: &AccountId,
        vault: &VaultKey,
        nonce: [u8; NONCE_LEN],
    ) -> Vec<u8> {
        wrap(&self.password_key, Slot::Password, account, vault, nonce)
    }

    /// Unwraps the vault key. Fails with [`Error::Decrypt`] for a wrong password or a copy that
    /// isn't this account's password copy.
    pub fn unwrap_vault_key(&self, account: &AccountId, wrapped: &[u8]) -> Result<VaultKey, Error> {
        unwrap(&self.password_key, Slot::Password, account, wrapped)
    }
}

/// A recovery code: 32 random bytes that open the vault without the password. It is opt-in, and
/// the owner sees it once, when it is created.
///
/// The text form is 52 base32 characters (RFC 4648, `A`–`Z` and `2`–`7`) in thirteen groups of
/// four, separated by `-`. Parsing ignores case, spaces and hyphens, and reads `0` as `O` and
/// `1` as `I`, because those digits are not in the alphabet and are easy to mistake for the
/// letters.
#[derive(Clone)]
pub struct RecoveryCode(Zeroizing<[u8; RECOVERY_CODE_LEN]>);

/// Characters in a recovery code: 256 bits at 5 bits per character, rounded up.
const CODE_SYMBOLS: usize = 52;

impl RecoveryCode {
    pub fn from_bytes(bytes: [u8; RECOVERY_CODE_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn parse(text: &str) -> Result<Self, Error> {
        let mut bytes = Zeroizing::new([0u8; RECOVERY_CODE_LEN]);
        let (mut symbols, mut written) = (0usize, 0usize);
        let (mut buffer, mut bits) = (0u32, 0u32);
        for character in text.chars() {
            if character == '-' || character.is_whitespace() {
                continue;
            }
            let value = match character {
                'A'..='Z' => character as u32 - 'A' as u32,
                'a'..='z' => character as u32 - 'a' as u32,
                '2'..='7' => character as u32 - '2' as u32 + 26,
                '0' => 14,
                '1' => 8,
                _ => return Err(Error::InvalidRecoveryCode),
            };
            symbols += 1;
            if symbols > CODE_SYMBOLS {
                return Err(Error::InvalidRecoveryCode);
            }
            buffer = (buffer << 5) | value;
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                bytes[written] = (buffer >> bits) as u8;
                written += 1;
                buffer &= (1 << bits) - 1;
            }
        }
        // 52 symbols carry 260 bits: the 32 bytes plus 4 spare bits. The spare bits must be zero
        // so that each code has exactly one spelling.
        if symbols != CODE_SYMBOLS || buffer != 0 {
            return Err(Error::InvalidRecoveryCode);
        }
        Ok(Self(bytes))
    }

    /// Formats the code for display: `ABCD-EFGH-…`, thirteen groups of four.
    pub fn to_text(&self) -> Zeroizing<String> {
        let mut text = Zeroizing::new(String::with_capacity(CODE_SYMBOLS + CODE_SYMBOLS / 4));
        let (mut buffer, mut bits, mut symbols) = (0u32, 0u32, 0usize);
        let mut push = |value: u32, text: &mut String| {
            if symbols > 0 && symbols % 4 == 0 {
                text.push('-');
            }
            symbols += 1;
            let symbol = if value < 26 {
                b'A' + value as u8
            } else {
                b'2' + (value as u8 - 26)
            };
            text.push(symbol as char);
        };
        for &byte in self.0.iter() {
            buffer = (buffer << 8) | u32::from(byte);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                push((buffer >> bits) & 31, &mut text);
                buffer &= (1 << bits) - 1;
            }
        }
        push((buffer << (5 - bits)) & 31, &mut text);
        text
    }

    fn key(&self, account: &AccountId) -> Zeroizing<[u8; KEY_LEN]> {
        kdf::derive_bound(&*self.0, "account-recovery-key", account.as_bytes())
    }

    /// Raw key that wraps the vault key. Exposed for test vectors only.
    pub fn recovery_key(&self, account: &AccountId) -> Zeroizing<[u8; KEY_LEN]> {
        self.key(account)
    }

    /// Wrap the vault key for storage on the server. `nonce` must be 12 fresh random bytes.
    pub fn wrap_vault_key(
        &self,
        account: &AccountId,
        vault: &VaultKey,
        nonce: [u8; NONCE_LEN],
    ) -> Vec<u8> {
        wrap(&self.key(account), Slot::Recovery, account, vault, nonce)
    }

    /// Unwraps the vault key. Fails with [`Error::Decrypt`] for a wrong code or a copy that isn't
    /// this account's recovery copy.
    pub fn unwrap_vault_key(&self, account: &AccountId, wrapped: &[u8]) -> Result<VaultKey, Error> {
        unwrap(&self.key(account), Slot::Recovery, account, wrapped)
    }
}

/// Never prints the code.
impl fmt::Debug for RecoveryCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryCode(..)")
    }
}

/// The installation secret the service uses to keep vault keys for accounts: 32 random bytes
/// from the server's configuration, never stored in the database.
///
/// An account without a password has nothing the owner could type to recover the vault key.
/// Until the owner turns on a recovery code, the service keeps a third copy of the vault key,
/// wrapped under a key derived from this secret and the account id, and returns the vault key to
/// sessions signed in to the account. Anyone with both this secret and the database can open
/// those vaults. The database alone, or a backup of it, opens none of them.
///
/// The same secret also seals the link secrets of reported transfers (see
/// [`Keeper::lock_link_secret`]).
#[derive(Clone)]
pub struct Keeper(Zeroizing<[u8; KEY_LEN]>);

impl Keeper {
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Parses the secret from its configuration form: 43 base64url characters.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let bytes = Zeroizing::new(encoding::decode_array::<KEY_LEN>(text)?);
        Ok(Self(bytes))
    }

    fn key(&self, account: &AccountId) -> Zeroizing<[u8; KEY_LEN]> {
        kdf::derive_bound(&*self.0, "account-kept-key", account.as_bytes())
    }

    /// Raw key that wraps the vault key. Exposed for test vectors only.
    pub fn kept_key(&self, account: &AccountId) -> Zeroizing<[u8; KEY_LEN]> {
        self.key(account)
    }

    /// Wrap the vault key for the service to keep. `nonce` must be 12 fresh random bytes.
    pub fn wrap_vault_key(
        &self,
        account: &AccountId,
        vault: &VaultKey,
        nonce: [u8; NONCE_LEN],
    ) -> Vec<u8> {
        wrap(&self.key(account), Slot::Kept, account, vault, nonce)
    }

    /// Unwraps a kept copy. Fails with [`Error::Decrypt`] under a different installation secret,
    /// for another account's copy, or for a copy in another slot.
    pub fn unwrap_vault_key(&self, account: &AccountId, wrapped: &[u8]) -> Result<VaultKey, Error> {
        unwrap(&self.key(account), Slot::Kept, account, wrapped)
    }

    /// Seals the link secret submitted with a report about a transfer, so the database alone
    /// can't open the reported files. `nonce` must be 12 fresh random bytes.
    ///
    /// The key is `KDF(S, "reported-link-key", transfer id)`, with `S` the installation secret,
    /// and the AAD is `"runedrop/v1/reported-link"`.
    pub fn lock_link_secret(
        &self,
        id: &TransferId,
        secret: &LinkSecret,
        nonce: [u8; NONCE_LEN],
    ) -> Vec<u8> {
        let key = kdf::derive(&*self.0, "reported-link-key", id);
        sealed::seal(&key, nonce, b"runedrop/v1/reported-link", secret.as_bytes())
    }

    /// Opens a secret sealed by [`Keeper::lock_link_secret`]. Fails with [`Error::Decrypt`] under
    /// a different installation secret or for another transfer's copy.
    pub fn open_link_secret(&self, id: &TransferId, locked: &[u8]) -> Result<LinkSecret, Error> {
        let key = kdf::derive(&*self.0, "reported-link-key", id);
        let bytes = sealed::open(&key, b"runedrop/v1/reported-link", locked)?;
        let bytes = Zeroizing::new(
            <[u8; crate::link::SECRET_LEN]>::try_from(&bytes[..])
                .map_err(|_| Error::InvalidLength)?,
        );
        Ok(LinkSecret::from_bytes(*bytes))
    }
}

/// Never prints the secret.
impl fmt::Debug for Keeper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Keeper(..)")
    }
}

/// An open vault, which seals and opens the items of one account.
///
/// Item contents are opaque bytes to this crate. Clients store small JSON documents in them,
/// such as a link the owner sent or a file they downloaded. Each item is bound to its account and
/// its id, so the server can't move an item into another's place. It can still withhold an item
/// or return an older version of it.
pub struct Vault {
    account: AccountId,
    item_key: Zeroizing<[u8; KEY_LEN]>,
    id_key: Zeroizing<[u8; KEY_LEN]>,
}

impl Vault {
    pub fn new(account: &AccountId, key: &VaultKey) -> Self {
        Self {
            account: *account,
            item_key: kdf::derive_bound(key.as_bytes(), "vault-item", account.as_bytes()),
            id_key: kdf::derive_bound(key.as_bytes(), "vault-item-id", account.as_bytes()),
        }
    }

    /// The item id for an item about something with its own public name, such as a transfer id.
    ///
    /// The server sees every item id next to its account. The id is a keyed hash of the name,
    /// the first 16 bytes of `KDF(id key, "vault-item-name", name)`, so the server can't match an
    /// account's items to transfers it knows. The same name always gives the same id, so saving
    /// the item again replaces it.
    pub fn item_id(&self, name: &[u8; 16]) -> [u8; ITEM_ID_LEN] {
        let derived = kdf::derive_bound(&*self.id_key, "vault-item-name", name);
        let mut id = [0; ITEM_ID_LEN];
        id.copy_from_slice(&derived[..ITEM_ID_LEN]);
        id
    }

    /// The item id for one of the account's fixed places, such as one part of the list of
    /// downloads it remembers. `place` is 16 bytes that identify the place.
    ///
    /// Derived like [`Vault::item_id`], but under its own label, `"vault-item-place"`. Public
    /// names can be chosen by other people (a sender picks the transfer id). The separate label
    /// means no choice of name can produce the id of a place, or the reverse.
    pub fn place_id(&self, place: &[u8; 16]) -> [u8; ITEM_ID_LEN] {
        let derived = kdf::derive_bound(&*self.id_key, "vault-item-place", place);
        let mut id = [0; ITEM_ID_LEN];
        id.copy_from_slice(&derived[..ITEM_ID_LEN]);
        id
    }

    /// Raw AES-256-GCM key for items. Exposed for test vectors only.
    pub fn item_key(&self) -> &[u8; KEY_LEN] {
        &self.item_key
    }

    /// Seals one item. `nonce` must be 12 fresh random bytes on every call, including when the
    /// same item is saved again.
    ///
    /// The plaintext is prefixed with its length (4 bytes, big-endian) and zero-padded to a
    /// multiple of [`ITEM_PADDING_BLOCK`]. Fails with [`Error::TooLarge`] above
    /// [`MAX_ITEM_BYTES`].
    pub fn seal_item(
        &self,
        item: &[u8; ITEM_ID_LEN],
        nonce: [u8; NONCE_LEN],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, Error> {
        if plaintext.len() > MAX_ITEM_BYTES {
            return Err(Error::TooLarge);
        }
        let padded_len = (4 + plaintext.len()).next_multiple_of(ITEM_PADDING_BLOCK);
        let mut padded = Zeroizing::new(Vec::with_capacity(padded_len));
        padded.extend_from_slice(&(plaintext.len() as u32).to_be_bytes());
        padded.extend_from_slice(plaintext);
        padded.resize(padded_len, 0);
        Ok(sealed::seal(
            &self.item_key,
            nonce,
            &self.item_aad(item),
            &padded,
        ))
    }

    /// Opens one item and strips the padding. Fails with [`Error::Decrypt`] for another account's
    /// item, another item's bytes, or modified bytes.
    pub fn open_item(
        &self,
        item: &[u8; ITEM_ID_LEN],
        sealed_bytes: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        if sealed_bytes.len() > MAX_SEALED_ITEM_BYTES {
            return Err(Error::InvalidLength);
        }
        let padded = sealed::open(&self.item_key, &self.item_aad(item), sealed_bytes)?;
        let (len, rest) = padded
            .split_first_chunk::<4>()
            .ok_or(Error::InvalidLength)?;
        let plaintext = rest
            .get(..u32::from_be_bytes(*len) as usize)
            .ok_or(Error::InvalidLength)?;
        Ok(Zeroizing::new(plaintext.to_vec()))
    }

    /// Opens many items at once, such as the entries of a file list, and returns them as one
    /// JSON array.
    ///
    /// Takes `(item id, sealed bytes)` pairs, with empty bytes for an item that doesn't exist.
    /// The array has one entry per pair, in order: the item's JSON value, or `null` if the item
    /// is empty, fails to open, or doesn't hold exactly one JSON value. This lets a page read a
    /// whole list in one call.
    pub fn open_json<'a>(
        &self,
        items: impl IntoIterator<Item = ([u8; ITEM_ID_LEN], &'a [u8])>,
    ) -> String {
        let opened = items
            .into_iter()
            .map(|(item, sealed)| {
                if sealed.is_empty() {
                    return None;
                }
                let plaintext = self.open_item(&item, sealed).ok()?;
                let text = std::str::from_utf8(&plaintext).ok()?;
                serde_json::from_str::<serde::de::IgnoredAny>(text).ok()?;
                Some(text.to_owned())
            })
            .collect::<Vec<_>>();
        let mut list = String::with_capacity(
            2 + opened
                .iter()
                .map(|item| item.as_ref().map_or(4, String::len) + 1)
                .sum::<usize>(),
        );
        list.push('[');
        for (index, item) in opened.iter().enumerate() {
            if index > 0 {
                list.push(',');
            }
            list.push_str(item.as_deref().unwrap_or("null"));
        }
        list.push(']');
        list
    }

    fn item_aad(&self, item: &[u8; ITEM_ID_LEN]) -> Vec<u8> {
        [
            b"runedrop/v1/vault-item\0".as_slice(),
            self.account.as_bytes(),
            item,
        ]
        .concat()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SALT: [u8; 16] = [3; 16];

    fn account() -> AccountId {
        AccountId::from_bytes([1; 16])
    }

    fn vault_key() -> VaultKey {
        VaultKey::from_bytes([7; 32])
    }

    #[test]
    fn a_password_gives_a_proof_and_a_key_that_differ() {
        let keys = PasswordKeys::derive(b"correct horse", &SALT).unwrap();
        assert_ne!(keys.login_proof(), keys.password_key());
        // The same password and salt give the same keys on every device.
        let again = PasswordKeys::derive(b"correct horse", &SALT).unwrap();
        assert_eq!(keys.login_proof(), again.login_proof());
        assert_eq!(keys.password_key(), again.password_key());
        // A different password, or the same password with another salt, gives different keys.
        for other in [
            PasswordKeys::derive(b"correct horsf", &SALT).unwrap(),
            PasswordKeys::derive(b"correct horse", &[4; 16]).unwrap(),
        ] {
            assert_ne!(keys.login_proof(), other.login_proof());
            assert_ne!(keys.password_key(), other.password_key());
        }
        assert_eq!(
            PasswordKeys::derive(b"", &SALT).err(),
            Some(Error::EmptyPassword)
        );
    }

    #[test]
    fn the_vault_key_opens_only_with_the_right_password_for_the_right_account() {
        let keys = PasswordKeys::derive(b"correct horse", &SALT).unwrap();
        let wrapped = keys.wrap_vault_key(&account(), &vault_key(), [9; 12]);
        assert_eq!(wrapped.len(), WRAPPED_KEY_LEN);
        assert_eq!(
            keys.unwrap_vault_key(&account(), &wrapped)
                .unwrap()
                .as_bytes(),
            vault_key().as_bytes()
        );

        let wrong = PasswordKeys::derive(b"wrong", &SALT).unwrap();
        assert_eq!(
            wrong.unwrap_vault_key(&account(), &wrapped).err(),
            Some(Error::Decrypt)
        );
        let elsewhere = AccountId::from_bytes([2; 16]);
        assert_eq!(
            keys.unwrap_vault_key(&elsewhere, &wrapped).err(),
            Some(Error::Decrypt)
        );
        let mut changed = wrapped.clone();
        changed[20] ^= 1;
        assert_eq!(
            keys.unwrap_vault_key(&account(), &changed).err(),
            Some(Error::Decrypt)
        );
        assert_eq!(
            keys.unwrap_vault_key(&account(), &wrapped[..59]).err(),
            Some(Error::InvalidLength)
        );
    }

    #[test]
    fn a_copy_wrapped_for_one_secret_is_not_accepted_as_the_other() {
        // Use the same raw key for both, so only the slot tells the copies apart.
        let key = [5u8; 32];
        let wrapped = wrap(&key, Slot::Password, &account(), &vault_key(), [9; 12]);
        assert!(unwrap(&key, Slot::Password, &account(), &wrapped).is_ok());
        assert_eq!(
            unwrap(&key, Slot::Recovery, &account(), &wrapped).err(),
            Some(Error::Decrypt)
        );
    }

    #[test]
    fn the_recovery_code_is_a_second_way_in() {
        let code = RecoveryCode::from_bytes([0xC3; 32]);
        let wrapped = code.wrap_vault_key(&account(), &vault_key(), [8; 12]);
        assert_eq!(
            code.unwrap_vault_key(&account(), &wrapped)
                .unwrap()
                .as_bytes(),
            vault_key().as_bytes()
        );
        // Round trip through the text form.
        let typed = RecoveryCode::parse(&code.to_text()).unwrap();
        assert!(typed.unwrap_vault_key(&account(), &wrapped).is_ok());

        let other = RecoveryCode::from_bytes([0xC4; 32]);
        assert_eq!(
            other.unwrap_vault_key(&account(), &wrapped).err(),
            Some(Error::Decrypt)
        );
        // The same code gives a different key for another account.
        let elsewhere = AccountId::from_bytes([2; 16]);
        assert_ne!(
            *code.recovery_key(&account()),
            *code.recovery_key(&elsewhere)
        );
        // The password keys can't open the recovery copy.
        let keys = PasswordKeys::derive(b"correct horse", &SALT).unwrap();
        assert_eq!(
            keys.unwrap_vault_key(&account(), &wrapped).err(),
            Some(Error::Decrypt)
        );
    }

    #[test]
    fn a_reported_link_opens_under_the_secret_it_was_locked_with_and_for_its_own_transfer() {
        let keeper = Keeper::from_bytes([5; 32]);
        let (id, secret) = (
            TransferId::from_bytes([1; 16]),
            LinkSecret::from_bytes([7; 32]),
        );
        let locked = keeper.lock_link_secret(&id, &secret, [9; 12]);
        assert!(!locked.windows(8).any(|bytes| bytes == [7; 8]));
        let opened = keeper.open_link_secret(&id, &locked).unwrap();
        assert_eq!(opened.as_bytes(), secret.as_bytes());

        let mut changed = locked.clone();
        changed[20] ^= 1;
        for refused in [
            Keeper::from_bytes([6; 32]).open_link_secret(&id, &locked),
            keeper.open_link_secret(&TransferId::from_bytes([2; 16]), &locked),
            keeper.open_link_secret(&id, &changed),
            keeper.open_link_secret(&id, &locked[1..]),
        ] {
            assert_eq!(refused.err(), Some(Error::Decrypt));
        }
    }

    #[test]
    fn the_service_keeps_a_copy_only_its_own_secret_opens() {
        let keeper = Keeper::from_bytes([5; 32]);
        let wrapped = keeper.wrap_vault_key(&account(), &vault_key(), [9; 12]);
        assert_eq!(wrapped.len(), WRAPPED_KEY_LEN);
        assert_eq!(
            keeper
                .unwrap_vault_key(&account(), &wrapped)
                .unwrap()
                .as_bytes(),
            vault_key().as_bytes()
        );
        // The secret parses from its base64url form. Truncated or empty text is rejected.
        let text = encoding::encode(&[5; 32]);
        assert_eq!(
            Keeper::parse(&text)
                .unwrap()
                .unwrap_vault_key(&account(), &wrapped)
                .unwrap()
                .as_bytes(),
            vault_key().as_bytes()
        );
        assert!(Keeper::parse(&text[1..]).is_err());
        assert!(Keeper::parse("").is_err());

        // A different installation secret, another account, or a modified copy must all fail.
        assert_eq!(
            Keeper::from_bytes([6; 32])
                .unwrap_vault_key(&account(), &wrapped)
                .err(),
            Some(Error::Decrypt)
        );
        assert_eq!(
            keeper
                .unwrap_vault_key(&AccountId::from_bytes([2; 16]), &wrapped)
                .err(),
            Some(Error::Decrypt)
        );
        let mut changed = wrapped.clone();
        changed[20] ^= 1;
        assert_eq!(
            keeper.unwrap_vault_key(&account(), &changed).err(),
            Some(Error::Decrypt)
        );
        assert_eq!(
            keeper.unwrap_vault_key(&account(), &wrapped[1..]).err(),
            Some(Error::InvalidLength)
        );

        // A recovery-slot copy isn't accepted as the kept copy, even under the same raw key, and
        // the code can't open the kept copy.
        let code = RecoveryCode::from_bytes([5; 32]);
        let by_code = wrap(
            &keeper.key(&account()),
            Slot::Recovery,
            &account(),
            &vault_key(),
            [9; 12],
        );
        assert_eq!(
            keeper.unwrap_vault_key(&account(), &by_code).err(),
            Some(Error::Decrypt)
        );
        assert_eq!(
            code.unwrap_vault_key(&account(), &wrapped).err(),
            Some(Error::Decrypt)
        );
        // Equal secret bytes still give different keys, because the labels differ.
        assert_ne!(*keeper.key(&account()), *code.key(&account()));
        assert_eq!(format!("{keeper:?}"), "Keeper(..)");
    }

    #[test]
    fn a_recovery_code_reads_back_however_it_is_typed() {
        let zero = RecoveryCode::from_bytes([0; 32]);
        assert_eq!(
            zero.to_text().as_str(),
            "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA"
        );
        let ones = RecoveryCode::from_bytes([0xFF; 32]);
        assert_eq!(
            ones.to_text().as_str(),
            "7777-7777-7777-7777-7777-7777-7777-7777-7777-7777-7777-7777-777Q"
        );

        let bytes: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(11));
        let code = RecoveryCode::from_bytes(bytes);
        let text = code.to_text();
        assert_eq!(text.len(), 64);
        assert!(
            text.chars()
                .all(|c| c == '-' || c.is_ascii_uppercase() || ('2'..='7').contains(&c))
        );
        let spellings = [
            text.to_string(),
            text.to_lowercase(),
            text.replace('-', ""),
            text.replace('-', " "),
            format!("  {}\n", text.replace('-', " - ")),
            text.replace('O', "0").replace('I', "1"),
        ];
        for spelling in &spellings {
            assert_eq!(
                *RecoveryCode::parse(spelling).unwrap().0,
                bytes,
                "{spelling}"
            );
        }

        let plain = text.replace('-', "");
        for bad in [
            String::new(),
            plain[..51].to_owned(),
            format!("{plain}A"),
            plain.replacen(|c: char| c.is_ascii_uppercase(), "8", 1),
            plain.replacen(|c: char| c.is_ascii_uppercase(), "é", 1),
            // The last symbol holds one data bit and four spare bits, which must be zero.
            format!("{}B", &plain[..51]),
        ] {
            assert_eq!(
                RecoveryCode::parse(&bad).err(),
                Some(Error::InvalidRecoveryCode),
                "{bad}"
            );
        }
    }

    #[test]
    fn items_open_only_in_their_own_place() {
        let vault = Vault::new(&account(), &vault_key());
        let item = [4u8; 16];
        let sealed = vault.seal_item(&item, [6; 12], b"a link I made").unwrap();
        assert_eq!(
            &**vault.open_item(&item, &sealed).unwrap(),
            b"a link I made"
        );

        // Another item id, another account, or another vault key must all fail.
        assert_eq!(
            vault.open_item(&[5; 16], &sealed).err(),
            Some(Error::Decrypt)
        );
        let elsewhere = Vault::new(&AccountId::from_bytes([2; 16]), &vault_key());
        assert_eq!(
            elsewhere.open_item(&item, &sealed).err(),
            Some(Error::Decrypt)
        );
        let other_key = Vault::new(&account(), &VaultKey::from_bytes([8; 32]));
        assert_eq!(
            other_key.open_item(&item, &sealed).err(),
            Some(Error::Decrypt)
        );
        let mut changed = sealed.clone();
        *changed.last_mut().unwrap() ^= 1;
        assert_eq!(vault.open_item(&item, &changed).err(), Some(Error::Decrypt));
        // The item key is not the vault key itself.
        assert_ne!(vault.item_key(), vault_key().as_bytes());
    }

    #[test]
    fn stored_size_hides_small_differences_and_is_bounded() {
        let vault = Vault::new(&account(), &vault_key());
        let item = [4u8; 16];
        let size = |len: usize| {
            vault
                .seal_item(&item, [6; 12], &vec![0x61; len])
                .unwrap()
                .len()
        };
        assert_eq!(size(0), 12 + 256 + 16);
        assert_eq!(size(1), size(252));
        assert_eq!(size(253), 12 + 512 + 16);
        assert_eq!(size(MAX_ITEM_BYTES), MAX_SEALED_ITEM_BYTES);
        for len in [0, 1, 252, 253, 4000, MAX_ITEM_BYTES] {
            assert!(is_sealed_item_len(size(len)), "{len}");
            assert!(!is_sealed_item_len(size(len) + 1), "{len}");
        }
        assert!(!is_sealed_item_len(0) && !is_sealed_item_len(NONCE_LEN + TAG_LEN));
        assert!(!is_sealed_item_len(
            MAX_SEALED_ITEM_BYTES + ITEM_PADDING_BLOCK
        ));
        assert_eq!(
            vault
                .seal_item(&item, [6; 12], &vec![0; MAX_ITEM_BYTES + 1])
                .err(),
            Some(Error::TooLarge)
        );
        for len in [0, 1, 252, 253, MAX_ITEM_BYTES] {
            let plaintext = vec![0x62; len];
            let sealed = vault.seal_item(&item, [6; 12], &plaintext).unwrap();
            assert_eq!(**vault.open_item(&item, &sealed).unwrap(), plaintext);
        }
        assert_eq!(
            vault
                .open_item(&item, &vec![0; MAX_SEALED_ITEM_BYTES + 1])
                .err(),
            Some(Error::InvalidLength)
        );
        assert_eq!(vault.open_item(&item, &[0; 27]).err(), Some(Error::Decrypt));
    }

    #[test]
    fn an_item_id_is_the_same_every_time_and_does_not_give_its_name_away() {
        let vault = Vault::new(&account(), &vault_key());
        let (one, two) = ([5; 16], [6; 16]);
        assert_eq!(vault.item_id(&one), vault.item_id(&one));
        assert_ne!(vault.item_id(&one), vault.item_id(&two));
        assert_ne!(vault.item_id(&one), one);
        // Ids depend on the account and the vault key, so without the key nobody can compute or
        // recognise the id for a name.
        let elsewhere = Vault::new(&AccountId::from_bytes([2; 16]), &vault_key());
        assert_ne!(elsewhere.item_id(&one), vault.item_id(&one));
        let renewed = Vault::new(&account(), &VaultKey::from_bytes([0x77; 32]));
        assert_ne!(renewed.item_id(&one), vault.item_id(&one));
        // Ids are public, so they must not be part of the item key.
        assert_ne!(vault.item_id(&one)[..], vault.item_key()[..ITEM_ID_LEN]);
        assert_ne!(*vault.id_key, *vault.item_key);
    }

    #[test]
    fn a_place_of_the_accounts_own_is_never_where_a_named_item_is() {
        let vault = Vault::new(&account(), &vault_key());
        let (one, two) = ([5; 16], [6; 16]);
        assert_eq!(vault.place_id(&one), vault.place_id(&one));
        assert_ne!(vault.place_id(&one), vault.place_id(&two));
        assert_ne!(vault.place_id(&one), one);
        // The same 16 bytes give different ids as a name and as a place, so a sender, who picks
        // the transfer id, can't aim an item at a place.
        assert_ne!(vault.place_id(&one), vault.item_id(&one));
        let elsewhere = Vault::new(&AccountId::from_bytes([2; 16]), &vault_key());
        assert_ne!(elsewhere.place_id(&one), vault.place_id(&one));
        let renewed = Vault::new(&account(), &VaultKey::from_bytes([0x77; 32]));
        assert_ne!(renewed.place_id(&one), vault.place_id(&one));
        assert_ne!(vault.place_id(&one)[..], vault.item_key()[..ITEM_ID_LEN]);
    }

    #[test]
    fn many_items_open_at_once_and_what_does_not_open_is_null() {
        let vault = Vault::new(&account(), &VaultKey::from_bytes([7; 32]));
        let seal = |name: &[u8; 16], text: &[u8]| {
            vault
                .seal_item(&vault.item_id(name), [1; NONCE_LEN], text)
                .unwrap()
        };
        let first = seal(&[1; 16], br#"{"v":1,"kind":"file","name":"a.txt"}"#);
        let other = Vault::new(&account(), &VaultKey::from_bytes([8; 32]));
        let foreign = other
            .seal_item(&other.item_id(&[2; 16]), [1; NONCE_LEN], b"{}")
            .unwrap();
        let not_json = seal(&[3; 16], b"{\"open\": ");
        let two_values = seal(&[4; 16], b"1 2");
        let text = seal(&[5; 16], "\"été\"".as_bytes());
        let mut moved = seal(&[6; 16], b"[1]");
        moved[20] ^= 1;
        let list = vault.open_json([
            (vault.item_id(&[1; 16]), first.as_slice()),
            (vault.item_id(&[2; 16]), foreign.as_slice()),
            (vault.item_id(&[3; 16]), not_json.as_slice()),
            (vault.item_id(&[4; 16]), two_values.as_slice()),
            (vault.item_id(&[9; 16]), &[][..]),
            (vault.item_id(&[5; 16]), text.as_slice()),
            (vault.item_id(&[6; 16]), moved.as_slice()),
            // Valid sealed bytes under the wrong item id don't open either.
            (vault.item_id(&[7; 16]), first.as_slice()),
        ]);
        assert_eq!(
            list,
            r#"[{"v":1,"kind":"file","name":"a.txt"},null,null,null,null,"été",null,null]"#
        );
        let parsed: serde_json::Value = serde_json::from_str(&list).unwrap();
        assert_eq!(parsed.as_array().unwrap().len(), 8);
        assert_eq!(vault.open_json([]), "[]");
    }
}
