//! API keys, which let a program authenticate as an account without its password and open the
//! account's vault without the server being able to. See "API keys" in the protocol spec
//! (PROTOCOL.md).
//!
//! A key is a 16-byte random id and a 32-byte random secret. Its text form is 74 characters:
//!
//! ```text
//! text  = "rdk_" ‖ base64url(id ‖ secret ‖ check)
//! check = first 4 bytes of SHA-256("runedrop/v1/api-key" ‖ 0x00 ‖ id ‖ secret)
//! ```
//!
//! The check catches a mistyped or truncated key locally, before anything is sent. The prefix
//! lets secret scanners recognise a leaked key. Two keys are derived from the secret, each bound
//! to the key id:
//!
//! - The **auth token** is sent with every request. The server stores only its verifier, as it
//!   does for a link's auth token.
//! - The **wrapping key** is never sent. A key allowed to read My files comes with a copy of the
//!   vault key wrapped under it, made by the browser that created the key. The server stores
//!   the copy and can't open it.
//!
//! To record a link it created, a program seals a note to the vault's **inbox**, an X25519 key
//! pair derived from the vault key. Only a holder of the vault key can open the note. The API key
//! that sealed it can't, and neither can the server. The browser that creates an API key also
//! seals the inbox public key under the key's wrapping key. The program fetches that from the
//! server and can check that the inbox is the account's own, so the server can't substitute a
//! key of its own to read the notes.

use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::account::{
    AccountId, ITEM_PADDING_BLOCK, MAX_ITEM_BYTES, MAX_SEALED_ITEM_BYTES, Slot, VaultKey, unwrap,
    wrap,
};
use crate::{Error, encoding, kdf, sealed};

pub const API_KEY_ID_LEN: usize = 16;
pub const API_KEY_SECRET_LEN: usize = 32;
pub const API_KEY_PREFIX: &str = "rdk_";
const CHECK_LEN: usize = 4;
/// Base64url characters after the prefix: 52 bytes encode to 70 characters.
const KEY_TEXT_LEN: usize = (API_KEY_ID_LEN + API_KEY_SECRET_LEN + CHECK_LEN) * 4 / 3 + 1;

pub const INBOX_PUBLIC_LEN: usize = 32;
/// Length of an inbox public key sealed for an API key: nonce, key, tag (60 bytes).
pub const SEALED_INBOX_LEN: usize = 12 + INBOX_PUBLIC_LEN + 16;
/// Maximum size of a sealed note: the sender's ephemeral public key plus the largest sealed item.
pub const MAX_SEALED_NOTE_BYTES: usize = INBOX_PUBLIC_LEN + MAX_SEALED_ITEM_BYTES;

/// An API key, which gives a program access to one account.
pub struct ApiKey {
    id: [u8; API_KEY_ID_LEN],
    secret: Zeroizing<[u8; API_KEY_SECRET_LEN]>,
}

impl ApiKey {
    /// Builds a key from its id and secret. For a new key, both must be fresh random bytes.
    pub fn from_parts(id: [u8; API_KEY_ID_LEN], secret: [u8; API_KEY_SECRET_LEN]) -> Self {
        Self {
            id,
            secret: Zeroizing::new(secret),
        }
    }

    /// Parses the text form, ignoring surrounding whitespace. Fails with
    /// [`Error::InvalidApiKey`] for a wrong prefix, length, encoding or check.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let body = text
            .trim()
            .strip_prefix(API_KEY_PREFIX)
            .filter(|body| body.len() == KEY_TEXT_LEN)
            .ok_or(Error::InvalidApiKey)?;
        let bytes = Zeroizing::new(
            encoding::decode_array::<{ API_KEY_ID_LEN + API_KEY_SECRET_LEN + CHECK_LEN }>(body)
                .map_err(|_| Error::InvalidApiKey)?,
        );
        let (id, rest) = bytes.split_at(API_KEY_ID_LEN);
        let (secret, check) = rest.split_at(API_KEY_SECRET_LEN);
        let id: [u8; API_KEY_ID_LEN] = id.try_into().map_err(|_| Error::InvalidApiKey)?;
        let mut kept = Zeroizing::new([0u8; API_KEY_SECRET_LEN]);
        kept.copy_from_slice(secret);
        let key = Self { id, secret: kept };
        if key.check()[..] != *check {
            return Err(Error::InvalidApiKey);
        }
        Ok(key)
    }

    /// The text form the owner copies. The site shows it once, when the key is created.
    pub fn to_text(&self) -> Zeroizing<String> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(
            API_KEY_ID_LEN + API_KEY_SECRET_LEN + CHECK_LEN,
        ));
        bytes.extend_from_slice(&self.id);
        bytes.extend_from_slice(&*self.secret);
        bytes.extend_from_slice(&self.check());
        Zeroizing::new(format!("{API_KEY_PREFIX}{}", encoding::encode(&bytes)))
    }

    /// The key's public id, which the server uses to look the key up.
    pub fn id(&self) -> &[u8; API_KEY_ID_LEN] {
        &self.id
    }

    /// Sent with every request. The server stores only its verifier.
    pub fn auth_token(&self) -> Zeroizing<[u8; 32]> {
        kdf::derive_bound(&*self.secret, "api-key-auth", &self.id)
    }

    /// Raw key that wraps the vault key. Exposed for test vectors only.
    pub fn wrapping_key(&self) -> Zeroizing<[u8; 32]> {
        kdf::derive_bound(&*self.secret, "api-key-wrap", &self.id)
    }

    /// Wraps the vault key for this API key. `nonce` must be 12 fresh random bytes.
    pub fn wrap_vault_key(
        &self,
        account: &AccountId,
        vault: &VaultKey,
        nonce: [u8; 12],
    ) -> Vec<u8> {
        wrap(&self.wrapping_key(), Slot::ApiKey, account, vault, nonce)
    }

    /// Unwraps the vault key. Fails with [`Error::Decrypt`] for a copy made for another key or
    /// another account.
    pub fn unwrap_vault_key(&self, account: &AccountId, wrapped: &[u8]) -> Result<VaultKey, Error> {
        unwrap(&self.wrapping_key(), Slot::ApiKey, account, wrapped)
    }

    /// Seals the account's inbox public key so this API key can later check it is genuine.
    /// `nonce` must be 12 fresh random bytes.
    pub fn seal_inbox(
        &self,
        account: &AccountId,
        inbox: &[u8; INBOX_PUBLIC_LEN],
        nonce: [u8; 12],
    ) -> Vec<u8> {
        sealed::seal(&self.wrapping_key(), nonce, &self.inbox_aad(account), inbox)
    }

    /// Opens the inbox public key sealed by [`ApiKey::seal_inbox`]. Fails with
    /// [`Error::Decrypt`] for anything else, including a key the server substituted.
    pub fn open_inbox(
        &self,
        account: &AccountId,
        sealed_inbox: &[u8],
    ) -> Result<[u8; INBOX_PUBLIC_LEN], Error> {
        if sealed_inbox.len() != SEALED_INBOX_LEN {
            return Err(Error::InvalidLength);
        }
        let plain = sealed::open(&self.wrapping_key(), &self.inbox_aad(account), sealed_inbox)?;
        plain[..].try_into().map_err(|_| Error::InvalidLength)
    }

    fn inbox_aad(&self, account: &AccountId) -> Vec<u8> {
        [
            b"runedrop/v1/api-key-inbox\0".as_slice(),
            account.as_bytes(),
            &self.id,
        ]
        .concat()
    }

    fn check(&self) -> [u8; CHECK_LEN] {
        let digest = Sha256::new()
            .chain_update(b"runedrop/v1/api-key\0")
            .chain_update(self.id)
            .chain_update(self.secret.as_slice())
            .finalize();
        let mut check = [0; CHECK_LEN];
        check.copy_from_slice(&digest[..CHECK_LEN]);
        check
    }
}

impl core::fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "ApiKey({}, …)", encoding::encode(&self.id))
    }
}

/// The vault's inbox key pair. Anyone with the vault key can derive it.
pub struct Inbox {
    account: AccountId,
    secret: StaticSecret,
    public: PublicKey,
}

impl Inbox {
    /// Derives the inbox from the vault key. The X25519 secret is `KDF(V, "vault-inbox", A)`.
    pub fn new(account: &AccountId, vault: &VaultKey) -> Self {
        let bytes = kdf::derive_bound(vault.as_bytes(), "vault-inbox", account.as_bytes());
        let secret = StaticSecret::from(*bytes);
        let public = PublicKey::from(&secret);
        Self {
            account: *account,
            secret,
            public,
        }
    }

    /// The inbox public key. The server stores it, and API keys seal their notes to it.
    pub fn public_key(&self) -> [u8; INBOX_PUBLIC_LEN] {
        self.public.to_bytes()
    }

    /// Opens a note sealed with [`seal_note`]. Fails with [`Error::Decrypt`] for a note sealed to
    /// another inbox or a modified note.
    pub fn open_note(&self, sealed_note: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        if sealed_note.len() > MAX_SEALED_NOTE_BYTES {
            return Err(Error::InvalidLength);
        }
        let (sender, rest) = sealed_note
            .split_first_chunk::<INBOX_PUBLIC_LEN>()
            .ok_or(Error::InvalidLength)?;
        let shared = self.secret.diffie_hellman(&PublicKey::from(*sender));
        if !shared.was_contributory() {
            return Err(Error::Decrypt);
        }
        let key = note_key(
            &self.account,
            shared.as_bytes(),
            sender,
            &self.public.to_bytes(),
        );
        let padded = sealed::open(&key, &note_aad(&self.account), rest)?;
        unpad(&padded)
    }
}

/// Seals a note to the account's inbox, whose public key is `inbox`.
///
/// `ephemeral` (32 bytes) and `nonce` (12 bytes) must be fresh random bytes for every note. The
/// ephemeral secret is used once and then dropped. Fails with [`Error::TooLarge`] above
/// [`MAX_ITEM_BYTES`], and with [`Error::InvalidPublicKey`] if `inbox` is a low-order point.
pub fn seal_note(
    account: &AccountId,
    inbox: &[u8; INBOX_PUBLIC_LEN],
    ephemeral: [u8; 32],
    nonce: [u8; 12],
    note: &[u8],
) -> Result<Vec<u8>, Error> {
    if note.len() > MAX_ITEM_BYTES {
        return Err(Error::TooLarge);
    }
    let ephemeral = StaticSecret::from(ephemeral);
    let sender = PublicKey::from(&ephemeral).to_bytes();
    let shared = ephemeral.diffie_hellman(&PublicKey::from(*inbox));
    if !shared.was_contributory() {
        return Err(Error::InvalidPublicKey);
    }
    let key = note_key(account, shared.as_bytes(), &sender, inbox);
    let mut sealed_note = sender.to_vec();
    sealed_note.extend(sealed::seal(&key, nonce, &note_aad(account), &pad(note)));
    Ok(sealed_note)
}

/// Derives the per-note key from the X25519 shared secret, bound to both public keys and the
/// account: `KDF(shared ‖ sender ‖ inbox, "inbox-note", A)`.
fn note_key(
    account: &AccountId,
    shared: &[u8; 32],
    sender: &[u8; INBOX_PUBLIC_LEN],
    inbox: &[u8; INBOX_PUBLIC_LEN],
) -> Zeroizing<[u8; 32]> {
    let mut input = Zeroizing::new(Vec::with_capacity(32 + 2 * INBOX_PUBLIC_LEN));
    input.extend_from_slice(shared);
    input.extend_from_slice(sender);
    input.extend_from_slice(inbox);
    kdf::derive_bound(&input, "inbox-note", account.as_bytes())
}

fn note_aad(account: &AccountId) -> Vec<u8> {
    [b"runedrop/v1/inbox-note\0".as_slice(), account.as_bytes()].concat()
}

/// Pads a note the same way as a vault item: the length as 4 big-endian bytes, the note, then
/// zeros up to a multiple of 256 bytes.
fn pad(note: &[u8]) -> Zeroizing<Vec<u8>> {
    let padded_len = (4 + note.len()).next_multiple_of(ITEM_PADDING_BLOCK);
    let mut padded = Zeroizing::new(Vec::with_capacity(padded_len));
    padded.extend_from_slice(&(note.len() as u32).to_be_bytes());
    padded.extend_from_slice(note);
    padded.resize(padded_len, 0);
    padded
}

fn unpad(padded: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let (len, rest) = padded
        .split_first_chunk::<4>()
        .ok_or(Error::InvalidLength)?;
    let note = rest
        .get(..u32::from_be_bytes(*len) as usize)
        .ok_or(Error::InvalidLength)?;
    Ok(Zeroizing::new(note.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account() -> AccountId {
        AccountId::from_bytes([1; 16])
    }

    fn key() -> ApiKey {
        ApiKey::from_parts([2; 16], [3; 32])
    }

    #[test]
    fn a_key_reads_back_as_it_was_written_and_a_changed_one_does_not() {
        let text = key().to_text();
        assert!(text.starts_with("rdk_"));
        assert_eq!(text.len(), 4 + KEY_TEXT_LEN);
        let read = ApiKey::parse(&format!("  {}\n", *text)).unwrap();
        assert_eq!(read.id(), key().id());
        assert_eq!(*read.auth_token(), *key().auth_token());
        // A changed character, a missing character, or a wrong prefix is rejected.
        let mut changed = text.to_string();
        let last = changed.pop().unwrap();
        changed.push(if last == 'A' { 'B' } else { 'A' });
        assert_eq!(ApiKey::parse(&changed).unwrap_err(), Error::InvalidApiKey);
        assert_eq!(
            ApiKey::parse(&text[..text.len() - 1]).unwrap_err(),
            Error::InvalidApiKey
        );
        assert_eq!(
            ApiKey::parse(&text.replacen("rdk_", "rdx_", 1)).unwrap_err(),
            Error::InvalidApiKey
        );
    }

    #[test]
    fn what_a_key_sends_tells_nothing_of_what_it_keeps() {
        let key = key();
        assert_ne!(*key.auth_token(), *key.wrapping_key());
        // The same secret under a different id gives different values.
        let other = ApiKey::from_parts([9; 16], [3; 32]);
        assert_ne!(*key.auth_token(), *other.auth_token());
        assert_ne!(*key.wrapping_key(), *other.wrapping_key());
    }

    #[test]
    fn a_vault_key_copy_opens_with_its_own_key_and_account_only() {
        let vault = VaultKey::from_bytes([7; 32]);
        let copy = key().wrap_vault_key(&account(), &vault, [4; 12]);
        assert_eq!(
            key()
                .unwrap_vault_key(&account(), &copy)
                .unwrap()
                .as_bytes(),
            vault.as_bytes()
        );
        let other = ApiKey::from_parts([2; 16], [5; 32]);
        assert_eq!(
            other.unwrap_vault_key(&account(), &copy).unwrap_err(),
            Error::Decrypt
        );
        let elsewhere = AccountId::from_bytes([8; 16]);
        assert_eq!(
            key().unwrap_vault_key(&elsewhere, &copy).unwrap_err(),
            Error::Decrypt
        );
    }

    #[test]
    fn a_note_opens_in_its_own_inbox_only() {
        let vault = VaultKey::from_bytes([7; 32]);
        let inbox = Inbox::new(&account(), &vault);
        let note = br#"{"v":1,"kind":"sent"}"#;
        let sealed_note =
            seal_note(&account(), &inbox.public_key(), [6; 32], [4; 12], note).unwrap();
        assert_eq!(sealed_note.len(), 32 + 12 + 256 + 16);
        assert_eq!(&inbox.open_note(&sealed_note).unwrap()[..], note);
        // Another vault's inbox, another account, or a modified byte must all fail.
        let other = Inbox::new(&account(), &VaultKey::from_bytes([8; 32]));
        assert_eq!(other.open_note(&sealed_note).unwrap_err(), Error::Decrypt);
        let elsewhere = Inbox::new(&AccountId::from_bytes([8; 16]), &vault);
        assert_eq!(
            elsewhere.open_note(&sealed_note).unwrap_err(),
            Error::Decrypt
        );
        let mut changed = sealed_note.clone();
        changed[40] ^= 1;
        assert_eq!(inbox.open_note(&changed).unwrap_err(), Error::Decrypt);
        // The inbox depends only on the vault key and the account.
        assert_eq!(
            Inbox::new(&account(), &vault).public_key(),
            inbox.public_key()
        );
    }

    #[test]
    fn a_key_reads_back_the_inbox_it_was_given_and_nothing_put_in_its_place() {
        let inbox = Inbox::new(&account(), &VaultKey::from_bytes([7; 32])).public_key();
        let sealed_inbox = key().seal_inbox(&account(), &inbox, [4; 12]);
        assert_eq!(sealed_inbox.len(), SEALED_INBOX_LEN);
        assert_eq!(key().open_inbox(&account(), &sealed_inbox).unwrap(), inbox);
        // An inbox sealed by another key, or opened for another account, must fail.
        let other = ApiKey::from_parts([9; 16], [3; 32]);
        let theirs = other.seal_inbox(&account(), &[5; 32], [4; 12]);
        assert_eq!(
            key().open_inbox(&account(), &theirs).unwrap_err(),
            Error::Decrypt
        );
        let elsewhere = AccountId::from_bytes([8; 16]);
        assert_eq!(
            key().open_inbox(&elsewhere, &sealed_inbox).unwrap_err(),
            Error::Decrypt
        );
    }

    #[test]
    fn a_note_is_not_sealed_to_a_key_that_shares_no_secret() {
        assert_eq!(
            seal_note(&account(), &[0; 32], [6; 32], [4; 12], b"x").unwrap_err(),
            Error::InvalidPublicKey
        );
        assert_eq!(
            seal_note(
                &account(),
                &[1; 32],
                [6; 32],
                [4; 12],
                &[0; MAX_ITEM_BYTES + 1]
            )
            .unwrap_err(),
            Error::TooLarge
        );
    }
}
