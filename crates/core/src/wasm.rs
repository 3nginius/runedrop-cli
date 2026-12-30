//! WebAssembly bindings for the browser, built with wasm-bindgen.
//!
//! Errors reach JavaScript as an `Error` whose message is a stable code from
//! [`crate::Error::code`]. The site maps the codes to translated messages.
//!
//! Anything that runs Argon2id or the proof of work blocks for a second or more, so the site
//! calls it from a Web Worker, never from the main thread.

use wasm_bindgen::prelude::*;

use crate::account::{self, ACCOUNT_ID_LEN, AccountId, ITEM_ID_LEN, RECOVERY_CODE_LEN, VaultKey};
use crate::api_key;
use crate::kdf::{KEY_LEN, PASSWORD_SALT_LEN};
use crate::link::{ID_LEN, LinkSecret, SECRET_LEN, TransferId};
use crate::manifest::Manifest;
use crate::sealed::NONCE_LEN;
use crate::{Error, list, preview, stream, transfer};

fn fail(error: Error) -> JsError {
    JsError::new(error.code())
}

fn array<const N: usize>(bytes: &[u8]) -> Result<[u8; N], JsError> {
    bytes.try_into().map_err(|_| fail(Error::InvalidLength))
}

/// Converts a JavaScript number (a byte count or chunk index) to `u64`. It must be a
/// non-negative integer no larger than `Number.MAX_SAFE_INTEGER`.
fn whole(value: f64) -> Result<u64, JsError> {
    if value.is_finite() && value >= 0.0 && value.fract() == 0.0 && value <= 9_007_199_254_740_991.0
    {
        Ok(value as u64)
    } else {
        Err(fail(Error::InvalidLength))
    }
}

/// The protocol version, which is the first byte of every link key.
#[wasm_bindgen(js_name = protocolVersion)]
pub fn protocol_version() -> u8 {
    crate::PROTOCOL_VERSION
}

/// Encodes a 16-byte id as the `<id>` part of a link (22 base64url characters).
#[wasm_bindgen(js_name = formatId)]
pub fn format_id(id: &[u8]) -> Result<String, JsError> {
    Ok(TransferId::from_bytes(array::<ID_LEN>(id)?).to_string())
}

/// Decodes the `<id>` part of a link into 16 bytes.
#[wasm_bindgen(js_name = parseId)]
pub fn parse_id(text: &str) -> Result<Vec<u8>, JsError> {
    TransferId::parse(text)
        .map(|id| id.as_bytes().to_vec())
        .map_err(fail)
}

/// Encodes a 32-byte link secret as the part of a link after `#`, version byte included.
#[wasm_bindgen(js_name = formatKey)]
pub fn format_key(secret: &[u8]) -> Result<String, JsError> {
    Ok(LinkSecret::from_bytes(array::<SECRET_LEN>(secret)?)
        .to_fragment()
        .to_string())
}

/// Decodes the part of a link after `#` into the 32-byte link secret. Fails with
/// `unsupported-version` for a protocol version this build does not know.
#[wasm_bindgen(js_name = parseKey)]
pub fn parse_key(fragment: &str) -> Result<Vec<u8>, JsError> {
    LinkSecret::parse(fragment)
        .map(|s| s.as_bytes().to_vec())
        .map_err(fail)
}

/// Derives the auth token, which proves possession of the link. Cheap, because it does not
/// depend on the password.
#[wasm_bindgen(js_name = authToken)]
pub fn auth_token(id: &[u8], secret: &[u8]) -> Result<Vec<u8>, JsError> {
    let id = TransferId::from_bytes(array::<ID_LEN>(id)?);
    let secret = LinkSecret::from_bytes(array::<SECRET_LEN>(secret)?);
    Ok(transfer::auth_token(&id, &secret).to_vec())
}

/// Stored size of a plaintext of `plaintext_length` bytes.
#[wasm_bindgen(js_name = sealedLength)]
pub fn sealed_length(plaintext_length: f64) -> Result<f64, JsError> {
    stream::sealed_len(whole(plaintext_length)?)
        .map(|n| n as f64)
        .map_err(fail)
}

/// Plaintext size of a stored object of `sealed_length` bytes. Fails if no valid stream has that
/// size.
#[wasm_bindgen(js_name = plaintextLength)]
pub fn plaintext_length(sealed_length: f64) -> Result<f64, JsError> {
    stream::plaintext_len(whole(sealed_length)?)
        .map(|n| n as f64)
        .map_err(fail)
}

/// The 12-byte AES-GCM nonce for the chunk at `index`. `last` marks the final chunk.
#[wasm_bindgen(js_name = chunkNonce)]
pub fn chunk_nonce(index: f64, last: bool) -> Result<Vec<u8>, JsError> {
    Ok(stream::nonce(whole(index)?, last).to_vec())
}

/// The keys of one transfer, derived from its id, link secret and optional password.
#[wasm_bindgen]
pub struct TransferKeys(transfer::TransferKeys);

#[wasm_bindgen]
impl TransferKeys {
    /// `id` is 16 bytes and `secret` 32. `password` is optional and is normalised to NFKC here,
    /// so the same typed password always gives the same keys. With a password this runs
    /// Argon2id, so call it from a worker.
    #[wasm_bindgen(constructor)]
    pub fn new(
        id: &[u8],
        secret: &[u8],
        password: Option<js_sys::JsString>,
    ) -> Result<TransferKeys, JsError> {
        let id = TransferId::from_bytes(array::<ID_LEN>(id)?);
        let secret = LinkSecret::from_bytes(array::<SECRET_LEN>(secret)?);
        let password =
            password.map(|text| zeroize::Zeroizing::new(String::from(text.normalize("NFKC"))));
        transfer::TransferKeys::derive(&id, &secret, password.as_ref().map(|p| p.as_bytes()))
            .map(Self)
            .map_err(fail)
    }

    /// Sent with every request about the transfer.
    #[wasm_bindgen(getter, js_name = authToken)]
    pub fn auth_token(&self) -> Vec<u8> {
        self.0.auth_token().to_vec()
    }

    /// Sent to unlock a password-protected transfer. Absent if the transfer has no password.
    #[wasm_bindgen(getter, js_name = passwordProof)]
    pub fn password_proof(&self) -> Option<Vec<u8>> {
        self.0.password_proof().map(|p| p.to_vec())
    }

    /// Raw AES-256-GCM key for the content stream. Import it into WebCrypto as non-extractable
    /// straight away, then overwrite the returned array.
    #[wasm_bindgen(getter, js_name = contentKey)]
    pub fn content_key(&self) -> Vec<u8> {
        self.0.content_key().to_vec()
    }

    /// Validates and seals a manifest given as JSON text. `nonce` must be 12 fresh random bytes.
    #[wasm_bindgen(js_name = sealManifest)]
    pub fn seal_manifest(&self, json: &str, nonce: &[u8]) -> Result<Vec<u8>, JsError> {
        let manifest = Manifest::from_json(json).map_err(fail)?;
        self.0
            .seal_manifest(&manifest, array::<NONCE_LEN>(nonce)?)
            .map_err(fail)
    }

    /// Opens and validates a sealed manifest, and returns it as JSON text.
    #[wasm_bindgen(js_name = openManifest)]
    pub fn open_manifest(&self, sealed: &[u8]) -> Result<String, JsError> {
        self.0
            .open_manifest(sealed)
            .map(|m| m.to_json())
            .map_err(fail)
    }

    /// The key of the preview in `slot`, 32 bytes: what `sealPreview` and `openPreview` take, and
    /// what a share link carries for a file of My files (its slot 0). Fails with `invalid-length`
    /// for a slot no transfer has (1024 or more, or not a whole number).
    #[wasm_bindgen(js_name = previewKey)]
    pub fn preview_key(&self, slot: f64) -> Result<Vec<u8>, JsError> {
        let slot = whole(slot)?;
        if slot >= u64::from(preview::MAX_SLOTS) {
            return Err(fail(Error::InvalidLength));
        }
        Ok(self.0.previews().slot(slot as u32).to_vec())
    }

    /// Seals one chunk in WebAssembly. The site uses WebCrypto for speed; this is the reference
    /// implementation, used in tests and as a fallback.
    #[wasm_bindgen(js_name = sealChunk)]
    pub fn seal_chunk(&self, index: f64, last: bool, plaintext: &[u8]) -> Result<Vec<u8>, JsError> {
        self.0
            .chunk_cipher()
            .seal(whole(index)?, last, plaintext)
            .map_err(fail)
    }

    /// Opens one chunk sealed by `sealChunk` or WebCrypto.
    #[wasm_bindgen(js_name = openChunk)]
    pub fn open_chunk(&self, index: f64, last: bool, sealed: &[u8]) -> Result<Vec<u8>, JsError> {
        self.0
            .chunk_cipher()
            .open(whole(index)?, last, sealed)
            .map_err(fail)
    }
}

/// Seals a picture as a preview: 16 384 bytes, whatever the picture. No picture (undefined) seals an
/// empty preview. What an encoder adds besides the picture is taken out first. `nonce` must be 12
/// fresh random bytes on every call. Fails with `invalid-preview` for anything but one still
/// picture, lossy WebP or JPEG, of at most 512 pixels a side and 16 352 bytes: so also for a WebP
/// with transparency and for a lossless one, which the page draws on white and encodes anew.
#[wasm_bindgen(js_name = sealPreview)]
pub fn seal_preview(
    key: &[u8],
    picture: Option<Box<[u8]>>,
    nonce: &[u8],
) -> Result<Vec<u8>, JsError> {
    preview::seal(
        &array::<KEY_LEN>(key)?,
        picture.as_deref(),
        array::<NONCE_LEN>(nonce)?,
    )
    .map_err(fail)
}

/// Opens a sealed preview and checks what is in it. `undefined` for an empty one.
#[wasm_bindgen(js_name = openPreview)]
pub fn open_preview(key: &[u8], sealed: &[u8]) -> Result<Option<Preview>, JsError> {
    preview::open(&array::<KEY_LEN>(key)?, sealed)
        .map(|opened| opened.map(Preview))
        .map_err(fail)
}

/// How many files a transfer of `stored` bytes may mark for a preview.
#[wasm_bindgen(js_name = mostPreviews)]
pub fn most_previews(stored: f64) -> Result<u32, JsError> {
    Ok(preview::most_slots(whole(stored)?))
}

/// How many slots a transfer has that marks `marked` files.
#[wasm_bindgen(js_name = previewSlots)]
pub fn preview_slots(marked: u32) -> Result<u32, JsError> {
    if marked > preview::MAX_SLOTS {
        return Err(fail(Error::InvalidLength));
    }
    Ok(preview::slots_for(marked))
}

/// A picture that a preview opened to: one the page may draw.
#[wasm_bindgen]
pub struct Preview(preview::Opened);

#[wasm_bindgen]
impl Preview {
    /// `image/webp` or `image/jpeg`, by what the picture is and not by what anyone said.
    #[wasm_bindgen(getter)]
    pub fn kind(&self) -> String {
        self.0.picture.kind.media_type().to_owned()
    }

    #[wasm_bindgen(getter)]
    pub fn width(&self) -> u32 {
        self.0.picture.width
    }

    #[wasm_bindgen(getter)]
    pub fn height(&self) -> u32 {
        self.0.picture.height
    }

    #[wasm_bindgen(getter)]
    pub fn bytes(&self) -> Vec<u8> {
        self.0.bytes.clone()
    }
}

/// The check value of a content key: what the server compares when a shared file is saved, so
/// that an object is saved under one key only.
#[wasm_bindgen(js_name = keyCheck)]
pub fn key_check(content_key: &[u8]) -> Result<Vec<u8>, JsError> {
    Ok(transfer::key_check(&array::<KEY_LEN>(content_key)?).to_vec())
}

/// The key of the file at `position` (from 0, in manifest order) of a transfer whose files are
/// sealed apart, made from the transfer's content key and its 16-byte id. Import it into
/// WebCrypto as non-extractable straight away, then overwrite the returned array. Fails with
/// `invalid-length` for a position that no list has (1024 or more, or not a whole number).
#[wasm_bindgen(js_name = fileKey)]
pub fn file_key(content_key: &[u8], id: &[u8], position: f64) -> Result<Vec<u8>, JsError> {
    let position = whole(position)?;
    if position >= list::LEAVES as u64 {
        return Err(fail(Error::InvalidLength));
    }
    let id = TransferId::from_bytes(array::<ID_LEN>(id)?);
    Ok(list::file_key(&array::<KEY_LEN>(content_key)?, &id, position as u32).to_vec())
}

/// All 1024 leaves of the list of a transfer whose files are sealed apart, back to back
/// (32 768 bytes). `sizes` are the files' plaintext sizes in manifest order, two at least. A
/// saver sends the leaves as they are, and the sender their `listCheck`.
#[wasm_bindgen(js_name = listLeaves)]
pub fn list_leaves(content_key: &[u8], id: &[u8], sizes: &[f64]) -> Result<Vec<u8>, JsError> {
    let id = TransferId::from_bytes(array::<ID_LEN>(id)?);
    let sizes = sizes
        .iter()
        .map(|size| whole(*size))
        .collect::<Result<Vec<u64>, JsError>>()?;
    list::leaves(&array::<KEY_LEN>(content_key)?, &id, &sizes)
        .map(|leaves| leaves.concat())
        .map_err(fail)
}

/// The list check of a transfer whose files are sealed apart: the hash of its 1024 leaves, as
/// `listLeaves` returns them. It is what the server is given in place of a key check when such
/// a transfer is made.
#[wasm_bindgen(js_name = listCheck)]
pub fn list_check(leaves: &[u8]) -> Result<Vec<u8>, JsError> {
    list::list_check(leaves)
        .map(|check| check.to_vec())
        .map_err(fail)
}

/// Incremental SHA-256, for a file's fingerprint in the manifest. WebCrypto's `digest` needs the
/// whole input in memory at once, which does not work for files of many gigabytes.
#[wasm_bindgen]
#[derive(Default)]
pub struct Fingerprint(sha2::Sha256);

#[wasm_bindgen]
impl Fingerprint {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Fingerprint {
        Self::default()
    }

    /// Feeds the next piece of the file.
    pub fn update(&mut self, bytes: &[u8]) {
        sha2::Digest::update(&mut self.0, bytes);
    }

    /// Returns the 32-byte digest. The object cannot be used afterwards.
    pub fn finish(self) -> Vec<u8> {
        sha2::Digest::finalize(self.0).to_vec()
    }
}

/// Solves a proof-of-work challenge from the server and returns the 8-byte nonce. Takes about
/// 2^`difficulty` hashes, so call it from a worker. Fails with `too-large` if `difficulty` is
/// above 32.
#[wasm_bindgen(js_name = solveChallenge)]
pub fn solve_challenge(challenge: &[u8], difficulty: u8) -> Result<Vec<u8>, JsError> {
    crate::pow::solve(challenge, difficulty)
        .map(|nonce| nonce.to_vec())
        .ok_or_else(|| fail(Error::TooLarge))
}

// ------------------------------------------------------------------------------- accounts
//
// Account ids use the same 22-character base64url form as transfer ids, so `formatId` and
// `parseId` handle both.

fn account_id(bytes: &[u8]) -> Result<AccountId, JsError> {
    Ok(AccountId::from_bytes(array::<ACCOUNT_ID_LEN>(bytes)?))
}

fn vault_key(bytes: &[u8]) -> Result<VaultKey, JsError> {
    Ok(VaultKey::from_bytes(array::<KEY_LEN>(bytes)?))
}

/// Keys derived from an account password: the login proof and the key that wraps the vault key.
#[wasm_bindgen]
pub struct PasswordKeys(account::PasswordKeys);

#[wasm_bindgen]
impl PasswordKeys {
    /// `password` is normalised to NFKC here. `salt` is the account's 16-byte salt from the
    /// server. Runs Argon2id, so call it from a worker.
    #[wasm_bindgen(constructor)]
    pub fn new(password: js_sys::JsString, salt: &[u8]) -> Result<PasswordKeys, JsError> {
        let password = zeroize::Zeroizing::new(String::from(password.normalize("NFKC")));
        account::PasswordKeys::derive(password.as_bytes(), &array::<PASSWORD_SALT_LEN>(salt)?)
            .map(Self)
            .map_err(fail)
    }

    /// Sent to the server to log in.
    #[wasm_bindgen(getter, js_name = loginProof)]
    pub fn login_proof(&self) -> Vec<u8> {
        self.0.login_proof().to_vec()
    }

    /// Wraps the vault key for storage on the server. `nonce` must be 12 fresh random bytes.
    #[wasm_bindgen(js_name = wrapVaultKey)]
    pub fn wrap_vault_key(
        &self,
        account: &[u8],
        key: &[u8],
        nonce: &[u8],
    ) -> Result<Vec<u8>, JsError> {
        Ok(self.0.wrap_vault_key(
            &account_id(account)?,
            &vault_key(key)?,
            array::<NONCE_LEN>(nonce)?,
        ))
    }

    /// Unwraps the raw vault key. Pass it to `Vault`, then overwrite the returned array.
    #[wasm_bindgen(js_name = unwrapVaultKey)]
    pub fn unwrap_vault_key(&self, account: &[u8], wrapped: &[u8]) -> Result<Vec<u8>, JsError> {
        self.0
            .unwrap_vault_key(&account_id(account)?, wrapped)
            .map(|key| key.as_bytes().to_vec())
            .map_err(fail)
    }
}

/// A recovery code, which the account owner keeps written down as a second way to unwrap the
/// vault key.
#[wasm_bindgen]
pub struct RecoveryCode(account::RecoveryCode);

#[wasm_bindgen]
impl RecoveryCode {
    /// Creates a code from 32 fresh random bytes.
    #[wasm_bindgen(constructor)]
    pub fn new(bytes: &[u8]) -> Result<RecoveryCode, JsError> {
        Ok(Self(account::RecoveryCode::from_bytes(array::<
            RECOVERY_CODE_LEN,
        >(bytes)?)))
    }

    /// Parses a code as typed. Case, spaces and hyphens are ignored.
    pub fn parse(text: &str) -> Result<RecoveryCode, JsError> {
        account::RecoveryCode::parse(text).map(Self).map_err(fail)
    }

    /// The code as displayed, thirteen groups of four characters separated by hyphens.
    #[wasm_bindgen(getter)]
    pub fn text(&self) -> String {
        self.0.to_text().to_string()
    }

    /// Wraps the vault key for storage on the server. `nonce` must be 12 fresh random bytes.
    #[wasm_bindgen(js_name = wrapVaultKey)]
    pub fn wrap_vault_key(
        &self,
        account: &[u8],
        key: &[u8],
        nonce: &[u8],
    ) -> Result<Vec<u8>, JsError> {
        Ok(self.0.wrap_vault_key(
            &account_id(account)?,
            &vault_key(key)?,
            array::<NONCE_LEN>(nonce)?,
        ))
    }

    /// Unwraps the raw vault key. Pass it to `Vault`, then overwrite the returned array.
    #[wasm_bindgen(js_name = unwrapVaultKey)]
    pub fn unwrap_vault_key(&self, account: &[u8], wrapped: &[u8]) -> Result<Vec<u8>, JsError> {
        self.0
            .unwrap_vault_key(&account_id(account)?, wrapped)
            .map(|key| key.as_bytes().to_vec())
            .map_err(fail)
    }
}

/// An API key, which lets a program act for an account. Keys are created in the owner's browser.
#[wasm_bindgen]
pub struct ApiKey(api_key::ApiKey);

#[wasm_bindgen]
impl ApiKey {
    /// Creates a key from a 16-byte id and a 32-byte secret, both fresh random bytes.
    #[wasm_bindgen(constructor)]
    pub fn new(id: &[u8], secret: &[u8]) -> Result<ApiKey, JsError> {
        Ok(Self(api_key::ApiKey::from_parts(
            array::<{ api_key::API_KEY_ID_LEN }>(id)?,
            array::<{ api_key::API_KEY_SECRET_LEN }>(secret)?,
        )))
    }

    /// Parses a key from its text form (`rdk_…`).
    pub fn parse(text: &str) -> Result<ApiKey, JsError> {
        api_key::ApiKey::parse(text).map(Self).map_err(fail)
    }

    /// The key's text form, shown to the owner once to copy.
    #[wasm_bindgen(getter)]
    pub fn text(&self) -> String {
        self.0.to_text().to_string()
    }

    /// The key's public 16-byte id.
    #[wasm_bindgen(getter)]
    pub fn id(&self) -> Vec<u8> {
        self.0.id().to_vec()
    }

    /// Sent with every request. The server stores only its verifier.
    #[wasm_bindgen(getter, js_name = authToken)]
    pub fn auth_token(&self) -> Vec<u8> {
        self.0.auth_token().to_vec()
    }

    /// Wraps the vault key for this API key. `nonce` must be 12 fresh random bytes.
    #[wasm_bindgen(js_name = wrapVaultKey)]
    pub fn wrap_vault_key(
        &self,
        account: &[u8],
        key: &[u8],
        nonce: &[u8],
    ) -> Result<Vec<u8>, JsError> {
        Ok(self.0.wrap_vault_key(
            &account_id(account)?,
            &vault_key(key)?,
            array::<NONCE_LEN>(nonce)?,
        ))
    }

    /// Seals the inbox's public key for this API key. `nonce` must be 12 fresh random bytes.
    #[wasm_bindgen(js_name = sealInbox)]
    pub fn seal_inbox(
        &self,
        account: &[u8],
        inbox: &[u8],
        nonce: &[u8],
    ) -> Result<Vec<u8>, JsError> {
        Ok(self.0.seal_inbox(
            &account_id(account)?,
            &array::<{ api_key::INBOX_PUBLIC_LEN }>(inbox)?,
            array::<NONCE_LEN>(nonce)?,
        ))
    }

    // The site never calls the methods below. They are for a program written in JavaScript
    // that uses the key.

    /// Unwraps the raw vault key, for a key allowed to read My files. Pass it to `Vault`, then
    /// overwrite the returned array.
    #[wasm_bindgen(js_name = unwrapVaultKey)]
    pub fn unwrap_vault_key(&self, account: &[u8], wrapped: &[u8]) -> Result<Vec<u8>, JsError> {
        self.0
            .unwrap_vault_key(&account_id(account)?, wrapped)
            .map(|key| key.as_bytes().to_vec())
            .map_err(fail)
    }

    /// Opens the inbox's public key, sealed by the browser that created this key.
    #[wasm_bindgen(js_name = openInbox)]
    pub fn open_inbox(&self, account: &[u8], sealed: &[u8]) -> Result<Vec<u8>, JsError> {
        self.0
            .open_inbox(&account_id(account)?, sealed)
            .map(|inbox| inbox.to_vec())
            .map_err(fail)
    }
}

/// Seals a note to an account's inbox. `ephemeral` must be 32 fresh random bytes and `nonce` 12.
#[wasm_bindgen(js_name = sealNote)]
pub fn seal_note(
    account: &[u8],
    inbox: &[u8],
    ephemeral: &[u8],
    nonce: &[u8],
    note: &[u8],
) -> Result<Vec<u8>, JsError> {
    api_key::seal_note(
        &account_id(account)?,
        &array::<{ api_key::INBOX_PUBLIC_LEN }>(inbox)?,
        array::<32>(ephemeral)?,
        array::<NONCE_LEN>(nonce)?,
        note,
    )
    .map_err(fail)
}

/// The vault's inbox, where programs leave notes about the links they send.
#[wasm_bindgen]
pub struct Inbox(api_key::Inbox);

#[wasm_bindgen]
impl Inbox {
    /// Derives the inbox key pair from the 16-byte account id and the 32-byte vault key.
    #[wasm_bindgen(constructor)]
    pub fn new(account: &[u8], key: &[u8]) -> Result<Inbox, JsError> {
        Ok(Self(api_key::Inbox::new(
            &account_id(account)?,
            &vault_key(key)?,
        )))
    }

    /// The inbox's X25519 public key, which the server stores for the account.
    #[wasm_bindgen(getter, js_name = publicKey)]
    pub fn public_key(&self) -> Vec<u8> {
        self.0.public_key().to_vec()
    }

    /// Opens a sealed note and returns its plaintext.
    #[wasm_bindgen(js_name = openNote)]
    pub fn open_note(&self, sealed: &[u8]) -> Result<Vec<u8>, JsError> {
        self.0
            .open_note(sealed)
            .map(|note| note.to_vec())
            .map_err(fail)
    }
}

/// An unlocked vault, which seals and opens one account's items.
#[wasm_bindgen]
pub struct Vault(account::Vault);

#[wasm_bindgen]
impl Vault {
    /// `account` is the 16-byte account id and `key` the 32-byte vault key.
    #[wasm_bindgen(constructor)]
    pub fn new(account: &[u8], key: &[u8]) -> Result<Vault, JsError> {
        Ok(Self(account::Vault::new(
            &account_id(account)?,
            &vault_key(key)?,
        )))
    }

    /// Seals an item stored under the 16-byte id `item`. `nonce` must be 12 fresh random bytes
    /// on every save.
    #[wasm_bindgen(js_name = sealItem)]
    pub fn seal_item(
        &self,
        item: &[u8],
        nonce: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, JsError> {
        self.0
            .seal_item(
                &array::<ITEM_ID_LEN>(item)?,
                array::<NONCE_LEN>(nonce)?,
                plaintext,
            )
            .map_err(fail)
    }

    /// The 16-byte id under which to store the item about `name`, which is 16 public bytes such
    /// as a transfer id. The id does not reveal `name` to anyone without the vault key.
    #[wasm_bindgen(js_name = itemId)]
    pub fn item_id(&self, name: &[u8]) -> Result<Vec<u8>, JsError> {
        Ok(self.0.item_id(&array::<16>(name)?).to_vec())
    }

    /// The 16-byte id of one of the account's fixed places, such as one part of its list of
    /// downloaded files. `place` is 16 bytes that name the place. Derived under a different label
    /// from `itemId`, so it never equals the id of a named item.
    #[wasm_bindgen(js_name = placeId)]
    pub fn place_id(&self, place: &[u8]) -> Result<Vec<u8>, JsError> {
        Ok(self.0.place_id(&array::<16>(place)?).to_vec())
    }

    /// Opens the item stored under the 16-byte id `item`.
    #[wasm_bindgen(js_name = openItem)]
    pub fn open_item(&self, item: &[u8], sealed: &[u8]) -> Result<Vec<u8>, JsError> {
        self.0
            .open_item(&array::<ITEM_ID_LEN>(item)?, sealed)
            .map(|plaintext| plaintext.to_vec())
            .map_err(fail)
    }

    /// Opens the items for many named things in one call, such as the entries of a file list.
    /// One call avoids two crossings between JavaScript and WebAssembly per item.
    ///
    /// `names` holds the 16-byte names back to back. `sealed` holds the sealed items back to
    /// back, `lengths[i]` bytes for the i-th, where 0 means there is no item.
    ///
    /// Returns a JSON array in the same order. Each element is the item's JSON value, or `null`
    /// if the item does not open or does not hold exactly one JSON value.
    #[wasm_bindgen(js_name = openNamedItems)]
    pub fn open_named_items(
        &self,
        names: &[u8],
        sealed: &[u8],
        lengths: &[u32],
    ) -> Result<String, JsError> {
        self.open_all(names, sealed, lengths, |name| self.0.item_id(name))
    }

    /// Like `openNamedItems`, for items stored under their own ids, such as folders. `items`
    /// holds the 16-byte ids back to back.
    #[wasm_bindgen(js_name = openItems)]
    pub fn open_items(
        &self,
        items: &[u8],
        sealed: &[u8],
        lengths: &[u32],
    ) -> Result<String, JsError> {
        self.open_all(items, sealed, lengths, |item| *item)
    }
}

impl Vault {
    /// Shared body of `openNamedItems` and `openItems`. `item_of` maps each 16-byte name to the
    /// id the item is stored under.
    fn open_all(
        &self,
        names: &[u8],
        sealed: &[u8],
        lengths: &[u32],
        item_of: impl Fn(&[u8; 16]) -> [u8; ITEM_ID_LEN],
    ) -> Result<String, JsError> {
        // `usize` is 32 bits on wasm32, so the sums are checked: lengths that wrap around must
        // not pass for a match and then slice out of bounds.
        let total = lengths
            .iter()
            .try_fold(0usize, |sum, &length| sum.checked_add(length as usize));
        if lengths.len().checked_mul(16) != Some(names.len()) || total != Some(sealed.len()) {
            return Err(fail(Error::InvalidLength));
        }
        let parts = lengths.iter().scan(0, |start, &length| {
            let at = *start;
            *start += length as usize;
            Some(&sealed[at..at + length as usize])
        });
        let (names, _) = names.as_chunks::<16>();
        let items = names
            .iter()
            .zip(parts)
            .map(|(name, part)| (item_of(name), part));
        Ok(self.0.open_json(items))
    }
}
