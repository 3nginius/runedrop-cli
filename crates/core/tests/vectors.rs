//! Known-answer tests for protocol v1.
//!
//! The files in `tests/vectors/` pin every value the protocol produces for fixed inputs:
//! `v1.json` for transfers, `v1-apart.json` for transfers whose files are sealed apart,
//! `v1-account.json` for accounts and `v1-api-key.json` for API keys.
//! These tests recompute the values and compare. The protocol spec (PROTOCOL.md) describes the
//! files under "Test vectors", in enough detail to reproduce them with an independent
//! implementation.
//!
//! The files must never change for protocol v1. A difference means existing links would stop
//! opening, or people could no longer open their vaults. To write them for a new protocol
//! version, run `RUNEDROP_WRITE_VECTORS=1 cargo test -p runedrop-core --test vectors`.

use std::path::PathBuf;

use runedrop_core::account::{AccountId, Keeper, PasswordKeys, RecoveryCode, Vault, VaultKey};
use runedrop_core::api_key::{ApiKey, Inbox, seal_note};
use runedrop_core::link::{LinkSecret, TransferId};
use runedrop_core::manifest::{FileEntry, Manifest};
use runedrop_core::stream::{self, ChunkCipher};
use runedrop_core::transfer::{self, TransferKeys};
use runedrop_core::{PROTOCOL_VERSION, encoding, kdf, list};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Byte `i` of every test plaintext is `i mod 251`.
fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// `N` bytes counting up from `start`, wrapping after 255.
fn sequence<const N: usize>(start: u8) -> [u8; N] {
    core::array::from_fn(|i| start.wrapping_add(i as u8))
}

struct Case {
    name: &'static str,
    id: [u8; 16],
    secret: [u8; 32],
    /// As typed, and after NFKC normalisation (what the key schedule receives).
    password: Option<(&'static str, &'static str)>,
}

const CASES: &[Case] = &[
    Case {
        name: "no password",
        id: [0; 16],
        secret: [0; 32],
        password: None,
    },
    Case {
        name: "ascii password",
        id: [0; 16],
        secret: [0; 32],
        password: Some((
            "correct horse battery staple",
            "correct horse battery staple",
        )),
    },
    // The typed form has a ligature, a combining accent and a circled digit, all changed by NFKC.
    Case {
        name: "password needing normalisation",
        id: [0; 16],
        secret: [0; 32],
        password: Some(("\u{FB01}ance\u{0301}e \u{2460} 密码", "fiancée 1 密码")),
    },
];

fn keys(case: &Case, id: &TransferId, secret: &LinkSecret) -> TransferKeys {
    TransferKeys::derive(id, secret, case.password.map(|(_, nfkc)| nfkc.as_bytes())).unwrap()
}

/// The id and the secret of case `n`. Case 0 keeps its all-zero inputs; the others get
/// distinct non-trivial ones.
fn inputs(n: usize) -> ([u8; 16], [u8; 32]) {
    if n == 0 {
        (CASES[0].id, CASES[0].secret)
    } else {
        (sequence(n as u8 * 16), sequence(n as u8 * 64 + 1))
    }
}

fn compute() -> Value {
    let mut transfers = Vec::new();
    let mut chunks = Vec::new();
    let mut streams = Vec::new();
    let mut manifests = Vec::new();

    for (n, case) in CASES.iter().enumerate() {
        let (id_bytes, secret_bytes) = inputs(n);
        let id = TransferId::from_bytes(id_bytes);
        let secret = LinkSecret::from_bytes(secret_bytes);
        let k = keys(case, &id, &secret);

        let (salt, stretched) = match case.password {
            Some((_, nfkc)) => {
                let mut salt = [0u8; kdf::PASSWORD_SALT_LEN];
                salt.copy_from_slice(
                    &kdf::derive(&secret_bytes, "password-salt", &id)[..kdf::PASSWORD_SALT_LEN],
                );
                let stretched = kdf::stretch_password(nfkc.as_bytes(), &salt);
                (Some(hex(&salt)), Some(hex(&*stretched)))
            }
            None => (None, None),
        };
        transfers.push(json!({
            "name": case.name,
            "id": hex(&id_bytes),
            "secret": hex(&secret_bytes),
            "password": case.password.map(|(typed, _)| typed),
            "password_nfkc": case.password.map(|(_, nfkc)| nfkc),
            "link_id": id.to_string(),
            "link_key": secret.to_fragment().to_string(),
            "auth_token": hex(k.auth_token()),
            "auth_verifier": hex(&transfer::verifier(k.auth_token())),
            "password_salt": salt,
            "password_stretched": stretched,
            "password_proof": k.password_proof().map(|p| hex(p)),
            "password_verifier": k.password_proof().map(|p| hex(&transfer::verifier(p))),
            "content_key": hex(k.content_key()),
            "key_check": hex(&transfer::key_check(k.content_key())),
            "meta_key": hex(k.meta_key()),
        }));

        let cipher = ChunkCipher::new(k.content_key());
        for (index, last, len) in [(0u64, true, 0usize), (0, true, 5), (7, true, 33)] {
            let plaintext = pattern(len);
            chunks.push(json!({
                "transfer": n, "index": index, "last": last,
                "nonce": hex(&stream::nonce(index, last)),
                "plaintext": hex(&plaintext),
                "sealed": hex(&cipher.seal(index, last, &plaintext).unwrap()),
            }));
        }
        for len in [
            0usize,
            1,
            stream::CHUNK_SIZE,
            stream::CHUNK_SIZE + 1,
            2 * stream::CHUNK_SIZE + 123,
        ] {
            let sealed = cipher.seal_all(&pattern(len)).unwrap();
            assert_eq!(cipher.open_all(&sealed).unwrap(), pattern(len));
            streams.push(json!({
                "transfer": n, "length": len,
                "sealed_length": stream::sealed_len(len as u64).unwrap(),
                "sealed_sha256": hex(&Sha256::digest(&sealed)),
            }));
        }

        let manifest = Manifest::new(vec![
            FileEntry {
                name: "notes.txt".into(),
                size: 5,
                media_type: "text/plain".into(),
                sha256: encoding::encode(&Sha256::digest(pattern(5))),
                modified: Some(1_765_350_000_000),
                key: None,
            },
            FileEntry {
                name: "photos/été 2026/海.jpg".into(),
                size: 33,
                media_type: String::new(),
                sha256: encoding::encode(&Sha256::digest(pattern(33))),
                modified: None,
                key: None,
            },
        ]);
        let nonce: [u8; 12] = sequence(0xA0 + n as u8);
        let sealed = k.seal_manifest(&manifest, nonce).unwrap();
        assert_eq!(k.open_manifest(&sealed).unwrap(), manifest);
        manifests.push(json!({ "transfer": n, "nonce": hex(&nonce), "json": manifest.to_json(), "sealed": hex(&sealed) }));
    }

    json!({
        "protocol": PROTOCOL_VERSION,
        "note": "Known answers for RuneDrop protocol v1. Byte i of every plaintext is i mod 251. Hex unless stated.",
        "transfers": transfers, "chunks": chunks, "streams": streams, "manifests": manifests,
    })
}

/// Compares `computed` with the pinned file, or writes the file if `RUNEDROP_WRITE_VECTORS` is
/// set.
fn pinned(file: &str, computed: &Value, consequence: &str) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors")
        .join(file);
    if std::env::var_os("RUNEDROP_WRITE_VECTORS").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            &path,
            serde_json::to_string_pretty(computed).unwrap() + "\n",
        )
        .unwrap();
        eprintln!("wrote {}", path.display());
        return;
    }
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let pinned: Value = serde_json::from_str(&text).unwrap();
    assert!(
        pinned == *computed,
        "protocol v1 output changed. {consequence} Revert the change, or introduce a new protocol version."
    );
}

#[test]
fn protocol_v1_known_answers() {
    pinned(
        "v1.json",
        &compute(),
        "Links made before this change would no longer open.",
    );
}

/// A transfer of `v1.json`, by number, with these files sealed apart: names and sizes.
struct ApartCase {
    name: &'static str,
    transfer: usize,
    files: &'static [(&'static str, usize)],
}

/// The first is small enough to be given whole. The second has an empty file, one longer than
/// a chunk and one of exactly a chunk, and is given by its hashes.
const APART_CASES: &[ApartCase] = &[
    ApartCase {
        name: "three small files, one of them empty",
        transfer: 1,
        files: &[("a.txt", 5), ("empty", 0), ("z.txt", 33)],
    },
    ApartCase {
        name: "an empty file, one longer than a chunk and one of exactly a chunk",
        transfer: 0,
        files: &[
            ("a.txt", 5),
            ("empty", 0),
            ("films/long.bin", stream::CHUNK_SIZE + 123),
            ("films/one chunk.bin", stream::CHUNK_SIZE),
            ("z.txt", 33),
        ],
    },
];

/// Known answers for a transfer whose files are sealed apart: each file's key, where its
/// stream lies and what it is sealed as, the leaves and the list check, the version 2
/// manifest, and what a reader must refuse.
fn compute_apart() -> Value {
    let mut transfers = Vec::new();
    let mut refused = Value::Null;
    for (n, apart) in APART_CASES.iter().enumerate() {
        let (name, case, listed) = (apart.name, apart.transfer, apart.files);
        let (id_bytes, secret_bytes) = inputs(case);
        let id = TransferId::from_bytes(id_bytes);
        let secret = LinkSecret::from_bytes(secret_bytes);
        let k = keys(&CASES[case], &id, &secret);
        let content_key = k.content_key();

        let plain: Vec<Vec<u8>> = listed.iter().map(|(_, len)| pattern(*len)).collect();
        let parts: Vec<&[u8]> = plain.iter().map(Vec::as_slice).collect();
        let sizes: Vec<u64> = listed.iter().map(|(_, len)| *len as u64).collect();
        let places = stream::places(&sizes).unwrap();
        let object = list::seal_apart(content_key, &id, &parts).unwrap();
        assert_eq!(object.len() as u64, stream::apart_len(&sizes).unwrap());
        assert!(stream::is_apart_len(object.len() as u64));
        assert_eq!(
            list::open_apart(content_key, &id, &sizes, &object).unwrap(),
            plain
        );

        let leaves = list::leaves(content_key, &id, &sizes).unwrap();
        let files: Vec<Value> = places
            .iter()
            .enumerate()
            .map(|(i, place)| {
                let key = list::file_key(content_key, &id, i as u32);
                let check = transfer::key_check(&key);
                let sealed = &object[place.begins as usize..][..place.stored as usize];
                // The stream is what the file would be stored as in an object of its own.
                assert_eq!(sealed, ChunkCipher::new(&key).seal_all(&plain[i]).unwrap());
                let leaf = list::leaf(i as u32, place.begins, place.stored, &check);
                assert_eq!(leaf, leaves[i]);
                json!({
                    "position": i, "name": listed[i].0, "size": sizes[i],
                    "file_key": hex(&*key),
                    "key_check": hex(&check),
                    "begins": place.begins, "stored": place.stored,
                    "leaf": hex(&leaf),
                    "sealed_sha256": hex(&Sha256::digest(sealed)),
                    "sealed": (sealed.len() <= 64).then(|| hex(sealed)),
                })
            })
            .collect();
        // Leaves where the list has no file: the first of them, the last position a manifest
        // can have, the first it cannot, and the last leaf.
        let spare: Vec<Value> = [listed.len() as u32, 999, 1000, 1023]
            .iter()
            .map(|&i| {
                let key = list::file_key(content_key, &id, i);
                let check = transfer::key_check(&key);
                let leaf = list::leaf(i, object.len() as u64, 0, &check);
                assert_eq!(leaf, leaves[i as usize]);
                json!({
                    "position": i,
                    "file_key": hex(&*key),
                    "key_check": hex(&check),
                    "begins": object.len(), "stored": 0,
                    "leaf": hex(&leaf),
                })
            })
            .collect();
        let flat = leaves.concat();

        let manifest = Manifest::apart(
            listed
                .iter()
                .zip(&plain)
                .map(|((name, len), bytes)| FileEntry {
                    name: (*name).into(),
                    size: *len as u64,
                    media_type: String::new(),
                    sha256: encoding::encode(&Sha256::digest(bytes)),
                    modified: None,
                    key: None,
                })
                .collect(),
        );
        let nonce: [u8; 12] = sequence(0xB0 + n as u8);
        let sealed_manifest = k.seal_manifest(&manifest, nonce).unwrap();
        let opened = k.open_manifest(&sealed_manifest).unwrap();
        assert_eq!(opened, manifest);
        assert!(opened.is_apart() && opened.require_v1().is_err());

        transfers.push(json!({
            "name": name,
            "transfer": case,
            "id": hex(&id_bytes),
            "content_key": hex(content_key),
            "meta_key": hex(k.meta_key()),
            "files": files,
            "sealed_length": object.len(),
            "sealed_sha256": hex(&Sha256::digest(&object)),
            "sealed": (object.len() <= 256).then(|| hex(&object)),
            "spare": spare,
            "leaves_sha256": hex(&Sha256::digest(&flat)),
            "list_check": hex(&list::list_check(&flat).unwrap()),
            "manifest": { "nonce": hex(&nonce), "json": manifest.to_json(), "sealed": hex(&sealed_manifest) },
        }));

        if n > 0 {
            continue;
        }
        // What a reader of the first transfer must refuse.
        let json = manifest.to_json();
        let first_file = json[..json.find("},{").unwrap() + 1].to_owned() + "]}";
        let key = encoding::encode(&[7; 32]);
        let manifests = [
            (
                "a version nobody knows",
                json.replace(r#""v":2"#, r#""v":3"#),
            ),
            ("version 0", json.replace(r#""v":2"#, r#""v":0"#)),
            ("no version", json.replace(r#""v":2,"#, "")),
            ("version 2 with one file", first_file),
            (
                "version 2 with a key beside the list",
                format!(r#"{},"key":"{key}"}}"#, &json[..json.len() - 1]),
            ),
            (
                "version 2 with a key on one file",
                json.replacen(
                    r#""name":"a.txt""#,
                    &format!(r#""name":"a.txt","key":"{key}""#),
                    1,
                ),
            ),
            (
                "version 2 with a key on every file",
                json.replace(r#"{"name""#, &format!(r#"{{"key":"{key}","name""#)),
            ),
        ];
        for (what, json) in &manifests {
            assert!(Manifest::from_json(json).is_err(), "{what} was accepted");
        }
        // It is version 2 that refuses a key: beside the list or on every file, the same
        // lists are what a share link carries under version 1.
        for ((what, json), allowed) in manifests[4..].iter().zip([true, false, true]) {
            let as_share = json.replace(r#""v":2"#, r#""v":1"#);
            assert_eq!(Manifest::from_json(&as_share).is_ok(), allowed, "{what}");
        }

        let other = TransferId::from_bytes(sequence(0x55));
        let (first, second) = (places[0], places[1]);
        let after = (second.begins + second.stored) as usize;
        let content = ChunkCipher::new(content_key);
        let under = |position: u32, bytes: &[u8]| {
            ChunkCipher::new(&list::file_key(content_key, &id, position))
                .seal_all(bytes)
                .unwrap()
        };
        let mut last_byte = object.clone();
        *last_byte.last_mut().unwrap() ^= 1;
        let objects = [
            ("cut short by one byte", object[..object.len() - 1].to_vec()),
            (
                "without the last file's stream",
                object[..places[2].begins as usize].to_vec(),
            ),
            (
                "with 16 zero bytes after the end",
                [&object[..], &[0; 16]].concat(),
            ),
            (
                "the first two files' streams in each other's place",
                [
                    &object[second.begins as usize..after],
                    &object[..first.stored as usize],
                    &object[after..],
                ]
                .concat(),
            ),
            (
                "the same files sealed as one stream under the content key",
                content.seal_all(&plain.concat()).unwrap(),
            ),
            (
                "every file sealed under the content key in place of its own",
                plain
                    .iter()
                    .flat_map(|file| content.seal_all(file).unwrap())
                    .collect(),
            ),
            (
                "the first and the last file sealed under each other's key",
                [
                    under(2, &plain[0]),
                    under(1, &plain[1]),
                    under(0, &plain[2]),
                ]
                .concat(),
            ),
            (
                "sealed under the file keys of another transfer's id",
                list::seal_apart(content_key, &other, &parts).unwrap(),
            ),
            ("the last byte changed", last_byte),
        ];
        for (what, bytes) in &objects {
            assert!(
                list::open_apart(content_key, &id, &sizes, bytes).is_err(),
                "{what} was opened"
            );
        }
        // Stored sizes this list does not have: one stream's, and those next to its own.
        let whole = object.len() as u64;
        let total: u64 = sizes.iter().sum();
        let lengths = [
            stream::sealed_len(total).unwrap(),
            whole - 16,
            whole - 1,
            whole + 1,
            whole + 16,
        ];
        for length in lengths {
            assert_ne!(stream::apart_len(&sizes), Ok(length));
        }
        refused = json!({
            "transfer": n,
            "manifests": manifests.iter().map(|(what, json)| json!({ "what": what, "json": json })).collect::<Vec<_>>(),
            "objects": objects.iter().map(|(what, bytes)| json!({ "what": what, "sealed": hex(bytes) })).collect::<Vec<_>>(),
            "stored_sizes": lengths,
        });
    }

    // What the server asks of the stored size of any transfer sealed apart.
    let most = stream::sealed_len(stream::MAX_PLAINTEXT_BYTES).unwrap() + stream::APART_SLACK;
    let outside = [0, 16, 31, most + 1];
    assert!(stream::is_apart_len(32) && stream::is_apart_len(most));
    assert!(outside.iter().all(|size| !stream::is_apart_len(*size)));

    json!({
        "protocol": PROTOCOL_VERSION,
        "note": "Known answers for RuneDrop protocol v1, files sealed apart: for transfers of v1.json, each file's key and its key check, where its sealed stream begins in the object and its stored size, its leaf, leaves where the list has no file, the SHA-256 of all 1024 leaves back to back, the list check, and the version 2 manifest. Then what must be refused of the first transfer: manifests, objects and stored sizes; and the bounds of the stored size of any such transfer. Byte i of every file is i mod 251. Hex unless stated.",
        "transfers": transfers,
        "refused": refused,
        "stored_size": { "least": 32, "most": most, "outside": outside },
    })
}

#[test]
fn protocol_v1_apart_known_answers() {
    pinned(
        "v1-apart.json",
        &compute_apart(),
        "Links to files sealed apart would no longer open, and nobody could save from them.",
    );
}

struct AccountCase {
    name: &'static str,
    /// As typed, and after NFKC normalisation. `None` is an account that signs in through an
    /// external provider and has a recovery code but no password.
    password: Option<(&'static str, &'static str)>,
}

const ACCOUNT_CASES: &[AccountCase] = &[
    AccountCase {
        name: "ascii password",
        password: Some((
            "correct horse battery staple",
            "correct horse battery staple",
        )),
    },
    AccountCase {
        name: "password needing normalisation",
        password: Some(("\u{FB01}ance\u{0301}e \u{2460} 密码", "fiancée 1 密码")),
    },
    AccountCase {
        name: "no password",
        password: None,
    },
];

fn compute_accounts() -> Value {
    let mut accounts = Vec::new();
    for (n, case) in ACCOUNT_CASES.iter().enumerate() {
        let n = n as u8;
        let id_bytes: [u8; 16] = sequence(0x10 + n * 16);
        let salt: [u8; 16] = sequence(0x80 + n * 16);
        let vault_bytes: [u8; 32] = sequence(0x21 + n * 32);
        let code_bytes: [u8; 32] = sequence(0xA1 + n * 16);
        let id = AccountId::from_bytes(id_bytes);
        let vault_key = VaultKey::from_bytes(vault_bytes);

        let by_password = case.password.map(|(typed, nfkc)| {
            let keys = PasswordKeys::derive(nfkc.as_bytes(), &salt).unwrap();
            let nonce: [u8; 12] = sequence(0x50 + n);
            let wrapped = keys.wrap_vault_key(&id, &vault_key, nonce);
            assert_eq!(
                keys.unwrap_vault_key(&id, &wrapped).unwrap().as_bytes(),
                &vault_bytes
            );
            json!({
                "password": typed,
                "password_nfkc": nfkc,
                "salt": hex(&salt),
                "password_stretched": hex(&*kdf::stretch_password(nfkc.as_bytes(), &salt)),
                "login_proof": hex(keys.login_proof()),
                "login_verifier": hex(&transfer::verifier(keys.login_proof())),
                "password_key": hex(keys.password_key()),
                "nonce": hex(&nonce),
                "wrapped_vault_key": hex(&wrapped),
            })
        });

        let code = RecoveryCode::from_bytes(code_bytes);
        let nonce: [u8; 12] = sequence(0x60 + n);
        let wrapped = code.wrap_vault_key(&id, &vault_key, nonce);
        assert_eq!(
            code.unwrap_vault_key(&id, &wrapped).unwrap().as_bytes(),
            &vault_bytes
        );
        let by_recovery = json!({
            "code": hex(&code_bytes),
            "code_text": code.to_text().as_str(),
            "recovery_key": hex(&*code.recovery_key(&id)),
            "nonce": hex(&nonce),
            "wrapped_vault_key": hex(&wrapped),
        });

        // The copy the service keeps for an account with neither a password nor a recovery
        // code, wrapped under the installation's secret.
        let secret: [u8; 32] = sequence(0x31 + n * 16);
        let keeper = Keeper::from_bytes(secret);
        let nonce: [u8; 12] = sequence(0x68 + n);
        let wrapped = keeper.wrap_vault_key(&id, &vault_key, nonce);
        assert_eq!(
            keeper.unwrap_vault_key(&id, &wrapped).unwrap().as_bytes(),
            &vault_bytes
        );
        let by_service = json!({
            "secret": hex(&secret),
            "secret_text": encoding::encode(&secret),
            "kept_key": hex(&*keeper.kept_key(&id)),
            "nonce": hex(&nonce),
            "wrapped_vault_key": hex(&wrapped),
        });

        let vault = Vault::new(&id, &vault_key);
        let items: Vec<Value> = [
            "",
            "{\"kind\":\"sent\"}",
            "été 2026 / 海.jpg",
            &"x".repeat(300),
        ]
        .iter()
        .enumerate()
        .map(|(i, text)| {
            let item: [u8; 16] = sequence(0xE0 + n * 4 + i as u8);
            let nonce: [u8; 12] = sequence(0x70 + n * 4 + i as u8);
            let sealed = vault.seal_item(&item, nonce, text.as_bytes()).unwrap();
            assert_eq!(**vault.open_item(&item, &sealed).unwrap(), *text.as_bytes());
            json!({ "id": hex(&item), "nonce": hex(&nonce), "text": text, "sealed": hex(&sealed) })
        })
        .collect();

        // Item ids for things with a public name, such as a transfer.
        let named: Vec<Value> = (0..2u8)
            .map(|i| {
                let name: [u8; 16] = sequence(0xC0 + n * 4 + i);
                json!({ "name": hex(&name), "id": hex(&vault.item_id(&name)) })
            })
            .collect();

        // Ids for the account's fixed places: an arbitrary one, plus the first and last parts
        // of the download list as the site names them ("downloads" zero-padded to 15 bytes,
        // then the part number).
        let mut first = [0u8; 16];
        first[..9].copy_from_slice(b"downloads");
        let mut last = first;
        last[15] = 15;
        let places: Vec<Value> = [sequence(0xD0 + n * 4), first, last]
            .iter()
            .map(|place: &[u8; 16]| json!({ "place": hex(place), "id": hex(&vault.place_id(place)) }))
            .collect();

        accounts.push(json!({
            "name": case.name,
            "id": hex(&id_bytes),
            "id_text": id.to_string(),
            "vault_key": hex(&vault_bytes),
            "by_password": by_password,
            "by_recovery": by_recovery,
            "by_service": by_service,
            "item_key": hex(vault.item_key()),
            "items": items,
            "item_ids": named,
            "place_ids": places,
        }));
    }

    json!({
        "protocol": PROTOCOL_VERSION,
        "note": "Known answers for RuneDrop protocol v1, accounts: the keys a password and a recovery code give, the key an installation's secret gives for the copy the service keeps, the wrapped vault key, sealed vault items, the ids of items about something with a public name, and the ids of the account's own fixed places. Hex unless stated; item text is UTF-8.",
        "accounts": accounts,
    })
}

#[test]
fn protocol_v1_account_known_answers() {
    pinned(
        "v1-account.json",
        &compute_accounts(),
        "People could no longer log in or open their vaults.",
    );
}

/// Known answers for API keys: the text form and its check, the auth token, the wrapping key,
/// the vault key and inbox sealed for the key, and notes sealed to the inbox. Each case is a key
/// for one of the first two accounts above, with its own id and secret.
fn compute_api_keys() -> Value {
    let keys: Vec<Value> = ["send only", "files"]
        .iter()
        .enumerate()
        .map(|(n, name)| {
            let n = n as u8;
            let account_bytes: [u8; 16] = sequence(0x10 + n * 16);
            let vault_bytes: [u8; 32] = sequence(0x21 + n * 32);
            let account = AccountId::from_bytes(account_bytes);
            let vault_key = VaultKey::from_bytes(vault_bytes);
            let id: [u8; 16] = sequence(0x90 + n * 16);
            let secret: [u8; 32] = sequence(0x05 + n * 32);
            let key = ApiKey::from_parts(id, secret);

            let text = key.to_text();
            let check = Sha256::new()
                .chain_update(b"runedrop/v1/api-key\0")
                .chain_update(id)
                .chain_update(secret)
                .finalize();
            let read = ApiKey::parse(&text).unwrap();
            assert_eq!(*read.auth_token(), *key.auth_token());

            let wrap_nonce: [u8; 12] = sequence(0x40 + n);
            let wrapped = key.wrap_vault_key(&account, &vault_key, wrap_nonce);
            assert_eq!(
                key.unwrap_vault_key(&account, &wrapped).unwrap().as_bytes(),
                &vault_bytes
            );

            let inbox = Inbox::new(&account, &vault_key);
            let inbox_secret = kdf::derive_bound(&vault_bytes, "vault-inbox", &account_bytes);
            let inbox_nonce: [u8; 12] = sequence(0x48 + n);
            let sealed_inbox = key.seal_inbox(&account, &inbox.public_key(), inbox_nonce);
            assert_eq!(
                key.open_inbox(&account, &sealed_inbox).unwrap(),
                inbox.public_key()
            );

            let notes: Vec<Value> = ["", "{\"v\":1,\"kind\":\"sent\"}", &"é".repeat(200)]
                .iter()
                .enumerate()
                .map(|(i, text)| {
                    let ephemeral: [u8; 32] = sequence(0xB0 + n * 8 + i as u8);
                    let nonce: [u8; 12] = sequence(0x78 + n * 4 + i as u8);
                    let sealed = seal_note(
                        &account,
                        &inbox.public_key(),
                        ephemeral,
                        nonce,
                        text.as_bytes(),
                    )
                    .unwrap();
                    assert_eq!(**inbox.open_note(&sealed).unwrap(), *text.as_bytes());
                    json!({ "ephemeral": hex(&ephemeral), "nonce": hex(&nonce), "text": text, "sealed": hex(&sealed) })
                })
                .collect();

            json!({
                "name": name,
                "account": hex(&account_bytes),
                "vault_key": hex(&vault_bytes),
                "id": hex(&id),
                "secret": hex(&secret),
                "check": hex(&check[..4]),
                "text": text.as_str(),
                "auth_token": hex(&*key.auth_token()),
                "auth_verifier": hex(&transfer::verifier(&*key.auth_token())),
                "wrapping_key": hex(&*key.wrapping_key()),
                "wrap_nonce": hex(&wrap_nonce),
                "wrapped_vault_key": hex(&wrapped),
                "inbox_secret": hex(&*inbox_secret),
                "inbox_public": hex(&inbox.public_key()),
                "inbox_nonce": hex(&inbox_nonce),
                "sealed_inbox": hex(&sealed_inbox),
                "notes": notes,
            })
        })
        .collect();

    json!({
        "protocol": PROTOCOL_VERSION,
        "note": "Known answers for RuneDrop protocol v1, API keys: a key's text and its check, the token it signs in with and its verifier, the key it wraps with, the vault key wrapped for it, the inbox's key pair made from the vault key and its public key sealed for the key, and notes sealed to the inbox with fixed ephemeral secrets. Hex unless stated; note text is UTF-8.",
        "keys": keys,
    })
}

#[test]
fn protocol_v1_api_key_known_answers() {
    pinned(
        "v1-api-key.json",
        &compute_api_keys(),
        "Programs could no longer sign in with the keys they have, or open what they were given.",
    );
}
