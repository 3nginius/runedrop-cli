//! Account access with an API key, and the account's private Drive ("My files" in the
//! protocol spec and the API).
//!
//! An API key starts by reading `/api/v1/account`. The reply holds the account id, the name of
//! the current vault, the inbox public key sealed for the API key and, if the key has My files
//! access, the vault key wrapped for the API key. The vault key decrypts everything in My files:
//! each file's entry (name, folder and link secret), each folder, and each share link's note.
//! The server only ever stores these sealed.
//!
//! Folders, the Trash and share links behave the same as in My files on the site.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use runedrop_core::account::{AccountId, Vault};
use runedrop_core::api_key::{ApiKey, seal_note};
use runedrop_core::encoding;
use runedrop_core::link::{LinkSecret, TransferId};
use runedrop_core::manifest::Manifest;
use runedrop_core::transfer::TransferKeys;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::Error;
use crate::api::Api;
use crate::layout::Layout;
use crate::names::{clean_type, fits_as_name, guess_type, numbered};
use crate::net::Transport;
use crate::random;
use crate::receive::{self, Held, Opened, Watch};
use crate::send::{self, Drawn, Progress, Sent, Source};

/// The `expires` value a sent-link note gives a link that never expires: 2500-01-01 00:00 UTC
/// in Unix seconds. The site uses the same value.
pub const NEVER: i64 = 16_725_225_600;
/// File names a sent-link note keeps.
const NAMES_KEPT: usize = 3;
/// Longest file name in a sent-link note, in characters.
const NAME_LENGTH: usize = 120;
/// Most items sent in one batch request.
const BATCH: usize = 100;
/// Restoring a folder also restores the files below it that were trashed no more than this
/// many seconds before the folder. Files trashed on their own earlier stay in the Trash.
const TRASHED_TOGETHER: i64 = 60;

#[derive(Deserialize)]
struct KeyInfo {
    name: String,
    access: Vec<String>,
    expires_at: Option<i64>,
}

#[derive(Deserialize)]
struct AccountReply {
    account: String,
    key: KeyInfo,
    vault: String,
    wrapped_vault: Option<String>,
    sealed_inbox: String,
    plan: String,
    requests_per_hour: u64,
}

/// The account an API key belongs to, limited to what that key may see.
pub struct Account {
    pub id: AccountId,
    /// The server's name for the account's current vault.
    pub vault_name: String,
    /// Decrypts My files. `None` unless the key has My files access.
    vault: Option<Vault>,
    /// Public key of the account's inbox, which sent-link notes are sealed to.
    inbox: [u8; 32],
    pub key_name: String,
    pub access: Vec<String>,
    pub key_expires_at: Option<i64>,
    pub plan: String,
    pub requests_per_hour: u64,
}

impl Account {
    /// Reads the account that `key` belongs to. The browser that created the key sealed the
    /// inbox key and, if granted, the vault key for this API key and account. They must open
    /// with `key`, so a reply the server altered or swapped is rejected.
    pub async fn read<T: Transport>(api: &Api<T>, key: &ApiKey) -> Result<Self, Error> {
        let reply: AccountReply = api.call("/api/v1/account", &json!({})).await?;
        let damaged = |what: &str| {
            Error::Damaged(format!(
                "The account's {what} does not open with this key: the server's answer was changed."
            ))
        };
        let id = AccountId::parse(&reply.account).map_err(|_| damaged("id"))?;
        let vault = match reply.wrapped_vault.as_deref() {
            Some(text) => {
                let wrapped = encoding::decode(text).map_err(|_| damaged("vault key"))?;
                let vault_key = key
                    .unwrap_vault_key(&id, &wrapped)
                    .map_err(|_| damaged("vault key"))?;
                Some(Vault::new(&id, &vault_key))
            }
            None => None,
        };
        let sealed_inbox = encoding::decode(&reply.sealed_inbox).map_err(|_| damaged("inbox"))?;
        let inbox = key
            .open_inbox(&id, &sealed_inbox)
            .map_err(|_| damaged("inbox"))?;
        Ok(Self {
            id,
            vault_name: reply.vault,
            vault,
            inbox,
            key_name: reply.key.name,
            access: reply.key.access,
            key_expires_at: reply.key.expires_at,
            plan: reply.plan,
            requests_per_hour: reply.requests_per_hour,
        })
    }

    pub fn may(&self, access: &str) -> bool {
        self.access.iter().any(|one| one == access)
    }

    fn vault(&self) -> Result<&Vault, Error> {
        self.vault.as_ref().ok_or_else(|| {
            Error::Local(
                "This API key may not read your Drive. Make one that may, on the account page."
                    .to_owned(),
            )
        })
    }

    /// Records a sent link in the account's inbox, so the site lists it with the account's
    /// other sent links. The note holds the link's key, so it is sealed to the inbox public key
    /// and only the account can read it.
    pub async fn note<T: Transport>(&self, api: &Api<T>, sent: &Sent) -> Result<(), Error> {
        let key = sent
            .link
            .split_once('#')
            .map(|(_, key)| key.to_owned())
            .unwrap_or_default();
        let names: Vec<String> = sent
            .names
            .iter()
            .take(NAMES_KEPT)
            .map(|name| name.chars().take(NAME_LENGTH).collect())
            .collect();
        let mut note = json!({
            "v": 1,
            "kind": "sent",
            "id": sent.id,
            "key": key,
            "owner": sent.owner,
            "created": crate::unix_now(),
            "expires": if sent.kept { NEVER } else { sent.expires_at.unwrap_or(NEVER) },
            "names": names,
            "count": sent.names.len(),
            "bytes": sent.bytes,
            "password": sent.password,
            "set": sent.set,
        });
        if sent.kept {
            note["kept"] = json!(true);
        }
        if sent.idle {
            note["idle"] = json!(true);
        }
        let text = zeroize::Zeroizing::new(note.to_string());
        let sealed = seal_note(&self.id, &self.inbox, random(), random(), text.as_bytes())
            .map_err(|error| Error::Local(format!("The note could not be sealed: {error}")))?;
        let id = encoding::encode(&random::<16>());
        match api
            .call::<_, Value>(
                "/api/v1/notes",
                &json!({ "id": id, "sealed": encoding::encode(&sealed) }),
            )
            .await
        {
            // A random id, so "exists" means an earlier attempt got through.
            Ok(_) => Ok(()),
            Err(error) if error.code() == Some("exists") => Ok(()),
            Err(error) => Err(error),
        }
    }
}

/// A file's entry, stored sealed with the vault key (see "My files" in the protocol spec,
/// PROTOCOL.md).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEntry {
    pub v: u8,
    pub kind: String,
    /// Link secret of the file's own transfer, in the form that follows `#` in a link. It is
    /// never put in a link: share links get a secret of their own.
    pub key: String,
    pub name: String,
    /// Id of the folder the file is in. Empty at the top.
    pub folder: String,
    #[serde(rename = "type", default)]
    pub media_type: String,
    #[serde(default)]
    pub modified: u64,
    pub size: u64,
    /// Fingerprint of the file as a one-file set (see `layout::set_fingerprint`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set: Option<String>,
}

/// A folder's entry, stored sealed with the vault key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FolderEntry {
    pub v: u8,
    pub kind: String,
    pub name: String,
    /// Id of the parent folder. Empty at the top.
    pub parent: String,
    /// When the folder was put in the Trash, in Unix seconds by the server's clock.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trashed: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct File {
    pub id: String,
    pub sealed_size: u64,
    pub created_at: i64,
    pub ready: bool,
    pub blocked: bool,
    pub trashed_at: Option<i64>,
    /// `None` if the entry does not open or is not valid, for example because it was sealed
    /// for a vault the account no longer has.
    pub entry: Option<FileEntry>,
}

#[derive(Debug, Clone)]
pub struct Folder {
    pub id: String,
    pub entry: Option<FolderEntry>,
}

#[derive(Debug, Clone)]
pub struct Share {
    pub id: String,
    pub files: Vec<String>,
    /// The link secret (the part after `#`), read from the share's sealed note. `None` if the
    /// note is missing or does not open.
    pub key: Option<String>,
    pub created_at: i64,
    pub expires_at: Option<i64>,
    pub download_limit: Option<u32>,
    pub downloads: u32,
    pub password: bool,
}

#[derive(Deserialize)]
struct ListedFile {
    id: String,
    sealed_size: u64,
    created_at: i64,
    ready: bool,
    blocked: bool,
    trashed_at: Option<i64>,
    entry: Option<String>,
}

#[derive(Deserialize)]
struct ListedFolder {
    id: String,
    sealed: String,
}

#[derive(Deserialize)]
struct ListedShare {
    id: String,
    file: String,
    files: Option<Vec<String>>,
    note: Option<String>,
    created_at: i64,
    expires_at: Option<i64>,
    download_limit: Option<u32>,
    downloads: u32,
    password: bool,
}

#[derive(Deserialize)]
struct ListReply {
    files: Vec<ListedFile>,
    next: Option<String>,
    folders: Option<Vec<ListedFolder>>,
    shares: Option<Vec<ListedShare>>,
    trash_days: i64,
    now: i64,
}

/// What a path in My files resolves to. Folder and file variants hold the item's id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Top,
    Folder(String),
    File(String),
}

/// A decrypted snapshot of My files. Methods that change My files update the snapshot too.
pub struct Drive<'a, T: Transport> {
    api: &'a Api<T>,
    account: &'a Account,
    pub files: Vec<File>,
    pub folders: Vec<Folder>,
    pub shares: Vec<Share>,
    pub trash_days: i64,
    /// The server's time when the snapshot was loaded, in Unix seconds.
    pub now: i64,
}

fn open_json<D: serde::de::DeserializeOwned>(
    vault: &Vault,
    item: &[u8; 16],
    sealed: &str,
) -> Option<D> {
    let bytes = encoding::decode(sealed).ok()?;
    let plain = vault.open_item(item, &bytes).ok()?;
    serde_json::from_slice(&plain).ok()
}

fn id_bytes(id: &str) -> Result<[u8; 16], Error> {
    encoding::decode(id)
        .ok()
        .and_then(|bytes| <[u8; 16]>::try_from(bytes).ok())
        .ok_or_else(|| {
            Error::Damaged("The server named something with an id that is not one.".to_owned())
        })
}

impl<'a, T: Transport> Drive<'a, T> {
    /// Loads all of My files, page by page, and decrypts it. An item that does not open is
    /// kept with no entry rather than failing the whole load.
    pub async fn load(api: &'a Api<T>, account: &'a Account) -> Result<Self, Error> {
        let vault = account.vault()?;
        let mut drive = Drive {
            api,
            account,
            files: Vec::new(),
            folders: Vec::new(),
            shares: Vec::new(),
            trash_days: 0,
            now: 0,
        };
        let mut after: Option<String> = None;
        loop {
            let reply: ListReply = api
                .call("/api/v1/files/list", &json!({ "after": after }))
                .await?;
            drive.trash_days = reply.trash_days;
            drive.now = reply.now;
            // A folder id is random and means nothing outside the vault, so it is the item id
            // as is. Files and shares are named by transfer ids the server knows, so they are
            // stored under `Vault::item_id` of that id instead.
            for folder in reply.folders.unwrap_or_default() {
                let item = id_bytes(&folder.id)?;
                let entry =
                    open_json::<FolderEntry>(vault, &item, &folder.sealed).filter(|entry| {
                        entry.v == 1 && entry.kind == "folder" && fits_as_name(&entry.name)
                    });
                drive.folders.push(Folder {
                    id: folder.id,
                    entry,
                });
            }
            for share in reply.shares.unwrap_or_default() {
                let item = vault.item_id(&id_bytes(&share.id)?);
                let key = share
                    .note
                    .as_deref()
                    .and_then(|note| open_json::<Value>(vault, &item, note))
                    .filter(|note| note["v"] == 1 && note["kind"] == "share")
                    .and_then(|note| note["key"].as_str().map(str::to_owned));
                drive.shares.push(Share {
                    files: share.files.unwrap_or_else(|| vec![share.file.clone()]),
                    id: share.id,
                    key,
                    created_at: share.created_at,
                    expires_at: share.expires_at,
                    download_limit: share.download_limit,
                    downloads: share.downloads,
                    password: share.password,
                });
            }
            for file in reply.files {
                let item = vault.item_id(&id_bytes(&file.id)?);
                let entry = file
                    .entry
                    .as_deref()
                    .and_then(|sealed| open_json::<FileEntry>(vault, &item, sealed))
                    .filter(|entry| {
                        entry.v == 1 && entry.kind == "file" && fits_as_name(&entry.name)
                    });
                drive.files.push(File {
                    id: file.id,
                    sealed_size: file.sealed_size,
                    created_at: file.created_at,
                    ready: file.ready,
                    blocked: file.blocked,
                    trashed_at: file.trashed_at,
                    entry,
                });
            }
            match reply.next {
                Some(next) => after = Some(next),
                None => break,
            }
        }
        Ok(drive)
    }

    fn folder(&self, id: &str) -> Option<&Folder> {
        self.folders.iter().find(|folder| folder.id == id)
    }

    fn folder_entry(&self, id: &str) -> Option<&FolderEntry> {
        self.folder(id).and_then(|folder| folder.entry.as_ref())
    }

    fn file(&self, id: &str) -> Option<&File> {
        self.files.iter().find(|file| file.id == id)
    }

    /// The parent of folder `id`, or the top (`""`) if the parent is missing or the chain of
    /// parents loops back to `id`. Every folder in a loop ends up at the top, so none is lost.
    /// The site builds its folder tree the same way.
    pub fn parent_of(&self, id: &str) -> String {
        let Some(entry) = self.folder_entry(id) else {
            return String::new();
        };
        if entry.parent.is_empty() || self.folder_entry(&entry.parent).is_none() {
            return String::new();
        }
        let mut seen = HashSet::new();
        let mut at = entry.parent.clone();
        while let Some(up) = self
            .folder_entry(&at)
            .filter(|_| !at.is_empty() && seen.insert(at.clone()))
        {
            if at == id {
                return String::new();
            }
            at = up.parent.clone();
        }
        entry.parent.clone()
    }

    /// The folder `file` is in, or the top (`""`) if that folder is missing.
    pub fn folder_of(&self, file: &File) -> String {
        file.entry
            .as_ref()
            .map(|entry| &entry.folder)
            .filter(|folder| self.folder_entry(folder).is_some())
            .cloned()
            .unwrap_or_default()
    }

    /// The folders from the top down to `id`, including `id`.
    fn path_to(&self, id: &str) -> Vec<&Folder> {
        let mut path = Vec::new();
        let mut at = id.to_owned();
        while !at.is_empty() && path.len() <= self.folders.len() {
            let Some(folder) = self.folder(&at).filter(|folder| folder.entry.is_some()) else {
                break;
            };
            path.push(folder);
            at = self.parent_of(&at);
        }
        path.reverse();
        path
    }

    /// The outermost trashed folder on the path from the top to `id`, including `id` itself.
    fn trashed_at(&self, id: &str) -> Option<String> {
        self.path_to(id)
            .into_iter()
            .find(|folder| {
                folder
                    .entry
                    .as_ref()
                    .is_some_and(|entry| entry.trashed.is_some())
            })
            .map(|folder| folder.id.clone())
    }

    /// Whether `id` is the top, or a folder that exists and is not in the Trash, directly or
    /// through one of its parents.
    pub fn is_live(&self, id: &str) -> bool {
        id.is_empty() || (self.folder_entry(id).is_some() && self.trashed_at(id).is_none())
    }

    /// `id` and every folder below it, trashed or not. For the top, the top itself is left out.
    fn below(&self, id: &str) -> Vec<String> {
        let mut found = vec![id.to_owned()];
        let mut at = 0;
        while at < found.len() {
            for folder in &self.folders {
                if folder.entry.is_some()
                    && self.parent_of(&folder.id) == found[at]
                    && !found.contains(&folder.id)
                {
                    found.push(folder.id.clone());
                }
            }
            at += 1;
        }
        if id.is_empty() {
            found.remove(0);
        }
        found
    }

    /// Whether `inner` is `outer` or a folder below it. Everything is within the top.
    fn within(&self, inner: &str, outer: &str) -> bool {
        outer.is_empty()
            || inner == outer
            || self.path_to(inner).iter().any(|folder| folder.id == outer)
    }

    /// The folders and files directly in `folder` that are not in the Trash, each sorted by
    /// lowercased name.
    pub fn children(&self, folder: &str) -> (Vec<&Folder>, Vec<&File>) {
        let mut folders: Vec<&Folder> = self
            .folders
            .iter()
            .filter(|each| {
                each.entry
                    .as_ref()
                    .is_some_and(|entry| entry.trashed.is_none())
                    && each.id != folder
                    && self.parent_of(&each.id) == folder
            })
            .collect();
        folders.sort_by_key(|each| each.entry.as_ref().map(|entry| entry.name.to_lowercase()));
        let mut files: Vec<&File> = self
            .files
            .iter()
            .filter(|file| {
                file.trashed_at.is_none() && file.entry.is_some() && self.folder_of(file) == folder
            })
            .collect();
        files.sort_by_key(|file| file.entry.as_ref().map(|entry| entry.name.to_lowercase()));
        (folders, files)
    }

    /// The path of `folder` from the top, as names joined with `/`. Empty for the top.
    pub fn path_of(&self, folder: &str) -> String {
        self.path_to(folder)
            .iter()
            .filter_map(|each| each.entry.as_ref().map(|entry| entry.name.as_str()))
            .collect::<Vec<_>>()
            .join("/")
    }

    /// Resolves a `/`-separated path of names, starting at the top. Only items outside the
    /// Trash count, names must match exactly, and a file can only be the last segment.
    pub fn resolve(&self, path: &str) -> Result<Target, Error> {
        let mut at = String::new();
        let segments: Vec<&str> = path
            .split('/')
            .filter(|segment| !segment.is_empty() && *segment != ".")
            .collect();
        for (index, segment) in segments.iter().enumerate() {
            let (folders, files) = self.children(&at);
            if let Some(folder) = folders.iter().find(|folder| {
                folder
                    .entry
                    .as_ref()
                    .is_some_and(|entry| entry.name == *segment)
            }) {
                at = folder.id.clone();
                continue;
            }
            let file = files.iter().find(|file| {
                file.entry
                    .as_ref()
                    .is_some_and(|entry| entry.name == *segment)
            });
            if let Some(file) = file.filter(|_| index + 1 == segments.len()) {
                return Ok(Target::File(file.id.clone()));
            }
            return Err(Error::Local(format!(
                "Nothing in your Drive is called {path}."
            )));
        }
        Ok(if at.is_empty() {
            Target::Top
        } else {
            Target::Folder(at)
        })
    }

    /// The id of the folder `path` names, or `""` for the top. Fails if `path` is a file.
    pub fn resolve_folder(&self, path: &str) -> Result<String, Error> {
        match self.resolve(path)? {
            Target::Top => Ok(String::new()),
            Target::Folder(id) => Ok(id),
            Target::File(_) => Err(Error::Local(format!("{path} is a file, not a folder."))),
        }
    }

    /// Every file below `folder` that is not in the Trash, with its path relative to `folder`
    /// after `prefix`. Used to download or share a whole folder.
    pub fn files_below(&self, folder: &str, prefix: &str) -> Vec<(String, &File)> {
        let mut out = Vec::new();
        let (folders, files) = self.children(folder);
        for file in files {
            let name = &file.entry.as_ref().expect("listed files open").name;
            out.push((join(prefix, name), file));
        }
        for each in folders {
            let name = &each.entry.as_ref().expect("listed folders open").name;
            out.extend(self.files_below(&each.id, &join(prefix, name)));
        }
        out
    }

    /// A name not yet taken in `folder`, compared case-insensitively: `name` itself if free,
    /// otherwise `name (2)`, `name (3)` and so on, before the extension, with the stem shortened
    /// so the result still fits as a name. The item with id `but` is ignored, so an item being
    /// renamed does not clash with itself.
    fn free_name(&self, folder: &str, name: &str, but: Option<&str>) -> String {
        let (folders, files) = self.children(folder);
        let taken: HashSet<String> = folders
            .iter()
            .filter(|each| Some(each.id.as_str()) != but)
            .filter_map(|each| each.entry.as_ref().map(|entry| entry.name.to_lowercase()))
            .chain(
                files
                    .iter()
                    .filter(|file| Some(file.id.as_str()) != but)
                    .filter_map(|file| file.entry.as_ref().map(|entry| entry.name.to_lowercase())),
            )
            .collect();
        if !taken.contains(&name.to_lowercase()) {
            return name.to_owned();
        }
        // `name` is one segment, so `numbered` sees no folder in it.
        (2..)
            .map(|n| numbered(name, n))
            .find(|candidate| !taken.contains(&candidate.to_lowercase()))
            .expect("some number is free")
    }

    fn seal_file(&self, id: &str, entry: &FileEntry) -> Result<String, Error> {
        let vault = self.account.vault()?;
        let json = serde_json::to_vec(entry).expect("plain values");
        let sealed = vault
            .seal_item(&vault.item_id(&id_bytes(id)?), random(), &json)
            .map_err(|error| Error::Local(format!("The entry could not be sealed: {error}")))?;
        Ok(encoding::encode(&sealed))
    }

    fn seal_folder(&self, id: &str, entry: &FolderEntry) -> Result<String, Error> {
        let vault = self.account.vault()?;
        let json = serde_json::to_vec(entry).expect("plain values");
        let sealed = vault
            .seal_item(&id_bytes(id)?, random(), &json)
            .map_err(|error| Error::Local(format!("The folder could not be sealed: {error}")))?;
        Ok(encoding::encode(&sealed))
    }

    async fn save_files(&mut self, changed: Vec<(String, FileEntry)>) -> Result<(), Error> {
        for batch in changed.chunks(BATCH) {
            let entries = batch
                .iter()
                .map(|(id, entry)| Ok(json!({ "id": id, "sealed": self.seal_file(id, entry)? })))
                .collect::<Result<Vec<_>, Error>>()?;
            self.api
                .call::<_, Value>(
                    "/api/v1/files/entries",
                    &json!({ "vault": self.account.vault_name, "entries": entries }),
                )
                .await?;
        }
        for (id, entry) in changed {
            if let Some(file) = self.files.iter_mut().find(|file| file.id == id) {
                file.entry = Some(entry);
            }
        }
        Ok(())
    }

    async fn save_folders(&mut self, changed: Vec<(String, FolderEntry)>) -> Result<(), Error> {
        for batch in changed.chunks(BATCH) {
            let folders = batch
                .iter()
                .map(|(id, entry)| Ok(json!({ "id": id, "sealed": self.seal_folder(id, entry)? })))
                .collect::<Result<Vec<_>, Error>>()?;
            self.api
                .call::<_, Value>(
                    "/api/v1/folders",
                    &json!({ "vault": self.account.vault_name, "folders": folders }),
                )
                .await?;
        }
        for (id, entry) in changed {
            match self.folders.iter_mut().find(|folder| folder.id == id) {
                Some(folder) => folder.entry = Some(entry),
                None => self.folders.push(Folder {
                    id,
                    entry: Some(entry),
                }),
            }
        }
        Ok(())
    }

    /// Creates the folder `path` and any missing parents, like `mkdir -p`. Returns the id of
    /// the deepest folder.
    pub async fn mkdir(&mut self, path: &str) -> Result<String, Error> {
        let mut at = String::new();
        for segment in path.split('/').filter(|segment| !segment.is_empty()) {
            if !fits_as_name(segment) {
                return Err(Error::Local(format!(
                    "{segment} cannot be a folder's name."
                )));
            }
            // Names are compared as `free_name` compares them, so `work` finds `Work`.
            let folded = segment.to_lowercase();
            let (folders, files) = self.children(&at);
            if let Some(folder) = folders.iter().find(|folder| {
                folder
                    .entry
                    .as_ref()
                    .is_some_and(|entry| entry.name.to_lowercase() == folded)
            }) {
                at = folder.id.clone();
                continue;
            }
            if files.iter().any(|file| {
                file.entry
                    .as_ref()
                    .is_some_and(|entry| entry.name.to_lowercase() == folded)
            }) {
                return Err(Error::Local(format!(
                    "A file is called {segment} there already."
                )));
            }
            let id = encoding::encode(&random::<16>());
            let entry = FolderEntry {
                v: 1,
                kind: "folder".to_owned(),
                name: segment.to_owned(),
                parent: at.clone(),
                trashed: None,
            };
            self.save_folders(vec![(id.clone(), entry)]).await?;
            at = id;
        }
        Ok(at)
    }

    /// Uploads one file into `folder`. Returns the name it got there, which is numbered if the
    /// original name was taken.
    pub async fn put(
        &mut self,
        source: &Source,
        folder: &str,
        progress: Progress,
    ) -> Result<String, Error> {
        let name = source
            .name
            .rsplit('/')
            .next()
            .unwrap_or(&source.name)
            .to_owned();
        let name = crate::names::clean_path(&name);
        let name = self.free_name(folder, &name, None);
        let drawn = Drawn::new(None)?;
        let layout = Layout::of(source.size)?;
        let id = drawn.id.to_string();
        let mut entry = FileEntry {
            v: 1,
            kind: "file".to_owned(),
            key: drawn.key_text().to_string(),
            name: name.clone(),
            folder: folder.to_owned(),
            media_type: guess_type(&name).and_then(clean_type).unwrap_or_default(),
            modified: source.modified.unwrap_or(0),
            size: source.size,
            set: None,
        };
        let body = json!({
            "id": id,
            "auth": encoding::encode(drawn.keys.auth_token()),
            "owner": drawn.owner,
            "sealed_size": layout.sealed,
            "entry": self.seal_file(&id, &entry)?,
        });
        #[derive(Deserialize)]
        struct Made {
            part_size: u64,
            part_count: u64,
        }
        match self.api.call::<_, Made>("/api/v1/files", &body).await {
            Ok(made) if made.part_size == layout.part_size && made.part_count == layout.parts => {}
            Ok(_) => {
                send::delete(self.api, &id, &drawn.owner).await;
                return Err(Error::Damaged(
                    "The server laid the file out otherwise than this program does. Update it."
                        .to_owned(),
                ));
            }
            Err(error) if error.code() == Some("exists") => {}
            Err(error) => return Err(error),
        }
        let sources = [Source {
            name: name.clone(),
            ..source.clone()
        }];
        let set = match send::upload(
            self.api,
            &drawn,
            &layout,
            &sources,
            std::slice::from_ref(&name),
            progress,
        )
        .await
        {
            Ok(set) => set,
            Err(error) => {
                send::delete(self.api, &id, &drawn.owner).await;
                return Err(error);
            }
        };
        self.files.push(File {
            id: id.clone(),
            sealed_size: layout.sealed,
            created_at: self.now,
            ready: true,
            blocked: false,
            trashed_at: None,
            entry: Some(entry.clone()),
        });
        // The fingerprint is only known after the upload. It lets the site spot the same file
        // being uploaded again. Saving it is best effort: the file is stored either way.
        entry.set = Some(set);
        let _ = self.save_files(vec![(id, entry)]).await;
        Ok(name)
    }

    /// Opens the manifest of a file in My files with the link secret from its entry. Also
    /// returns the auth token for further requests about the file.
    async fn open_file(&self, file: &File) -> Result<(Opened, String), Error> {
        let entry = file
            .entry
            .as_ref()
            .ok_or_else(|| Error::Local("That file does not open with this key.".to_owned()))?;
        let id = TransferId::parse(&file.id)
            .map_err(|_| Error::Damaged("A file's id is not one.".to_owned()))?;
        let secret = LinkSecret::parse(&entry.key)
            .map_err(|_| Error::Damaged("A file's key is not one.".to_owned()))?;
        let keys = TransferKeys::derive(&id, &secret, None)
            .map_err(|error| Error::Local(error.to_string()))?;
        let auth = encoding::encode(keys.auth_token());
        #[derive(Deserialize)]
        struct OpenReply {
            manifest: String,
            sealed_size: u64,
        }
        let opened: OpenReply = self
            .api
            .call(
                "/api/v1/files/open",
                &json!({ "id": file.id, "auth": auth }),
            )
            .await?;
        let manifest = encoding::decode(&opened.manifest)
            .map_err(|_| Error::Damaged("A file's list is not readable.".to_owned()))?;
        Ok((Opened::file(id, keys, &manifest, opened.sealed_size)?, auth))
    }

    /// Downloads `file` to `path`. Fails if `path` already exists, unless `force` is set.
    pub async fn get(
        &self,
        file: &File,
        path: &Path,
        force: bool,
        watch: &dyn Watch,
    ) -> Result<(), Error> {
        if !force && std::fs::symlink_metadata(path).is_ok() {
            return Err(Error::Local(format!(
                "{} is there already. Write over it with --force.",
                path.display()
            )));
        }
        let (opened, auth) = self.open_file(file).await?;
        /// An address for the file's object. A file saved from a transfer of several may
        /// still lie inside that transfer's object: then the pass for its stretches.
        #[derive(Deserialize)]
        struct UnlockReply {
            url: Option<String>,
            stretches: Option<receive::Pass>,
        }
        // Counted against the plan's downloads, so never sent twice.
        let unlocked: UnlockReply = self
            .api
            .call_once(
                "/api/v1/files/unlock",
                &json!({ "id": file.id, "auth": auth }),
            )
            .await?;
        let held = match (unlocked.url, unlocked.stretches) {
            (Some(url), _) => Held::Whole(url),
            (None, Some(pass)) => Held::Within(pass),
            (None, None) => {
                return Err(Error::Damaged(
                    "The server's answer does not fit this file.".to_owned(),
                ));
            }
        };
        receive::fetch_file(self.api, &opened, &auth, held, path, watch).await
    }

    /// Moves `target` into the folder `into` under `name`, which covers both renaming and
    /// moving. The name is numbered if something else there already has it.
    pub async fn rename(&mut self, target: &Target, into: &str, name: &str) -> Result<(), Error> {
        if !fits_as_name(name) {
            return Err(Error::Local(format!(
                "{name} cannot be a name in your Drive."
            )));
        }
        match target {
            Target::Top => Err(Error::Local(
                "The top of your Drive cannot be moved.".to_owned(),
            )),
            Target::File(id) => {
                let mut entry = self
                    .file(id)
                    .and_then(|file| file.entry.clone())
                    .ok_or_else(|| Error::Local("That file does not open.".to_owned()))?;
                entry.name = self.free_name(into, name, Some(id));
                entry.folder = into.to_owned();
                self.save_files(vec![(id.clone(), entry)]).await
            }
            Target::Folder(id) => {
                if self.within(into, id) {
                    return Err(Error::Local("A folder cannot go into itself.".to_owned()));
                }
                let mut entry = self
                    .folder_entry(id)
                    .cloned()
                    .ok_or_else(|| Error::Local("That folder does not open.".to_owned()))?;
                entry.name = self.free_name(into, name, Some(id));
                entry.parent = into.to_owned();
                self.save_folders(vec![(id.clone(), entry)]).await
            }
        }
    }

    /// Moves `targets` to the Trash. Trashing a folder also trashes every file below it that
    /// is not already in the Trash, so that restoring the folder brings them back with it.
    pub async fn trash(&mut self, targets: &[Target]) -> Result<(), Error> {
        let mut files = Vec::new();
        let mut folders = Vec::new();
        for target in targets {
            match target {
                Target::Top => {
                    return Err(Error::Local(
                        "The top of your Drive cannot go in the Trash.".to_owned(),
                    ));
                }
                Target::File(id) => files.push(id.clone()),
                Target::Folder(id) => {
                    for (_, file) in self.files_below(id, "") {
                        files.push(file.id.clone());
                    }
                    let mut entry = self
                        .folder_entry(id)
                        .cloned()
                        .ok_or_else(|| Error::Local("That folder does not open.".to_owned()))?;
                    entry.trashed = Some(self.now);
                    folders.push((id.clone(), entry));
                }
            }
        }
        for batch in files.chunks(BATCH) {
            self.api
                .call::<_, Value>(
                    "/api/v1/files/trash",
                    &json!({ "ids": batch, "trash": true }),
                )
                .await?;
        }
        let now = self.now;
        for file in self
            .files
            .iter_mut()
            .filter(|file| files.contains(&file.id))
        {
            file.trashed_at = Some(now);
        }
        self.save_folders(folders).await
    }

    /// The top level of the Trash: trashed folders whose parent is live, and trashed files
    /// whose folder is live. What is inside a trashed folder is not listed on its own.
    pub fn trashed(&self) -> (Vec<&Folder>, Vec<&File>) {
        let folders: Vec<&Folder> = self
            .folders
            .iter()
            .filter(|folder| {
                folder
                    .entry
                    .as_ref()
                    .is_some_and(|entry| entry.trashed.is_some())
                    && self.is_live(&self.parent_of(&folder.id))
            })
            .collect();
        let files: Vec<&File> = self
            .files
            .iter()
            .filter(|file| {
                file.trashed_at.is_some()
                    && file.entry.is_some()
                    && self.is_live(&self.folder_of(file))
            })
            .collect();
        (folders, files)
    }

    /// Restores the folder or file called `name` from the top level of the Trash.
    ///
    /// A folder brings back the files that were trashed with it (see `TRASHED_TOGETHER`). A
    /// file whose folder was deleted or is in the Trash is restored to the top.
    pub async fn restore(&mut self, name: &str) -> Result<(), Error> {
        let (folders, files) = self.trashed();
        if let Some(folder) = folders.iter().find(|folder| {
            folder
                .entry
                .as_ref()
                .is_some_and(|entry| entry.name == name)
        }) {
            let id = folder.id.clone();
            let mut entry = folder.entry.clone().expect("found by its entry");
            let since = entry.trashed.unwrap_or(self.now) - TRASHED_TOGETHER;
            entry.trashed = None;
            let back: Vec<String> = self
                .files
                .iter()
                .filter(|file| {
                    file.trashed_at.is_some_and(|at| at >= since)
                        && self.within(&self.folder_of(file), &id)
                })
                .map(|file| file.id.clone())
                .collect();
            for batch in back.chunks(BATCH) {
                self.api
                    .call::<_, Value>(
                        "/api/v1/files/trash",
                        &json!({ "ids": batch, "trash": false }),
                    )
                    .await?;
            }
            for file in self.files.iter_mut().filter(|file| back.contains(&file.id)) {
                file.trashed_at = None;
            }
            return self.save_folders(vec![(id, entry)]).await;
        }
        if let Some(file) = files
            .iter()
            .find(|file| file.entry.as_ref().is_some_and(|entry| entry.name == name))
        {
            let id = file.id.clone();
            let entry = file.entry.clone().expect("found by its entry");
            let stranded = !self.is_live(&self.folder_of(file));
            self.api
                .call::<_, Value>(
                    "/api/v1/files/trash",
                    &json!({ "ids": [id], "trash": false }),
                )
                .await?;
            if let Some(file) = self.files.iter_mut().find(|file| file.id == id) {
                file.trashed_at = None;
            }
            // The file's folder was deleted or is in the Trash, so move the file to the top.
            if stranded {
                let mut moved = entry;
                moved.folder = String::new();
                moved.name = self.free_name("", &moved.name, Some(&id));
                self.save_files(vec![(id, moved)]).await?;
            }
            return Ok(());
        }
        Err(Error::Local(format!(
            "Nothing in the Trash is called {name}."
        )))
    }

    /// Deletes `targets` permanently. A folder is deleted with all folders and files below it,
    /// including those in the Trash.
    pub async fn delete(&mut self, targets: &[Target]) -> Result<(), Error> {
        let mut files = Vec::new();
        let mut folders = Vec::new();
        for target in targets {
            match target {
                Target::Top => {
                    return Err(Error::Local(
                        "The top of your Drive cannot be deleted.".to_owned(),
                    ));
                }
                Target::File(id) => files.push(id.clone()),
                Target::Folder(id) => {
                    let below = self.below(id);
                    files.extend(
                        self.files
                            .iter()
                            .filter(|file| {
                                file.entry.is_some() && below.contains(&self.folder_of(file))
                            })
                            .map(|file| file.id.clone()),
                    );
                    folders.extend(below);
                }
            }
        }
        for batch in files.chunks(BATCH) {
            self.api
                .call::<_, Value>("/api/v1/files/delete", &json!({ "ids": batch }))
                .await?;
        }
        for batch in folders.chunks(BATCH) {
            self.api
                .call::<_, Value>("/api/v1/folders/delete", &json!({ "ids": batch }))
                .await?;
        }
        self.files.retain(|file| !files.contains(&file.id));
        self.folders.retain(|folder| !folders.contains(&folder.id));
        Ok(())
    }

    /// Creates a share link to one or more files in My files and returns the link and its
    /// expiry.
    ///
    /// Each file is listed under the name paired with it, which may include folders. The link
    /// gets a fresh secret, and its sealed manifest carries each file's content key, so nothing
    /// is uploaded again. The link secret is also kept in a note sealed with the vault key, so
    /// My files can show the link later.
    pub async fn share(
        &self,
        server: &str,
        files: &[(String, &File)],
        expires_in: Option<i64>,
        download_limit: Option<u32>,
        password: Option<&str>,
    ) -> Result<(String, Option<i64>), Error> {
        if files.is_empty() {
            return Err(Error::Local("There is nothing to share.".to_owned()));
        }
        let mut listed = Vec::with_capacity(files.len());
        for (name, file) in files {
            if !name.split('/').all(fits_as_name) {
                return Err(Error::Local(format!("{name} cannot be a name in a link.")));
            }
            let (opened, _) = self.open_file(file).await?;
            let mut entry = serde_json::to_value(&opened.manifest.files[0]).expect("plain values");
            entry["name"] = json!(name);
            let key = encoding::encode(&opened.content_key()[..]);
            listed.push((entry, key));
        }
        let manifest: Value = if listed.len() == 1 {
            let (entry, key) = &listed[0];
            json!({ "v": 1, "files": [entry], "key": key })
        } else {
            json!({ "v": 1, "files": listed.iter().map(|(entry, key)| { let mut entry = entry.clone(); entry["key"] = json!(key); entry }).collect::<Vec<_>>() })
        };
        let manifest = Manifest::from_json(&manifest.to_string()).map_err(|error| {
            Error::Local(format!("These files cannot be shared together: {error}"))
        })?;
        let password = password.map(send::normalized);
        let drawn = Drawn::new(password.as_deref().map(|p| &p[..]))?;
        let sealed = drawn
            .keys
            .seal_manifest(&manifest, random())
            .map_err(|error| {
                Error::Local(format!("These files cannot be shared together: {error}"))
            })?;
        let fragment = drawn.key_text();
        let vault = self.account.vault()?;
        let note = json!({ "v": 1, "kind": "share", "key": fragment.as_str() }).to_string();
        let note = vault
            .seal_item(
                &vault.item_id(drawn.id.as_bytes()),
                random(),
                note.as_bytes(),
            )
            .map_err(|error| {
                Error::Local(format!("The share's note could not be sealed: {error}"))
            })?;
        let mut body = json!({
            "id": drawn.id.to_string(),
            "auth": encoding::encode(drawn.keys.auth_token()),
            "manifest": encoding::encode(&sealed),
            "note": encoding::encode(&note),
            "vault": self.account.vault_name,
        });
        if files.len() == 1 {
            body["file"] = json!(files[0].1.id);
        } else {
            body["files"] = json!(
                files
                    .iter()
                    .map(|(_, file)| file.id.clone())
                    .collect::<Vec<_>>()
            );
        }
        if let Some(proof) = drawn.keys.password_proof() {
            body["password_proof"] = json!(encoding::encode(proof));
        }
        if let Some(limit) = download_limit {
            body["download_limit"] = json!(limit);
        }
        if let Some(seconds) = expires_in {
            body["expires_in"] = json!(seconds);
        }
        #[derive(Deserialize)]
        struct Made {
            expires_at: Option<i64>,
        }
        // The id is 128 random bits, so "exists" means an earlier attempt of this request got
        // through and only its answer was lost. The server counts the time from then; this
        // estimate is at most a few seconds late.
        let expires_at = match self.api.call::<_, Made>("/api/v1/shares", &body).await {
            Ok(made) => made.expires_at,
            Err(error) if error.code() == Some("exists") => {
                expires_in.map(|seconds| crate::unix_now() + seconds)
            }
            Err(error) => return Err(error),
        };
        let link = format!(
            "{}/d/{}#{}",
            server.trim_end_matches('/'),
            drawn.id,
            fragment.as_str()
        );
        Ok((link, expires_at))
    }

    /// Deletes a share link. The files stay in My files.
    pub async fn unshare(&mut self, id: &str) -> Result<(), Error> {
        self.api
            .call_once::<_, Value>("/api/v1/shares/delete", &json!({ "id": id }))
            .await?;
        self.shares.retain(|share| share.id != id);
        Ok(())
    }

    /// The current paths in My files of the files a share link opens.
    pub fn share_names(&self, share: &Share) -> Vec<String> {
        share
            .files
            .iter()
            .map(|id| {
                self.file(id)
                    .and_then(|file| {
                        file.entry
                            .as_ref()
                            .map(|entry| join(&self.path_of(&self.folder_of(file)), &entry.name))
                    })
                    .unwrap_or_else(|| "(a file that is gone)".to_owned())
            })
            .collect()
    }

    /// The path of `file` from the top of My files. Empty if its entry does not open.
    pub fn file_path(&self, file: &File) -> String {
        file.entry
            .as_ref()
            .map(|entry| join(&self.path_of(&self.folder_of(file)), &entry.name))
            .unwrap_or_default()
    }
}

fn join(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_owned()
    } else {
        format!("{prefix}/{name}")
    }
}

/// The local path below `folder` for the My files path `path`, following this platform's file
/// name rules.
pub fn local_target(folder: &Path, path: &str) -> Result<PathBuf, Error> {
    crate::names::local_path(folder, path, cfg!(windows))
        .ok_or_else(|| Error::Local(format!("{path} cannot be written here.")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::{NoAnswer, Reply};
    use std::future::Future;
    use std::sync::Arc;

    /// A transport that always fails. The tree tests never touch the network.
    struct Nowhere;

    impl Transport for Nowhere {
        fn post(
            &self,
            _: &str,
            _: Option<&str>,
            _: bytes::Bytes,
        ) -> impl Future<Output = Result<Reply, NoAnswer>> + Send {
            std::future::ready(Err(NoAnswer::unsent("offline")))
        }
        fn put(
            &self,
            _: &str,
            _: bytes::Bytes,
        ) -> impl Future<Output = Result<u16, NoAnswer>> + Send {
            std::future::ready(Err(NoAnswer::unsent("offline")))
        }
        fn get(
            &self,
            _: &str,
            _: Option<(u64, u64)>,
            _: u64,
        ) -> impl Future<Output = Result<Reply, NoAnswer>> + Send {
            std::future::ready(Err(NoAnswer::unsent("offline")))
        }
    }

    /// A server and a storage that hold one file, and keep the share links made to it.
    struct OneFile {
        manifest: String,
        object: Vec<u8>,
        shared: std::sync::Mutex<Vec<Value>>,
    }

    impl Transport for OneFile {
        async fn post(
            &self,
            path: &str,
            _: Option<&str>,
            body: bytes::Bytes,
        ) -> Result<Reply, NoAnswer> {
            let answer = match path {
                "/api/v1/files/open" => {
                    json!({ "manifest": self.manifest, "sealed_size": self.object.len() })
                }
                "/api/v1/files/unlock" => json!({ "url": "https://storage.test/file" }),
                "/api/v1/shares" => {
                    let body = serde_json::from_slice(&body).unwrap();
                    self.shared.lock().unwrap().push(body);
                    json!({})
                }
                other => panic!("{other} is not scripted"),
            };
            Ok(Reply {
                status: 200,
                body: answer.to_string().into(),
                request_id: None,
            })
        }

        async fn put(&self, _: &str, _: bytes::Bytes) -> Result<u16, NoAnswer> {
            Err(NoAnswer::unsent("not scripted"))
        }

        async fn get(&self, _: &str, range: Option<(u64, u64)>, _: u64) -> Result<Reply, NoAnswer> {
            let (from, to) = range.unwrap_or((0, self.object.len() as u64));
            Ok(Reply {
                status: if range.is_some() { 206 } else { 200 },
                body: self.object[from as usize..to as usize].to_vec().into(),
                request_id: None,
            })
        }
    }

    /// Someone who does not look at the progress of a download.
    struct Nobody;

    impl Watch for Nobody {
        fn received(&self, _: u64, _: u64) {}
        fn slowed(&self, _: bool) {}
    }

    /// A file the account saved from a link: its object is sealed under a key that its manifest
    /// carries, not under the one its own secret gives.
    #[tokio::test]
    async fn a_saved_file_is_read_and_shared_with_the_key_its_manifest_carries() {
        use sha2::{Digest, Sha256};
        let content = b"kept from a link";
        let key = [7; 32];
        let own = Drawn::new(None).unwrap();
        assert_ne!(own.keys.content_key(), &key);
        let listed = |place: &str| {
            let mut file = json!({
                "name": "report.txt",
                "size": content.len(),
                "sha256": encoding::encode(&Sha256::digest(content)),
            });
            let mut manifest = json!({ "v": 1 });
            match place {
                "beside the list" => manifest["key"] = json!(encoding::encode(&key)),
                _ => file["key"] = json!(encoding::encode(&key)),
            }
            manifest["files"] = json!([file]);
            let manifest = Manifest::from_json(&manifest.to_string()).unwrap();
            encoding::encode(&own.keys.seal_manifest(&manifest, random()).unwrap())
        };
        let object = runedrop_core::stream::ChunkCipher::new(&key)
            .seal_all(content)
            .unwrap();
        let account = account();
        let mut saved = file(&own.id.to_string(), "report.txt", "", false);
        saved.sealed_size = object.len() as u64;
        saved.entry.as_mut().unwrap().key = own.key_text().as_str().to_owned();

        let server = Arc::new(OneFile {
            manifest: listed("beside the list"),
            object: object.clone(),
            shared: std::sync::Mutex::default(),
        });
        let api = Api::new(Arc::clone(&server), None);
        let drive = |api| Drive {
            api,
            account: &account,
            files: Vec::new(),
            folders: Vec::new(),
            shares: Vec::new(),
            trash_days: 30,
            now: 0,
        };
        let path = std::env::temp_dir().join(format!(
            "runedrop-saved-{}.txt",
            encoding::encode(&random::<6>())
        ));
        drive(&api)
            .get(&saved, &path, false, &Nobody)
            .await
            .unwrap();
        let read = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(read, content);

        // The link lists the same key, so whoever it is given to opens the same object.
        let (link, _) = drive(&api)
            .share(
                "https://runedrop.test",
                &[("report.txt".to_owned(), &saved)],
                None,
                None,
                None,
            )
            .await
            .unwrap();
        let link = receive::parse_link(&link, "https://runedrop.test").unwrap();
        let sent = server.shared.lock().unwrap().remove(0);
        let sealed = encoding::decode(sent["manifest"].as_str().unwrap()).unwrap();
        let list = TransferKeys::derive(&link.id, &link.secret, None)
            .unwrap()
            .open_manifest(&sealed)
            .unwrap();
        assert_eq!(list.key, Some(encoding::encode(&key)));

        // A key on the file itself is how links to several files list theirs, never a file here.
        let server = Arc::new(OneFile {
            manifest: listed("on the file"),
            object,
            shared: std::sync::Mutex::default(),
        });
        let api = Api::new(server, None);
        let refused = drive(&api).get(&saved, &path, false, &Nobody).await;
        assert!(matches!(refused, Err(Error::Damaged(_))));
        assert!(!path.exists());
    }

    /// A file the account saved from a transfer of several files, which still lies inside that
    /// transfer's object: no address of the object is handed out, and the file is read by
    /// stretches of its own bytes.
    #[tokio::test]
    async fn a_saved_file_that_lies_inside_a_transfers_object_is_read_by_stretches() {
        use crate::receive::testing::{Fake, PASS, Section};
        use runedrop_core::list::{file_key, seal_apart};
        use runedrop_core::stream::{CHUNK_SIZE, sealed_len};
        use sha2::{Digest, Sha256};
        use std::sync::Mutex;

        // The sender's transfer: three files sealed apart. The account saved the second.
        let content: Vec<u8> = (0..9 * CHUNK_SIZE + 77)
            .map(|at| (at % 251) as u8)
            .collect();
        let sender = Drawn::new(None).unwrap();
        let files: [&[u8]; 3] = [&[1; 40], &content, &[2; 9]];
        let object = seal_apart(sender.keys.content_key(), &sender.id, &files).unwrap();
        let stored = sealed_len(content.len() as u64).unwrap();
        let key = file_key(sender.keys.content_key(), &sender.id, 1);

        let own = Drawn::new(None).unwrap();
        let listed = |version: u8| {
            let mut manifest = json!({
                "v": version,
                "files": [{
                    "name": "kept.bin",
                    "size": content.len(),
                    "sha256": encoding::encode(&Sha256::digest(&content)),
                }],
            });
            if version == 1 {
                manifest["key"] = json!(encoding::encode(&key[..]));
            } else {
                // Sealed apart takes two files at least.
                let again = manifest["files"][0].clone();
                manifest["files"].as_array_mut().unwrap().push(again);
                manifest["files"][1]["name"] = json!("other.bin");
            }
            let manifest = Manifest::from_json(&manifest.to_string()).unwrap();
            encoding::encode(&own.keys.seal_manifest(&manifest, random()).unwrap())
        };
        let server = |manifest: String, unlock: Value| {
            Arc::new(Fake {
                open: json!({ "manifest": manifest, "sealed_size": stored }),
                unlock,
                objects: Mutex::new([("transfer".to_owned(), object.clone())].into()),
                sections: Mutex::new(vec![Section {
                    object: "transfer".to_owned(),
                    begins: 56,
                    stored,
                }]),
                expires_in: 600,
                ..Fake::default()
            })
        };
        let account = account();
        let mut saved = file(&own.id.to_string(), "kept.bin", "", false);
        saved.sealed_size = stored;
        saved.entry.as_mut().unwrap().key = own.key_text().as_str().to_owned();
        let path = std::env::temp_dir().join(format!(
            "runedrop-within-{}.bin",
            encoding::encode(&random::<6>())
        ));

        let within = json!({ "stretches": { "pass": PASS }, "expires_in": 3600 });
        let held = server(listed(1), within.clone());
        let api = Api::new(Arc::clone(&held), None);
        empty(&api, &account)
            .get(&saved, &path, false, &Nobody)
            .await
            .unwrap();
        let read = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert!(read == content);

        // Unlocked once, which is what counts a download. Then one request for the addresses
        // of both stretches, which names the file and carries no position in a list.
        let posts = held.posts.lock().unwrap().clone();
        let paths: Vec<&str> = posts.iter().map(|(path, _)| &path[..]).collect();
        assert_eq!(
            paths,
            [
                "/api/v1/files/open",
                "/api/v1/files/unlock",
                "/api/v1/files/stretches"
            ]
        );
        let full = CHUNK_SIZE as u64 + 16;
        assert_eq!(
            posts[2].1,
            json!({
                "id": saved.id,
                "auth": posts[1].1["auth"],
                "pass": PASS,
                "stretches": [{ "from": 0, "to": 8 * full }, { "from": 8 * full, "to": stored }],
            })
        );
        // Each is read from where the answer says it begins: 56 bytes into the object.
        assert_eq!(
            *held.gets.lock().unwrap(),
            [
                ("transfer".to_owned(), 56, 56 + 8 * full),
                ("transfer".to_owned(), 56 + 8 * full, 56 + stored)
            ]
        );

        // An address of the file's own object is used when the answer has one.
        let both = json!({ "url": "https://storage.test/own", "stretches": { "pass": PASS } });
        let held = server(listed(1), both);
        let own_object = object[56..56 + stored as usize].to_vec();
        held.objects
            .lock()
            .unwrap()
            .insert("own".to_owned(), own_object);
        let api = Api::new(Arc::clone(&held), None);
        empty(&api, &account)
            .get(&saved, &path, false, &Nobody)
            .await
            .unwrap();
        assert!(std::fs::read(&path).unwrap() == content);
        std::fs::remove_file(&path).unwrap();
        assert!(held.asked("/stretches").is_empty());

        // An answer with neither an address nor a pass fits no file.
        let held = server(listed(1), json!({ "expires_in": 3600 }));
        let api = Api::new(Arc::clone(&held), None);
        let refused = empty(&api, &account)
            .get(&saved, &path, false, &Nobody)
            .await;
        assert!(matches!(refused, Err(Error::Damaged(_))));
        assert!(held.gets.lock().unwrap().is_empty());
        assert!(!path.exists());

        // Only a transfer lists files sealed apart, never a file here. It is refused before
        // anything is counted.
        let held = server(listed(2), within);
        let api = Api::new(Arc::clone(&held), None);
        let refused = empty(&api, &account)
            .get(&saved, &path, false, &Nobody)
            .await;
        assert!(matches!(refused, Err(Error::Damaged(_))));
        assert!(held.asked("/unlock").is_empty());
        assert!(!path.exists());
    }

    /// A Drive with nothing in it.
    fn empty<'a, T: Transport>(api: &'a Api<T>, account: &'a Account) -> Drive<'a, T> {
        Drive {
            api,
            account,
            files: Vec::new(),
            folders: Vec::new(),
            shares: Vec::new(),
            trash_days: 30,
            now: 0,
        }
    }

    fn account() -> Account {
        let id = AccountId::from_bytes([1; 16]);
        Account {
            id,
            vault_name: String::new(),
            vault: Some(Vault::new(
                &id,
                &runedrop_core::account::VaultKey::from_bytes([2; 32]),
            )),
            inbox: [0; 32],
            key_name: String::new(),
            access: Vec::new(),
            key_expires_at: None,
            plan: String::new(),
            requests_per_hour: 0,
        }
    }

    fn folder(id: &str, name: &str, parent: &str, trashed: bool) -> Folder {
        Folder {
            id: id.to_owned(),
            entry: Some(FolderEntry {
                v: 1,
                kind: "folder".to_owned(),
                name: name.to_owned(),
                parent: parent.to_owned(),
                trashed: trashed.then_some(1),
            }),
        }
    }

    fn file(id: &str, name: &str, folder: &str, trashed: bool) -> File {
        File {
            id: id.to_owned(),
            sealed_size: 0,
            created_at: 0,
            ready: true,
            blocked: false,
            trashed_at: trashed.then_some(1),
            entry: Some(FileEntry {
                v: 1,
                kind: "file".to_owned(),
                key: String::new(),
                name: name.to_owned(),
                folder: folder.to_owned(),
                media_type: String::new(),
                modified: 0,
                size: 0,
                set: None,
            }),
        }
    }

    #[test]
    fn the_tree_is_the_one_the_site_shows() {
        let api = Api::new(Arc::new(Nowhere), None);
        let account = Account {
            id: AccountId::from_bytes([1; 16]),
            vault_name: String::new(),
            vault: None,
            inbox: [0; 32],
            key_name: String::new(),
            access: Vec::new(),
            key_expires_at: None,
            plan: String::new(),
            requests_per_hour: 0,
        };
        let drive = Drive {
            api: &api,
            account: &account,
            files: vec![
                file("f1", "a.txt", "work", false),
                file("f2", "lost.txt", "gone", false),
                file("f3", "old.txt", "year", false),
                file("f4", "binned.txt", "", true),
            ],
            folders: vec![
                folder("work", "Work", "", false),
                folder("year", "2026", "work", false),
                folder("orphan", "Orphan", "gone", false),
                folder("loop1", "One", "loop2", false),
                folder("loop2", "Two", "loop1", false),
                folder("bin", "Binned", "", true),
                folder("inside", "Inside", "bin", false),
            ],
            shares: Vec::new(),
            trash_days: 30,
            now: 0,
        };
        let names = |folder: &str| {
            let (folders, files) = drive.children(folder);
            folders
                .iter()
                .map(|each| each.entry.as_ref().unwrap().name.clone())
                .chain(
                    files
                        .iter()
                        .map(|file| file.entry.as_ref().unwrap().name.clone()),
                )
                .collect::<Vec<_>>()
        };
        // Folders with a missing parent, or caught in a loop, show up at the top.
        assert_eq!(names(""), ["One", "Orphan", "Two", "Work", "lost.txt"]);
        assert_eq!(names("work"), ["2026", "a.txt"]);
        assert_eq!(drive.path_of("year"), "Work/2026");
        // The contents of a trashed folder stay inside it and are hidden.
        assert!(!drive.is_live("inside") && drive.is_live("year"));
        let (folders, files) = drive.trashed();
        assert_eq!(
            folders
                .iter()
                .map(|each| each.id.as_str())
                .collect::<Vec<_>>(),
            ["bin"]
        );
        assert_eq!(
            files
                .iter()
                .map(|each| each.id.as_str())
                .collect::<Vec<_>>(),
            ["f4"]
        );
        assert_eq!(
            drive.resolve("Work/2026/old.txt").unwrap(),
            Target::File("f3".to_owned())
        );
        assert!(drive.resolve("Binned").is_err());
        assert!(drive.within("year", "work") && !drive.within("work", "year"));
        let mut below = drive.below("work");
        below.sort();
        assert_eq!(below, ["work", "year"]);
        assert_eq!(drive.free_name("work", "A.TXT", None), "A (2).TXT");
        assert_eq!(drive.free_name("work", "b.txt", None), "b.txt");
    }
}
