//! Uploads local files as a temporary or kept link, or as a file in the account's Drive.
//!
//! This matches what the site does in the browser. Every transfer gets a fresh link secret.
//! The files are read once, in order, and each file's SHA-256 is computed while its chunks are
//! sealed. Sealed parts go straight to storage, four at a time, through presigned URLs from the
//! server. The sealed manifest, with the file names and hashes, is sent last and completes the
//! transfer. If any step fails, the transfer is deleted.

use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use runedrop_core::encoding;
use runedrop_core::link::{LinkSecret, TransferId};
use runedrop_core::manifest::{FileEntry, MAX_FILES, Manifest};
use runedrop_core::stream::{CHUNK_SIZE, ChunkCipher, MAX_PLAINTEXT_BYTES};
use runedrop_core::transfer::TransferKeys;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::task::JoinSet;
use zeroize::Zeroizing;

use crate::Error;
use crate::api::Api;
use crate::layout::{Layout, set_fingerprint};
use crate::names::{clean_type, guess_type, unique_names};
use crate::net::Transport;
use crate::random;

/// Largest total plaintext for a temporary link: 5 GiB (see "Sending" in the API docs,
/// runedrop.app/developers). A kept link may hold up to [`MAX_PLAINTEXT_BYTES`].
pub const TEMPORARY_PLAINTEXT_BYTES: u64 = 5 << 30;
/// Default lifetime of a temporary link, counted from its last download: 10 days.
pub const IDLE_SECONDS: u64 = 10 * 24 * 3600;
/// Parts uploaded at the same time.
const CONCURRENCY: usize = 4;
/// Presigned part URLs requested per call.
const ADDRESS_BATCH: u64 = 32;
/// Age at which a presigned URL is replaced. The server signs them for an hour, so this leaves
/// 15 minutes of margin.
const ADDRESS_LIFETIME: Duration = Duration::from_secs(45 * 60);
/// Attempts per part before the upload fails.
const PART_ATTEMPTS: u32 = 7;

/// A local file to upload.
#[derive(Debug, Clone)]
pub struct Source {
    pub path: PathBuf,
    /// Name for the manifest, as a relative path with `/` separators. It is cleaned before
    /// use, so it may still hold characters the manifest rejects.
    pub name: String,
    pub size: u64,
    /// Last modification time in Unix milliseconds, if known.
    pub modified: Option<u64>,
}

/// Collects the files to send from paths given on the command line.
///
/// Folders are walked recursively in file name order, and the folder's own name becomes the
/// first segment of each file's name. A symlink given on the command line is followed. Symlinks
/// inside folders are skipped, so walking a folder never leads outside it.
pub fn gather(paths: &[PathBuf]) -> Result<Vec<Source>, Error> {
    let mut sources = Vec::new();
    for path in paths {
        let metadata = std::fs::metadata(path)
            .map_err(|error| Error::Local(format!("{}: {error}", path.display())))?;
        let name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "_".to_owned());
        if metadata.is_dir() {
            walk(path, &name, &mut sources)?;
        } else if metadata.is_file() {
            sources.push(source(path, name, &metadata));
        } else {
            return Err(Error::Local(format!(
                "{} is not a file or a folder.",
                path.display()
            )));
        }
        if sources.len() > MAX_FILES {
            return Err(Error::Local(format!(
                "A link holds at most {MAX_FILES} files."
            )));
        }
    }
    if sources.is_empty() {
        return Err(Error::Local(
            "There is nothing to send: the folders are empty.".to_owned(),
        ));
    }
    Ok(sources)
}

fn source(path: &Path, name: String, metadata: &std::fs::Metadata) -> Source {
    let modified = metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|since| since.as_millis() as u64)
        .filter(|&ms| ms > 0);
    Source {
        path: path.to_owned(),
        name,
        size: metadata.len(),
        modified,
    }
}

fn walk(dir: &Path, prefix: &str, sources: &mut Vec<Source>) -> Result<(), Error> {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .map_err(|error| Error::Local(format!("{}: {error}", dir.display())))?
        .collect::<Result<_, _>>()
        .map_err(|error| Error::Local(format!("{}: {error}", dir.display())))?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let kind = entry
            .file_type()
            .map_err(|error| Error::Local(format!("{}: {error}", entry.path().display())))?;
        let name = format!("{prefix}/{}", entry.file_name().to_string_lossy());
        if kind.is_dir() {
            walk(&entry.path(), &name, sources)?;
        } else if kind.is_file() {
            let metadata = entry
                .metadata()
                .map_err(|error| Error::Local(format!("{}: {error}", entry.path().display())))?;
            sources.push(source(&entry.path(), name, &metadata));
        }
        if sources.len() > MAX_FILES {
            return Err(Error::Local(format!(
                "A link holds at most {MAX_FILES} files."
            )));
        }
    }
    Ok(())
}

/// How long a link lasts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lifetime {
    /// Expires [`IDLE_SECONDS`] (10 days) after its last download.
    Idle,
    /// Expires this many seconds after it is created, whether or not it is downloaded.
    For(u64),
    /// Stored under the account's plan until it is deleted.
    Kept,
}

#[derive(Debug, Default)]
pub struct Options {
    pub lifetime: Option<Lifetime>,
    pub download_limit: Option<u32>,
    pub password: Option<Zeroizing<String>>,
}

/// A link that was sent successfully.
#[derive(Debug)]
pub struct Sent {
    pub link: Zeroizing<String>,
    pub id: String,
    /// Owner token, which allows deleting the transfer. The sender gets it, and it is also
    /// stored in the note recorded in the account's inbox.
    pub owner: String,
    /// Expiry in Unix seconds. `None` for a kept link.
    pub expires_at: Option<i64>,
    pub idle: bool,
    pub kept: bool,
    pub password: bool,
    pub names: Vec<String>,
    pub bytes: u64,
    /// Fingerprint of the set of files, from [`set_fingerprint`].
    pub set: String,
}

/// Upload progress callback. Gets the sealed bytes stored so far and the total.
pub type Progress = Arc<dyn Fn(u64, u64) + Send + Sync>;

/// Normalizes a password to NFKC and returns its UTF-8 bytes, which is the form keys are
/// derived from. The site does the same, so a password gives the same keys in both.
pub fn normalized(password: &str) -> Zeroizing<Vec<u8>> {
    use unicode_normalization::UnicodeNormalization;
    Zeroizing::new(password.nfkc().collect::<String>().into_bytes())
}

/// Id, link secret, owner token and derived keys for a new transfer.
pub struct Drawn {
    pub id: TransferId,
    pub secret: LinkSecret,
    pub owner: String,
    pub keys: TransferKeys,
}

impl Drawn {
    /// Picks a random id, link secret and owner token.
    ///
    /// Never reuse a `Drawn` for a second upload. Chunk nonces are derived from the chunk
    /// index, so a content key must seal each chunk position only once (see "Content" in the
    /// protocol spec, PROTOCOL.md).
    pub fn new(password: Option<&[u8]>) -> Result<Self, Error> {
        let id = TransferId::from_bytes(random());
        let secret = LinkSecret::from_bytes(random());
        let keys = TransferKeys::derive(&id, &secret, password)
            .map_err(|error| Error::Local(format!("The keys could not be made: {error}")))?;
        Ok(Self {
            id,
            secret,
            owner: encoding::encode(&random::<32>()),
            keys,
        })
    }

    /// The link secret as it appears after `#` in a link.
    pub fn key_text(&self) -> Zeroizing<String> {
        self.secret.to_fragment()
    }
}

/// Reply to creating a transfer.
#[derive(Deserialize)]
struct Made {
    part_size: u64,
    part_count: u64,
    expires_at: Option<i64>,
}

/// Request body that creates a transfer.
#[derive(Serialize)]
struct Naming<'a> {
    id: String,
    auth: String,
    owner: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    password_proof: Option<String>,
    sealed_size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    download_limit: Option<u32>,
}

/// Uploads `sources` as one link on `server`. If the upload fails after the transfer was
/// created, the transfer is deleted again.
pub async fn send<T: Transport>(
    api: &Api<T>,
    sources: &[Source],
    options: &Options,
    server: &str,
    progress: Progress,
) -> Result<Sent, Error> {
    let lifetime = options.lifetime.unwrap_or(Lifetime::Idle);
    let total: u64 = sources.iter().map(|source| source.size).sum();
    if sources.is_empty() || sources.len() > MAX_FILES {
        return Err(Error::Local(format!(
            "A link holds 1 to {MAX_FILES} files."
        )));
    }
    let most = match lifetime {
        Lifetime::Kept => MAX_PLAINTEXT_BYTES,
        _ => TEMPORARY_PLAINTEXT_BYTES,
    };
    if total > most {
        return Err(Error::Local(format!(
            "That is {} bytes; a {} link holds at most {} bytes.",
            total,
            if lifetime == Lifetime::Kept {
                "kept"
            } else {
                "temporary"
            },
            most
        )));
    }
    let password = options
        .password
        .as_ref()
        .map(|password| normalized(password));
    if password
        .as_ref()
        .is_some_and(|password| password.is_empty())
    {
        return Err(Error::Local("A password cannot be empty.".to_owned()));
    }
    let names = unique_names(
        &sources
            .iter()
            .map(|source| source.name.clone())
            .collect::<Vec<_>>(),
    );
    let drawn = Drawn::new(password.as_deref().map(|password| &password[..]))?;
    let layout = Layout::of(total)?;
    check_manifest(&drawn, sources, &names)?;

    let naming = Naming {
        id: drawn.id.to_string(),
        auth: encoding::encode(drawn.keys.auth_token()),
        owner: &drawn.owner,
        password_proof: drawn
            .keys
            .password_proof()
            .map(|proof| encoding::encode(proof)),
        sealed_size: layout.sealed,
        download_limit: options.download_limit,
    };
    let created = match lifetime {
        Lifetime::Kept => api.call::<_, Made>("/api/v1/kept", &naming).await,
        Lifetime::Idle | Lifetime::For(_) => {
            let mut body = serde_json::to_value(&naming).expect("plain values");
            let (expires_in, idle) = match lifetime {
                Lifetime::For(seconds) => (seconds, false),
                _ => (IDLE_SECONDS, true),
            };
            body["expires_in"] = json!(expires_in);
            if idle {
                body["idle"] = json!(true);
            }
            api.call::<_, Made>("/api/v1/transfers", &body).await
        }
    };
    let expires_at = match created {
        Ok(made) => {
            if made.part_size != layout.part_size || made.part_count != layout.parts {
                delete(api, &naming.id, &drawn.owner).await;
                return Err(Error::Damaged(
                    "The server laid the transfer out otherwise than this program does. Update it."
                        .to_owned(),
                ));
            }
            made.expires_at
        }
        // The id is 128 random bits, so "exists" means this same request already reached the
        // server and its reply was lost. The end the server set is then not known here; this
        // estimate is at most a few seconds late.
        Err(error) if error.code() == Some("exists") => match lifetime {
            Lifetime::Kept => None,
            Lifetime::Idle => Some(crate::unix_now() + IDLE_SECONDS as i64),
            Lifetime::For(seconds) => Some(crate::unix_now() + seconds as i64),
        },
        Err(error) => return Err(error),
    };

    let finished = upload(api, &drawn, &layout, sources, &names, progress).await;
    let set = match finished {
        Ok(set) => set,
        Err(error) => {
            delete(api, &naming.id, &drawn.owner).await;
            return Err(error);
        }
    };
    let link = Zeroizing::new(format!(
        "{}/d/{}#{}",
        server.trim_end_matches('/'),
        drawn.id,
        drawn.key_text().as_str()
    ));
    Ok(Sent {
        link,
        id: drawn.id.to_string(),
        owner: drawn.owner.clone(),
        expires_at: if lifetime == Lifetime::Kept {
            None
        } else {
            expires_at
        },
        idle: lifetime == Lifetime::Idle,
        kept: lifetime == Lifetime::Kept,
        password: password.is_some(),
        names,
        bytes: total,
        set,
    })
}

/// Builds and seals the manifest with placeholder hashes, so a file list the manifest rules
/// reject fails before any data is uploaded.
fn check_manifest(drawn: &Drawn, sources: &[Source], names: &[String]) -> Result<(), Error> {
    let placeholder = vec![[0u8; 32]; sources.len()];
    let manifest = manifest(sources, names, &placeholder);
    manifest
        .validate()
        .and_then(|()| drawn.keys.seal_manifest(&manifest, random()))
        .map(|_| ())
        .map_err(|error| Error::Local(format!("These files cannot be sent together: {error}")))
}

fn manifest(sources: &[Source], names: &[String], fingerprints: &[[u8; 32]]) -> Manifest {
    Manifest::new(
        sources
            .iter()
            .zip(names)
            .zip(fingerprints)
            .map(|((source, name), fingerprint)| FileEntry {
                name: name.clone(),
                size: source.size,
                media_type: guess_type(name).and_then(clean_type).unwrap_or_default(),
                sha256: encoding::encode(fingerprint),
                modified: source.modified,
                key: None,
                preview: false,
                preview_key: None,
            })
            .collect(),
    )
}

/// Deletes a transfer that will not be completed. Best effort: waits at most 15 seconds and
/// ignores errors, since an unfinished upload expires on its own.
pub async fn delete<T: Transport>(api: &Api<T>, id: &str, owner: &str) {
    let path = format!("/api/v1/transfers/{id}/delete");
    let _ = tokio::time::timeout(
        Duration::from_secs(15),
        api.call::<_, serde_json::Value>(&path, &json!({ "owner": owner })),
    )
    .await;
}

/// Uploads the sealed stream of `sources`, then completes the transfer with the sealed
/// manifest. Returns the fingerprint of the set of files.
pub async fn upload<T: Transport>(
    api: &Api<T>,
    drawn: &Drawn,
    layout: &Layout,
    sources: &[Source],
    names: &[String],
    progress: Progress,
) -> Result<String, Error> {
    let id = drawn.id.to_string();
    let cipher = Arc::new(drawn.keys.chunk_cipher());
    let mut reader = Some(Reader::new(sources.to_vec()));
    let mut addresses = Addresses::default();
    let mut tasks: JoinSet<Result<u64, Error>> = JoinSet::new();
    let sent = Arc::new(std::sync::atomic::AtomicU64::new(0));
    progress(0, layout.sealed);

    for part in 1..=layout.parts {
        if !addresses.fresh(part) {
            addresses
                .fetch(api, &id, &drawn.owner, part, layout.parts)
                .await?;
        }
        // Reading and sealing block, so they run on the blocking pool. The reader is moved in
        // and handed back with the sealed part.
        let (taken, cipher_for) = (
            reader.take().expect("put back after each part"),
            Arc::clone(&cipher),
        );
        let layout_for = *layout;
        let (back, body) = tokio::task::spawn_blocking(move || {
            let mut reader = taken;
            let body = seal_part(&mut reader, &cipher_for, &layout_for, part);
            (reader, body)
        })
        .await
        .map_err(|error| Error::Local(format!("Sealing stopped: {error}")))?;
        reader = Some(back);
        let body = body?;
        while tasks.len() >= CONCURRENCY {
            if let Some(done) = tasks.join_next().await {
                done.map_err(|error| Error::Local(format!("Sending stopped: {error}")))??;
            }
        }
        let address = addresses
            .take(part)
            .ok_or_else(|| Error::Damaged("The server gave no address for a part.".to_owned()))?;
        let api_for = api.clone();
        let (id_for, owner_for) = (id.clone(), drawn.owner.clone());
        let (sent_for, progress_for, total) =
            (Arc::clone(&sent), Arc::clone(&progress), layout.sealed);
        tasks.spawn(async move {
            put_part(&api_for, &id_for, &owner_for, part, address, body).await?;
            let length = layout_for.part_bytes(part).1;
            let total_sent =
                sent_for.fetch_add(length, std::sync::atomic::Ordering::Relaxed) + length;
            progress_for(total_sent, total);
            Ok(length)
        });
    }
    while let Some(done) = tasks.join_next().await {
        done.map_err(|error| Error::Local(format!("Sending stopped: {error}")))??;
    }
    let fingerprints = reader.expect("put back after each part").finish()?;

    let manifest = manifest(sources, names, &fingerprints);
    let sealed = drawn
        .keys
        .seal_manifest(&manifest, random())
        .map_err(|error| Error::Local(format!("The file list could not be sealed: {error}")))?;
    let set = set_fingerprint(
        &sources
            .iter()
            .zip(&fingerprints)
            .map(|(source, fingerprint)| (source.size, *fingerprint))
            .collect::<Vec<_>>(),
    );
    let path = format!("/api/v1/transfers/{id}/complete");
    api.call::<_, serde_json::Value>(
        &path,
        &json!({ "owner": drawn.owner, "manifest": encoding::encode(&sealed) }),
    )
    .await?;
    Ok(set)
}

/// Reads the source files back to back as one stream, hashing each file as it goes.
struct Reader {
    sources: Vec<Source>,
    /// The open file and how many bytes have been read from it.
    current: Option<(std::fs::File, u64)>,
    index: usize,
    hashers: Vec<Sha256>,
}

impl Reader {
    fn new(sources: Vec<Source>) -> Self {
        let hashers = sources.iter().map(|_| Sha256::new()).collect();
        Self {
            sources,
            current: None,
            index: 0,
            hashers,
        }
    }

    /// Fills all of `buffer` from the stream. Fails if a file is now shorter or longer than
    /// the size [`gather`] recorded, since the manifest would no longer match it.
    fn fill(&mut self, buffer: &mut [u8]) -> Result<(), Error> {
        let mut at = 0;
        while at < buffer.len() {
            let Some(source) = self.sources.get(self.index) else {
                return Err(Error::Local(
                    "The files got shorter while they were being sent.".to_owned(),
                ));
            };
            if self.current.is_none() {
                let file = std::fs::File::open(&source.path)
                    .map_err(|error| Error::Local(format!("{}: {error}", source.path.display())))?;
                self.current = Some((file, 0));
            }
            let (file, done) = self.current.as_mut().expect("opened above");
            let left = source.size - *done;
            if left == 0 {
                self.next_file()?;
                continue;
            }
            let want = (buffer.len() - at).min(left.min(usize::MAX as u64) as usize);
            let read = file
                .read(&mut buffer[at..at + want])
                .map_err(|error| Error::Local(format!("{}: {error}", source.path.display())))?;
            if read == 0 {
                return Err(Error::Local(format!(
                    "{} got shorter while it was being sent.",
                    source.path.display()
                )));
            }
            self.hashers[self.index].update(&buffer[at..at + read]);
            *done += read as u64;
            at += read;
        }
        Ok(())
    }

    /// Moves on to the next file. Fails if the current one has bytes past its recorded size.
    fn next_file(&mut self) -> Result<(), Error> {
        if let Some((mut file, _)) = self.current.take() {
            let mut probe = [0u8; 1];
            if file.read(&mut probe).unwrap_or(0) != 0 {
                let path = &self.sources[self.index].path;
                return Err(Error::Local(format!(
                    "{} grew while it was being sent.",
                    path.display()
                )));
            }
        }
        self.index += 1;
        Ok(())
    }

    /// Returns the SHA-256 of each file. Fails unless every file was read to its end.
    fn finish(mut self) -> Result<Vec<[u8; 32]>, Error> {
        while self.index < self.sources.len() {
            let size = self.sources[self.index].size;
            if size == 0 || self.current.as_ref().is_some_and(|(_, done)| *done == size) {
                self.next_file()?;
            } else {
                return Err(Error::Local(
                    "Not every file was read to its end.".to_owned(),
                ));
            }
        }
        Ok(self
            .hashers
            .into_iter()
            .map(|hasher| hasher.finalize().into())
            .collect())
    }
}

/// Reads and seals the chunks of part `part` (1-based) into one upload body.
fn seal_part(
    reader: &mut Reader,
    cipher: &ChunkCipher,
    layout: &Layout,
    part: u64,
) -> Result<Bytes, Error> {
    let (first, after) = layout.part_chunks(part);
    let mut body = Vec::with_capacity(layout.part_bytes(part).1 as usize);
    let mut plain = Zeroizing::new(vec![0u8; CHUNK_SIZE]);
    for index in first..after {
        let length = layout.chunk_plain(index).1 as usize;
        reader.fill(&mut plain[..length])?;
        let sealed = cipher
            .seal(index, layout.is_last(index), &plain[..length])
            .map_err(|error| Error::Local(format!("A chunk could not be sealed: {error}")))?;
        body.extend_from_slice(&sealed);
    }
    if body.len() as u64 != layout.part_bytes(part).1 {
        return Err(Error::Local(
            "A part came out of the wrong size.".to_owned(),
        ));
    }
    Ok(Bytes::from(body))
}

/// A presigned URL for one part, the part size it expects, and when it was fetched.
#[derive(Clone)]
struct Address {
    url: String,
    size: u64,
    fetched: Instant,
}

/// Presigned part URLs by part number, fetched `ADDRESS_BATCH` at a time.
#[derive(Default)]
struct Addresses(HashMap<u64, Address>);

#[derive(Deserialize)]
struct PartAddresses {
    urls: Vec<PartAddress>,
}

#[derive(Deserialize)]
struct PartAddress {
    part: u64,
    url: String,
    size: u64,
}

impl Addresses {
    fn fresh(&self, part: u64) -> bool {
        self.0
            .get(&part)
            .is_some_and(|address| address.fetched.elapsed() < ADDRESS_LIFETIME)
    }

    fn take(&mut self, part: u64) -> Option<Address> {
        self.0.remove(&part)
    }

    /// Fetches URLs for up to `ADDRESS_BATCH` parts, starting at `from` and stopping at `parts`.
    async fn fetch<T: Transport>(
        &mut self,
        api: &Api<T>,
        id: &str,
        owner: &str,
        from: u64,
        parts: u64,
    ) -> Result<(), Error> {
        let wanted: Vec<u64> = (from..=parts.min(from + ADDRESS_BATCH - 1)).collect();
        for (part, address) in fetch_addresses(api, id, owner, &wanted).await? {
            self.0.insert(part, address);
        }
        Ok(())
    }
}

async fn fetch_addresses<T: Transport>(
    api: &Api<T>,
    id: &str,
    owner: &str,
    parts: &[u64],
) -> Result<Vec<(u64, Address)>, Error> {
    let path = format!("/api/v1/transfers/{id}/parts");
    let reply: PartAddresses = api
        .call(&path, &json!({ "owner": owner, "parts": parts }))
        .await?;
    let fetched = Instant::now();
    Ok(reply
        .urls
        .into_iter()
        .filter(|address| parts.contains(&address.part))
        .map(|address| {
            (
                address.part,
                Address {
                    url: address.url,
                    size: address.size,
                    fetched,
                },
            )
        })
        .collect())
}

/// Uploads one part, retrying with backoff. A retry sends the same sealed bytes; the part is
/// never sealed twice.
async fn put_part<T: Transport>(
    api: &Api<T>,
    id: &str,
    owner: &str,
    part: u64,
    mut address: Address,
    body: Bytes,
) -> Result<(), Error> {
    let mut refusals = 0;
    let mut last = String::new();
    for attempt in 0..PART_ATTEMPTS {
        if address.size != body.len() as u64 {
            return Err(Error::Damaged(
                "The server asked for a part of another size.".to_owned(),
            ));
        }
        if address.fetched.elapsed() >= ADDRESS_LIFETIME {
            address = refetch(api, id, owner, part).await?;
        }
        match api.transport().put(&address.url, body.clone()).await {
            Ok(200) => return Ok(()),
            Ok(403) => {
                // Storage answers 403 to an expired URL, so fetch a fresh one once. A second
                // 403 has some other cause.
                refusals += 1;
                if refusals > 1 {
                    return Err(Error::Network("storage refused a part".to_owned()));
                }
                address = refetch(api, id, owner, part).await?;
                last = "403".to_owned();
                continue;
            }
            Ok(status) if status != 408 && status != 429 && status < 500 => {
                return Err(Error::Network(format!("storage refused a part ({status})")));
            }
            Ok(status) => last = status.to_string(),
            Err(error) => last = error.reason,
        }
        if attempt + 1 < PART_ATTEMPTS {
            tokio::time::sleep(backoff(attempt)).await;
        }
    }
    Err(Error::Network(format!("a part could not be sent ({last})")))
}

/// Fetches a fresh presigned URL for one part.
async fn refetch<T: Transport>(
    api: &Api<T>,
    id: &str,
    owner: &str,
    part: u64,
) -> Result<Address, Error> {
    fetch_addresses(api, id, owner, &[part])
        .await?
        .into_iter()
        .next()
        .map(|(_, address)| address)
        .ok_or_else(|| Error::Damaged("The server gave no address for a part.".to_owned()))
}

/// Delay after failed attempt `attempt` (0-based): 1 s, doubling each time, capped at 30 s.
fn backoff(attempt: u32) -> Duration {
    Duration::from_secs((1u64 << attempt.min(5)).min(30))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_password_is_normalised_before_it_makes_keys() {
        // NFKC turns the "ﬁ" ligature into "fi", as the site does.
        assert_eq!(&normalized("\u{FB01}le")[..], b"file");
        assert_eq!(&normalized("Å")[..], "Å".as_bytes());
    }

    #[test]
    fn files_are_read_as_one_stream_and_fingerprinted_one_by_one() {
        let dir =
            std::env::temp_dir().join(format!("runedrop-cli-{}", encoding::encode(&random::<6>())));
        std::fs::create_dir_all(&dir).unwrap();
        let a = dir.join("a");
        let b = dir.join("b");
        let empty = dir.join("e");
        std::fs::write(&a, b"hello ").unwrap();
        std::fs::write(&empty, b"").unwrap();
        std::fs::write(&b, b"world").unwrap();
        let sources = gather(&[a.clone(), empty.clone(), b.clone()]).unwrap();
        assert_eq!(
            sources.iter().map(|s| s.size).collect::<Vec<_>>(),
            [6, 0, 5]
        );
        let mut reader = Reader::new(sources.clone());
        let mut buffer = [0u8; 11];
        reader.fill(&mut buffer).unwrap();
        assert_eq!(&buffer, b"hello world");
        let fingerprints = reader.finish().unwrap();
        assert_eq!(fingerprints[0], <[u8; 32]>::from(Sha256::digest(b"hello ")));
        assert_eq!(fingerprints[1], <[u8; 32]>::from(Sha256::digest(b"")));
        assert_eq!(fingerprints[2], <[u8; 32]>::from(Sha256::digest(b"world")));

        // A file that grew after `gather` is rejected.
        let mut reader = Reader::new(sources.clone());
        std::fs::write(&a, b"hello there ").unwrap();
        let mut buffer = [0u8; 11];
        assert!(reader.fill(&mut buffer).is_err());

        // A folder's own name is the first segment of its files' names.
        let inner = dir.join("folder");
        std::fs::create_dir_all(inner.join("deeper")).unwrap();
        std::fs::write(inner.join("deeper").join("x.txt"), b"x").unwrap();
        let gathered = gather(&[inner]).unwrap();
        assert_eq!(gathered[0].name, "folder/deeper/x.txt");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
