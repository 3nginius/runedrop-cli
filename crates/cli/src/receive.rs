//! Downloads a link, decrypts its files and verifies them.
//!
//! This matches what the site does in the browser. Opening the link fetches the sealed file
//! list and does not count as a download. Unlocking counts one download and says where the
//! sealed bytes are fetched from. They are fetched in range requests of up to eight chunks, with
//! up to three requests in flight, and decrypted chunk by chunk. Each chunk's nonce encodes its
//! index and whether it is the last, so a stream with chunks moved, dropped or cut off fails to
//! decrypt. Each file is written under a temporary name next to its destination, checked
//! against the SHA-256 in the file list, and only then renamed.
//!
//! What is fetched is a list of sealed streams. A link's files are one stream in one stored
//! object, or each a stream in an object of its own (a share link to several files), or, where
//! the files of a transfer were sealed apart, each a stream of its own under its own key, one
//! after another in the one object ("Files sealed apart" in the protocol spec, PROTOCOL.md).
//! A range request takes whole chunks that lie next to each other, of whichever streams, so
//! many small files do not become a request each.
//!
//! A file that an account saved from a transfer of several may still lie inside that transfer's
//! object. The server then hands out no address of the object: unlocking gives a pass, and with
//! it the addresses of stretches of the file's own sealed bytes are asked for, several at a
//! time. Such an address lasts minutes, and stops working when the file is copied to an object
//! of its own, so one that storage refuses is asked for again. That counts no second download.
//!
//! The server may throttle a download. With an API key, the CLI asks for full speed, which is
//! counted against the account's plan. Without one, it fetches piece by piece as fast as the
//! server allows.

use std::collections::VecDeque;
use std::fs::File;
use std::io::Write;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use runedrop_core::encoding;
use runedrop_core::link::{LinkSecret, TransferId};
use runedrop_core::list::file_key;
use runedrop_core::manifest::{FileEntry, Manifest};
use runedrop_core::stream::{self, ChunkCipher, SEALED_CHUNK_SIZE, sealed_len};
use runedrop_core::transfer::{TransferKeys, auth_token};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::task::JoinHandle;

use crate::Error;
use crate::api::Api;
use crate::layout::Layout;
use crate::names::{local_path, shown};
use crate::net::Transport;
use crate::send::normalized;

const SEALED_CHUNK: u64 = SEALED_CHUNK_SIZE as u64;
/// Sealed bytes of a chunk beyond its plaintext: the tag.
const TAG: u64 = SEALED_CHUNK - stream::CHUNK_SIZE as u64;
/// Most chunks fetched in one range request.
const CHUNKS_PER_REQUEST: u64 = 8;
/// Most chunks in one piece of a throttled download, whatever size the server names. It is
/// also the most the server answers for as one stretch.
const MOST_CHUNKS_PER_REQUEST: u64 = 16;
/// Range requests in flight at once.
const READ_AHEAD: usize = 3;
/// Attempts per range request before the download fails.
const FETCH_ATTEMPTS: u32 = 7;
/// Stretches whose addresses are asked for in one request: as many as the server answers.
const STRETCHES_PER_REQUEST: usize = 16;
/// Times the address of one stretch is asked for again after storage refused the one it had.
const ASK_AGAIN: u32 = 3;
/// An address of a stretch is not used in the last seconds before it runs out.
const ADDRESS_MARGIN: u64 = 15;
/// Nor for longer than this many seconds, however long the server says it lasts.
const ADDRESS_LASTS: u64 = 3600;
/// Suffix a file carries while it is being written. It is renamed once its hash checks out.
pub const PART_SUFFIX: &str = ".runedrop-part";

/// A parsed link: the transfer id and the link secret.
pub struct Link {
    pub id: TransferId,
    pub secret: LinkSecret,
}

/// Parses a link of the form `<server>/d/<id>#<key>`. Links for any other server are rejected,
/// so nothing derived from the key is sent to a server the link was not made for.
pub fn parse_link(text: &str, server: &str) -> Result<Link, Error> {
    let text = text.trim();
    let server = server.trim_end_matches('/');
    let (address, fragment) = text.split_once('#').ok_or_else(|| {
        Error::Local("That link has no key: copy all of it, with what follows the #.".to_owned())
    })?;
    let rest = address
        .strip_prefix(server)
        .and_then(|rest| rest.strip_prefix("/d/"))
        .ok_or_else(|| Error::Local(format!("That is not a link of {server}.")))?;
    let id = TransferId::parse(rest.trim_end_matches('/'))
        .map_err(|_| Error::Local("That link's id is not right: copy all of it.".to_owned()))?;
    let secret = LinkSecret::parse(fragment)
        .map_err(|_| Error::Local("That link's key is not right: copy all of it.".to_owned()))?;
    Ok(Link { id, secret })
}

/// One sealed stream of a link: the manifest files it holds, in order, and where it lies.
#[derive(Debug)]
pub struct Stream {
    pub sealed: u64,
    pub plain: u64,
    key: zeroize::Zeroizing<[u8; 32]>,
    pub files: Range<usize>,
    /// The stored object the stream lies in, counted as the server lists the link's objects.
    pub object: usize,
    /// Where the stream begins in that object. Not 0 only for files sealed apart.
    pub begins: u64,
}

impl Opened {
    /// Content key of the first stream: the one its manifest carries, or else the one derived
    /// from the secret. For a file in My files, a share link to it carries this key.
    pub fn content_key(&self) -> zeroize::Zeroizing<[u8; 32]> {
        zeroize::Zeroizing::new(*self.streams[0].key)
    }

    /// Opens a file from My files with its own transfer keys. Its manifest must list exactly
    /// one file. If the account saved the file from a link instead of uploading it, the manifest
    /// carries the content key it was encrypted under beside the list, as a share link to one
    /// file does. A key on the file itself belongs to links to several files and is refused,
    /// and so is a manifest of files sealed apart, which only a transfer has.
    pub fn file(
        id: TransferId,
        keys: TransferKeys,
        sealed_manifest: &[u8],
        sealed_size: u64,
    ) -> Result<Self, Error> {
        let manifest = keys.open_manifest(sealed_manifest).map_err(|_| {
            Error::Damaged("The file's list does not open: it was changed.".to_owned())
        })?;
        if manifest.require_v1().is_err()
            || manifest.files.len() != 1
            || manifest.files[0].key.is_some()
        {
            return Err(Error::Damaged(
                "A file of the Drive lists one file.".to_owned(),
            ));
        }
        let streams = streams(&keys, &manifest, Some(sealed_size), None)?;
        Ok(Self {
            id,
            keys,
            manifest,
            streams,
            stored: vec![sealed_size],
            expires_at: None,
            downloads_left: None,
        })
    }
}

/// A link whose file list was opened, with the sealed streams that list describes.
pub struct Opened {
    pub id: TransferId,
    keys: TransferKeys,
    pub manifest: Manifest,
    pub streams: Vec<Stream>,
    /// Stored size of each object of the link, in the server's order.
    stored: Vec<u64>,
    pub expires_at: Option<i64>,
    pub downloads_left: Option<u64>,
}

#[derive(Deserialize)]
struct OpenReply {
    password_required: bool,
    manifest: Option<String>,
    sealed_size: Option<u64>,
    sealed_sizes: Option<Vec<u64>>,
    expires_at: Option<i64>,
    downloads_left: Option<u64>,
}

/// Opens the link's file list and works out where its files are stored. Returns `None` if the
/// link needs a password and none was given. Does not count as a download.
pub async fn open<T: Transport>(
    api: &Api<T>,
    link: &Link,
    password: Option<&str>,
) -> Result<Option<Opened>, Error> {
    let password = password.map(normalized);
    let keys = TransferKeys::derive(&link.id, &link.secret, password.as_deref().map(|p| &p[..]))
        .map_err(|error| Error::Local(format!("The link's keys could not be made: {error}")))?;
    let auth = auth_token(&link.id, &link.secret);
    let mut body = json!({ "auth": encoding::encode(&auth[..]) });
    if let Some(proof) = keys.password_proof() {
        body["password_proof"] = json!(encoding::encode(proof));
    }
    let path = format!("/api/transfers/{}/open", link.id);
    let reply: OpenReply = api.anonymous().call(&path, &body).await?;
    if reply.password_required {
        if password.is_some() {
            return Err(Error::Refused {
                status: 403,
                code: "wrong-password".to_owned(),
                retry_after: None,
            });
        }
        return Ok(None);
    }
    let sealed = reply
        .manifest
        .as_deref()
        .and_then(|text| encoding::decode(text).ok())
        .ok_or_else(|| Error::Damaged("The server gave no file list.".to_owned()))?;
    let manifest = keys.open_manifest(&sealed).map_err(|_| {
        Error::Damaged(if password.is_some() {
            "The file list does not open: the password is not right, or the link was changed."
                .to_owned()
        } else {
            "The file list does not open: the link was changed, or is not whole.".to_owned()
        })
    })?;
    let streams = streams(
        &keys,
        &manifest,
        reply.sealed_size,
        reply.sealed_sizes.as_deref(),
    )?;
    let stored = match (reply.sealed_size, reply.sealed_sizes) {
        (Some(size), _) => vec![size],
        (None, sizes) => sizes.unwrap_or_default(),
    };
    Ok(Some(Opened {
        id: link.id,
        keys,
        manifest,
        streams,
        stored,
        expires_at: reply.expires_at,
        downloads_left: reply.downloads_left,
    }))
}

/// Maps the files of `manifest` to sealed streams. One object holds all the files as one
/// stream; or each file is an object of its own with its own content key, as in a share link
/// to several files from My files; or, in a transfer whose files were sealed apart (a
/// version 2 manifest), one object holds a stream for each file, under that file's key. The
/// manifest's version alone says which of the first and the last it is. The sealed sizes the
/// server reports must match the file list exactly, or the link is rejected.
fn streams(
    keys: &TransferKeys,
    manifest: &Manifest,
    sealed_size: Option<u64>,
    sealed_sizes: Option<&[u64]>,
) -> Result<Vec<Stream>, Error> {
    let damaged = || Error::Damaged("What is stored does not match the file list.".to_owned());
    let key_of = |text: &str| -> Result<[u8; 32], Error> {
        encoding::decode(text)
            .ok()
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            .ok_or_else(damaged)
    };
    match (sealed_size, sealed_sizes) {
        (Some(sealed), None) if manifest.is_apart() => {
            // The object is the files' streams one after another, so its stored size is the
            // sum of theirs, and each file is read from its own place with its own key.
            let sizes: Vec<u64> = manifest.files.iter().map(|file| file.size).collect();
            let places = stream::places(&sizes).map_err(|_| damaged())?;
            let end = places.last().map_or(0, |last| last.begins + last.stored);
            if end != sealed {
                return Err(damaged());
            }
            Ok(places
                .iter()
                .zip(&sizes)
                .enumerate()
                .map(|(index, (place, &plain))| Stream {
                    sealed: place.stored,
                    plain,
                    key: file_key(keys.content_key(), keys.id(), index as u32),
                    files: index..index + 1,
                    object: 0,
                    begins: place.begins,
                })
                .collect())
        }
        (Some(sealed), None) => {
            let plain = manifest.total_size();
            if sealed_len(plain).ok() != Some(sealed) {
                return Err(damaged());
            }
            let key = match &manifest.key {
                Some(text) => key_of(text)?,
                None => *keys.content_key(),
            };
            Ok(vec![Stream {
                sealed,
                plain,
                key: zeroize::Zeroizing::new(key),
                files: 0..manifest.files.len(),
                object: 0,
                begins: 0,
            }])
        }
        // Only a transfer's own object holds files sealed apart: where each file is an object
        // of its own, the manifest has version 1 and a key in every file.
        (None, Some(sizes))
            if sizes.len() == manifest.files.len() && manifest.require_v1().is_ok() =>
        {
            manifest
                .files
                .iter()
                .zip(sizes)
                .enumerate()
                .map(|(index, (file, &sealed))| {
                    let key = key_of(file.key.as_deref().ok_or_else(damaged)?)?;
                    if sealed_len(file.size).ok() != Some(sealed) {
                        return Err(damaged());
                    }
                    Ok(Stream {
                        sealed,
                        plain: file.size,
                        key: zeroize::Zeroizing::new(key),
                        files: index..index + 1,
                        object: index,
                        begins: 0,
                    })
                })
                .collect()
        }
        _ => Err(damaged()),
    }
}

/// Reply to unlocking: one URL, one URL per object, the details of a throttled download, or
/// the pass for the stretches of what lies inside another object.
#[derive(Deserialize)]
struct UnlockReply {
    url: Option<String>,
    /// An address for each object of a link to several files, and none for one that lies
    /// inside another object.
    urls: Option<Vec<Option<String>>>,
    slow: Option<Slow>,
    stretches: Option<Pass>,
}

/// A throttled download: the pass for piece requests, and the piece size in bytes.
#[derive(Deserialize, Clone)]
struct Slow {
    pass: String,
    piece_bytes: u64,
}

/// The pass that says a download was counted. With it the addresses of stretches are asked
/// for, as often as needed.
#[derive(Deserialize)]
pub struct Pass {
    pub pass: String,
}

#[derive(Deserialize)]
struct UrlReply {
    url: String,
}

/// Where an object's bytes come from.
#[derive(Clone)]
enum Source {
    /// One URL for the whole object.
    Whole(String),
    /// A throttled download, with a URL for each piece of at most `most` bytes.
    Pieces { pass: String, most: u64 },
    /// It lies inside another object. No address of that one is handed out: the addresses of
    /// its own bytes are asked for stretch by stretch ([`Stretches`]).
    Stretches,
}

/// Progress reporting for a download.
///
/// `received` gets the sealed bytes received so far and the total. `slowed` is called at most
/// once, when the server throttles the download, with whether the plan lifted the limit.
pub trait Watch: Send + Sync {
    fn received(&self, bytes: u64, total: u64);
    fn slowed(&self, lifted: bool);
}

/// Where `get` may write, as given on the command line.
pub struct Options<'a> {
    /// The folder named with `-o`, if one was.
    pub folder: Option<&'a Path>,
    /// Write into a folder that has things in it, and over files that already exist.
    pub force: bool,
    /// Write names that start with a dot into a folder that has things in it.
    pub hidden: bool,
    /// Apply Windows file name rules.
    pub windows: bool,
}

/// Where the files of a link will go. Worked out before the download is counted, so that it
/// can be shown first and a refusal costs nothing.
#[derive(Debug)]
pub struct Plan {
    /// The folder the names of the file list are written below.
    pub folder: PathBuf,
    /// Whether that folder is new or empty.
    pub fresh: bool,
    /// One path per file, in the order of the file list.
    pub paths: Vec<PathBuf>,
}

/// The folder a link with several files gets when none is named: `runedrop-` and the start of
/// the link's id.
pub fn own_folder(id: &TransferId) -> String {
    let id = id.to_string();
    format!("runedrop-{}", &id[..id.len().min(8)])
}

/// True if `folder` does not exist yet or holds nothing.
fn is_fresh(folder: &Path) -> Result<bool, Error> {
    match std::fs::read_dir(folder) {
        Ok(mut entries) => Ok(entries.next().is_none()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(Error::Local(format!("{}: {error}", folder.display()))),
    }
}

/// Decides where the files of a link are written.
///
/// The names in a file list are the sender's. Written next to other files they could land
/// where programs look for things to run or read: a startup folder, `.ssh`, a settings file.
/// So only a link of one plain file is written straight into the folder asked for. A link
/// with several files, or with folders, goes into a folder of its own: the one named with
/// `-o`, or `runedrop-<id>` in the current folder. If that folder already has things in it,
/// `force` is needed. Names that start with a dot need `hidden` unless the folder is fresh.
pub fn plan(opened: &Opened, options: &Options<'_>) -> Result<Plan, Error> {
    let files = &opened.manifest.files;
    let alone = files.len() == 1 && !files[0].name.contains('/');
    let folder = match options.folder {
        Some(folder) => folder.to_path_buf(),
        None if alone => PathBuf::from("."),
        None => PathBuf::from(own_folder(&opened.id)),
    };
    let fresh = is_fresh(&folder)?;
    // Checks every name before any of them is put in a message or on the screen.
    let paths = destinations(opened, &folder, options)?;
    if !alone && !fresh && !options.force {
        return Err(Error::Local(format!(
            "{} has other things in it, and this link has several files or folders. \
             Name a new folder with -o, or write into this one with --force.",
            folder.display()
        )));
    }
    if !fresh && !options.hidden {
        let dotted = files
            .iter()
            .find(|file| file.name.split('/').any(|part| part.starts_with('.')));
        if let Some(file) = dotted {
            return Err(Error::Local(format!(
                "The link wants to write {}, a hidden name, into {}, which has other things \
                 in it. Name a new folder with -o, or allow it with --hidden.",
                shown(&file.name),
                folder.display()
            )));
        }
    }
    Ok(Plan {
        folder,
        fresh,
        paths,
    })
}

/// The local path below `folder` for each file of the link. Existing files are only
/// overwritten with `force`.
fn destinations(
    opened: &Opened,
    folder: &Path,
    options: &Options<'_>,
) -> Result<Vec<PathBuf>, Error> {
    let mut paths = Vec::with_capacity(opened.manifest.files.len());
    let mut seen = std::collections::HashSet::new();
    for file in &opened.manifest.files {
        let path = local_path(folder, &file.name, options.windows).ok_or_else(|| {
            Error::Damaged(format!(
                "The file list names a file that cannot be written here: {}",
                shown(&file.name)
            ))
        })?;
        // Manifest names are unique ignoring case, but adapting them to the local file system
        // (`a?` and `a*` both become `a_` on Windows) can still make two collide.
        if !seen.insert(path.to_string_lossy().to_lowercase()) {
            return Err(Error::Damaged(format!(
                "Two files of the link would be written to {}.",
                path.display()
            )));
        }
        if !options.force && std::fs::symlink_metadata(&path).is_ok() {
            return Err(Error::Local(format!(
                "{} is there already. Choose another folder with -o, or write over it with --force.",
                path.display()
            )));
        }
        paths.push(path);
    }
    Ok(paths)
}

/// Downloads the files of an opened link to the paths of `plan`. Counts one download.
pub async fn download<T: Transport>(
    api: &Api<T>,
    link: &Link,
    opened: &Opened,
    plan: &Plan,
    watch: Arc<dyn Watch>,
) -> Result<(), Error> {
    if plan.paths.len() != opened.manifest.files.len() {
        return Err(Error::Local(
            "The plan was made for another link.".to_owned(),
        ));
    }
    std::fs::create_dir_all(&plan.folder)
        .map_err(|error| Error::Local(format!("{}: {error}", plan.folder.display())))?;
    let auth = encoding::encode(&auth_token(&link.id, &link.secret)[..]);
    let mut body = json!({ "auth": auth });
    if let Some(proof) = opened.keys.password_proof() {
        body["password_proof"] = json!(encoding::encode(proof));
    }
    let path = format!("/api/transfers/{}/unlock", link.id);
    // An unlock counts a download, so it is never sent twice.
    let unlocked: UnlockReply = api.anonymous().call_once(&path, &body).await?;
    let (sources, pass) = sources(api, link, &auth, opened, unlocked, &*watch).await?;
    // Anyone with the link may ask for its stretches, so the API key stays out of it.
    let asking = pass.map(|pass| Asking {
        api: api.anonymous(),
        path: format!("/api/transfers/{}/stretches", link.id),
        with: json!({ "auth": auth, "pass": pass }),
        numbered: true,
    });
    write_all(
        api,
        &link.id.to_string(),
        &auth,
        opened,
        sources,
        asking,
        &plan.paths,
        &*watch,
    )
    .await
}

/// Where a file of My files is fetched from, as unlocking it answered.
pub enum Held {
    /// At an address of its own.
    Whole(String),
    /// Inside the object of the transfer it was saved from, by stretches asked for with this
    /// pass.
    Within(Pass),
}

/// Fetches the one object of a file of My files and writes the file to `path`. `auth` is the
/// file's auth token. The server hands out the address directly, or the pass for its
/// stretches.
pub async fn fetch_file<T: Transport>(
    api: &Api<T>,
    opened: &Opened,
    auth: &str,
    held: Held,
    path: &Path,
    watch: &dyn Watch,
) -> Result<(), Error> {
    if opened.streams.len() != 1 || opened.manifest.files.len() != 1 {
        return Err(Error::Damaged(
            "The server's answer does not fit this file.".to_owned(),
        ));
    }
    let id = opened.id.to_string();
    let (source, asking) = match held {
        Held::Whole(url) => (Source::Whole(url), None),
        Held::Within(pass) => (
            Source::Stretches,
            Some(Asking {
                api: api.clone(),
                path: "/api/v1/files/stretches".to_owned(),
                with: json!({ "id": id, "auth": auth, "pass": pass.pass }),
                numbered: false,
            }),
        ),
    };
    write_all(
        api,
        &id,
        auth,
        opened,
        vec![source],
        asking,
        &[path.to_path_buf()],
        watch,
    )
    .await
}

/// Fetches every stream and writes its files. On failure, removes the partly written files.
/// Files that were already checked and renamed are kept.
#[allow(clippy::too_many_arguments)]
async fn write_all<T: Transport>(
    api: &Api<T>,
    id: &str,
    auth: &str,
    opened: &Opened,
    sources: Vec<Source>,
    asking: Option<Asking<T>>,
    paths: &[PathBuf],
    watch: &dyn Watch,
) -> Result<(), Error> {
    let mut written = Vec::new();
    let outcome = read_all(
        api,
        id,
        auth,
        opened,
        sources,
        asking,
        paths,
        &mut written,
        watch,
    )
    .await;
    if let Err(error) = outcome {
        for path in written {
            let _ = std::fs::remove_file(part_path(&path));
        }
        return Err(error);
    }
    Ok(())
}

/// Where each object is fetched from, based on the unlock reply, and the pass for stretches
/// if any object lies inside another.
async fn sources<T: Transport>(
    api: &Api<T>,
    link: &Link,
    auth: &str,
    opened: &Opened,
    unlocked: UnlockReply,
    watch: &dyn Watch,
) -> Result<(Vec<Source>, Option<String>), Error> {
    let internal = || Error::Damaged("The server's answer does not fit this link.".to_owned());
    let pass = unlocked.stretches.map(|pass| pass.pass);
    if opened.stored.len() > 1 {
        let urls = unlocked.urls.ok_or_else(internal)?;
        if urls.len() != opened.stored.len() {
            return Err(internal());
        }
        // An object without an address lies inside another, and its bytes are asked for
        // with the pass. Without a pass the download stops before anything is fetched.
        let sources = urls
            .into_iter()
            .map(|url| url.map_or(Source::Stretches, Source::Whole))
            .collect();
        return Ok((sources, pass));
    }
    if let Some(url) = unlocked.url {
        return Ok((vec![Source::Whole(url)], None));
    }
    if pass.is_some() {
        // What lies inside another object is the sealed stream of one file, whole. A
        // transfer's own files sealed apart are never handed out so.
        if opened.streams.len() != 1 {
            return Err(internal());
        }
        return Ok((vec![Source::Stretches], pass));
    }
    let slow = unlocked.slow.ok_or_else(internal)?;
    // A piece holds whole chunks, so the largest chunk has to fit in one.
    if slow.piece_bytes < SEALED_CHUNK {
        return Err(internal());
    }
    let most = slow.piece_bytes.min(MOST_CHUNKS_PER_REQUEST * SEALED_CHUNK);
    // With an API key, ask for full speed. The download is then counted against the plan.
    if api.authorized() {
        // Counted against the plan's downloads, so never sent twice. Without an answer the
        // download goes on slowly.
        let lifted = api
            .call_once::<_, UrlReply>(
                "/api/v1/transfers/fast",
                &json!({ "id": link.id.to_string(), "auth": auth, "pass": slow.pass }),
            )
            .await;
        watch.slowed(lifted.is_ok());
        if let Ok(reply) = lifted {
            return Ok((vec![Source::Whole(reply.url)], None));
        }
    } else {
        watch.slowed(false);
    }
    Ok((
        vec![Source::Pieces {
            pass: slow.pass,
            most,
        }],
        None,
    ))
}

fn part_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(PART_SUFFIX);
    path.with_file_name(name)
}

/// One sealed chunk of a range request.
struct Sealed {
    /// The stream it belongs to, its index there, and whether it is that stream's last.
    stream: usize,
    index: u64,
    last: bool,
    /// Its stored size, tag included.
    length: u64,
}

/// One range request: whole sealed chunks that lie next to each other in one stored object,
/// of one stream or of several.
struct Read {
    object: usize,
    /// The bytes `from..to` of the object: of its own bytes, also when it lies inside another.
    from: u64,
    to: u64,
    chunks: Vec<Sealed>,
    /// Which of the download's stretches this is, if its object lies inside another.
    stretch: Option<usize>,
}

/// Cuts the streams into range requests, in the order of the file list. A request takes the
/// chunks that follow each other in an object until it is full: eight full chunks, or one
/// piece of a throttled download. The chunks of many small files sealed apart so share one.
fn reads(opened: &Opened, sources: &[Source]) -> Result<Vec<Read>, Error> {
    let mut reads: Vec<Read> = Vec::new();
    for (number, stream) in opened.streams.iter().enumerate() {
        let layout = Layout::of(stream.plain)?;
        let most = match sources.get(stream.object) {
            Some(Source::Pieces { most, .. }) => *most,
            Some(_) => CHUNKS_PER_REQUEST * SEALED_CHUNK,
            None => {
                return Err(Error::Damaged(
                    "The server's answer does not fit this link.".to_owned(),
                ));
            }
        };
        for index in 0..layout.chunks {
            let (at, length) = layout.chunk_sealed(index);
            let from = stream.begins + at;
            let chunk = Sealed {
                stream: number,
                index,
                last: layout.is_last(index),
                length,
            };
            match reads.last_mut() {
                Some(read)
                    if read.object == stream.object
                        && read.to == from
                        && read.to - read.from + length <= most =>
                {
                    read.to += length;
                    read.chunks.push(chunk);
                }
                _ => reads.push(Read {
                    object: stream.object,
                    from,
                    to: from + length,
                    chunks: vec![chunk],
                    stretch: None,
                }),
            }
        }
    }
    Ok(reads)
}

/// How the addresses of stretches are asked for: of a file of My files with the account's
/// key, of a link without one.
struct Asking<T: Transport> {
    api: Api<T>,
    path: String,
    /// What every question carries: who asks, and the pass.
    with: Value,
    /// Whether a stretch names the position of its file in the link's list.
    numbered: bool,
}

/// An address that fetches one stretch and nothing else.
#[derive(Clone)]
struct Address {
    url: String,
    /// Where the stretch begins at that address.
    from: u64,
    /// When the address is no longer used.
    until: Instant,
}

#[derive(Deserialize)]
struct StretchesReply {
    urls: Vec<StretchUrl>,
    expires_in: u64,
}

#[derive(Deserialize)]
struct StretchUrl {
    url: String,
    from: u64,
}

/// The addresses of the stretches of a download, asked for several at a time and kept until
/// they are used, run out or are refused.
struct Stretches<T: Transport> {
    asking: Asking<T>,
    /// Every stretch of the download in the order it is read, as it is asked for.
    all: Vec<Value>,
    /// The object each stretch is of.
    of: Vec<usize>,
    known: tokio::sync::Mutex<Vec<Option<Address>>>,
}

impl<T: Transport> Stretches<T> {
    /// Numbers the reads of objects that lie inside another. `None` if there are none.
    fn of(
        asking: Option<Asking<T>>,
        reads: &mut [Read],
        sources: &[Source],
    ) -> Result<Option<Self>, Error> {
        let mut all = Vec::new();
        let mut of = Vec::new();
        let numbered = asking.as_ref().is_some_and(|asking| asking.numbered);
        for read in reads.iter_mut() {
            if !matches!(sources[read.object], Source::Stretches) {
                continue;
            }
            read.stretch = Some(all.len());
            let mut stretch = json!({ "from": read.from, "to": read.to });
            if numbered {
                stretch["file"] = json!(read.object);
            }
            all.push(stretch);
            of.push(read.object);
        }
        match asking {
            _ if all.is_empty() => Ok(None),
            Some(asking) => Ok(Some(Self {
                asking,
                known: tokio::sync::Mutex::new(vec![None; all.len()]),
                all,
                of,
            })),
            None => Err(Error::Damaged(
                "The server's answer does not fit this link.".to_owned(),
            )),
        }
    }

    /// The address of stretch `number`. One that is known and has not run out is used. If
    /// not, it is asked for together with the stretches after it that have none either, as
    /// many as one request takes, so that reading on needs no request for a while. Asking
    /// counts nothing and can be repeated.
    async fn address(&self, number: usize) -> Result<Address, Error> {
        let mut known = self.known.lock().await;
        let now = Instant::now();
        let fresh = |address: &Option<Address>| address.as_ref().is_some_and(|a| a.until > now);
        if fresh(&known[number]) {
            return Ok(known[number].clone().expect("fresh"));
        }
        let asked: Vec<usize> = (number..self.all.len())
            .filter(|&other| other == number || !fresh(&known[other]))
            .take(STRETCHES_PER_REQUEST)
            .collect();
        let mut body = self.asking.with.clone();
        body["stretches"] = asked.iter().map(|&other| self.all[other].clone()).collect();
        let reply: StretchesReply = self.asking.api.call(&self.asking.path, &body).await?;
        if reply.urls.len() != asked.len() {
            return Err(Error::Damaged(
                "The server's answer does not fit what was asked.".to_owned(),
            ));
        }
        let lasts = reply.expires_in.saturating_sub(ADDRESS_MARGIN);
        let until = Instant::now() + Duration::from_secs(lasts.min(ADDRESS_LASTS));
        let mut first = None;
        for (other, given) in asked.into_iter().zip(reply.urls) {
            let address = Address {
                url: given.url,
                from: given.from,
                until,
            };
            if other == number {
                first = Some(address.clone());
            }
            known[other] = Some(address);
        }
        // Just handed out, so it is tried whatever `expires_in` said.
        Ok(first.expect("asked for"))
    }

    /// Storage refused `url` for stretch `number`: it ran out, or what it fetched from was
    /// moved or is gone. The addresses known for the same object were handed out for the
    /// same place, so they are dropped with it and asked for again when they are needed.
    /// Nothing is dropped if the address was replaced since.
    async fn refused(&self, number: usize, url: &str) {
        let mut known = self.known.lock().await;
        if known[number].as_ref().is_some_and(|a| a.url == url) {
            let object = self.of[number];
            for (other, address) in known.iter_mut().enumerate() {
                if self.of[other] == object {
                    *address = None;
                }
            }
        }
    }
}

/// What the tasks that fetch range requests share.
struct Fetcher<T: Transport> {
    api: Api<T>,
    id: String,
    auth: String,
    /// Where each object comes from, and its stored size.
    sources: Vec<Source>,
    stored: Vec<u64>,
    /// A cipher for each stream.
    ciphers: Vec<ChunkCipher>,
    stretches: Option<Stretches<T>>,
}

impl<T: Transport> Fetcher<T> {
    /// Fetches one range request and decrypts its chunks, each under its stream's key at its
    /// index. Returns their plaintext, one after another.
    async fn fetch(&self, read: &Read) -> Result<Bytes, Error> {
        let sealed = self.sealed(read).await?;
        let mut plain = Vec::with_capacity(sealed.len());
        let mut at = 0;
        for chunk in &read.chunks {
            let end = at + chunk.length as usize;
            let opened = self.ciphers[chunk.stream]
                .open(chunk.index, chunk.last, &sealed[at..end])
                .map_err(|_| Error::Damaged("A part of the download does not decrypt: it was changed, or the link is not whole.".to_owned()))?;
            plain.extend_from_slice(&opened);
            at = end;
        }
        Ok(Bytes::from(plain))
    }

    /// Fetches the sealed bytes of one range request, retrying on errors worth retrying. An
    /// address of a stretch that storage refuses is asked for again before giving up.
    async fn sealed(&self, read: &Read) -> Result<Bytes, Error> {
        let internal = || Error::Damaged("The server's answer does not fit this link.".to_owned());
        let length = read.to - read.from;
        let whole = read.from == 0 && self.stored.get(read.object) == Some(&read.to);
        let mut last = String::new();
        let mut attempt = 0;
        let mut asked_again = 0;
        while attempt < FETCH_ATTEMPTS {
            let (url, from) = match self.sources.get(read.object).ok_or_else(internal)? {
                Source::Whole(url) => (url.clone(), read.from),
                Source::Pieces { pass, .. } => {
                    let url =
                        piece(&self.api, &self.id, &self.auth, pass, read.from, read.to).await?;
                    (url, read.from)
                }
                Source::Stretches => {
                    let stretches = self.stretches.as_ref().ok_or_else(internal)?;
                    let address = stretches
                        .address(read.stretch.ok_or_else(internal)?)
                        .await?;
                    (address.url, address.from)
                }
            };
            let to = from.checked_add(length).ok_or_else(internal)?;
            match self
                .api
                .transport()
                .get(&url, Some((from, to)), length)
                .await
            {
                Ok(reply) if reply.status == 206 || (reply.status == 200 && whole && from == 0) => {
                    if reply.body.len() as u64 != length {
                        return Err(Error::Damaged(
                            "Storage gave back other bytes than the file list accounts for."
                                .to_owned(),
                        ));
                    }
                    return Ok(reply.body);
                }
                Ok(reply) => match (reply.status, &self.stretches, read.stretch) {
                    // The address ran out, or the file was copied to an object of its own
                    // since: the server knows where its bytes are now.
                    (403 | 404, Some(stretches), Some(number)) if asked_again < ASK_AGAIN => {
                        stretches.refused(number, &url).await;
                        asked_again += 1;
                        continue;
                    }
                    (404, ..) => {
                        return Err(Error::Refused {
                            status: 404,
                            code: "not-found".to_owned(),
                            retry_after: None,
                        });
                    }
                    (403, ..) => {
                        return Err(Error::Network(
                            "the download's address ran out; run the command again".to_owned(),
                        ));
                    }
                    (200 | 416, ..) => {
                        return Err(Error::Damaged(
                            "Storage gave back other bytes than were asked for.".to_owned(),
                        ));
                    }
                    (status, ..) if status != 408 && status != 429 && status < 500 => {
                        return Err(Error::Network(format!("storage refused ({status})")));
                    }
                    (status, ..) => last = status.to_string(),
                },
                Err(error) => last = error.reason,
            }
            attempt += 1;
            if attempt < FETCH_ATTEMPTS {
                let seconds = (1u64 << (attempt - 1).min(5)).min(30);
                tokio::time::sleep(Duration::from_secs(seconds)).await;
            }
        }
        Err(Error::Network(format!(
            "part of the download did not come ({last})"
        )))
    }
}

/// The range requests in flight. Whatever ends the download early stops them.
struct Pending(VecDeque<JoinHandle<Result<Bytes, Error>>>);

impl Drop for Pending {
    fn drop(&mut self) {
        self.0.iter().for_each(JoinHandle::abort);
    }
}

/// Fetches the range requests in order, a few ahead, and writes their plaintext to the files.
#[allow(clippy::too_many_arguments)]
async fn read_all<T: Transport>(
    api: &Api<T>,
    id: &str,
    auth: &str,
    opened: &Opened,
    sources: Vec<Source>,
    asking: Option<Asking<T>>,
    paths: &[PathBuf],
    written: &mut Vec<PathBuf>,
    watch: &dyn Watch,
) -> Result<(), Error> {
    let total: u64 = opened.streams.iter().map(|stream| stream.sealed).sum();
    let mut reads = reads(opened, &sources)?;
    let stretches = Stretches::of(asking, &mut reads, &sources)?;
    // The server releases throttled pieces one at a time, so asking ahead gains nothing.
    let throttled = sources
        .iter()
        .any(|source| matches!(source, Source::Pieces { .. }));
    let ahead = if throttled { 1 } else { READ_AHEAD };
    let reads = Arc::new(reads);
    let fetcher = Arc::new(Fetcher {
        api: api.clone(),
        id: id.to_owned(),
        auth: auth.to_owned(),
        sources,
        stored: opened.stored.clone(),
        ciphers: opened
            .streams
            .iter()
            .map(|stream| ChunkCipher::new(&stream.key))
            .collect(),
        stretches,
    });
    let mut writer = Writer {
        files: &opened.manifest.files,
        paths,
        written,
        next: 0,
        current: None,
    };
    let mut pending = Pending(VecDeque::new());
    let mut next = 0;
    let mut received = 0;
    loop {
        while pending.0.len() < ahead && next < reads.len() {
            let (fetcher, reads) = (Arc::clone(&fetcher), Arc::clone(&reads));
            let at = next;
            pending
                .0
                .push_back(tokio::spawn(async move { fetcher.fetch(&reads[at]).await }));
            next += 1;
        }
        let Some(task) = pending.0.pop_front() else {
            break;
        };
        let plain = task
            .await
            .map_err(|error| Error::Local(format!("The download stopped: {error}")))??;
        let read = &reads[next - pending.0.len() - 1];
        received += read.to - read.from;
        watch.received(received, total);

        // Each chunk's plaintext goes to the files of its stream, in order.
        let mut at = 0;
        for chunk in &read.chunks {
            let stream = &opened.streams[chunk.stream];
            let end = at + (chunk.length - TAG) as usize;
            let bytes = plain.get(at..end).ok_or_else(|| {
                Error::Damaged("A part of the download is not of the size it has.".to_owned())
            })?;
            writer.write(&stream.files, bytes)?;
            if chunk.last {
                writer.end(&stream.files)?;
            }
            at = end;
        }
    }
    writer.done()
}

/// A file being written: its final path, the bytes still expected, and its SHA-256 so far.
struct Writing {
    file: File,
    path: PathBuf,
    left: u64,
    hasher: Sha256,
    expected: String,
}

/// Writes the plaintext of a link to its files, in the order of the file list.
struct Writer<'a> {
    files: &'a [FileEntry],
    paths: &'a [PathBuf],
    /// Every file that was begun, so that what is left half-written can be removed.
    written: &'a mut Vec<PathBuf>,
    /// The file the next bytes go to, once `current` is done.
    next: usize,
    current: Option<Writing>,
}

impl Writer<'_> {
    /// Begins the file at `next`.
    fn open(&mut self) -> Result<Writing, Error> {
        let (path, entry) = (&self.paths[self.next], &self.files[self.next]);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|error| Error::Local(format!("{}: {error}", parent.display())))?;
        }
        let part = part_path(path);
        let file = File::create(&part)
            .map_err(|error| Error::Local(format!("{}: {error}", part.display())))?;
        self.written.push(path.clone());
        Ok(Writing {
            file,
            path: path.clone(),
            left: entry.size,
            hasher: Sha256::new(),
            expected: entry.sha256.clone(),
        })
    }

    /// Writes plaintext of the stream that holds the files `within`, splitting it across
    /// them in order. Bytes beyond the last of them are refused.
    fn write(&mut self, within: &Range<usize>, mut rest: &[u8]) -> Result<(), Error> {
        while !rest.is_empty() {
            if self.current.is_none() {
                if !within.contains(&self.next) {
                    return Err(Error::Damaged(
                        "The download holds more than its file list says.".to_owned(),
                    ));
                }
                self.current = Some(self.open()?);
            }
            let writing = self.current.as_mut().expect("opened above");
            let take = (writing.left.min(rest.len() as u64)) as usize;
            writing
                .file
                .write_all(&rest[..take])
                .map_err(|error| Error::Local(format!("{}: {error}", writing.path.display())))?;
            writing.hasher.update(&rest[..take]);
            writing.left -= take as u64;
            rest = &rest[take..];
            if writing.left == 0 {
                finish(self.current.take().expect("there"))?;
                self.next += 1;
            }
        }
        Ok(())
    }

    /// Ends the stream that holds the files `within`: each of them has to be whole now.
    /// Empty files at its end got no plaintext, so they are created here.
    fn end(&mut self, within: &Range<usize>) -> Result<(), Error> {
        while self.current.is_some() || self.next < within.end {
            if self.current.is_none() {
                self.current = Some(self.open()?);
            }
            let writing = self.current.take().expect("opened above");
            if writing.left != 0 {
                return Err(Error::Damaged("The download ended early.".to_owned()));
            }
            finish(writing)?;
            self.next += 1;
        }
        Ok(())
    }

    /// Every file of the list has to be written when the last stream has ended.
    fn done(self) -> Result<(), Error> {
        if self.current.is_some() || self.next != self.files.len() {
            return Err(Error::Damaged("The download ended early.".to_owned()));
        }
        Ok(())
    }
}

/// Checks a fully written file against its SHA-256, syncs it to disk and renames it to its
/// final name.
fn finish(writing: Writing) -> Result<(), Error> {
    let digest = encoding::encode(&writing.hasher.finalize());
    if digest != writing.expected {
        return Err(Error::Damaged(format!(
            "{} does not match the fingerprint the link gives it, and was not kept.",
            writing.path.display()
        )));
    }
    writing
        .file
        .sync_all()
        .map_err(|error| Error::Local(format!("{}: {error}", writing.path.display())))?;
    drop(writing.file);
    std::fs::rename(part_path(&writing.path), &writing.path)
        .map_err(|error| Error::Local(format!("{}: {error}", writing.path.display())))
}

/// Asks for the URL of one piece of a throttled download. While the server answers
/// `too-soon`, waits as long as it says (1 to 60 seconds) and asks again.
async fn piece<T: Transport>(
    api: &Api<T>,
    id: &str,
    auth: &str,
    pass: &str,
    from: u64,
    to: u64,
) -> Result<String, Error> {
    let path = format!("/api/transfers/{id}/piece");
    loop {
        let asked = api
            .anonymous()
            .call::<_, UrlReply>(
                &path,
                &json!({ "auth": auth, "pass": pass, "from": from, "to": to }),
            )
            .await;
        match asked {
            Ok(reply) => return Ok(reply.url),
            Err(Error::Refused {
                code, retry_after, ..
            }) if code == "too-soon" => {
                tokio::time::sleep(Duration::from_secs(retry_after.unwrap_or(1).clamp(1, 60)))
                    .await;
            }
            Err(error) => return Err(error),
        }
    }
}

/// A server and its storage for tests. What they answer is scripted, and every request is kept
/// as it was made.
#[cfg(test)]
pub(crate) mod testing {
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, Ordering};

    use bytes::Bytes;
    use serde_json::{Value, json};

    use crate::net::{NoAnswer, Reply, Transport};

    pub(crate) const STORAGE: &str = "https://storage.test/";
    pub(crate) const PASS: &str = "counted-once";

    /// The sealed bytes of one file of a link that lie inside another object.
    #[derive(Clone)]
    pub(crate) struct Section {
        /// The name of the object that holds them now, and where they begin there.
        pub(crate) object: String,
        pub(crate) begins: u64,
        pub(crate) stored: u64,
    }

    #[derive(Default)]
    pub(crate) struct Fake {
        /// What opening and unlocking answer.
        pub(crate) open: Value,
        pub(crate) unlock: Value,
        /// What storage holds under each name. A transfer's object is `transfer`.
        pub(crate) objects: Mutex<HashMap<String, Vec<u8>>>,
        /// One for each file of the link, where stretches are asked for.
        pub(crate) sections: Mutex<Vec<Section>>,
        /// Seconds the addresses of stretches are said to last.
        pub(crate) expires_in: u64,
        /// Storage refuses the next so many requests at an address of a stretch, with this
        /// status.
        pub(crate) refuse: Mutex<(u32, u16)>,
        /// Once so many stretches were fetched, every section is copied to an object of its
        /// own, `own-<position>`, and the objects that held them are gone.
        pub(crate) copied_out_after: Mutex<Option<u32>>,
        pub(crate) posts: Mutex<Vec<(String, Value)>>,
        /// The name and the range of every request to storage.
        pub(crate) gets: Mutex<Vec<(String, u64, u64)>>,
        /// Tells the addresses that are handed out apart.
        pub(crate) serial: AtomicU64,
    }

    impl Fake {
        /// The bodies of the requests whose path ends in `what`.
        pub(crate) fn asked(&self, what: &str) -> Vec<Value> {
            let posts = self.posts.lock().unwrap();
            let asked = posts.iter().filter(|(path, _)| path.ends_with(what));
            asked.map(|(_, body)| body.clone()).collect()
        }

        /// An address that fetches the bytes `from..to` of an object and no others.
        fn signed(&self, object: &str, from: u64, to: u64) -> String {
            let serial = self.serial.fetch_add(1, Ordering::Relaxed);
            format!("{STORAGE}{object}?bytes={from}-{to}&n={serial}")
        }

        fn piece(&self, body: &Value) -> (u16, Value) {
            if body["pass"] != PASS {
                return (403, json!({ "error": "pass-ended" }));
            }
            match (body["from"].as_u64(), body["to"].as_u64()) {
                (Some(from), Some(to)) if from < to => (
                    200,
                    json!({ "url": self.signed("transfer", from, to), "expires_in": 60 }),
                ),
                _ => (400, json!({ "error": "bad-range" })),
            }
        }

        /// Answers as the server does: sixteen stretches at most, of sixteen sealed chunks at
        /// most each, inside the section they are asked of.
        fn stretches(&self, body: &Value) -> (u16, Value) {
            if body["pass"] != PASS {
                return (403, json!({ "error": "pass-ended" }));
            }
            let sections = self.sections.lock().unwrap();
            let asked = body["stretches"].as_array().cloned().unwrap_or_default();
            let mut urls = Vec::new();
            for stretch in &asked {
                let file = stretch.get("file").map_or(Some(0), Value::as_u64);
                let section = file.and_then(|file| sections.get(file as usize));
                match (section, stretch["from"].as_u64(), stretch["to"].as_u64()) {
                    (Some(section), Some(from), Some(to))
                        if from < to && to - from <= 16_777_472 && to <= section.stored =>
                    {
                        let from = section.begins + from;
                        let to = section.begins + to;
                        let url = self.signed(&section.object, from, to);
                        urls.push(json!({ "url": url, "from": from }));
                    }
                    _ => return (400, json!({ "error": "bad-range" })),
                }
            }
            if urls.is_empty() || urls.len() > 16 {
                return (400, json!({ "error": "bad-request" }));
            }
            (200, json!({ "urls": urls, "expires_in": self.expires_in }))
        }

        fn copy_out(&self) {
            let mut objects = self.objects.lock().unwrap();
            let mut sections = self.sections.lock().unwrap();
            let mut gone = Vec::new();
            for (position, section) in sections.iter_mut().enumerate() {
                let (from, to) = (section.begins as usize, section.begins + section.stored);
                let own = objects[&section.object][from..to as usize].to_vec();
                gone.push(std::mem::replace(
                    &mut section.object,
                    format!("own-{position}"),
                ));
                section.begins = 0;
                objects.insert(section.object.clone(), own);
            }
            for object in gone {
                objects.remove(&object);
            }
        }
    }

    impl Transport for Fake {
        async fn post(&self, path: &str, _: Option<&str>, body: Bytes) -> Result<Reply, NoAnswer> {
            let body: Value = serde_json::from_slice(&body).unwrap();
            let asked = (path.to_owned(), body.clone());
            self.posts.lock().unwrap().push(asked);
            let (status, answer) = match path.rsplit('/').next() {
                Some("open") => (200, self.open.clone()),
                Some("unlock") => (200, self.unlock.clone()),
                Some("piece") => self.piece(&body),
                Some("stretches") => self.stretches(&body),
                _ => panic!("{path} is not scripted"),
            };
            Ok(Reply {
                status,
                body: answer.to_string().into(),
                request_id: None,
            })
        }

        async fn put(&self, _: &str, _: Bytes) -> Result<u16, NoAnswer> {
            Err(NoAnswer::unsent("not scripted"))
        }

        async fn get(
            &self,
            url: &str,
            range: Option<(u64, u64)>,
            _: u64,
        ) -> Result<Reply, NoAnswer> {
            let answer = |status: u16, body: Vec<u8>| {
                Ok(Reply {
                    status,
                    body: body.into(),
                    request_id: None,
                })
            };
            let address = url.strip_prefix(STORAGE).expect("an address of storage");
            let (name, signed) = match address.split_once("?bytes=") {
                Some((name, signed)) => (name, signed.split('&').next()),
                None => (address, None),
            };
            let (from, to) = range.expect("a range is asked for");
            let asked = (name.to_owned(), from, to);
            self.gets.lock().unwrap().push(asked);
            if let Some(signed) = signed {
                // Such an address fetches the bytes it was made for and no others.
                if signed != format!("{from}-{to}") {
                    return answer(403, Vec::new());
                }
                let mut refuse = self.refuse.lock().unwrap();
                if refuse.0 > 0 {
                    refuse.0 -= 1;
                    return answer(refuse.1, Vec::new());
                }
            }
            let body = match self.objects.lock().unwrap().get(name) {
                None => return answer(404, Vec::new()),
                Some(object) if from as usize >= object.len() => return answer(416, Vec::new()),
                Some(object) => object[from as usize..object.len().min(to as usize)].to_vec(),
            };
            if signed.is_some() {
                let mut after = self.copied_out_after.lock().unwrap();
                *after = match *after {
                    Some(1) => {
                        self.copy_out();
                        None
                    }
                    left => left.map(|left| left - 1),
                };
            }
            answer(206, body)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_link_is_read_only_for_the_server_it_belongs_to() {
        let id = TransferId::from_bytes([3; 16]);
        let secret = LinkSecret::from_bytes([4; 32]);
        let text = format!(
            "https://runedrop.app/d/{id}#{}",
            secret.to_fragment().as_str()
        );
        let link = parse_link(&format!("  {text}\n"), "https://runedrop.app/").unwrap();
        assert_eq!(link.id.as_bytes(), &[3; 16]);
        assert_eq!(link.secret.as_bytes(), &[4; 32]);
        for (text, server) in [
            (text.clone(), "https://example.com"),
            (
                text.replace("https://runedrop.app", "https://runedrop.app.evil.example"),
                "https://runedrop.app",
            ),
            (text.replace('#', "?"), "https://runedrop.app"),
            (text[..text.len() - 2].to_owned(), "https://runedrop.app"),
            (text.replace("/d/", "/x/"), "https://runedrop.app"),
        ] {
            assert!(parse_link(&text, server).is_err(), "{text} at {server}");
        }
    }

    #[test]
    fn a_file_being_written_has_a_name_of_its_own() {
        assert_eq!(
            part_path(Path::new("out/a.txt")),
            Path::new("out/a.txt.runedrop-part")
        );
    }
    use super::testing::{Fake, PASS, STORAGE, Section};
    use crate::random;
    use crate::send::Drawn;
    use runedrop_core::list::seal_apart;
    use runedrop_core::stream::CHUNK_SIZE;
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    /// Bytes that differ from one file to the next, so that what is swapped or moved shows.
    fn filler(length: usize, seed: u8) -> Vec<u8> {
        (0..length).map(|at| (at % 251) as u8 ^ seed).collect()
    }

    fn entry(name: &str, content: &[u8]) -> FileEntry {
        FileEntry {
            name: name.to_owned(),
            size: content.len() as u64,
            media_type: String::new(),
            sha256: encoding::encode(&Sha256::digest(content)),
            modified: None,
            key: None,
            preview: false,
            preview_key: None,
        }
    }

    fn link_of(drawn: &Drawn) -> Link {
        Link {
            id: drawn.id,
            secret: drawn.secret.clone(),
        }
    }

    /// A server that holds a transfer with this file list and this one object.
    fn holding(drawn: &Drawn, manifest: &Manifest, object: Vec<u8>) -> Fake {
        let sealed = drawn.keys.seal_manifest(manifest, random()).unwrap();
        Fake {
            open: json!({
                "password_required": false,
                "manifest": encoding::encode(&sealed),
                "sealed_size": object.len(),
            }),
            unlock: json!({ "url": format!("{STORAGE}transfer") }),
            objects: Mutex::new([("transfer".to_owned(), object)].into()),
            expires_in: 600,
            ..Fake::default()
        }
    }

    /// A transfer of these files sealed apart, as its sender made it: its keys, its file list
    /// and its object.
    fn sealed_apart<N: AsRef<str>>(files: &[(N, Vec<u8>)]) -> (Drawn, Manifest, Vec<u8>) {
        let drawn = Drawn::new(None).unwrap();
        let listed = files
            .iter()
            .map(|(name, content)| entry(name.as_ref(), content));
        let manifest = Manifest::apart(listed.collect());
        let contents: Vec<&[u8]> = files.iter().map(|(_, content)| &content[..]).collect();
        let object = seal_apart(drawn.keys.content_key(), &drawn.id, &contents).unwrap();
        (drawn, manifest, object)
    }

    fn by_name<N: AsRef<str>>(files: &[(N, Vec<u8>)]) -> BTreeMap<String, Vec<u8>> {
        let named = files
            .iter()
            .map(|(name, content)| (name.as_ref().to_owned(), content.clone()));
        named.collect()
    }

    /// Keeps what a download reports.
    #[derive(Default, Debug)]
    struct Seen {
        received: Mutex<Vec<(u64, u64)>>,
        slowed: Mutex<Vec<bool>>,
    }

    impl Watch for Seen {
        fn received(&self, bytes: u64, total: u64) {
            self.received.lock().unwrap().push((bytes, total));
        }
        fn slowed(&self, lifted: bool) {
            self.slowed.lock().unwrap().push(lifted);
        }
    }

    /// Opens a link on `server` and downloads it into a new folder. Returns how that went, and
    /// what the folder holds afterwards, by name.
    async fn fetch(
        server: &Arc<Fake>,
        link: &Link,
        password: Option<&str>,
    ) -> (Result<Arc<Seen>, Error>, BTreeMap<String, Vec<u8>>) {
        let name = format!("runedrop-test-{}", encoding::encode(&random::<9>()));
        let folder = std::env::temp_dir().join(name);
        let api = Api::new(Arc::clone(server), None);
        let seen = Arc::new(Seen::default());
        let outcome = async {
            let opened = open(&api, link, password).await?.expect("the password");
            let options = Options {
                folder: Some(&folder),
                force: false,
                hidden: false,
                windows: cfg!(windows),
            };
            let to = plan(&opened, &options)?;
            download(
                &api,
                link,
                &opened,
                &to,
                Arc::clone(&seen) as Arc<dyn Watch>,
            )
            .await
        }
        .await;
        let mut held = BTreeMap::new();
        if let Ok(entries) = std::fs::read_dir(&folder) {
            for entry in entries {
                let entry = entry.unwrap();
                let name = entry.file_name().to_string_lossy().into_owned();
                held.insert(name, std::fs::read(entry.path()).unwrap());
            }
            std::fs::remove_dir_all(&folder).unwrap();
        }
        (outcome.map(|()| seen), held)
    }

    /// The download fails as damaged and leaves nothing in the folder: no file, and no part of
    /// one.
    async fn opens_nothing(server: Fake, link: &Link) -> Arc<Fake> {
        let server = Arc::new(server);
        let (outcome, held) = fetch(&server, link, None).await;
        assert!(matches!(outcome, Err(Error::Damaged(_))), "{outcome:?}");
        assert!(held.is_empty(), "{:?}", held.keys());
        server
    }

    /// The link is refused as damaged when it is opened: nothing is counted, nothing written.
    async fn not_opened(server: Fake, link: &Link) {
        let server = Arc::new(server);
        let (outcome, held) = fetch(&server, link, None).await;
        assert!(matches!(outcome, Err(Error::Damaged(_))), "{outcome:?}");
        assert!(held.is_empty());
        assert!(server.asked("/unlock").is_empty());
    }

    /// An object for each file is how a share link lists its files, and a share link has
    /// version 1. The core refuses a version 2 list with keys in it before the reader sees one,
    /// and the reader does not lean on that.
    #[test]
    fn a_list_of_version_2_has_no_object_for_each_file() {
        let drawn = Drawn::new(None).unwrap();
        let key = Some(encoding::encode(&[7; 32]));
        let mut manifest = Manifest::new(vec![
            FileEntry {
                key: key.clone(),
                ..entry("a.txt", &filler(5, 1))
            },
            FileEntry {
                key,
                ..entry("b.txt", &filler(9, 2))
            },
        ]);
        let stored = [21, 25];
        let listed = streams(&drawn.keys, &manifest, None, Some(&stored)).unwrap();
        assert_eq!(listed.len(), 2);
        manifest.v = 2;
        let refused = streams(&drawn.keys, &manifest, None, Some(&stored));
        assert!(matches!(refused, Err(Error::Damaged(_))));
    }

    /// What is written is what the list says: no byte beyond the files of a stream, no stream
    /// that ends before its files are whole, and no end before the last file.
    #[test]
    fn a_stream_fills_its_files_and_nothing_else() {
        fn writer<'a>(
            files: &'a [FileEntry],
            paths: &'a [PathBuf],
            written: &'a mut Vec<PathBuf>,
        ) -> Writer<'a> {
            Writer {
                files,
                paths,
                written,
                next: 0,
                current: None,
            }
        }
        let name = format!("runedrop-test-{}", encoding::encode(&random::<9>()));
        let folder = std::env::temp_dir().join(name);
        std::fs::create_dir(&folder).unwrap();
        let content = filler(10, 1);
        let files = [entry("a.txt", &content), entry("b.txt", &content)];
        let paths = [folder.join("a.txt"), folder.join("b.txt")];
        let said = |outcome: Result<(), Error>, what: &str| match outcome {
            Err(Error::Damaged(text)) => assert!(text.contains(what), "{text}"),
            other => panic!("{other:?}"),
        };

        let mut written = Vec::new();
        let mut early = writer(&files, &paths, &mut written);
        early.write(&(0..1), &content[..9]).unwrap();
        said(early.end(&(0..1)), "ended early");

        let mut written = Vec::new();
        let mut longer = writer(&files, &paths, &mut written);
        let more = [&content[..], &[0]].concat();
        said(longer.write(&(0..1), &more), "more than its file list");

        let mut written = Vec::new();
        let mut short = writer(&files, &paths, &mut written);
        short.write(&(0..1), &content).unwrap();
        short.end(&(0..1)).unwrap();
        said(short.done(), "ended early");

        let mut written = Vec::new();
        let mut whole = writer(&files, &paths, &mut written);
        for stream in [0..1, 1..2] {
            whole.write(&stream, &content).unwrap();
            whole.end(&stream).unwrap();
        }
        whole.done().unwrap();
        assert_eq!(std::fs::read(&paths[1]).unwrap(), content);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// The files of a transfer sealed apart are streams of their own in its one object. The
    /// file without bytes is one too: its single chunk is read and checked like any other.
    #[tokio::test]
    async fn files_sealed_apart_are_read_each_from_its_place_under_its_key() {
        let files = [
            ("a.txt", filler(5, 1)),
            ("empty", Vec::new()),
            ("long.bin", filler(CHUNK_SIZE + 123, 2)),
            ("chunk.bin", filler(CHUNK_SIZE, 3)),
            ("z.txt", filler(33, 4)),
        ];
        let (drawn, manifest, object) = sealed_apart(&files);
        let stored = object.len() as u64;
        assert_eq!(stored, 2 * CHUNK_SIZE as u64 + 5 + 123 + 33 + 6 * 16);
        let server = Arc::new(holding(&drawn, &manifest, object));
        let (outcome, held) = fetch(&server, &link_of(&drawn), None).await;
        let seen = outcome.unwrap();
        assert!(held == by_name(&files));
        // One address, and one request for all of it, since it is less than eight chunks.
        assert_eq!(
            *server.gets.lock().unwrap(),
            [("transfer".to_owned(), 0, stored)]
        );
        assert_eq!(server.asked("/unlock").len(), 1);
        assert_eq!(
            seen.received.lock().unwrap().last(),
            Some(&(stored, stored))
        );
    }

    /// The object of the test vectors, which an implementation that shares no code with the
    /// core checks too (scripts/verify-vectors.mjs). Its transfer has a password.
    #[tokio::test]
    async fn the_object_of_the_test_vectors_is_read() {
        fn unhex(value: &Value) -> Vec<u8> {
            let text = value.as_str().unwrap();
            let byte = |at| u8::from_str_radix(&text[at..at + 2], 16).unwrap();
            (0..text.len()).step_by(2).map(byte).collect()
        }
        let keys: Value =
            serde_json::from_str(include_str!("../../core/tests/vectors/v1.json")).unwrap();
        let apart: Value =
            serde_json::from_str(include_str!("../../core/tests/vectors/v1-apart.json")).unwrap();
        let given = &apart["transfers"][0];
        let of = &keys["transfers"][given["transfer"].as_u64().unwrap() as usize];
        let link = Link {
            id: TransferId::from_bytes(unhex(&of["id"]).try_into().unwrap()),
            secret: LinkSecret::from_bytes(unhex(&of["secret"]).try_into().unwrap()),
        };
        let object = unhex(&given["sealed"]);
        assert_eq!(object.len(), 86);
        let server = Arc::new(Fake {
            open: json!({
                "password_required": false,
                "manifest": encoding::encode(&unhex(&given["manifest"]["sealed"])),
                "sealed_size": object.len(),
            }),
            unlock: json!({ "url": format!("{STORAGE}transfer") }),
            objects: Mutex::new([("transfer".to_owned(), object)].into()),
            ..Fake::default()
        });
        let (outcome, held) = fetch(&server, &link, of["password"].as_str()).await;
        outcome.unwrap();
        // Byte i of every file of the vectors is i mod 251.
        let files = [
            ("a.txt", filler(5, 0)),
            ("empty", Vec::new()),
            ("z.txt", filler(33, 0)),
        ];
        assert_eq!(held, by_name(&files));
        assert!(server.asked("/unlock")[0]["password_proof"].is_string());
    }

    #[tokio::test]
    async fn many_small_files_sealed_apart_do_not_become_a_request_each() {
        // Three hundred files of 0 to 40 bytes, eight of them without any.
        let files: Vec<(String, Vec<u8>)> = (0..300usize)
            .map(|n| (format!("{n}.txt"), filler(n % 41, n as u8)))
            .collect();
        let (drawn, manifest, object) = sealed_apart(&files);
        let stored = object.len() as u64;
        let server = Arc::new(holding(&drawn, &manifest, object.clone()));
        let (outcome, held) = fetch(&server, &link_of(&drawn), None).await;
        outcome.unwrap();
        assert_eq!(held, by_name(&files));
        assert_eq!(
            *server.gets.lock().unwrap(),
            [("transfer".to_owned(), 0, stored)]
        );

        // Nor a piece each, when the download is slowed.
        let mut slow = holding(&drawn, &manifest, object);
        slow.unlock = json!({ "slow": { "pass": PASS, "piece_bytes": 4 * SEALED_CHUNK } });
        let slow = Arc::new(slow);
        let (outcome, held) = fetch(&slow, &link_of(&drawn), None).await;
        outcome.unwrap();
        assert_eq!(held, by_name(&files));
        assert_eq!(slow.asked("/piece").len(), 1);
        assert_eq!(
            *slow.gets.lock().unwrap(),
            [("transfer".to_owned(), 0, stored)]
        );
    }

    /// A request takes whole chunks up to eight full ones, of whichever files, and the next one
    /// begins where it ended.
    #[tokio::test]
    async fn a_request_takes_the_chunks_of_several_files_sealed_apart() {
        let files = [
            ("a.bin", filler(3 * CHUNK_SIZE + 5, 1)),
            ("b.bin", filler(3 * CHUNK_SIZE + 5, 2)),
            ("c.bin", filler(3 * CHUNK_SIZE + 5, 3)),
        ];
        let (drawn, manifest, object) = sealed_apart(&files);
        let server = Arc::new(holding(&drawn, &manifest, object));
        let (outcome, held) = fetch(&server, &link_of(&drawn), None).await;
        let seen = outcome.unwrap();
        assert!(held == by_name(&files));
        // Twelve chunks. The first request ends after the first chunk of c.bin: one more full
        // chunk would make it longer than eight.
        let (full, end) = (CHUNK_SIZE as u64 + 16, 5 + 16);
        let first = 7 * full + 2 * end;
        let stored = 9 * full + 3 * end;
        assert_eq!(
            *server.gets.lock().unwrap(),
            [
                ("transfer".to_owned(), 0, first),
                ("transfer".to_owned(), first, stored)
            ]
        );
        assert_eq!(
            *seen.received.lock().unwrap(),
            [(first, stored), (stored, stored)]
        );
    }

    #[tokio::test]
    async fn a_slowed_download_of_files_sealed_apart_comes_in_pieces_of_whole_chunks() {
        let files = [
            ("a.bin", filler(3 * CHUNK_SIZE + 5, 1)),
            ("empty", Vec::new()),
            ("b.bin", filler(3 * CHUNK_SIZE + 5, 2)),
            ("small.txt", filler(33, 3)),
            ("c.bin", filler(3 * CHUNK_SIZE + 5, 4)),
        ];
        let (drawn, manifest, object) = sealed_apart(&files);
        let stored = object.len() as u64;
        let piece_bytes = 4 * (CHUNK_SIZE as u64 + 16);
        let mut server = holding(&drawn, &manifest, object);
        server.unlock = json!({ "slow": { "pass": PASS, "piece_bytes": piece_bytes } });
        let server = Arc::new(server);
        let (outcome, held) = fetch(&server, &link_of(&drawn), None).await;
        let seen = outcome.unwrap();
        assert!(held == by_name(&files));
        // Told once that the download is slowed, and that no plan lifted that.
        assert_eq!(*seen.slowed.lock().unwrap(), [false]);

        // A piece ends where a chunk ends and holds as many chunks as fit: a.bin and the empty
        // file, then b.bin and the small file, then c.bin.
        let (full, end) = (CHUNK_SIZE as u64 + 16, 5 + 16);
        let pieces = [
            (0, 3 * full + end + 16),
            (3 * full + end + 16, 6 * full + 2 * end + 16 + 49),
            (6 * full + 2 * end + 16 + 49, stored),
        ];
        let asked = server.asked("/piece");
        let gets = server.gets.lock().unwrap().clone();
        assert_eq!(asked.len(), pieces.len());
        for (at, (from, to)) in pieces.into_iter().enumerate() {
            assert!(to - from <= piece_bytes);
            assert_eq!(asked[at]["pass"], PASS);
            assert!(asked[at]["auth"].is_string());
            assert_eq!(
                (asked[at]["from"].as_u64(), asked[at]["to"].as_u64()),
                (Some(from), Some(to))
            );
            assert_eq!(gets[at], ("transfer".to_owned(), from, to));
        }
        assert_eq!(server.asked("/unlock").len(), 1);
    }

    /// The stored size of files sealed apart is the sum of the files' stored sizes. A server
    /// that says another, or lists an object for each file, is refused when the link is opened,
    /// before a download is counted.
    #[tokio::test]
    async fn what_is_stored_has_to_fit_the_list_of_files_sealed_apart() {
        let files = [
            ("a.txt", filler(5, 1)),
            ("empty", Vec::new()),
            ("z.txt", filler(33, 2)),
        ];
        let (drawn, manifest, object) = sealed_apart(&files);
        assert_eq!(object.len(), 86);
        let link = link_of(&drawn);
        // A byte or a chunk more or less, and the size these files have as one stream.
        for stored in [85, 87, 70, 102, 54] {
            let mut server = holding(&drawn, &manifest, object.clone());
            server.open["sealed_size"] = json!(stored);
            not_opened(server, &link).await;
        }
        // An object for each file is how a share link to several files lists them.
        let mut server = holding(&drawn, &manifest, object.clone());
        server.open.as_object_mut().unwrap().remove("sealed_size");
        server.open["sealed_sizes"] = json!([21, 16, 49]);
        not_opened(server, &link).await;
        // A list whose sizes do not add up to what is stored.
        let longer = Manifest::apart(vec![
            entry("a.txt", &filler(5, 1)),
            entry("empty", b""),
            entry("z.txt", &filler(34, 2)),
        ]);
        not_opened(holding(&drawn, &longer, object.clone()), &link).await;
        // The same files listed as one stream: 54 bytes, not 86.
        let stream = Manifest::new(manifest.files.clone());
        not_opened(holding(&drawn, &stream, object.clone()), &link).await;

        // Stretches are for a file that lies inside another object. A transfer's own files
        // sealed apart are never handed out so.
        let mut server = holding(&drawn, &manifest, object);
        server.unlock = json!({ "stretches": { "pass": PASS } });
        let server = opens_nothing(server, &link).await;
        assert!(server.asked("/stretches").is_empty());
    }

    #[tokio::test]
    async fn a_list_that_lies_or_an_object_that_was_changed_leaves_no_file() {
        // The list lies about the sizes and keeps their sum: 5, 1 and 32 bytes were sealed, and
        // 5, 0 and 33 are listed.
        let truth = [
            ("a.txt", filler(5, 1)),
            ("b.txt", filler(1, 2)),
            ("z.txt", filler(32, 3)),
        ];
        let (drawn, _, object) = sealed_apart(&truth);
        let lie = Manifest::apart(vec![
            entry("a.txt", &filler(5, 1)),
            entry("b.txt", b""),
            entry("z.txt", &filler(33, 3)),
        ]);
        opens_nothing(holding(&drawn, &lie, object), &link_of(&drawn)).await;

        // Two files of one size, each stream at the place of the other.
        let two = [("a.txt", filler(7, 1)), ("b.txt", filler(7, 2))];
        let (drawn, manifest, object) = sealed_apart(&two);
        let swapped = [&object[23..], &object[..23]].concat();
        opens_nothing(holding(&drawn, &manifest, swapped), &link_of(&drawn)).await;

        // The chunk of a file without bytes is read and checked: one bit of it changed, it put
        // where that of another such file belongs, and it missing at the end of the object.
        let files = [
            ("a.txt", filler(5, 1)),
            ("empty-1", Vec::new()),
            ("empty-2", Vec::new()),
        ];
        let (drawn, manifest, object) = sealed_apart(&files);
        assert_eq!(object.len(), 21 + 16 + 16);
        let mut changed = object.clone();
        changed[21 + 3] ^= 1;
        let moved = [&object[..21], &object[37..], &object[21..37]].concat();
        for object in [changed, moved] {
            opens_nothing(holding(&drawn, &manifest, object), &link_of(&drawn)).await;
        }
        let mut cut = holding(&drawn, &manifest, object[..37].to_vec());
        cut.open["sealed_size"] = json!(object.len());
        opens_nothing(cut, &link_of(&drawn)).await;

        // The object as it was sealed is read, so each refusal above is of what was changed.
        let server = Arc::new(holding(&drawn, &manifest, object));
        let (outcome, held) = fetch(&server, &link_of(&drawn), None).await;
        outcome.unwrap();
        assert_eq!(held, by_name(&files));
    }

    /// Two files of exactly a chunk each: sealed apart or as one stream, the object has the
    /// same size, so only the keys and the last chunks tell the two apart.
    #[tokio::test]
    async fn files_sealed_one_way_are_not_read_as_sealed_the_other_way() {
        let files = [
            ("a.bin", filler(CHUNK_SIZE, 1)),
            ("b.bin", filler(CHUNK_SIZE, 2)),
        ];
        let (drawn, apart, object) = sealed_apart(&files);
        let stream = Manifest::new(apart.files.clone());
        let one = ChunkCipher::new(drawn.keys.content_key())
            .seal_all(&[&files[0].1[..], &files[1].1[..]].concat())
            .unwrap();
        assert_eq!(object.len(), one.len());
        for (manifest, sealed) in [(&apart, &object), (&stream, &one)] {
            let server = Arc::new(holding(&drawn, manifest, sealed.clone()));
            let (outcome, held) = fetch(&server, &link_of(&drawn), None).await;
            outcome.unwrap();
            assert!(held == by_name(&files));
        }
        opens_nothing(holding(&drawn, &stream, object), &link_of(&drawn)).await;
        opens_nothing(holding(&drawn, &apart, one), &link_of(&drawn)).await;
    }

    /// A transfer of three files sealed apart, and a share link to its second file alone, which
    /// still lies inside the transfer's object. Returns the link's keys and its server.
    fn within(content: &[u8]) -> (Drawn, Fake) {
        let files = [
            ("before", filler(40, 1)),
            ("kept.bin", content.to_vec()),
            ("after", filler(9, 2)),
        ];
        let (sender, _, object) = sealed_apart(&files);
        let stored = sealed_len(content.len() as u64).unwrap();
        // The link lists the file under the key it was sealed with, the transfer's key for
        // its second file.
        let mut manifest = Manifest::new(vec![entry("kept.bin", content)]);
        let key = file_key(sender.keys.content_key(), &sender.id, 1);
        manifest.key = Some(encoding::encode(&key[..]));
        let link = Drawn::new(None).unwrap();
        let sealed = link.keys.seal_manifest(&manifest, random()).unwrap();
        let server = Fake {
            open: json!({
                "password_required": false,
                "manifest": encoding::encode(&sealed),
                "sealed_size": stored,
            }),
            unlock: json!({ "stretches": { "pass": PASS }, "expires_in": 3600 }),
            objects: Mutex::new([("transfer".to_owned(), object)].into()),
            sections: Mutex::new(vec![Section {
                object: "transfer".to_owned(),
                begins: 40 + 16,
                stored,
            }]),
            expires_in: 600,
            ..Fake::default()
        };
        (link, server)
    }

    /// No address of the transfer's object is handed out for one of its files. The reader asks
    /// for the addresses of the file's stretches, all of them at once here, and reads each from
    /// where the answer says it begins.
    #[tokio::test]
    async fn a_file_inside_another_object_is_read_by_stretches_asked_for_together() {
        let content = filler(9 * CHUNK_SIZE + 77, 5);
        let (link, server) = within(&content);
        let server = Arc::new(server);
        let (outcome, held) = fetch(&server, &link_of(&link), None).await;
        outcome.unwrap();
        assert!(held == by_name(&[("kept.bin", content)]));

        let full = CHUNK_SIZE as u64 + 16;
        let stored = 9 * full + 77 + 16;
        let posts = server.posts.lock().unwrap().clone();
        let paths: Vec<&str> = posts.iter().map(|(path, _)| &path[..]).collect();
        let of = format!("/api/transfers/{}", link.id);
        assert_eq!(
            paths,
            [
                format!("{of}/open"),
                format!("{of}/unlock"),
                format!("{of}/stretches")
            ]
        );
        let auth = encoding::encode(&auth_token(&link.id, &link.secret)[..]);
        assert_eq!(
            posts[2].1,
            json!({
                "auth": auth,
                "pass": PASS,
                "stretches": [
                    { "file": 0, "from": 0, "to": 8 * full },
                    { "file": 0, "from": 8 * full, "to": stored },
                ],
            })
        );
        // The file begins 56 bytes into the transfer's object.
        assert_eq!(
            *server.gets.lock().unwrap(),
            [
                ("transfer".to_owned(), 56, 56 + 8 * full),
                ("transfer".to_owned(), 56 + 8 * full, 56 + stored)
            ]
        );
    }

    /// An address of a stretch lasts minutes, and stops working when the file is copied to an
    /// object of its own. One that storage refuses is asked for again. Unlocking is what counts
    /// a download, and it is never repeated.
    #[tokio::test]
    async fn an_address_that_storage_refuses_is_asked_for_again_and_no_download_is_counted_twice() {
        let content = filler(700, 6);
        for status in [403, 404] {
            let (link, server) = within(&content);
            *server.refuse.lock().unwrap() = (1, status);
            let server = Arc::new(server);
            let (outcome, held) = fetch(&server, &link_of(&link), None).await;
            outcome.unwrap();
            assert_eq!(held, by_name(&[("kept.bin", content.clone())]));
            assert_eq!(server.asked("/stretches").len(), 2);
            assert_eq!(server.asked("/unlock").len(), 1);
        }

        // Storage refuses every address: the reader asks three times more, and gives up.
        for (status, code) in [(404, Some("not-found")), (403, None)] {
            let (link, server) = within(&content);
            *server.refuse.lock().unwrap() = (u32::MAX, status);
            let server = Arc::new(server);
            let (outcome, held) = fetch(&server, &link_of(&link), None).await;
            assert_eq!(outcome.unwrap_err().code(), code);
            assert!(held.is_empty(), "{:?}", held.keys());
            assert_eq!(server.asked("/stretches").len(), 4);
            assert_eq!(server.gets.lock().unwrap().len(), 4);
            assert_eq!(server.asked("/unlock").len(), 1);
        }
    }

    /// The file is copied to an object of its own while it is downloaded: the transfer's object
    /// is gone, and the rest of the file is read from the new one, where it begins at 0.
    #[tokio::test]
    async fn a_file_copied_out_in_the_middle_of_a_download_is_read_on_from_its_own_object() {
        let content = filler(9 * CHUNK_SIZE + 77, 7);
        let (link, server) = within(&content);
        *server.copied_out_after.lock().unwrap() = Some(1);
        let server = Arc::new(server);
        let (outcome, held) = fetch(&server, &link_of(&link), None).await;
        outcome.unwrap();
        assert!(held == by_name(&[("kept.bin", content)]));

        let full = CHUNK_SIZE as u64 + 16;
        let stored = 9 * full + 77 + 16;
        let asked = server.asked("/stretches");
        assert_eq!(asked.len(), 2);
        assert_eq!(
            asked[1]["stretches"],
            json!([{ "file": 0, "from": 8 * full, "to": stored }])
        );
        assert_eq!(
            *server.gets.lock().unwrap(),
            [
                ("transfer".to_owned(), 56, 56 + 8 * full),
                ("transfer".to_owned(), 56 + 8 * full, 56 + stored),
                ("own-0".to_owned(), 8 * full, stored)
            ]
        );
        assert_eq!(server.asked("/unlock").len(), 1);
    }

    /// A share link to several files gives an address for each file that is an object of its
    /// own, and none for one that lies inside another object. The stretches of all of those are
    /// asked for in one request, each with the position of its file in the link's list.
    #[tokio::test]
    async fn a_link_to_several_files_asks_for_the_stretches_of_those_inside_another_object() {
        let files = [
            ("first.txt", filler(40, 1)),
            ("between", filler(300, 2)),
            ("last.txt", filler(9, 3)),
        ];
        let (sender, _, object) = sealed_apart(&files);
        let alone = filler(1000, 4);
        let own_key = [9; 32];
        let listed = [
            (
                "first.txt",
                &files[0].1,
                file_key(sender.keys.content_key(), &sender.id, 0),
            ),
            ("alone.bin", &alone, zeroize::Zeroizing::new(own_key)),
            (
                "last.txt",
                &files[2].1,
                file_key(sender.keys.content_key(), &sender.id, 2),
            ),
        ];
        let entries = listed.iter().map(|(name, content, key)| FileEntry {
            key: Some(encoding::encode(&key[..])),
            ..entry(name, content)
        });
        let manifest = Manifest::new(entries.collect());
        let link = Drawn::new(None).unwrap();
        let sealed = link.keys.seal_manifest(&manifest, random()).unwrap();
        let section = |object: &str, begins, stored| Section {
            object: object.to_owned(),
            begins,
            stored,
        };
        let server = |unlock: Value| Fake {
            open: json!({
                "password_required": false,
                "manifest": encoding::encode(&sealed),
                "sealed_sizes": [56, 1016, 25],
            }),
            unlock,
            objects: Mutex::new(
                [
                    ("transfer".to_owned(), object.clone()),
                    (
                        "alone".to_owned(),
                        ChunkCipher::new(&own_key).seal_all(&alone).unwrap(),
                    ),
                ]
                .into(),
            ),
            sections: Mutex::new(vec![
                section("transfer", 0, 56),
                section("alone", 0, 1016),
                section("transfer", 56 + 316, 25),
            ]),
            expires_in: 600,
            ..Fake::default()
        };
        let urls = json!([null, format!("{STORAGE}alone"), null]);
        let served = Arc::new(server(
            json!({ "urls": urls, "stretches": { "pass": PASS } }),
        ));
        let (outcome, held) = fetch(&served, &link_of(&link), None).await;
        outcome.unwrap();
        let expected = [
            ("first.txt", files[0].1.clone()),
            ("alone.bin", alone.clone()),
            ("last.txt", files[2].1.clone()),
        ];
        assert_eq!(held, by_name(&expected));
        let asked = served.asked("/stretches");
        assert_eq!(asked.len(), 1);
        assert_eq!(
            asked[0]["stretches"],
            json!([{ "file": 0, "from": 0, "to": 56 }, { "file": 2, "from": 0, "to": 25 }])
        );
        assert_eq!(
            *served.gets.lock().unwrap(),
            [
                ("transfer".to_owned(), 0, 56),
                ("alone".to_owned(), 0, 1016),
                ("transfer".to_owned(), 372, 397)
            ]
        );

        // Without a pass there is nothing to ask for them with.
        let server = opens_nothing(server(json!({ "urls": urls })), &link_of(&link)).await;
        assert!(server.gets.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn addresses_of_stretches_are_asked_for_sixteen_at_a_time_and_used_while_they_last() {
        let serving = |expires_in| {
            let server = Arc::new(Fake {
                sections: Mutex::new(vec![Section {
                    object: "transfer".to_owned(),
                    begins: 7000,
                    stored: 4000,
                }]),
                expires_in,
                ..Fake::default()
            });
            let asking = Asking {
                api: Api::new(Arc::clone(&server), None),
                path: "/api/transfers/x/stretches".to_owned(),
                with: json!({ "auth": "a", "pass": PASS }),
                numbered: true,
            };
            // Forty stretches of a hundred bytes.
            let mut reads: Vec<Read> = (0..40)
                .map(|n| Read {
                    object: 0,
                    from: n * 100,
                    to: (n + 1) * 100,
                    chunks: Vec::new(),
                    stretch: None,
                })
                .collect();
            let stretches = Stretches::of(Some(asking), &mut reads, &[Source::Stretches]);
            let mut numbered = reads.iter().enumerate();
            assert!(numbered.all(|(n, read)| read.stretch == Some(n)));
            (server, stretches.unwrap().unwrap())
        };
        let count = |server: &Fake, at: usize| {
            let asked = server.asked("/stretches");
            let stretches = asked[at]["stretches"].as_array().unwrap();
            (
                asked.len(),
                stretches[0]["from"].as_u64().unwrap(),
                stretches.len(),
            )
        };

        let (server, stretches) = serving(600);
        let first = stretches.address(0).await.unwrap();
        assert_eq!(first.from, 7000);
        for number in 1..16 {
            let address = stretches.address(number).await.unwrap();
            assert_eq!(address.from, 7000 + number as u64 * 100);
        }
        assert_eq!(count(&server, 0), (1, 0, 16));
        stretches.address(16).await.unwrap();
        assert_eq!(count(&server, 1), (2, 1600, 16));
        stretches.address(39).await.unwrap();
        assert_eq!(count(&server, 2), (3, 3900, 1));

        // Refused with an address that was replaced since: nothing is asked again.
        let third = stretches.address(3).await.unwrap();
        stretches.refused(3, &first.url).await;
        assert_eq!(stretches.address(3).await.unwrap().url, third.url);
        assert_eq!(server.asked("/stretches").len(), 3);
        // Refused with the address it has: it and the ones after it are asked for again.
        stretches.refused(3, &third.url).await;
        assert_ne!(stretches.address(3).await.unwrap().url, third.url);
        assert_eq!(count(&server, 3), (4, 300, 16));

        // An address that has all but run out is not kept for later.
        let (server, stretches) = serving(10);
        stretches.address(0).await.unwrap();
        stretches.address(1).await.unwrap();
        stretches.address(1).await.unwrap();
        assert_eq!(server.asked("/stretches").len(), 3);

        // A server may say any number of seconds. None is too large to reckon with.
        let (server, stretches) = serving(u64::MAX);
        stretches.address(0).await.unwrap();
        stretches.address(1).await.unwrap();
        assert_eq!(server.asked("/stretches").len(), 1);
    }
}
