//! Downloads a link, decrypts its files and verifies them.
//!
//! This matches what the site does in the browser. Opening the link fetches the sealed file
//! list and does not count as a download. Unlocking counts one download and returns a URL for
//! the sealed object. The object is fetched in range requests of eight chunks, with up to three
//! requests in flight, and decrypted chunk by chunk. Each chunk's nonce encodes its index and
//! whether it is the last, so a stream with chunks moved, dropped or cut off fails to decrypt.
//! Each file is written under a temporary name next to its destination, checked against the
//! SHA-256 in the file list, and only then renamed.
//!
//! The server may throttle a download. With an API key, the CLI asks for full speed, which is
//! counted against the account's plan. Without one, it fetches piece by piece as fast as the
//! server allows.

use std::collections::VecDeque;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use runedrop_core::encoding;
use runedrop_core::link::{LinkSecret, TransferId};
use runedrop_core::manifest::Manifest;
use runedrop_core::stream::{ChunkCipher, SEALED_CHUNK_SIZE, sealed_len};
use runedrop_core::transfer::{TransferKeys, auth_token};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::task::JoinHandle;

use crate::Error;
use crate::api::Api;
use crate::layout::Layout;
use crate::names::{local_path, shown};
use crate::net::Transport;
use crate::send::normalized;

/// Chunks fetched per range request.
const CHUNKS_PER_REQUEST: u64 = 8;
/// Range requests in flight at once.
const READ_AHEAD: usize = 3;
/// Attempts per range request before the download fails.
const FETCH_ATTEMPTS: u32 = 7;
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

/// One sealed object in storage, and the range of manifest files it holds, in order.
#[derive(Debug)]
pub struct Object {
    pub sealed: u64,
    pub plain: u64,
    key: zeroize::Zeroizing<[u8; 32]>,
    pub files: std::ops::Range<usize>,
}

impl Opened {
    /// Content key of the first object: the one its manifest carries, or else the one derived
    /// from the secret. For a file in My files, a share link to it carries this key.
    pub fn content_key(&self) -> zeroize::Zeroizing<[u8; 32]> {
        zeroize::Zeroizing::new(*self.objects[0].key)
    }

    /// Opens a file from My files with its own transfer keys. Its manifest must list exactly
    /// one file. If the account saved the file from a link instead of uploading it, the manifest
    /// carries the content key it was encrypted under beside the list, as a share link to one
    /// file does. A key on the file itself belongs to links to several files and is refused.
    pub fn file(
        id: TransferId,
        keys: TransferKeys,
        sealed_manifest: &[u8],
        sealed_size: u64,
    ) -> Result<Self, Error> {
        let manifest = keys.open_manifest(sealed_manifest).map_err(|_| {
            Error::Damaged("The file's list does not open: it was changed.".to_owned())
        })?;
        if manifest.files.len() != 1 || manifest.files[0].key.is_some() {
            return Err(Error::Damaged(
                "A file of the Drive lists one file.".to_owned(),
            ));
        }
        let objects = objects(&keys, &manifest, Some(sealed_size), None)?;
        Ok(Self {
            id,
            keys,
            manifest,
            objects,
            expires_at: None,
            downloads_left: None,
        })
    }
}

/// A link whose file list was opened, with the stored objects that list describes.
pub struct Opened {
    pub id: TransferId,
    keys: TransferKeys,
    pub manifest: Manifest,
    pub objects: Vec<Object>,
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
    let objects = objects(
        &keys,
        &manifest,
        reply.sealed_size,
        reply.sealed_sizes.as_deref(),
    )?;
    Ok(Some(Opened {
        id: link.id,
        keys,
        manifest,
        objects,
        expires_at: reply.expires_at,
        downloads_left: reply.downloads_left,
    }))
}

/// Maps the files of `manifest` to stored objects. Either one object holds all the files, or
/// each file is an object of its own with its own content key, as in a share link to several
/// files from My files. The sealed sizes the server reports must match the file list exactly,
/// or the link is rejected.
fn objects(
    keys: &TransferKeys,
    manifest: &Manifest,
    sealed_size: Option<u64>,
    sealed_sizes: Option<&[u64]>,
) -> Result<Vec<Object>, Error> {
    let damaged = || Error::Damaged("What is stored does not match the file list.".to_owned());
    let key_of = |text: &str| -> Result<[u8; 32], Error> {
        encoding::decode(text)
            .ok()
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            .ok_or_else(damaged)
    };
    match (sealed_size, sealed_sizes) {
        (Some(sealed), None) => {
            let plain = manifest.total_size();
            if sealed_len(plain).ok() != Some(sealed) {
                return Err(damaged());
            }
            let key = match &manifest.key {
                Some(text) => key_of(text)?,
                None => *keys.content_key(),
            };
            Ok(vec![Object {
                sealed,
                plain,
                key: zeroize::Zeroizing::new(key),
                files: 0..manifest.files.len(),
            }])
        }
        (None, Some(sizes)) if sizes.len() == manifest.files.len() => manifest
            .files
            .iter()
            .zip(sizes)
            .enumerate()
            .map(|(index, (file, &sealed))| {
                let key = key_of(file.key.as_deref().ok_or_else(damaged)?)?;
                if sealed_len(file.size).ok() != Some(sealed) {
                    return Err(damaged());
                }
                Ok(Object {
                    sealed,
                    plain: file.size,
                    key: zeroize::Zeroizing::new(key),
                    files: index..index + 1,
                })
            })
            .collect(),
        _ => Err(damaged()),
    }
}

/// Reply to unlocking: one URL, one URL per object, or the details of a throttled download.
#[derive(Deserialize)]
struct UnlockReply {
    url: Option<String>,
    urls: Option<Vec<String>>,
    slow: Option<Slow>,
}

/// A throttled download: the pass for piece requests, and the piece size in bytes.
#[derive(Deserialize, Clone)]
struct Slow {
    pass: String,
    piece_bytes: u64,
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
    /// A throttled download, fetched `chunks` chunks per piece with a URL for each piece.
    Pieces { pass: String, chunks: u64 },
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
    let sources = sources(api, link, &auth, opened, unlocked, &*watch).await?;
    write_all(
        api,
        &link.id.to_string(),
        &auth,
        opened,
        sources,
        &plan.paths,
        &*watch,
    )
    .await
}

/// Fetches each object of `opened` from the matching URL in `urls` and writes its files to
/// `paths`. Used for My files, where the server hands out the URLs directly.
pub async fn fetch_into<T: Transport>(
    api: &Api<T>,
    opened: &Opened,
    urls: Vec<String>,
    paths: &[PathBuf],
    watch: &dyn Watch,
) -> Result<(), Error> {
    if urls.len() != opened.objects.len() || paths.len() != opened.manifest.files.len() {
        return Err(Error::Damaged(
            "The server's answer does not fit this file.".to_owned(),
        ));
    }
    let sources = urls.into_iter().map(Source::Whole).collect();
    write_all(
        api,
        &opened.id.to_string(),
        "",
        opened,
        sources,
        paths,
        watch,
    )
    .await
}

/// Fetches the objects one after another. On failure, removes the partly written files. Files
/// that were already checked and renamed are kept.
async fn write_all<T: Transport>(
    api: &Api<T>,
    id: &str,
    auth: &str,
    opened: &Opened,
    sources: Vec<Source>,
    paths: &[PathBuf],
    watch: &dyn Watch,
) -> Result<(), Error> {
    let total: u64 = opened.objects.iter().map(|object| object.sealed).sum();
    let mut written = Vec::new();
    let mut received = 0;
    let outcome = async {
        for (object, source) in opened.objects.iter().zip(sources) {
            let files = &opened.manifest.files[object.files.clone()];
            let targets = &paths[object.files.clone()];
            fetch_object(
                api,
                id,
                auth,
                object,
                source,
                files,
                targets,
                &mut written,
                &mut received,
                total,
                watch,
            )
            .await?;
        }
        Ok::<(), Error>(())
    }
    .await;
    if let Err(error) = outcome {
        for path in written {
            let _ = std::fs::remove_file(part_path(&path));
        }
        return Err(error);
    }
    Ok(())
}

/// Where each object is fetched from, based on the unlock reply.
async fn sources<T: Transport>(
    api: &Api<T>,
    link: &Link,
    auth: &str,
    opened: &Opened,
    unlocked: UnlockReply,
    watch: &dyn Watch,
) -> Result<Vec<Source>, Error> {
    let internal = || Error::Damaged("The server's answer does not fit this link.".to_owned());
    if opened.objects.len() > 1 {
        let urls = unlocked.urls.ok_or_else(internal)?;
        if urls.len() != opened.objects.len() {
            return Err(internal());
        }
        return Ok(urls.into_iter().map(Source::Whole).collect());
    }
    if let Some(url) = unlocked.url {
        return Ok(vec![Source::Whole(url)]);
    }
    let slow = unlocked.slow.ok_or_else(internal)?;
    let chunks = slow.piece_bytes / SEALED_CHUNK_SIZE as u64;
    if chunks == 0 {
        return Err(internal());
    }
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
            return Ok(vec![Source::Whole(reply.url)]);
        }
    } else {
        watch.slowed(false);
    }
    Ok(vec![Source::Pieces {
        pass: slow.pass,
        chunks,
    }])
}

fn part_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(PART_SUFFIX);
    path.with_file_name(name)
}

/// A file being written: its final path, the bytes still expected, and its SHA-256 so far.
struct Writing {
    file: File,
    path: PathBuf,
    left: u64,
    hasher: Sha256,
    expected: String,
}

#[allow(clippy::too_many_arguments)]
async fn fetch_object<T: Transport>(
    api: &Api<T>,
    id: &str,
    auth: &str,
    object: &Object,
    source: Source,
    files: &[runedrop_core::manifest::FileEntry],
    targets: &[PathBuf],
    written: &mut Vec<PathBuf>,
    received: &mut u64,
    total: u64,
    watch: &dyn Watch,
) -> Result<(), Error> {
    let layout = Layout::of(object.plain)?;
    let cipher = Arc::new(ChunkCipher::new(&object.key));
    let per_request = match &source {
        Source::Whole(_) => CHUNKS_PER_REQUEST,
        Source::Pieces { chunks, .. } => *chunks,
    };
    // The server releases throttled pieces one at a time, so asking ahead gains nothing.
    let ahead = match source {
        Source::Whole(_) => READ_AHEAD,
        Source::Pieces { .. } => 1,
    };
    let ranges: Vec<(u64, u64)> = (0..layout.chunks)
        .step_by(per_request as usize)
        .map(|first| (first, (first + per_request).min(layout.chunks)))
        .collect();
    let mut pending: VecDeque<JoinHandle<Result<Bytes, Error>>> = VecDeque::new();
    let mut next = 0;
    let mut file_index = 0;
    let mut current: Option<Writing> = None;
    let open_next = |index: usize, written: &mut Vec<PathBuf>| -> Result<Writing, Error> {
        let path = &targets[index];
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|error| Error::Local(format!("{}: {error}", parent.display())))?;
        }
        let part = part_path(path);
        let file = File::create(&part)
            .map_err(|error| Error::Local(format!("{}: {error}", part.display())))?;
        written.push(path.clone());
        Ok(Writing {
            file,
            path: path.clone(),
            left: files[index].size,
            hasher: Sha256::new(),
            expected: files[index].sha256.clone(),
        })
    };

    loop {
        while pending.len() < ahead && next < ranges.len() {
            let (first, after) = ranges[next];
            let (api, source, cipher) = (api.clone(), source.clone(), Arc::clone(&cipher));
            let (id, auth) = (id.to_owned(), auth.to_owned());
            pending.push_back(tokio::spawn(async move {
                fetch_chunks(&api, &id, &auth, &source, &layout, &cipher, first, after).await
            }));
            next += 1;
        }
        let Some(task) = pending.pop_front() else {
            break;
        };
        let plain = match task.await {
            Ok(Ok(plain)) => plain,
            Ok(Err(error)) => {
                pending.iter().for_each(JoinHandle::abort);
                return Err(error);
            }
            Err(error) => {
                pending.iter().for_each(JoinHandle::abort);
                return Err(Error::Local(format!("The download stopped: {error}")));
            }
        };
        let (first, after) = ranges[next - pending.len() - 1];
        let (_, last_length) = layout.chunk_sealed(after - 1);
        *received += (after - first - 1) * SEALED_CHUNK_SIZE as u64 + last_length;
        watch.received(*received, total);

        // Split the plaintext across the files it belongs to, in order.
        let mut rest: &[u8] = &plain;
        loop {
            if current.is_none() {
                if file_index >= files.len() {
                    break;
                }
                current = Some(open_next(file_index, written)?);
            }
            let writing = current.as_mut().expect("opened above");
            let take = (writing.left.min(rest.len() as u64)) as usize;
            writing
                .file
                .write_all(&rest[..take])
                .map_err(|error| Error::Local(format!("{}: {error}", writing.path.display())))?;
            writing.hasher.update(&rest[..take]);
            writing.left -= take as u64;
            rest = &rest[take..];
            if writing.left == 0 {
                finish(current.take().expect("there"))?;
                file_index += 1;
                continue;
            }
            if rest.is_empty() {
                break;
            }
        }
        if !rest.is_empty() {
            return Err(Error::Damaged(
                "The download holds more than its file list says.".to_owned(),
            ));
        }
    }
    // Empty files at the end get no plaintext, so create them here.
    while file_index < files.len() {
        let writing = open_next(file_index, written)?;
        if writing.left != 0 {
            return Err(Error::Damaged("The download ended early.".to_owned()));
        }
        finish(writing)?;
        file_index += 1;
    }
    Ok(())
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

/// Fetches chunks `first..after` in one range request, retrying on errors worth retrying, and
/// decrypts them.
#[allow(clippy::too_many_arguments)]
async fn fetch_chunks<T: Transport>(
    api: &Api<T>,
    id: &str,
    auth: &str,
    source: &Source,
    layout: &Layout,
    cipher: &ChunkCipher,
    first: u64,
    after: u64,
) -> Result<Bytes, Error> {
    let from = layout.chunk_sealed(first).0;
    let (last_from, last_length) = layout.chunk_sealed(after - 1);
    let to = last_from + last_length;
    let whole = from == 0 && to == layout.sealed;
    let mut last = String::new();
    let mut sealed = None;
    for attempt in 0..FETCH_ATTEMPTS {
        let url = match source {
            Source::Whole(url) => url.clone(),
            Source::Pieces { pass, .. } => piece(api, id, auth, pass, from, to).await?,
        };
        match api.transport().get(&url, Some((from, to)), to - from).await {
            Ok(reply) if reply.status == 206 || (reply.status == 200 && whole) => {
                if reply.body.len() as u64 != to - from {
                    return Err(Error::Damaged(
                        "Storage gave back other bytes than the file list accounts for.".to_owned(),
                    ));
                }
                sealed = Some(reply.body);
                break;
            }
            Ok(reply) => match reply.status {
                404 => {
                    return Err(Error::Refused {
                        status: 404,
                        code: "not-found".to_owned(),
                        retry_after: None,
                    });
                }
                403 => {
                    return Err(Error::Network(
                        "the download's address ran out; run the command again".to_owned(),
                    ));
                }
                200 | 416 => {
                    return Err(Error::Damaged(
                        "Storage gave back other bytes than were asked for.".to_owned(),
                    ));
                }
                status if status != 408 && status != 429 && status < 500 => {
                    return Err(Error::Network(format!("storage refused ({status})")));
                }
                status => last = status.to_string(),
            },
            Err(error) => last = error.reason,
        }
        if attempt + 1 < FETCH_ATTEMPTS {
            tokio::time::sleep(Duration::from_secs((1u64 << attempt.min(5)).min(30))).await;
        }
    }
    let sealed = sealed
        .ok_or_else(|| Error::Network(format!("part of the download did not come ({last})")))?;
    let cipher_out = {
        let mut plain =
            Vec::with_capacity(((after - first) as usize) * runedrop_core::stream::CHUNK_SIZE);
        for index in first..after {
            let (at, length) = layout.chunk_sealed(index);
            let at = (at - from) as usize;
            let chunk = cipher
                .open(index, layout.is_last(index), &sealed[at..at + length as usize])
                .map_err(|_| Error::Damaged("A part of the download does not decrypt: it was changed, or the link is not whole.".to_owned()))?;
            plain.extend_from_slice(&chunk);
        }
        plain
    };
    Ok(Bytes::from(cipher_out))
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
}
