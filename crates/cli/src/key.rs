//! Finding the API key, and storing it for `runedrop login`.
//!
//! The key is looked up in this order:
//!
//! 1. the file given with `--key-file`;
//! 2. the `RUNEDROP_KEY` environment variable;
//! 3. the file saved by `runedrop login` in the user's config directory:
//!    - Windows: `%APPDATA%\RuneDrop\key`
//!    - macOS: `~/Library/Application Support/RuneDrop/key`
//!    - other systems: `$XDG_CONFIG_HOME/runedrop/key` if that path is absolute, otherwise
//!      `~/.config/runedrop/key`
//!
//! On Unix the directory gets mode 0700 and the file 0600. On Windows, files under `%APPDATA%`
//! are readable by the user and by administrators. The key is never printed, and is never
//! passed on a command line, where other local users could see it.

use std::path::{Path, PathBuf};

use runedrop_core::api_key::ApiKey;
use runedrop_core::encoding;
use zeroize::Zeroizing;

use crate::Error;
use crate::api::Authorization;

/// Environment variable checked for the API key.
pub const KEY_VARIABLE: &str = "RUNEDROP_KEY";

/// The per-user config directory, or `None` if the environment doesn't define one. It holds
/// the saved key and the record of sent links.
pub fn config_dir() -> Option<PathBuf> {
    if cfg!(windows) {
        return std::env::var_os("APPDATA").map(|dir| PathBuf::from(dir).join("RuneDrop"));
    }
    let home = std::env::var_os("HOME").map(PathBuf::from);
    if cfg!(target_os = "macos") {
        return home.map(|home| home.join("Library/Application Support/RuneDrop"));
    }
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|dir| dir.is_absolute())
        .or_else(|| home.map(|home| home.join(".config")))
        .map(|dir| dir.join("runedrop"))
}

/// Path of the key file written by `runedrop login`.
pub fn saved_key_path() -> Option<PathBuf> {
    config_dir().map(|dir| dir.join("key"))
}

/// Where the key in use was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    File(PathBuf),
    Environment,
    Saved(PathBuf),
}

impl std::fmt::Display for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Source::File(path) => write!(f, "the file {}", path.display()),
            Source::Environment => write!(f, "{KEY_VARIABLE}"),
            Source::Saved(path) => write!(f, "{}", path.display()),
        }
    }
}

/// Parses an API key from the first non-blank line of `text`, ignoring surrounding whitespace.
/// The error message never repeats the input.
pub fn parse(text: &str) -> Result<ApiKey, Error> {
    let line = text.trim().lines().next().unwrap_or("").trim();
    ApiKey::parse(line).map_err(|_| {
        Error::Local(
            "That is not a RuneDrop API key. A key begins with rdk_ and is shown once, when it is made on the account page."
                .to_owned(),
        )
    })
}

fn read_file(path: &Path) -> Result<Zeroizing<String>, Error> {
    std::fs::read_to_string(path)
        .map(Zeroizing::new)
        .map_err(|error| Error::Local(format!("Could not read {}: {error}", path.display())))
}

/// Finds the key to use, in the order given in the module docs, and where it came from.
/// Returns `Ok(None)` if there is none. An empty `RUNEDROP_KEY` counts as unset, but a key
/// that is present and malformed is an error rather than skipped.
pub fn find(key_file: Option<&Path>) -> Result<Option<(ApiKey, Source)>, Error> {
    if let Some(path) = key_file {
        let text = read_file(path)?;
        return Ok(Some((parse(&text)?, Source::File(path.to_owned()))));
    }
    if let Some(text) = std::env::var_os(KEY_VARIABLE) {
        let text = Zeroizing::new(text.to_string_lossy().into_owned());
        if !text.trim().is_empty() {
            return Ok(Some((parse(&text)?, Source::Environment)));
        }
    }
    let Some(path) = saved_key_path() else {
        return Ok(None);
    };
    match std::fs::read_to_string(&path) {
        Ok(text) => {
            let text = Zeroizing::new(text);
            Ok(Some((parse(&text)?, Source::Saved(path))))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(Error::Local(format!(
            "Could not read {}: {error}",
            path.display()
        ))),
    }
}

/// Builds the `Authorization` header for `key`: `Bearer <id>.<auth token>`, both base64url.
/// The auth token is derived from the key's secret, so the secret itself is never sent.
pub fn authorization(key: &ApiKey) -> Authorization {
    let token = key.auth_token();
    Authorization::new(Zeroizing::new(format!(
        "Bearer {}.{}",
        encoding::encode(key.id()),
        encoding::encode(&token[..])
    )))
}

/// Saves `key` to [`saved_key_path`], readable only by the current user. The key is written to
/// a temporary file in the same directory and renamed over the old one, so the file is never
/// left half-written.
pub fn save(key: &ApiKey) -> Result<PathBuf, Error> {
    let path = saved_key_path().ok_or_else(|| {
        Error::Local("This system does not say where to keep the key: use --key-file or RUNEDROP_KEY instead.".to_owned())
    })?;
    let dir = path.parent().expect("the key's file is in a folder");
    let local = |error: std::io::Error| {
        Error::Local(format!(
            "Could not save the key in {}: {error}",
            dir.display()
        ))
    };
    std::fs::create_dir_all(dir).map_err(local)?;
    private_dir(dir).map_err(local)?;
    let fresh = dir.join(format!(
        "key.{}.new",
        encoding::encode(&crate::random::<6>())
    ));
    let text = key.to_text();
    let written = write_private(&fresh, format!("{}\n", text.as_str()).as_bytes())
        .and_then(|()| std::fs::rename(&fresh, &path));
    if let Err(error) = written {
        let _ = std::fs::remove_file(&fresh);
        return Err(local(error));
    }
    Ok(path)
}

/// Deletes the saved key. Returns `true` if there was one.
pub fn remove() -> Result<bool, Error> {
    let Some(path) = saved_key_path() else {
        return Ok(false);
    };
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(Error::Local(format!(
            "Could not remove {}: {error}",
            path.display()
        ))),
    }
}

#[cfg(unix)]
fn private_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn private_dir(_dir: &Path) -> std::io::Result<()> {
    Ok(())
}

/// Creates `path`, writes `bytes` to it and syncs it to disk. On Unix the file gets mode 0600.
/// Fails if `path` already exists.
pub fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_is_read_from_its_first_line_and_anything_else_is_refused() {
        let key = ApiKey::from_parts([7; 16], [9; 32]);
        let text = key.to_text();
        assert_eq!(
            parse(&format!("  {}\r\n", text.as_str())).unwrap().id(),
            key.id()
        );
        assert_eq!(
            parse(&format!("{}\nsomething else", text.as_str()))
                .unwrap()
                .id(),
            key.id()
        );
        for wrong in ["", "rdk_", "hello", &text[..text.len() - 1]] {
            let error = parse(wrong).unwrap_err().to_string();
            assert!(
                error.starts_with("That is not a RuneDrop API key"),
                "{wrong}"
            );
            // The input may be a real key, so the error must not echo it.
            assert!(wrong.len() < 8 || !error.contains(wrong), "{wrong}");
        }
    }

    #[test]
    fn the_authorization_names_the_key_and_proves_it_without_giving_it() {
        let key = ApiKey::from_parts([7; 16], [9; 32]);
        let header = authorization(&key);
        let (id, token) = header
            .as_str()
            .strip_prefix("Bearer ")
            .unwrap()
            .split_once('.')
            .unwrap();
        assert_eq!(id, encoding::encode(&[7; 16]));
        assert_eq!(token, encoding::encode(&key.auth_token()[..]));
        assert!(!header.as_str().contains(&encoding::encode(&[9; 32])));
        assert_eq!(format!("{header:?}"), "Authorization(..)");
    }
}
