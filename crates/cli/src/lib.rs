//! Library behind the `runedrop` command-line tool.
//!
//! With one of an account's API keys it can send and download links and manage the account's Drive, using
//! the API described in the API docs (runedrop.app/developers). Encryption and decryption happen
//! locally with `runedrop-core`, the same core the website uses, so the server learns no more
//! than it does from a browser. It never sees file contents, file names or keys in the clear.
//!
//! All network access goes through a [`net::Transport`]. [`net::Http`] is the real one. Tests
//! can supply their own to run this code against a server in the same process, with no network.

pub mod api;
pub mod files;
pub mod key;
pub mod layout;
pub mod names;
pub mod net;
pub mod receive;
pub mod send;

pub use api::{Api, Error};

/// Server used when no other is configured.
pub const DEFAULT_SERVER: &str = "https://runedrop.app";

/// `User-Agent` sent with every request, to the API and to storage.
pub const USER_AGENT: &str = concat!("runedrop-cli/", env!("CARGO_PKG_VERSION"));

/// Returns `N` random bytes from the OS CSPRNG. `runedrop-core` generates no randomness of its
/// own, so callers pass these in.
pub fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    // `getrandom` does not fail on any supported platform. If it ever does, panic: keys and
    // nonces must never be made from bytes that aren't random.
    getrandom::fill(&mut bytes).expect("the operating system gives no random bytes");
    bytes
}

/// Current Unix time in seconds from the local clock, or 0 if the clock is before 1970.
pub fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as i64)
}
