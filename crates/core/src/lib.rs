//! RuneDrop protocol v1.
//!
//! This crate is the one implementation of everything that decides how bytes are protected: the
//! link format, the key schedule, chunk sealing, the sealed manifest, previews, and account keys
//! and vaults. It builds natively, for the server and the `runedrop` CLI, and to WebAssembly for the
//! browser. Both sides run the same code, so they can't drift apart. The protocol spec
//! (PROTOCOL.md) describes the format, and the known-answer files in `tests/vectors/` pin it.
//!
//! Two properties to keep in mind before changing anything:
//!
//! - **The core is deterministic.** It never asks the OS for randomness. Callers pass random
//!   bytes in, which is what makes known-answer tests possible on every platform.
//! - **Nothing is negotiated.** Every algorithm and parameter is fixed by [`PROTOCOL_VERSION`],
//!   which travels in the link. A server can't downgrade a client to weaker settings.

pub mod account;
pub mod api_key;
pub mod encoding;
mod error;
pub mod kdf;
pub mod link;
pub mod list;
pub mod manifest;
pub mod pow;
pub mod preview;
mod sealed;
pub mod stream;
pub mod transfer;

#[cfg(feature = "wasm")]
mod wasm;

pub use error::Error;

/// Version of the cryptographic protocol, sent as the first byte of every link key.
pub const PROTOCOL_VERSION: u8 = 1;
