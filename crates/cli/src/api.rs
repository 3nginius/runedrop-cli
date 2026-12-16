//! JSON client for the RuneDrop API.
//!
//! Every call is a `POST` with a JSON body, authorized with the API key when one is set.
//! Transport failures, HTTP 503, and HTTP 429 `rate-limited` with a `retry_after` of at most 60
//! seconds are retried, up to 5 attempts in total, with exponential backoff. Any other response
//! is final. A 2xx body is decoded into the caller's type, and anything else becomes
//! [`Error::Refused`] with the server's error code.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use serde::Serialize;
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

use crate::net::{NoAnswer, Reply, Transport};

/// Errors from the library. `Display` gives a message meant for the end user.
#[derive(Debug)]
pub enum Error {
    /// The server answered with a non-2xx status. `code` is its error code as listed in the API
    /// docs (runedrop.app/developers), or `http-<status>` if the body had none.
    Refused {
        status: u16,
        code: String,
        /// Seconds to wait before trying again, when the server sent `retry_after`.
        retry_after: Option<u64>,
    },
    /// The API or storage could not be reached, or did not answer in time.
    Network(String),
    /// Data that failed to decrypt, or a response that failed to parse. None of it is used.
    Damaged(String),
    /// A local problem, such as a file that can't be read or written, or a bad argument.
    Local(String),
}

impl Error {
    /// The server's error code, if this is [`Error::Refused`].
    pub fn code(&self) -> Option<&str> {
        match self {
            Error::Refused { code, .. } => Some(code),
            _ => None,
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Refused {
                code, retry_after, ..
            } => {
                write!(f, "{}", explain(code))?;
                if let Some(seconds) = retry_after {
                    write!(f, " Try again in {}.", wait(*seconds))?;
                }
                Ok(())
            }
            Error::Network(what) => write!(f, "The server could not be reached: {what}"),
            Error::Damaged(what) => write!(f, "{what}"),
            Error::Local(what) => write!(f, "{what}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<NoAnswer> for Error {
    fn from(error: NoAnswer) -> Self {
        Error::Network(error.0)
    }
}

/// Formats a wait for an error message. Minutes and hours are rounded up.
fn wait(seconds: u64) -> String {
    match seconds {
        0..=90 => format!("{seconds} seconds"),
        91..=5400 => format!("{} minutes", seconds.div_ceil(60)),
        _ => format!("{} hours", seconds.div_ceil(3600)),
    }
}

/// Maps a server error code to a message for the user. Unknown codes are quoted as they are.
pub fn explain(code: &str) -> String {
    let text = match code {
        "bad-api-key" => {
            "The API key was not accepted: it was revoked, it expired, or the account no longer has a plan that gives API access. Make a new one on the account page and run `runedrop login`."
        }
        "key-not-allowed" => {
            "This API key may not do that. Its access is chosen when it is made, on the account page."
        }
        "plan-needed" => "That takes a paid plan, and this account has none now.",
        "not-found" => "There is nothing at that link, or it has ended.",
        "bad-lifetime" => "The server does not allow that time for this link.",
        "wrong-password" => "That password is not right.",
        "locked" => "Too many wrong passwords for this link.",
        "rate-limited" => "Too many requests for now.",
        "allowance-used" => "This account's allowance for the hour is used up.",
        "too-soon" => "Too soon after the last time.",
        "full" | "unavailable" => "RuneDrop is busy. Try again in a while.",
        "exists" => "That was made already.",
        "too-large" => "That is larger than this account may send at once.",
        "storage-full" => "The account has no room left for that.",
        "credit-low" => {
            "The account's credit is too low to keep that. Add credit on the account page."
        }
        "vault-changed" => {
            "The account started over since this key was made, so the key opens nothing any more. Make a new one."
        }
        "expired" | "upload-expired" => "That has ended.",
        "blocked" => "That link was blocked.",
        "download-limit-reached" => "That link has been downloaded as many times as it allows.",
        "inbox-full" => {
            "The account has too many links waiting to be listed. Open the account page once, and try again."
        }
        "too-many-files" | "too-many-folders" | "too-many-shares" => {
            "The account has as many of those as it may have."
        }
        "no-kept-storage" => "Kept files cannot be stored on this server right now.",
        "internal" => "Something went wrong on the server.",
        _ => return format!("The server refused this ({code})."),
    };
    text.to_owned()
}

/// Value of the `Authorization` header, `Bearer <key id>.<auth token>`. Its `Debug` output
/// hides the value so it can't leak into logs.
#[derive(Clone)]
pub struct Authorization(Arc<Zeroizing<String>>);

impl Authorization {
    pub fn new(value: Zeroizing<String>) -> Self {
        Self(Arc::new(value))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl std::fmt::Debug for Authorization {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Authorization(..)")
    }
}

/// Total attempts for a retryable request.
const ATTEMPTS: u32 = 5;
/// First backoff delay. It doubles after each attempt, up to 8 s.
const FIRST_WAIT: Duration = Duration::from_millis(500);
/// Longest `retry_after`, in seconds, that is waited out automatically. A longer one is
/// returned to the caller as an error.
const LONGEST_WAIT: u64 = 60;

/// Client for the RuneDrop API over a [`Transport`]. Clones share the transport.
pub struct Api<T: Transport> {
    transport: Arc<T>,
    authorization: Option<Authorization>,
}

impl<T: Transport> Clone for Api<T> {
    fn clone(&self) -> Self {
        Self {
            transport: Arc::clone(&self.transport),
            authorization: self.authorization.clone(),
        }
    }
}

impl<T: Transport> Api<T> {
    pub fn new(transport: Arc<T>, authorization: Option<Authorization>) -> Self {
        Self {
            transport,
            authorization,
        }
    }

    pub fn transport(&self) -> &Arc<T> {
        &self.transport
    }

    pub fn authorized(&self) -> bool {
        self.authorization.is_some()
    }

    /// A client for the same server without the API key, for requests anyone with a link may
    /// make.
    pub fn anonymous(&self) -> Self {
        Self {
            transport: Arc::clone(&self.transport),
            authorization: None,
        }
    }

    /// Sends `body` as JSON to `path` and decodes the response as `R`.
    pub async fn call<B: Serialize + ?Sized, R: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<R, Error> {
        let body =
            Bytes::from(serde_json::to_vec(body).map_err(|error| Error::Local(error.to_string()))?);
        let reply = self.post(path, body).await?;
        serde_json::from_slice(&reply.body).map_err(|error| {
            Error::Damaged(format!(
                "The server's answer could not be read ({error}){}.",
                request_note(&reply)
            ))
        })
    }

    /// Posts an encoded JSON body, retrying as described in the module docs.
    async fn post(&self, path: &str, body: Bytes) -> Result<Reply, Error> {
        let authorization = self.authorization.as_ref().map(Authorization::as_str);
        let mut pause = FIRST_WAIT;
        let mut attempt = 1;
        loop {
            let outcome = self.transport.post(path, authorization, body.clone()).await;
            let again = match &outcome {
                Err(_) => Some(pause),
                Ok(reply) if reply.status == 503 => Some(pause),
                Ok(reply) if reply.status == 429 => {
                    // Only a short `rate-limited` wait is retried. `allowance-used` means the
                    // hourly allowance is spent, so retrying soon won't help.
                    let refusal = refusal(reply);
                    match refusal {
                        Error::Refused {
                            ref code,
                            retry_after: Some(seconds),
                            ..
                        } if code == "rate-limited" && seconds <= LONGEST_WAIT => {
                            Some(Duration::from_secs(seconds).max(pause))
                        }
                        _ => None,
                    }
                }
                Ok(_) => None,
            };
            match (again, attempt < ATTEMPTS) {
                (Some(wait), true) => {
                    tokio::time::sleep(wait).await;
                    pause = (pause * 2).min(Duration::from_secs(8));
                    attempt += 1;
                }
                _ => {
                    let reply = outcome?;
                    if (200..300).contains(&reply.status) {
                        return Ok(reply);
                    }
                    return Err(refusal(&reply));
                }
            }
        }
    }
}

/// `; request <id>` when the server sent a `Request-Id`, so the user can quote it in a bug
/// report. Empty otherwise.
fn request_note(reply: &Reply) -> String {
    reply
        .request_id
        .as_deref()
        .map(|id| format!("; request {id}"))
        .unwrap_or_default()
}

/// Builds an [`Error::Refused`] from a non-2xx response. A body without a JSON error code gets
/// the code `http-<status>`.
fn refusal(reply: &Reply) -> Error {
    #[derive(serde::Deserialize)]
    struct Body {
        error: String,
        retry_after: Option<u64>,
    }
    match serde_json::from_slice::<Body>(&reply.body) {
        Ok(body) => Error::Refused {
            status: reply.status,
            code: body.error,
            retry_after: body.retry_after,
        },
        Err(_) => Error::Refused {
            status: reply.status,
            code: format!("http-{}", reply.status),
            retry_after: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_wait_is_said_in_the_unit_that_fits() {
        assert_eq!(wait(5), "5 seconds");
        assert_eq!(wait(600), "10 minutes");
        assert_eq!(wait(7200), "2 hours");
    }

    #[test]
    fn a_refusal_carries_the_servers_code_and_wait() {
        let reply = Reply {
            status: 429,
            body: Bytes::from_static(br#"{"error":"allowance-used","retry_after":1200}"#),
            request_id: None,
        };
        let error = refusal(&reply);
        assert_eq!(error.code(), Some("allowance-used"));
        assert!(error.to_string().ends_with("Try again in 20 minutes."));
        let reply = Reply {
            status: 502,
            body: Bytes::from_static(b"<html>"),
            request_id: None,
        };
        assert_eq!(refusal(&reply).code(), Some("http-502"));
    }
}
