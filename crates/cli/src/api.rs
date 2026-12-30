//! JSON client for the RuneDrop API.
//!
//! Every call is a `POST` with a JSON body, authorized with the API key when one is set.
//! Transport failures, HTTP 503, and HTTP 429 `rate-limited` with a `retry_after` of at most 60
//! seconds are retried, up to 5 attempts in total, with exponential backoff. Any other response
//! is final. A 2xx body is decoded into the caller's type, and anything else becomes
//! [`Error::Refused`] with the server's error code.
//!
//! A request that may have reached the server before the connection failed is only retried by
//! [`Api::call`], for requests that are safe to repeat. [`Api::call_once`] is for the rest, such
//! as an unlock that counts a download: it retries only what was never sent, and otherwise
//! returns [`Error::NoReply`].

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
    /// A request that must not be repeated got no answer, and it may have been carried out.
    NoReply(String),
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
            Error::NoReply(what) => write!(
                f,
                "No answer came from the server ({what}). It may have done what was asked, so \
                 check before trying again."
            ),
            Error::Damaged(what) => write!(f, "{what}"),
            Error::Local(what) => write!(f, "{what}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<NoAnswer> for Error {
    fn from(error: NoAnswer) -> Self {
        Error::Network(error.reason)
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
        "in-demand" => {
            "That download is very popular right now, and RuneDrop is making room for it. Try again in a while."
        }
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
        "newer-reader-needed" => {
            "These files are stored in a way this version of runedrop cannot read. Nothing was downloaded or counted. Get the newest version at runedrop.app/command-line and try again."
        }
        "pass-ended" => {
            "The time for this download ran out before it was done. Run the command again: that counts as a new download."
        }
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

/// Whether a request may be sent again after it may already have reached the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Repeat {
    /// Doing it twice has the same effect as doing it once.
    Safe,
    /// Doing it twice would count or change something twice, or answer misleadingly.
    Once,
}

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

    /// Sends `body` as JSON to `path` and decodes the response as `R`. Only for requests that
    /// are safe to repeat: see the module docs.
    pub async fn call<B: Serialize + ?Sized, R: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<R, Error> {
        self.request(path, body, Repeat::Safe).await
    }

    /// Like [`Api::call`], for a request that must not be carried out twice.
    pub async fn call_once<B: Serialize + ?Sized, R: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<R, Error> {
        self.request(path, body, Repeat::Once).await
    }

    async fn request<B: Serialize + ?Sized, R: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
        repeat: Repeat,
    ) -> Result<R, Error> {
        let body =
            Bytes::from(serde_json::to_vec(body).map_err(|error| Error::Local(error.to_string()))?);
        let reply = self.post(path, body, repeat).await?;
        serde_json::from_slice(&reply.body).map_err(|error| {
            Error::Damaged(format!(
                "The server's answer could not be read ({error}){}.",
                request_note(&reply)
            ))
        })
    }

    /// Posts an encoded JSON body, retrying as described in the module docs.
    async fn post(&self, path: &str, body: Bytes, repeat: Repeat) -> Result<Reply, Error> {
        let authorization = self.authorization.as_ref().map(Authorization::as_str);
        let mut pause = FIRST_WAIT;
        let mut attempt = 1;
        loop {
            let outcome = self.transport.post(path, authorization, body.clone()).await;
            let again = match &outcome {
                Err(failure) if failure.unsent || repeat == Repeat::Safe => Some(pause),
                Err(_) => None,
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
                    let reply = match outcome {
                        Ok(reply) => reply,
                        Err(failure) if !failure.unsent && repeat == Repeat::Once => {
                            return Err(Error::NoReply(failure.reason));
                        }
                        Err(failure) => return Err(failure.into()),
                    };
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

    /// A server that needs a newer reader says so with a code. What the user reads is what to
    /// do about it.
    #[test]
    fn a_reader_that_is_too_old_is_told_so_in_plain_words() {
        let reply = Reply {
            status: 409,
            body: Bytes::from_static(br#"{"error":"newer-reader-needed"}"#),
            request_id: None,
        };
        let error = refusal(&reply);
        assert_eq!(error.code(), Some("newer-reader-needed"));
        let said = error.to_string();
        assert!(said.contains("newest version"), "{said}");
        assert!(!said.contains("newer-reader-needed"), "{said}");
    }

    /// Answers `post` from a script, in order, and counts the requests.
    struct Script {
        answers: std::sync::Mutex<std::collections::VecDeque<Result<Reply, NoAnswer>>>,
        posted: std::sync::atomic::AtomicUsize,
    }

    impl Script {
        fn new(answers: Vec<Result<Reply, NoAnswer>>) -> Arc<Self> {
            Arc::new(Self {
                answers: std::sync::Mutex::new(answers.into()),
                posted: std::sync::atomic::AtomicUsize::new(0),
            })
        }

        fn posted(&self) -> usize {
            self.posted.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl Transport for Script {
        async fn post(
            &self,
            _path: &str,
            _authorization: Option<&str>,
            _body: Bytes,
        ) -> Result<Reply, NoAnswer> {
            self.posted
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.answers
                .lock()
                .unwrap()
                .pop_front()
                .expect("a scripted answer")
        }

        async fn put(&self, _url: &str, _body: Bytes) -> Result<u16, NoAnswer> {
            Err(NoAnswer::unsent("not scripted"))
        }

        async fn get(
            &self,
            _url: &str,
            _range: Option<(u64, u64)>,
            _most: u64,
        ) -> Result<Reply, NoAnswer> {
            Err(NoAnswer::unsent("not scripted"))
        }
    }

    fn done() -> Result<Reply, NoAnswer> {
        Ok(Reply {
            status: 200,
            body: Bytes::from_static(b"{}"),
            request_id: None,
        })
    }

    #[tokio::test]
    async fn a_request_that_may_have_arrived_is_repeated_only_when_that_is_safe() {
        let lost = || Err(NoAnswer::after_sending("connection reset"));

        let script = Script::new(vec![lost(), done()]);
        let api = Api::new(Arc::clone(&script), None);
        api.call::<_, serde_json::Value>("/api/v1/plan", &())
            .await
            .unwrap();
        assert_eq!(script.posted(), 2);

        let script = Script::new(vec![lost(), done()]);
        let api = Api::new(Arc::clone(&script), None);
        let error = api
            .call_once::<_, serde_json::Value>("/api/v1/files/unlock", &())
            .await
            .unwrap_err();
        assert!(matches!(error, Error::NoReply(_)), "{error}");
        assert!(error.to_string().contains("check before trying again"));
        assert_eq!(script.posted(), 1);

        // Never sent, so even a request that counts something is sent again.
        let script = Script::new(vec![Err(NoAnswer::unsent("connection refused")), done()]);
        let api = Api::new(Arc::clone(&script), None);
        api.call_once::<_, serde_json::Value>("/api/v1/files/unlock", &())
            .await
            .unwrap();
        assert_eq!(script.posted(), 2);
    }
}
