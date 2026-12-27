//! HTTP transport for the API and for storage.
//!
//! API calls carry JSON. File data goes directly to storage URLs handed out by the API, and is
//! always ciphertext.

use std::future::Future;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::{Method, Request, header};
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;

use crate::USER_AGENT;

/// Name and value of the header every request to the API carries. It says that this reader
/// knows version 2 manifests, whose files are sealed apart, and the stretches of a file that
/// lies inside another object. To a reader that does not say so, the server refuses both with
/// `newer-reader-needed` before anything is counted. A [`Transport`] of its own has to send
/// it as [`Http`] does.
pub const READER_HEADER: &str = "runedrop-reader";
pub const READER_VERSION: &str = "2";

/// An HTTP response.
#[derive(Debug, Clone)]
pub struct Reply {
    pub status: u16,
    pub body: Bytes,
    /// The `Request-Id` response header, worth quoting in a bug report.
    pub request_id: Option<String>,
}

/// No response arrived: the connection failed, dropped, or timed out. Usually worth retrying.
#[derive(Debug, Clone)]
pub struct NoAnswer {
    pub reason: String,
    /// The request never left this computer, so sending it again can't do anything twice.
    /// False whenever it may have reached the server, even if that is unlikely.
    pub unsent: bool,
}

impl NoAnswer {
    /// The request was not sent: no connection, or refused before sending.
    pub fn unsent(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            unsent: true,
        }
    }

    /// The request may have reached the server, and only the answer is missing.
    pub fn after_sending(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            unsent: false,
        }
    }
}

/// Sends requests to the API and to storage. [`Http`] is the network implementation. Tests can
/// implement it to answer requests in-process.
pub trait Transport: Send + Sync + 'static {
    /// `POST`s a JSON body to the API endpoint `path`, which starts with `/api/`, with the
    /// header [`READER_HEADER`].
    fn post(
        &self,
        path: &str,
        authorization: Option<&str>,
        body: Bytes,
    ) -> impl Future<Output = Result<Reply, NoAnswer>> + Send;

    /// `PUT`s `body` to a storage URL and returns the HTTP status.
    fn put(&self, url: &str, body: Bytes) -> impl Future<Output = Result<u16, NoAnswer>> + Send;

    /// `GET`s the byte range `[from, to)` of a storage URL, or the whole object if `range` is
    /// `None`. Reads at most `most + 1` bytes, so the caller can tell when a response is longer
    /// than expected.
    fn get(
        &self,
        url: &str,
        range: Option<(u64, u64)>,
        most: u64,
    ) -> impl Future<Output = Result<Reply, NoAnswer>> + Send;
}

/// Size limit for API responses, 32 MiB. For scale, a My files listing of 2,000 files is
/// about 4 MB.
const MOST_API_BYTES: u64 = 32 << 20;
/// A response body that delivers no data for this long is abandoned.
const STALL: Duration = Duration::from_secs(60);

/// [`Transport`] over HTTPS with rustls, trusting the operating system's root certificates.
pub struct Http {
    base: String,
    /// Set when `base` is plain `http://` to localhost, which is allowed only for local
    /// development.
    local: bool,
    client: Client<HttpsConnector<HttpConnector>, Full<Bytes>>,
}

impl Http {
    /// Creates a client for the API at `base`, which must be `https://` and a host, or
    /// `http://` to localhost.
    pub fn new(base: &str) -> Result<Self, String> {
        let (base, local) = check_base(base)?;
        let mut http = HttpConnector::new();
        http.set_connect_timeout(Some(Duration::from_secs(30)));
        http.enforce_http(false);
        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_provider_and_native_roots(rustls::crypto::aws_lc_rs::default_provider())
            .map_err(|error| format!("cannot read this computer's trusted certificates: {error}"))?
            .https_or_http()
            .enable_http1()
            .wrap_connector(http);
        Ok(Self {
            base,
            local,
            client: Client::builder(TokioExecutor::new()).build(connector),
        })
    }

    /// Rejects storage URLs that aren't `https://`. Plain `http://` is accepted only when the
    /// API itself is local.
    fn storage(&self, url: &str) -> Result<(), NoAnswer> {
        if url.starts_with("https://") || (self.local && url.starts_with("http://")) {
            Ok(())
        } else {
            Err(NoAnswer::unsent(
                "the server named a storage address that is not https://",
            ))
        }
    }

    /// Sends `request` and waits up to `within` for the response headers. The body is then read
    /// by [`read`], with its own stall timeout.
    async fn send(
        &self,
        request: Request<Full<Bytes>>,
        within: Duration,
        most: u64,
    ) -> Result<Reply, NoAnswer> {
        // Only a failure to connect is known to have sent nothing. hyper already resends a
        // request on a pooled connection that closed before the request was written.
        let response = tokio::time::timeout(within, self.client.request(request))
            .await
            .map_err(|_| NoAnswer::after_sending("no answer in time"))?
            .map_err(|error| match error.is_connect() {
                true => NoAnswer::unsent(describe(&error)),
                false => NoAnswer::after_sending(describe(&error)),
            })?;
        let status = response.status().as_u16();
        let request_id = response
            .headers()
            .get("request-id")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let body = read(response.into_body(), most).await?;
        Ok(Reply {
            status,
            body,
            request_id,
        })
    }
}

impl Transport for Http {
    async fn post(
        &self,
        path: &str,
        authorization: Option<&str>,
        body: Bytes,
    ) -> Result<Reply, NoAnswer> {
        let mut request = Request::builder()
            .method(Method::POST)
            .uri(format!("{}{path}", self.base))
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::USER_AGENT, USER_AGENT)
            .header(READER_HEADER, READER_VERSION);
        if let Some(authorization) = authorization {
            request = request.header(header::AUTHORIZATION, authorization);
        }
        let request = request
            .body(Full::new(body))
            .map_err(|error| NoAnswer::unsent(error.to_string()))?;
        // Generous because completing a multipart upload with thousands of parts can be slow.
        self.send(request, Duration::from_secs(180), MOST_API_BYTES)
            .await
    }

    async fn put(&self, url: &str, body: Bytes) -> Result<u16, NoAnswer> {
        self.storage(url)?;
        // 180 s, or longer for a part that needs more time at 32 KiB/s. A slower upload times out
        // and the part is sent again.
        let within = Duration::from_secs(180.max(body.len() as u64 / (32 << 10)));
        let request = Request::builder()
            .method(Method::PUT)
            .uri(url)
            .header(header::USER_AGENT, USER_AGENT)
            .body(Full::new(body))
            .map_err(|error| NoAnswer::unsent(error.to_string()))?;
        Ok(self.send(request, within, 1 << 20).await?.status)
    }

    async fn get(
        &self,
        url: &str,
        range: Option<(u64, u64)>,
        most: u64,
    ) -> Result<Reply, NoAnswer> {
        self.storage(url)?;
        let mut request = Request::builder()
            .method(Method::GET)
            .uri(url)
            .header(header::USER_AGENT, USER_AGENT);
        if let Some((from, to)) = range {
            request = request.header(header::RANGE, format!("bytes={from}-{}", to - 1));
        }
        let request = request
            .body(Full::new(Bytes::new()))
            .map_err(|error| NoAnswer::unsent(error.to_string()))?;
        // This only bounds the wait for headers. A body that stalls is caught by `STALL` in
        // `read`.
        self.send(request, Duration::from_secs(3600), most).await
    }
}

/// Reads up to `most + 1` bytes of `body`, failing if no data arrives for [`STALL`]. The extra
/// byte lets callers tell a body of exactly `most` bytes from a longer one.
async fn read(mut body: Incoming, most: u64) -> Result<Bytes, NoAnswer> {
    let mut read = Vec::new();
    loop {
        let frame = match tokio::time::timeout(STALL, body.frame()).await {
            Err(_) => return Err(NoAnswer::after_sending("the connection stalled")),
            Ok(None) => break,
            Ok(Some(Err(error))) => return Err(NoAnswer::after_sending(describe(&error))),
            Ok(Some(Ok(frame))) => frame,
        };
        if let Ok(data) = frame.into_data() {
            let room = (most + 1).saturating_sub(read.len() as u64) as usize;
            read.extend_from_slice(&data[..data.len().min(room)]);
            if read.len() as u64 > most {
                break;
            }
        }
    }
    Ok(Bytes::from(read))
}

/// Formats an error with its whole `source()` chain. The underlying cause usually has the
/// useful detail.
fn describe(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

/// Validates a server base URL: `https://host[:port]`, or `http://` to `localhost`,
/// `127.0.0.1` or `[::1]`, with nothing after the host. Returns the URL without a trailing
/// slash, and whether it is local.
fn check_base(base: &str) -> Result<(String, bool), String> {
    let base = base.trim_end_matches('/');
    let refuse = || {
        format!(
            "{base} is not a server address: give https:// and a host, such as {}",
            crate::DEFAULT_SERVER
        )
    };
    let (rest, local) = if let Some(rest) = base.strip_prefix("https://") {
        (rest, false)
    } else if let Some(rest) = base.strip_prefix("http://") {
        let host = rest.rsplit_once(':').map_or(rest, |(host, port)| {
            if port.chars().all(|c| c.is_ascii_digit()) {
                host
            } else {
                rest
            }
        });
        if !matches!(host, "localhost" | "127.0.0.1" | "[::1]") {
            return Err(format!(
                "{base}: plain http:// is allowed only to this computer; use https://"
            ));
        }
        (rest, true)
    } else {
        return Err(refuse());
    };
    if rest.is_empty()
        || !rest
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'))
    {
        return Err(refuse());
    }
    Ok((base.to_owned(), local))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_server_is_https_or_this_computer() {
        assert_eq!(
            check_base("https://runedrop.app/").unwrap(),
            ("https://runedrop.app".to_owned(), false)
        );
        assert_eq!(
            check_base("http://127.0.0.1:8930").unwrap(),
            ("http://127.0.0.1:8930".to_owned(), true)
        );
        assert!(check_base("http://localhost").unwrap().1);
        for refused in [
            "http://runedrop.app",
            "http://localhost.evil.example",
            "runedrop.app",
            "https://runedrop.app/api",
            "https://runedrop.app?x",
            "https://user@runedrop.app",
            "ftp://runedrop.app",
        ] {
            assert!(check_base(refused).is_err(), "{refused}");
        }
    }
    /// Every request to the API says which reader this is. A request to storage does not:
    /// storage holds sealed bytes and is told nothing about who reads them.
    #[tokio::test]
    async fn every_request_to_the_api_names_the_reader() {
        use std::io::{Read, Write};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        // Answers two requests, each on a connection of its own, and returns their heads.
        let server = std::thread::spawn(move || {
            let mut heads = Vec::new();
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = Vec::new();
                let mut buffer = [0; 1024];
                let head = loop {
                    let read = stream.read(&mut buffer).unwrap();
                    assert_ne!(read, 0, "the request ended early");
                    request.extend_from_slice(&buffer[..read]);
                    let text = String::from_utf8_lossy(&request);
                    let Some((head, body)) = text.split_once("\r\n\r\n") else {
                        continue;
                    };
                    let length = head
                        .lines()
                        .find_map(|line| {
                            line.to_ascii_lowercase()
                                .strip_prefix("content-length:")?
                                .trim()
                                .parse()
                                .ok()
                        })
                        .unwrap_or(0);
                    if body.len() >= length {
                        break head.to_owned();
                    }
                };
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}",
                    )
                    .unwrap();
                heads.push(head);
            }
            heads
        });

        let http = Http::new(&base).unwrap();
        let reply = http
            .post("/api/transfers/x/open", None, Bytes::from_static(b"{}"))
            .await
            .unwrap();
        assert_eq!((reply.status, &reply.body[..]), (200, &b"{}"[..]));
        let reply = http
            .get(&format!("{base}/object"), Some((0, 2)), 2)
            .await
            .unwrap();
        assert_eq!(reply.status, 200);

        let heads = server.join().unwrap();
        let names_reader = |head: &str| {
            head.lines()
                .any(|line| line.eq_ignore_ascii_case("runedrop-reader: 2"))
        };
        assert!(
            heads[0].starts_with("POST /api/transfers/x/open "),
            "{}",
            heads[0]
        );
        assert!(names_reader(&heads[0]), "{}", heads[0]);
        assert!(heads[1].starts_with("GET /object "), "{}", heads[1]);
        assert!(heads[1].contains("bytes=0-1"), "{}", heads[1]);
        assert!(
            !heads[1].to_ascii_lowercase().contains("runedrop-reader"),
            "{}",
            heads[1]
        );
    }
}
