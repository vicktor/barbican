//! Bounded HTTP/1 exchanges with a configured reverse-proxy origin.
#![forbid(unsafe_code)]

mod cache;
mod io_time;
mod socket;
mod transfer;
pub use cache::ConnectionCache;
use socket::Address;
pub use socket::OriginStream;
pub use transfer::Transfer;

use http_body_util::Full;
use hyper::{
    HeaderMap, Method, Request, Response, StatusCode, Version,
    body::Bytes,
    header::{CONNECTION, CONTENT_LENGTH, EXPECT, HOST, HeaderName, HeaderValue},
    http::uri::PathAndQuery,
};
use std::{io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::time::timeout;

/// Maximum buffered request or response body in the initial HTTP transport.
pub const MAX_BODY: usize = 1024 * 1024;
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);

/// One numeric endpoint supplied by the configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Origin {
    address: Address,
    host: HeaderValue,
    version: Version,
    read_timeout: Duration,
    connect_timeout: Duration,
    websocket: bool,
    send_timeout: Duration,
    overrides: HeaderMap,
    hide: Arc<[HeaderName]>,
    pass: Arc<[HeaderName]>,
}

impl Origin {
    /// Set the destination socket and the default nginx upstream Host value.
    #[must_use]
    pub fn new(address: SocketAddr, host: HeaderValue) -> Self {
        Self::with_address(Address::Tcp(address), host)
    }

    /// Set a Unix socket and default Host value for a local HTTP origin.
    #[must_use]
    pub fn unix(path: Arc<std::path::Path>, host: HeaderValue) -> Self {
        Self::with_address(Address::Unix(path), host)
    }

    fn with_address(address: Address, host: HeaderValue) -> Self {
        Self {
            address,
            host,
            version: Version::HTTP_10,
            read_timeout: DEFAULT_TIMEOUT,
            connect_timeout: DEFAULT_TIMEOUT,
            websocket: false,
            send_timeout: DEFAULT_TIMEOUT,
            overrides: HeaderMap::new(),
            hide: Arc::default(),
            pass: Arc::default(),
        }
    }

    /// Set the interval for receiving headers and successive origin body reads.
    #[must_use]
    pub fn read_timeout(mut self, interval: Duration) -> Self {
        self.read_timeout = interval;
        self
    }

    /// Set how long a new TCP connection to this origin may take.
    #[must_use]
    pub fn connect_timeout(mut self, interval: Duration) -> Self {
        self.connect_timeout = interval;
        self
    }

    /// Set how long a blocked origin request write may wait for progress.
    #[must_use]
    pub fn send_timeout(mut self, interval: Duration) -> Self {
        self.send_timeout = interval;
        self
    }

    /// Permit a WebSocket switch when both the client and configured origin request it.
    #[must_use]
    pub fn allow_websocket(mut self, enabled: bool) -> Self {
        self.websocket = enabled;
        self
    }

    /// Select HTTP/1.1 for this configured origin.
    #[must_use]
    pub fn http11(mut self) -> Self {
        self.version = Version::HTTP_11;
        self
    }

    /// Configure trusted request field overrides, including empty values for suppression.
    pub fn set_headers(&mut self, values: HeaderMap) {
        self.overrides = values;
    }

    /// Apply the effective response header lists from the current location.
    #[must_use]
    pub fn response_headers(mut self, hide: Arc<[HeaderName]>, pass: Arc<[HeaderName]>) -> Self {
        self.hide = hide;
        self.pass = pass;
        self
    }

    /// Issue one HTTP/1 request and collect its bounded response. Dropping
    /// the future closes the upstream connection, including during body I/O.
    ///
    /// # Errors
    /// Returns a typed error for a deadline, transport failure, unsupported
    /// protocol switch, invalid headers or a body exceeding the memory bound.
    pub async fn exchange(
        &self,
        method: Method,
        path: PathAndQuery,
        headers: HeaderMap,
        body: Bytes,
    ) -> Result<Response<Full<Bytes>>, ProxyError> {
        self.exchange_with_retry(method, path, headers, body, |_| false)
            .await
    }

    /// Issue an exchange and discard a retryable status as soon as its headers arrive.
    ///
    /// # Errors
    /// Returns the same transport errors as `exchange`, or `RetryStatus` when the caller
    /// selects a response for retry.
    pub async fn exchange_with_retry(
        &self,
        method: Method,
        path: PathAndQuery,
        headers: HeaderMap,
        body: Bytes,
        retry: impl Fn(StatusCode) -> bool,
    ) -> Result<Response<Full<Bytes>>, ProxyError> {
        self.exchange_using(method, path, headers, body, retry, None)
            .await
    }

    /// Issue an exchange using the selected named group's idle connection cache.
    ///
    /// # Errors
    /// Returns the transport and retry errors documented by `exchange_with_retry`.
    pub async fn exchange_using(
        &self,
        method: Method,
        path: PathAndQuery,
        headers: HeaderMap,
        body: Bytes,
        retry: impl Fn(StatusCode) -> bool,
        cache: Option<&ConnectionCache>,
    ) -> Result<Response<Full<Bytes>>, ProxyError> {
        let response = self.open(method, path, headers, body, retry, cache).await?;
        if response.status() == StatusCode::SWITCHING_PROTOCOLS {
            return Err(ProxyError::UnsupportedResponse);
        }
        let (parts, mut transfer) = response.into_parts();
        let mut bytes = Vec::new();
        loop {
            let frame = match transfer.read_available().await {
                Err(ProxyError::Timeout) => {
                    if !transfer.chunked {
                        bytes.clear();
                    }
                    return Err(ProxyError::BodyTimeout(Box::new(parts), Bytes::from(bytes)));
                }
                frame => frame?,
            };
            if bytes.len() + frame.len() > MAX_BODY {
                return Err(ProxyError::Body("upstream body exceeds buffer".into()));
            }
            bytes.extend_from_slice(&frame);
            if transfer.finished() {
                transfer.recycle(cache);
                return Ok(Response::from_parts(parts, Full::new(Bytes::from(bytes))));
            }
        }
    }

    /// Issue a request and return the validated origin headers and a pull-driven body.
    ///
    /// # Errors
    /// Returns request, connection, header or retry errors before exposing the body.
    pub async fn open(
        &self,
        method: Method,
        path: PathAndQuery,
        mut headers: HeaderMap,
        body: Bytes,
        retry: impl Fn(StatusCode) -> bool,
        cache: Option<&ConnectionCache>,
    ) -> Result<Response<Transfer>, ProxyError> {
        if body.len() > MAX_BODY {
            return Err(ProxyError::RequestSize);
        }
        if method == Method::CONNECT || !path.as_str().starts_with('/') {
            return Err(ProxyError::RequestTarget);
        }
        let upgrade = self.websocket
            && method == Method::GET
            && self.version == Version::HTTP_11
            && websocket_headers(&headers);
        let explicit_length = headers.contains_key(CONTENT_LENGTH);
        strip_connection_headers(&mut headers)?;
        headers.remove(EXPECT);
        headers.remove(CONTENT_LENGTH);
        if explicit_length || !body.is_empty() {
            headers.insert(CONTENT_LENGTH, body.len().into());
        }
        headers.insert(HOST, self.host.clone());
        headers.insert(CONNECTION, HeaderValue::from_static("close"));
        for key in self.overrides.keys() {
            if matches!(
                key.as_str(),
                "transfer-encoding"
                    | "content-length"
                    | "expect"
                    | "te"
                    | "trailer"
                    | "keep-alive"
                    | "proxy-connection"
            ) {
                return Err(ProxyError::ConnectionHeader);
            }
            headers.remove(key);
            if key == hyper::header::UPGRADE && !upgrade {
                continue;
            }
            for value in self.overrides.get_all(key) {
                if !value.is_empty() {
                    headers.append(key, value.clone());
                }
            }
        }
        let mut req = Request::new(Full::new(body));
        *req.method_mut() = method;
        *req.uri_mut() = path.into();
        *req.headers_mut() = headers;
        *req.version_mut() = self.version;
        let upgrade = upgrade && websocket_headers(req.headers());
        self.send(req, retry, cache, upgrade).await
    }

    async fn send(
        &self,
        mut req: Request<Full<Bytes>>,
        retry: impl Fn(StatusCode) -> bool,
        cache: Option<&ConnectionCache>,
        upgrade: bool,
    ) -> Result<Response<Transfer>, ProxyError> {
        let cached = match cache {
            Some(cache) => timeout(DEFAULT_TIMEOUT, cache.take(&self.address))
                .await
                .map_err(|_| ProxyError::ConnectTimeout)?,
            None => None,
        };
        let mut reused = cached.is_some();
        let mut live = match cached {
            Some(live) => live,
            None => cache::Live::connect(&self.address, self.connect_timeout).await?,
        };
        let mut timers = io_time::Timeouts::new(self.send_timeout, self.read_timeout);
        let response = loop {
            let result = timers
                .headers(
                    &live.progress,
                    live.driver.drive(live.client.try_send_request(req)),
                )
                .await?;
            match result {
                Ok(response) => break response,
                Err(mut error) => {
                    // Hyper returns the entire request only when it was never written.
                    if reused && let Some(unsent) = error.take_message() {
                        req = unsent;
                        live = cache::Live::connect(&self.address, self.connect_timeout).await?;
                        timers = io_time::Timeouts::new(self.send_timeout, self.read_timeout);
                        reused = false;
                    } else {
                        return Err(ProxyError::Http(error.into_error()));
                    }
                }
            }
        };
        let (mut parts, incoming) = response.into_parts();
        if retry(parts.status) {
            return Err(ProxyError::RetryStatus(parts.status));
        }
        let switching = parts.status == StatusCode::SWITCHING_PROTOCOLS;
        if (switching && !(upgrade && websocket_headers(&parts.headers)))
            || parts.headers.contains_key("x-accel-redirect")
        {
            return Err(ProxyError::UnsupportedResponse);
        }
        let chunked = parts.headers.contains_key(hyper::header::TRANSFER_ENCODING);
        strip_connection_headers(&mut parts.headers)?;
        if switching {
            parts.headers.remove(CONTENT_LENGTH);
            parts
                .headers
                .insert(CONNECTION, HeaderValue::from_static("upgrade"));
            parts.headers.insert(
                hyper::header::UPGRADE,
                HeaderValue::from_static("websocket"),
            );
        }
        let buffering = parts.headers.get("x-accel-buffering").and_then(|v| {
            if v.as_bytes().eq_ignore_ascii_case(b"yes") {
                Some(true)
            } else if v.as_bytes().eq_ignore_ascii_case(b"no") {
                Some(false)
            } else {
                None
            }
        });
        for header in DEFAULT_HIDDEN
            .iter()
            .copied()
            .chain(self.hide.iter().map(HeaderName::as_str))
        {
            if !self.pass.iter().any(|name| name.as_str() == header) {
                parts.headers.remove(header);
            }
        }
        Ok(Response::from_parts(
            parts,
            Transfer {
                address: self.address.clone(),
                live,
                timers,
                incoming,
                chunked,
                switching,
                buffering,
                ended: false,
                tail: Bytes::new(),
                pending: Vec::new(),
            },
        ))
    }
}

fn websocket_headers(headers: &HeaderMap) -> bool {
    headers
        .get(hyper::header::UPGRADE)
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"))
        && headers.get_all(CONNECTION).iter().any(|v| {
            v.as_bytes()
                .split(|b| *b == b',')
                .any(|token| token.trim_ascii().eq_ignore_ascii_case(b"upgrade"))
        })
}

const DEFAULT_HIDDEN: &[&str] = &[
    "date",
    "server",
    "x-pad",
    "x-accel-expires",
    "x-accel-redirect",
    "x-accel-limit-rate",
    "x-accel-buffering",
    "x-accel-charset",
];

fn strip_connection_headers(headers: &mut HeaderMap) -> Result<(), ProxyError> {
    let names = headers
        .get_all(CONNECTION)
        .iter()
        .flat_map(|value| {
            value
                .as_bytes()
                .split(|b| *b == b',')
                .map(<[u8]>::trim_ascii)
        })
        .filter(|value| !value.is_empty())
        .map(HeaderName::from_bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| ProxyError::ConnectionHeader)?;
    for name in names {
        headers.remove(name);
    }
    for field in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authorization",
        "proxy-authenticate",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(field);
    }
    Ok(())
}

/// Failures before a complete response is available for the downstream client.
#[derive(Debug, thiserror::Error)]
pub enum ProxyError {
    /// The caller supplied an oversized request body.
    #[error("request body exceeds upstream buffer")]
    RequestSize,
    /// Only origin-form HTTP exchanges are supported.
    #[error("invalid reverse proxy request target")]
    RequestTarget,
    /// A Connection field contains an invalid header name.
    #[error("invalid connection option")]
    ConnectionHeader,
    /// The origin returned an unsupported protocol switch or internal redirect.
    #[error("unsupported upstream response")]
    UnsupportedResponse,
    /// A status selected for retry before consuming its body.
    #[error("retryable upstream status: {0}")]
    RetryStatus(StatusCode),
    /// The deadline elapsed before connecting or writing a request.
    #[error("upstream connect timed out")]
    ConnectTimeout,
    /// The deadline elapsed while collecting a response body.
    #[error("upstream body timed out")]
    BodyTimeout(Box<hyper::http::response::Parts>, Bytes),
    /// The deadline elapsed waiting for upstream response headers.
    #[error("upstream timed out")]
    Timeout,
    /// Connecting to the configured endpoint failed.
    #[error("upstream socket: {0}")]
    Socket(#[from] io::Error),
    /// The HTTP exchange failed before the body completed.
    #[error("upstream HTTP: {0}")]
    Http(#[from] hyper::Error),
    /// The origin exceeded the size limit or returned an incomplete body.
    #[error("upstream body: {0}")]
    Body(Box<dyn std::error::Error + Send + Sync>),
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    #[tokio::test]
    async fn post_through_one_origin_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let origin = Origin::new(address, HeaderValue::from_static("backend.test"));
        let backend = async {
            let (mut io, _) = listener.accept().await.unwrap();
            let mut input = Vec::new();
            while !input.ends_with(b"\r\n\r\n") {
                input.push(io.read_u8().await.unwrap());
                assert!(input.len() < 8192);
            }
            let head = std::str::from_utf8(&input).unwrap();
            assert!(head.starts_with("POST /item?q=%2f HTTP/1.0\r\n"));
            for field in [
                "host: backend.test",
                "content-length: 4",
                "connection: close",
                "x-example: keep",
            ] {
                assert!(head.lines().any(|line| line == field), "{head}");
            }
            assert!(!head.contains("x-local"));
            let mut body = [0; 4];
            io.read_exact(&mut body).await.unwrap();
            assert_eq!(body, *b"A\0\xffB");
            io.write_all(b"HTTP/1.1 201 Created\r\nConnection: close, x-hidden\r\nX-Hidden: example\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n").await.unwrap();
        };
        let mut headers = HeaderMap::new();
        headers.insert(CONNECTION, HeaderValue::from_static("x-local"));
        headers.insert("x-local", HeaderValue::from_static("remove"));
        headers.insert("x-example", HeaderValue::from_static("keep"));
        let ((), resp) = tokio::join!(
            backend,
            origin.exchange(
                Method::POST,
                PathAndQuery::from_static("/item?q=%2f"),
                headers,
                Bytes::from_static(b"A\0\xffB")
            )
        );
        let resp = resp.unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        assert_eq!(resp.headers().get_all("set-cookie").iter().count(), 2);
        for field in ["x-hidden", "connection", "transfer-encoding"] {
            assert!(!resp.headers().contains_key(field));
        }
        assert_eq!(resp.collect().await.unwrap().to_bytes(), "abc");
    }

    #[tokio::test]
    async fn incomplete_body_does_not_become_a_successful_response() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = Origin::new(
            listener.local_addr().unwrap(),
            HeaderValue::from_static("localhost"),
        );
        let backend = async {
            let (mut io, _) = listener.accept().await.unwrap();
            let mut input = [0; 256];
            assert!(io.read(&mut input).await.unwrap() > 0);
            io.write_all(b"HTTP/1.0 200 OK\r\nContent-Length: 100\r\n\r\nabc")
                .await
                .unwrap();
        };
        let ((), resp) = tokio::join!(
            backend,
            origin.exchange(
                Method::GET,
                PathAndQuery::from_static("/"),
                HeaderMap::new(),
                Bytes::new()
            )
        );
        assert!(resp.is_err());
    }
}
