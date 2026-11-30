//! Bounded HTTP/1 serving for static virtual hosts on one loopback listener.
#![forbid(unsafe_code)]

mod access;
mod pending;
mod ranges;
mod representation;
mod routing;

use std::{
    convert::Infallible,
    io,
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use barbican_config::StaticConfig;
use http_body_util::Full;
use hyper::{
    Method, Request, Response, StatusCode, Version,
    body::{Bytes, Incoming},
    header::{ALLOW, CONNECTION, CONTENT_LENGTH, HOST, HeaderValue, SERVER},
    http::uri::Authority,
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use routing::Routes;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    runtime::Builder,
    sync::{Semaphore, watch},
    time::timeout,
};

const MAX_HEAD_BYTES: usize = 8192;
const MAX_HEADERS: usize = 64;
const MAX_CONNECTIONS: usize = 512;
const MAX_RESPONSES: usize = 32;
// Fewer concurrent filesystem jobs reduce contention on warm macOS loopback
// workloads. Keep the existing limit on platforms measured separately.
const MAX_FILE_READS: usize = if cfg!(target_os = "macos") { 2 } else { 8 };
const HEAD_TIMEOUT: Duration = Duration::from_secs(5);
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(15);

/// Failure preparing or accepting connections for the static site.
#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    /// The first runtime supports only unprivileged loopback addresses and processes.
    #[error("the local static server requires an unprivileged process and a loopback port >= 1024")]
    UnsafeListener,
    /// Opening the document root, starting the runtime or accepting a socket failed.
    #[error("{0}")]
    Io(#[from] io::Error),
}

type StaticResponse = Response<Full<Bytes>>;

struct Site {
    logs: Arc<access::AccessLogs>,
    pending: pending::PendingGets,
    routes: Routes,
    file_reads: Arc<Semaphore>,
    responses: Semaphore,
}

/// Check and open static access log destinations as nginx does in strict test mode.
///
/// # Errors
/// Returns an error when a configured destination cannot be opened for appending.
pub fn check_access_logs(config: &StaticConfig) -> io::Result<()> {
    access::AccessLogs::open(config).map(drop)
}

#[derive(Clone, Copy)]
struct LogScope(usize);

/// Start a foreground static HTTP/1 server, retaining the configured document root.
///
/// # Errors
/// Returns an error if the listener is ineligible, opening the root or listener
/// fails, or the operating system cannot continue accepting connections.
pub fn serve(config: StaticConfig) -> Result<(), ServeError> {
    if !config.listen.ip().is_loopback() || config.listen.port() < 1024 || privileged() {
        return Err(ServeError::UnsafeListener);
    }
    for warning in config.warnings() {
        tracing::warn!(source = %warning.span, "{}", warning.message);
    }
    let listen = config.listen;
    let pid_path = config.pid_path.clone();
    let site = Arc::new(Site {
        logs: Arc::new(access::AccessLogs::open(&config)?),
        pending: pending::PendingGets::default(),
        routes: Routes::open(config)?,
        responses: Semaphore::new(MAX_RESPONSES),
        file_reads: Arc::new(Semaphore::new(MAX_FILE_READS)),
    });
    let mut runtime = Builder::new_multi_thread();
    // macOS loopback scales better with a single socket scheduler; filesystem
    // work still runs in parallel on the blocking pool. Honor Tokio's override.
    #[cfg(target_os = "macos")]
    if std::env::var_os("TOKIO_WORKER_THREADS").is_none() {
        runtime.worker_threads(1);
    }
    let runtime = runtime
        .enable_io()
        .enable_time()
        .max_blocking_threads(MAX_FILE_READS)
        .build()?;
    runtime.block_on(async move {
        use tokio::signal::unix::{SignalKind, signal};
        let mut reopen = signal(SignalKind::user_defined1())?;
        let mut quit = signal(SignalKind::quit())?;
        let mut terminate = signal(SignalKind::terminate())?;
        let mut interrupt = signal(SignalKind::interrupt())?;
        let listener = TcpListener::bind(listen).await?;
        let _pid = barbican_control::PidFile::publish(pid_path.clone()).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("PID file {}: {error}", pid_path.display()),
            )
        })?;
        let logs = Arc::clone(&site.logs);
        tokio::spawn(async move {
            while reopen.recv().await.is_some() {
                let logs = Arc::clone(&logs);
                if let Err(error) = tokio::task::spawn_blocking(move || logs.reopen()).await {
                    tracing::error!(%error, "access log reopen worker failed");
                }
            }
        });
        tracing::info!(address = %listen, "static HTTP listener ready");
        let limit = connection_limit(site.routes.root_count + site.logs.file_count());
        let connections = Arc::new(Semaphore::new(limit));
        let (drain, draining) = watch::channel(());
        tokio::select! {
            result = accept_connections(listener, site, &connections, draining) => return result,
            _ = terminate.recv() => return Ok(()),
            _ = interrupt.recv() => return Ok(()),
            _ = quit.recv() => {}
        }
        // The accept future has dropped the listener. Wake idle connections,
        // then wait for active responses and their access-log writes.
        drop(drain);
        tokio::select! {
            _ = connections.acquire_many(u32::try_from(limit).map_err(io::Error::other)?) => {}
            _ = terminate.recv() => {}
            _ = interrupt.recv() => {}
        }
        Ok(())
    })
}

async fn accept_connections(
    listener: TcpListener,
    site: Arc<Site>,
    connections: &Arc<Semaphore>,
    draining: watch::Receiver<()>,
) -> Result<(), ServeError> {
    loop {
        let permit = Arc::clone(connections)
            .acquire_owned()
            .await
            .map_err(io::Error::other)?;
        let (stream, peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::Interrupted
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::ConnectionReset
                ) =>
            {
                continue;
            }
            Err(e)
                if matches!(
                    rustix::io::Errno::from_io_error(&e),
                    Some(
                        rustix::io::Errno::MFILE
                            | rustix::io::Errno::NFILE
                            | rustix::io::Errno::NOBUFS
                            | rustix::io::Errno::NOMEM
                    )
                ) =>
            {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        let site = Arc::clone(&site);
        let draining = draining.clone();
        tokio::spawn(async move {
            let _connection = permit;
            serve_connection(stream, site, peer.ip(), draining).await;
        });
    }
}

fn connection_limit(roots: usize) -> usize {
    // Leave descriptors for the listener, runtime and concurrent file opens.
    let soft = rustix::process::getrlimit(rustix::process::Resource::Nofile).current;
    soft.and_then(|n| usize::try_from(n).ok())
        .map_or(MAX_CONNECTIONS, |n| {
            n.saturating_sub(64 + roots).clamp(1, MAX_CONNECTIONS)
        })
}

#[cfg(unix)]
fn privileged() -> bool {
    rustix::process::getuid().is_root() || rustix::process::geteuid().is_root()
}

#[cfg(not(unix))]
fn privileged() -> bool {
    true
}

const MAX_REQUESTS: usize = 1000;
const IDLE_TIMEOUT: Duration = Duration::from_secs(15);

async fn serve_connection(
    mut stream: TcpStream,
    site: Arc<Site>,
    peer: IpAddr,
    mut draining: watch::Receiver<()>,
) {
    let mut pending = Vec::with_capacity(1024);
    let mut http = http1::Builder::new();
    http.half_close(true)
        .timer(TokioTimer::new())
        .header_read_timeout(HEAD_TIMEOUT)
        .max_headers(MAX_HEADERS)
        .max_buf_size(MAX_HEAD_BYTES);
    for number in 1..=MAX_REQUESTS {
        if draining.has_changed().is_err() {
            return;
        }
        if number > 1 && pending.is_empty() {
            let mut first = [0_u8; 1024];
            let read = tokio::select! {
                biased;
                _ = draining.changed() => return,
                read = timeout(IDLE_TIMEOUT, stream.read(&mut first)) => read,
            };
            match read {
                Ok(Ok(0) | Err(_)) | Err(_) => return,
                Ok(Ok(n)) => pending.extend_from_slice(&first[..n]),
            }
        }
        let read = timeout(HEAD_TIMEOUT, read_head(&mut stream, &mut pending));
        let result = if number == 1 {
            tokio::select! {
                biased;
                _ = draining.changed() => return,
                result = read => result,
            }
        } else {
            read.await
        };
        let end = match result {
            Ok(Ok(Some(end))) => end,
            Ok(Ok(None)) => return,
            error => {
                let status = match error {
                    Ok(Err(status)) => status,
                    _ => StatusCode::REQUEST_TIMEOUT,
                };
                let _ = timeout(RESPONSE_TIMEOUT, reject(&mut stream, status)).await;
                site.logs
                    .record(site.logs.default, peer, &pending, status.as_u16(), 0)
                    .await;
                return;
            }
        };
        // Hyper receives one framed request. Keep the original line for combined.
        let head = &pending[..end];
        let reuse = AtomicBool::new(false);
        let scope = AtomicUsize::new(site.logs.default);
        let mut sent = access::Sent::default();
        let service = service_fn(|request| async {
            let response =
                handle(request, Arc::clone(&site), &reuse, number < MAX_REQUESTS).await?;
            if let Some(id) = response.extensions().get::<LogScope>() {
                scope.store(id.0, Ordering::Relaxed);
            }
            Ok::<_, Infallible>(response)
        });
        let meter = access::Meter {
            inner: &mut stream,
            sent: (site.logs.file_count() != 0).then_some(&mut sent),
        };
        let io = tokio::io::join(head, meter);
        let send_response = async {
            let _response = site.responses.acquire().await.map_err(io::Error::other)?;
            http.serve_connection(TokioIo::new(io), service)
                .without_shutdown()
                .await
                .map_err(io::Error::other)?;
            Ok::<_, io::Error>(())
        };
        let result = timeout(RESPONSE_TIMEOUT, send_response).await;
        let status = if sent.status != 0 {
            sent.status
        } else if result.is_err() {
            408
        } else {
            499
        };
        site.logs
            .record(scope.load(Ordering::Relaxed), peer, head, status, sent.body)
            .await;
        if !matches!(result, Ok(Ok(()))) || !reuse.load(Ordering::Relaxed) {
            return;
        }
        pending.drain(..end);
    }
}

async fn read_head(
    stream: &mut TcpStream,
    bytes: &mut Vec<u8>,
) -> Result<Option<usize>, StatusCode> {
    let mut chunk = [0_u8; 1024];
    let mut start = 0;
    loop {
        if let Some(offset) = bytes[start..].windows(4).position(|s| s == b"\r\n\r\n") {
            let end = start + offset + 4;
            validate_framing(&bytes[..end])?;
            return Ok(Some(end));
        }
        let room = chunk.len().min(MAX_HEAD_BYTES - bytes.len());
        if room == 0 {
            return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
        }
        let n = stream
            .read(&mut chunk[..room])
            .await
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        if n == 0 {
            return if bytes.is_empty() {
                Ok(None)
            } else {
                Err(StatusCode::BAD_REQUEST)
            };
        }
        start = bytes.len().saturating_sub(3);
        bytes.extend_from_slice(&chunk[..n]);
    }
}

fn validate_framing(head: &[u8]) -> Result<(), StatusCode> {
    let mut lines = head.split_inclusive(|&b| b == b'\n');
    let request_line = lines.next().ok_or(StatusCode::BAD_REQUEST)?;
    if request_line == b"\r\n" || !request_line.ends_with(b"\r\n") {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut has_length = false;
    for (i, line) in lines.enumerate() {
        let field = line.strip_suffix(b"\r\n").ok_or(StatusCode::BAD_REQUEST)?;
        if field.is_empty() {
            break;
        }
        if i >= MAX_HEADERS {
            return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
        }
        if matches!(field.first(), Some(b' ' | b'\t')) {
            return Err(StatusCode::BAD_REQUEST);
        }
        let colon = field
            .iter()
            .position(|&b| b == b':')
            .ok_or(StatusCode::BAD_REQUEST)?;
        let name = &field[..colon];
        if name.eq_ignore_ascii_case(b"transfer-encoding") {
            return Err(StatusCode::BAD_REQUEST);
        }
        if name.eq_ignore_ascii_case(b"content-length") {
            // Hyper retains only one copy of identical lengths.
            let length = field[colon + 1..].trim_ascii();
            if has_length || length.is_empty() || !length.iter().all(u8::is_ascii_digit) {
                return Err(StatusCode::BAD_REQUEST);
            }
            has_length = true;
        }
    }
    Ok(())
}

async fn reject(stream: &mut TcpStream, status: StatusCode) -> io::Result<()> {
    let wire = format!(
        "HTTP/1.1 {status}\r\nServer: Barbican\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
    );
    stream.write_all(wire.as_bytes()).await?;
    stream.shutdown().await
}

async fn handle(
    request: Request<Incoming>,
    site: Arc<Site>,
    reuse: &AtomicBool,
    within_budget: bool,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let mut response = match validate_request(&request) {
        Ok(authority) => {
            let tokens = request
                .headers()
                .get_all(CONNECTION)
                .iter()
                .flat_map(|v| v.as_bytes().split(|b| *b == b',').map(<[u8]>::trim_ascii));
            let mut persistent = request.version() == Version::HTTP_11;
            for token in tokens {
                if token.eq_ignore_ascii_case(b"close") {
                    persistent = false;
                    break;
                }
                if token.eq_ignore_ascii_case(b"keep-alive") {
                    persistent = true;
                }
            }
            reuse.store(persistent && within_budget, Ordering::Relaxed);
            let host = normalized_host(&site.routes, authority.as_ref());
            serve_file(request.into_parts().0, site, host).await
        }
        Err(status) => {
            let mut response = empty(status);
            if site.logs.file_count() > 0
                && let Ok(authority) = request_authority(&request)
            {
                let host = normalized_host(&site.routes, authority.as_ref());
                let uri = request.uri().clone();
                let default = site.logs.default;
                let scope = tokio::task::spawn_blocking(move || {
                    let mut id = default;
                    let _ = site.routes.resolve(&host, uri.path(), &mut id);
                    id
                })
                .await
                .unwrap_or(default);
                response.extensions_mut().insert(LogScope(scope));
            }
            if status == StatusCode::METHOD_NOT_ALLOWED {
                response
                    .headers_mut()
                    .insert(ALLOW, HeaderValue::from_static("GET, HEAD"));
            }
            response
        }
    };
    if !reuse.load(Ordering::Relaxed) {
        response
            .headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("close"));
    }
    Ok(response)
}

fn normalized_host(routes: &Routes, authority: Option<&Authority>) -> String {
    if routes.multiple_servers() {
        authority
            .map_or("", Authority::host)
            .trim_end_matches('.')
            .to_ascii_lowercase()
    } else {
        String::new()
    }
}

fn request_authority(request: &Request<Incoming>) -> Result<Option<Authority>, StatusCode> {
    let mut hosts = request.headers().get_all(HOST).iter();
    let authority = if let Some(host) = hosts.next() {
        let authority = host
            .to_str()
            .ok()
            .and_then(|h| h.parse::<Authority>().ok())
            .ok_or(StatusCode::BAD_REQUEST)?;
        if hosts.next().is_some()
            || authority.as_str().contains('@')
            || authority.host().trim_end_matches('.').is_empty()
            || authority.host().contains("..")
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        Some(authority)
    } else if request.version() == Version::HTTP_11 {
        return Err(StatusCode::BAD_REQUEST);
    } else {
        None
    };
    Ok(authority)
}

fn validate_request(request: &Request<Incoming>) -> Result<Option<Authority>, StatusCode> {
    if representation::repeated_condition(request.headers()) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let authority = request_authority(request)?;
    if !matches!(*request.method(), Method::GET | Method::HEAD) {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    if request
        .headers()
        .get(CONTENT_LENGTH)
        .is_some_and(|length| length.as_bytes().iter().any(|&b| b != b'0'))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    if request.uri().scheme().is_some()
        || request.uri().authority().is_some()
        || !request.uri().path().starts_with('/')
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(authority)
}

async fn serve_file(
    parts: hyper::http::request::Parts,
    site: Arc<Site>,
    host: String,
) -> StaticResponse {
    if parts.method == Method::GET && !representation::has_range_or_condition(&parts.headers) {
        // Origin-form paths start with '/', and a validated authority cannot contain '/'.
        let key = site
            .routes
            .multiple_servers()
            .then(|| format!("{host}{}", parts.uri.path()));
        let group = site
            .pending
            .join(key.as_deref().unwrap_or(parts.uri.path()));
        return group
            .get_or_init(|| read_response(parts, site, host, Some((Arc::clone(&group), key))))
            .await
            .clone();
    }
    read_response(parts, site, host, None).await
}

async fn read_response(
    parts: hyper::http::request::Parts,
    site: Arc<Site>,
    host: String,
    group: Option<(Arc<tokio::sync::OnceCell<StaticResponse>>, Option<String>)>,
) -> StaticResponse {
    let Ok(permit) = Arc::clone(&site.file_reads).acquire_owned().await else {
        return empty(StatusCode::SERVICE_UNAVAILABLE);
    };
    tokio::task::spawn_blocking(move || {
        // Keep the permit through the last positional read, including cancellation.
        let _read = permit;
        if let Some((group, key)) = group {
            site.pending
                .seal(key.as_deref().unwrap_or(parts.uri.path()), &group);
        }
        let mut scope = site.logs.default;
        let mut response = match site.routes.lookup(&host, parts.uri.path(), &mut scope) {
            Ok((file, mime)) => representation::respond(&parts.headers, &parts.method, file, mime)
                .unwrap_or_else(|_| empty(StatusCode::INTERNAL_SERVER_ERROR)),
            Err(status) => empty(status),
        };
        if site.logs.file_count() != 0 {
            response.extensions_mut().insert(LogScope(scope));
        }
        response
    })
    .await
    .unwrap_or_else(|_| empty(StatusCode::INTERNAL_SERVER_ERROR))
}

fn empty(status: StatusCode) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::new()));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(SERVER, HeaderValue::from_static("Barbican"));
    response
}

#[cfg(test)]
mod tests {
    use super::{StatusCode, validate_framing};

    #[test]
    fn allows_64_fields_and_rejects_the_65th() {
        for (count, expected) in [
            (64, Ok(())),
            (65, Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE)),
        ] {
            let fields = "Accept: text/html\r\n".repeat(count - 1);
            let head = format!("GET / HTTP/1.1\r\nHost: localhost\r\n{fields}\r\n");
            assert_eq!(validate_framing(head.as_bytes()), expected);
        }
    }

    #[test]
    fn accepts_zero_or_absent_length_and_rejects_repeated_lengths() {
        for (fields, expected) in [
            ("", Ok(())),
            ("Content-Length: 0\r\n", Ok(())),
            (
                "Content-Length: 0\r\ncontent-length: 0\r\n",
                Err(StatusCode::BAD_REQUEST),
            ),
            (
                "Content-Length: 0\r\nContent-Length: 1\r\n",
                Err(StatusCode::BAD_REQUEST),
            ),
        ] {
            let head = format!("GET / HTTP/1.1\r\nHost: localhost\r\n{fields}\r\n");
            assert_eq!(validate_framing(head.as_bytes()), expected);
        }
    }
}

#[cfg(test)]
#[path = "../../../tests/support/mod.rs"]
mod support;

#[cfg(test)]
mod concurrent_tests {
    use super::*;
    use http_body_util::BodyExt;
    use std::{
        future::Future,
        task::{Context, Waker},
    };

    #[test]
    fn queued_gets_survive_cancellation_and_keep_range_and_file_replacements_independent() {
        let root = support::TempDir::new();
        root.write("photo.jpg", b"first");
        let ast = barbican_config::parse(
            std::path::Path::new("local.conf"),
            b"events {} http { access_log off; server { listen 127.0.0.1:18081; root .; } }",
        )
        .unwrap();
        let config = barbican_config::compile_static(&ast.directives, root.path()).unwrap();
        let site = Arc::new(Site {
            logs: Arc::new(access::AccessLogs::open(&config).unwrap()),
            routes: Routes::open(config).unwrap(),
            file_reads: Arc::new(Semaphore::new(1)),
            responses: Semaphore::new(MAX_RESPONSES),
            pending: pending::PendingGets::default(),
        });
        let get = |range| {
            let mut request = Request::builder().uri("/photo.jpg");
            if range {
                request = request.header(hyper::header::RANGE, "bytes=1-2");
            }
            Box::pin(serve_file(
                request.body(()).unwrap().into_parts().0,
                Arc::clone(&site),
                String::new(),
            ))
        };
        Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let occupied = site.file_reads.acquire().await.unwrap();
                let (mut cancelled, mut first, mut other, mut range) =
                    (get(false), get(false), get(false), get(true));
                for request in [&mut cancelled, &mut first, &mut other, &mut range] {
                    assert!(
                        request
                            .as_mut()
                            .poll(&mut Context::from_waker(Waker::noop()))
                            .is_pending()
                    );
                }
                drop(cancelled);
                drop(occupied);
                let range = tokio::spawn(range);
                let other = tokio::spawn(other);
                let one = first.await.into_body().collect().await.unwrap().to_bytes();
                let two = other
                    .await
                    .unwrap()
                    .into_body()
                    .collect()
                    .await
                    .unwrap()
                    .to_bytes();
                assert_eq!(one.as_ref(), b"first");
                assert_eq!(one.as_ptr(), two.as_ptr());
                let partial = range.await.unwrap();
                assert_eq!(partial.status(), StatusCode::PARTIAL_CONTENT);
                assert_eq!(
                    partial.into_body().collect().await.unwrap().to_bytes(),
                    &b"ir"[..]
                );
                root.write("replacement", b"later");
                std::fs::rename(
                    root.path().join("replacement"),
                    root.path().join("photo.jpg"),
                )
                .unwrap();
                assert_eq!(
                    get(false)
                        .await
                        .into_body()
                        .collect()
                        .await
                        .unwrap()
                        .to_bytes(),
                    &b"later"[..]
                );
            });
    }
}
