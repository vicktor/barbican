//! Bounded HTTP/1 serving for static virtual hosts on one loopback listener.
#![forbid(unsafe_code)]

mod access;
mod acme_http;
mod admin_control;
mod basic_auth;
mod cgi;
mod connect;
mod datagrams;
mod diagnostics;
mod error_page;
mod exchange;
mod fastcgi;
mod fastcgi_cache;
mod gateway;
mod hash_ring;
mod http2;
mod lifecycle;
mod listeners;
mod pending;
pub mod policy_check;
mod pool;
mod proxy;
mod proxy_body;
mod proxy_protocol;
mod ranges;
mod real_ip;
mod redirect;
mod representation;
mod returned;
mod routing;
mod sandbox;
pub use sandbox::check_sandbox;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
mod static_batch;
mod static_policy;
mod systemd;
mod transport;
use transport::Transport;
mod try_files;
mod upgrade;
mod variables;
mod websocket;

use std::{
    io,
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering},
    },
    time::Duration,
};

use barbican_config::StaticConfig;
use http_body_util::{BodyExt, Full, Limited};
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
    net::TcpStream,
    sync::{Semaphore, watch},
    time::timeout,
};

const MAX_HEAD_BYTES: usize = 8192;
const MAX_HEADERS: usize = 64;
const MAX_CONNECTIONS: usize = 512;
const MAX_RESPONSES: usize = 32;
// On arm64, five units admit one ordinary response and eight admit one
// plaintext static response. All listeners and live generations share the pool.
const DEFAULT_RESPONSE_UNITS: u32 = if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
    5
} else {
    1
};
const RESPONSE_BUDGET: usize = MAX_RESPONSES * DEFAULT_RESPONSE_UNITS as usize;
// Fewer concurrent filesystem jobs reduce contention on warm macOS loopback
// workloads. Keep the existing limit on platforms measured separately.
const MAX_FILE_READS: usize = if cfg!(target_os = "macos") { 2 } else { 8 };
const HEAD_TIMEOUT: Duration = Duration::from_secs(5);
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(15);

/// Failure preparing or accepting connections for the static site.
#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    /// The first runtime supports only unprivileged loopback addresses and processes.
    #[error("the local static server requires an unprivileged process and a nonzero loopback port")]
    UnsafeListener,
    /// Opening the document root, starting the runtime or accepting a socket failed.
    #[error("{0}")]
    Io(#[from] io::Error),
}

type StaticResponse = Response<Full<Bytes>>;

struct Site {
    challenges: acme_http::Challenges,
    tls: Option<barbican_tls::Listener>,
    logs: Arc<access::Logs>,
    pending: pending::PendingGets,
    routes: Routes,
    file_reads: Arc<Semaphore>,
    responses: Arc<Semaphore>,
    response_units: u32,
}

fn response_units(routes: &Routes, encrypted: bool) -> u32 {
    if cfg!(all(target_os = "linux", target_arch = "aarch64"))
        && !encrypted
        && !routes.has_gateway
        && !routes.client.admission
        && !routes.client.real_ip
        && !routes.body_limits
        && routes.rewrites == routing::RewriteMode::None
        && !routes.listener().proxy_protocol
    {
        8
    } else {
        DEFAULT_RESPONSE_UNITS
    }
}

/// Check and open static access and error log destinations in strict test mode.
///
/// # Errors
/// Returns an error when a configured destination cannot be opened for appending.
pub fn check_access_logs(config: &StaticConfig) -> io::Result<()> {
    access::Logs::open(config).map(drop)
}

fn tls_listener(
    listener: &barbican_config::StaticListener,
    zones: &mut barbican_tls::SessionZones,
) -> io::Result<Option<barbican_tls::Listener>> {
    barbican_tls::listener_with_zones(listener, zones).map_err(io::Error::other)
}

/// Check each TLS certificate/key pair through the same loader used at startup and reload.
///
/// # Errors
/// Returns an error if any TLS listener cannot be prepared.
pub fn check_tls(config: &StaticConfig) -> io::Result<()> {
    let mut zones = barbican_tls::SessionZones::default();
    config
        .listeners()
        .iter()
        .try_for_each(|l| tls_listener(l, &mut zones).map(drop))
}

#[derive(Clone, Copy)]
struct LogScope(usize);

#[derive(Clone, Copy)]
struct Encrypted;

pub use lifecycle::{
    serve, serve_cli, serve_cli_with_policy, serve_with_listener, serve_with_listeners,
    serve_with_reload, verify_offline,
};
pub use systemd::inherited_listener;

async fn accept_connections(
    listeners: &[listeners::Bound],
    connections: &Arc<Semaphore>,
    draining: watch::Receiver<()>,
) -> Result<(), ServeError> {
    let mut start = 0;
    loop {
        let permit = Arc::clone(connections)
            .acquire_owned()
            .await
            .map_err(io::Error::other)?;
        let (idx, stream, peer) = match listeners::accept(listeners, start).await {
            Ok(accepted) => accepted,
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
        start = (idx + 1) % listeners.len();
        let site = match &listeners[idx].target {
            listeners::Target::Http(site) => site,
            listeners::Target::Tcp(server) => {
                if server.access.as_ref().is_none_or(|a| a.permits(peer.ip())) {
                    let Ok(limits) = server.admit(peer.ip()) else {
                        continue;
                    };
                    let server = Arc::clone(server);
                    let draining = draining.clone();
                    tokio::spawn(async move {
                        let _connection = (permit, limits);
                        let mut stream = stream;
                        let mut prefix = Vec::new();
                        if server.receive_proxy
                            && proxy_protocol::receive(&mut stream, &mut prefix, &draining)
                                .await
                                .is_err()
                        {
                            return;
                        }
                        if let Err(error) =
                            Box::pin(barbican_stream::relay(stream, &server, prefix)).await
                        {
                            tracing::debug!(%error, "TCP stream ended");
                        }
                    });
                }
                continue;
            }
        };
        if let Some(size) = site.routes.listener().send_buffer
            && let Err(error) = rustix::net::sockopt::set_socket_send_buffer_size(&stream, size)
        {
            tracing::error!(%error, "setting accepted socket send buffer");
            continue;
        }
        let site = Arc::clone(site);
        let draining = draining.clone();
        tokio::spawn(async move {
            let _connection = permit;
            serve_connection(stream, site, peer, draining).await;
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

#[derive(Clone)]
struct TlsPeer {
    name: Option<Arc<str>>,
    verified: bool,
}

async fn serve_connection(
    mut stream: TcpStream,
    site: Arc<Site>,
    peer: std::net::SocketAddr,
    draining: watch::Receiver<()>,
) {
    let mut connection = HttpConnection {
        client: Http1Peer {
            address: peer,
            metadata: None,
            tls: None,
            scope: AtomicUsize::new(site.routes.listener().default_files()),
        },
        site,
        pending: Vec::with_capacity(256),
        draining,
    };
    if connection.site.routes.listener().proxy_protocol {
        let Ok(value) = Box::pin(proxy_protocol::receive(
            &mut stream,
            &mut connection.pending,
            &connection.draining,
        ))
        .await
        else {
            return;
        };
        connection.client.metadata = value;
    }
    if connection.site.tls.is_some() {
        Box::pin(serve_tls(stream, &mut connection)).await;
    } else {
        serve_requests(&mut stream, &mut connection).await;
    }
}

struct HttpConnection {
    site: Arc<Site>,
    client: Http1Peer,
    pending: Vec<u8>,
    draining: watch::Receiver<()>,
}

async fn serve_tls(stream: TcpStream, connection: &mut HttpConnection) {
    let Some(acceptor) = &connection.site.tls else {
        return;
    };
    let session = tokio::select! {
        biased;
        () = process_shutdown(&connection.draining) => return,
        result = timeout(HEAD_TIMEOUT, acceptor.accept(stream)) => result,
    };
    if let Ok(Ok(mut session)) = session {
        let conn = session.get_ref().1;
        let tls_peer = TlsPeer {
            name: conn
                .server_name()
                .map(|n| Arc::from(n.trim_end_matches('.').to_ascii_lowercase())),
            verified: conn
                .peer_certificates()
                .is_some_and(|chain| !chain.is_empty()),
        };
        if conn.alpn_protocol() == Some(b"h2") {
            http2::serve(
                &mut session,
                Arc::clone(&connection.site),
                connection.client.address,
                connection.draining.clone(),
                tls_peer,
            )
            .await;
        } else {
            connection.client.tls = Some(tls_peer);
            serve_requests(&mut session, connection).await;
        }
        let _ = timeout(HEAD_TIMEOUT, session.shutdown()).await;
    }
}

fn http1_builder() -> http1::Builder {
    let mut http = http1::Builder::new();
    http.half_close(true)
        .timer(TokioTimer::new())
        .header_read_timeout(HEAD_TIMEOUT)
        .max_headers(MAX_HEADERS)
        .max_buf_size(MAX_HEAD_BYTES);
    http
}

fn attach_connection(
    extensions: &mut hyper::http::Extensions,
    tls: Option<&TlsPeer>,
    metadata: Option<&Arc<proxy_protocol::Addresses>>,
    timing: Option<&exchange::Timing>,
) {
    if let Some(client) = tls {
        extensions.insert(client.clone());
    }
    if let Some(value) = metadata {
        extensions.insert(Arc::clone(value));
    }
    if let Some(timing) = timing {
        timing.attach(extensions);
    }
}

async fn serve_requests(stream: &mut impl Transport, connection: &mut HttpConnection) {
    let HttpConnection {
        site,
        client,
        pending,
        draining,
    } = connection;
    for number in 1..=MAX_REQUESTS {
        if number > 1 {
            if draining.has_changed().unwrap_or(true) {
                return;
            }
            if pending.is_empty() {
                // A quiet socket only needs its readiness and deadline registrations.
                *pending = Vec::new();
                let read = tokio::select! {
                    biased;
                    _ = draining.changed() => return,
                    read = timeout(IDLE_TIMEOUT, read_ready(stream, pending)) => read,
                };
                match read {
                    Ok(Ok(0)) => {
                        site.logs
                            .connection_info(
                                client.scope.load(Ordering::Relaxed),
                                client.address.ip(),
                                "closed keepalive connection",
                            )
                            .await;
                        return;
                    }
                    Ok(Ok(_)) => {}
                    _ => return,
                }
            }
        }
        // Keep active response state out of the allocation retained by an idle socket.
        if !Box::pin(http_exchange(
            stream, site, client, pending, draining, number,
        ))
        .await
        {
            return;
        }
    }
}

struct Http1Peer {
    address: std::net::SocketAddr,
    metadata: Option<Arc<proxy_protocol::Addresses>>,
    tls: Option<TlsPeer>,
    scope: AtomicUsize,
}

async fn http_exchange(
    stream: &mut impl Transport,
    site: &Arc<Site>,
    client: &Http1Peer,
    pending: &mut Vec<u8>,
    draining: &mut watch::Receiver<()>,
    number: usize,
) -> bool {
    static HTTP: std::sync::LazyLock<http1::Builder> = std::sync::LazyLock::new(http1_builder);
    let peer = client.address.ip();
    let Some((end, body_bytes)) =
        framed_request(stream, pending, draining, number == 1, site, peer).await
    else {
        return false;
    };
    let buffered = pending.len().min(end + body_bytes);
    let head = &pending[..end];
    let mut reply = Reply::new(site, peer);
    client
        .scope
        .store(site.routes.listener().default_files(), Ordering::Relaxed);
    let mut sent = access::Sent::default();
    let timing = site.routes.has_gateway.then(exchange::Timing::new);
    let service = service_fn(|mut request: Request<Incoming>| {
        attach_connection(
            request.extensions_mut(),
            client.tls.as_ref(),
            client.metadata.as_ref(),
            timing.as_ref(),
        );
        reply.serve(
            request,
            site,
            client.address,
            head,
            &client.scope,
            number < MAX_REQUESTS,
        )
    });
    let send_response = async {
        let admission = site
            .responses
            .acquire_many(site.response_units)
            .await
            .map_err(io::Error::other)?;
        let (read, mut write) = stream.halves();
        let meter = access::Meter {
            inner: &mut write,
            sent: &mut sent,
            logging: site.logs.has_access,
            incomplete: &reply.incomplete,
            blocked: timing.as_ref().map(|t| &t.pressure),
        };
        // Expose exactly one request to Hyper and retain any pipelined bytes.
        let prefix = &pending[..buffered];
        let tail = read.take((end + body_bytes - buffered) as u64);
        let io = tokio::io::join(prefix.chain(tail), meter);
        HTTP.serve_connection(TokioIo::new(io), service)
            .without_shutdown()
            .await
            .map_err(io::Error::other)?;
        Ok::<_, io::Error>(admission)
    };
    let result = exchange::frontend(send_response, timing.as_ref(), RESPONSE_TIMEOUT).await;
    if matches!(&result, Ok(Ok(_)))
        && let Some(tunnel) = reply.tunnel.take()
    {
        let _ = Box::pin(tunnel.relay(stream, &pending[buffered..], &mut sent.body)).await;
    }
    let status = reply.logged_status(sent.status, result.is_err());
    let client_ip = reply.client(peer);
    site.logs
        .record(
            client.scope.load(Ordering::Relaxed),
            client_ip,
            head,
            status,
            sent.body,
        )
        .await;
    if !matches!(result, Ok(Ok(_))) || !reply.reuse.load(Ordering::Relaxed) {
        return false;
    }
    pending.drain(..buffered);
    true
}

// Shared between route selection and the transport, which outlives header generation.
type ConnectionSlot = Arc<std::sync::OnceLock<Option<routing::ConnectionPermits>>>;

#[derive(Default)]
struct Reply {
    connection: Option<ConnectionSlot>,
    identity: Option<real_ip::Identity>,
    reuse: AtomicBool,
    closed_status: AtomicU16,
    tunnel: std::sync::OnceLock<websocket::Tunnel>,
    incomplete: std::sync::OnceLock<usize>,
}

impl Reply {
    fn new(site: &Site, peer: IpAddr) -> Self {
        Self {
            connection: site.routes.client.connections.then(ConnectionSlot::default),
            identity: site
                .routes
                .client
                .real_ip
                .then(|| real_ip::Identity::new(peer)),
            ..Self::default()
        }
    }

    fn logged_status(&self, status: u16, timed_out: bool) -> u16 {
        let closed = self.closed_status.load(Ordering::Relaxed);
        if closed != 0 {
            closed
        } else if status != 0 {
            status
        } else if timed_out {
            408
        } else {
            499
        }
    }

    fn client(&self, peer: IpAddr) -> IpAddr {
        self.identity
            .as_ref()
            .map_or(peer, real_ip::Identity::effective)
    }

    async fn serve(
        &self,
        mut request: Request<Incoming>,
        site: &Arc<Site>,
        address: std::net::SocketAddr,
        head: &[u8],
        scope: &AtomicUsize,
        within_budget: bool,
    ) -> io::Result<Response<exchange::WireBody>> {
        let peer = address.ip();
        if site.routes.has_gateway
            || site.routes.client.admission
            || site.routes.rewrites == routing::RewriteMode::ByRequest
        {
            request.extensions_mut().insert(peer);
            request.extensions_mut().insert(address);
        }
        if let Some(connection) = &self.connection {
            request.extensions_mut().insert(Arc::clone(connection));
        }
        if let Some(identity) = &self.identity {
            request.extensions_mut().insert(identity.clone());
        }
        let mut response = if request.method() == Method::CONNECT
            && !site.routes.listener().connect_allow.is_empty()
        {
            connect::respond(request, site, peer).await
        } else {
            handle(request, Arc::clone(site), &self.reuse, within_budget).await
        };
        if let Some(id) = response.extensions().get::<LogScope>() {
            scope.store(id.0, Ordering::Relaxed);
        }
        if let Some(issues) = response.extensions_mut().remove::<diagnostics::Issues>() {
            site.logs
                .request_errors(issues, self.client(peer), head)
                .await;
        }
        if response.status().as_u16() == 444
            || (response.status() == StatusCode::REQUEST_TIMEOUT
                && response.extensions().get::<BodyReadFailed>().is_some())
        {
            self.closed_status
                .store(response.status().as_u16(), Ordering::Relaxed);
            return Err(io::Error::other("closing request without a response"));
        }
        if let Some(tunnel) = response.extensions_mut().remove::<Arc<websocket::Tunnel>>()
            && matches!(
                response.status(),
                StatusCode::SWITCHING_PROTOCOLS | StatusCode::OK
            )
        {
            let tunnel = Arc::try_unwrap(tunnel)
                .map_err(|_| io::Error::other("shared websocket handshake"))?;
            self.tunnel
                .set(tunnel)
                .map_err(|_| io::Error::other("duplicate websocket switch"))?;
            self.reuse.store(false, Ordering::Relaxed);
        }
        let incomplete = response.extensions_mut().remove::<exchange::Incomplete>();
        if let Some(prefix) = incomplete {
            let _ = self.incomplete.set(prefix.0);
        }
        if let Some(pending) = response.extensions_mut().remove::<proxy_body::Pending>() {
            let stream = pending.take()?;
            return Ok(response.map(|_| exchange::WireBody::Proxy(stream)));
        }
        Ok(response.map(|body| exchange::WireBody::Fixed {
            body,
            incomplete: incomplete.is_some(),
        }))
    }
}

async fn framed_request(
    stream: &mut impl Transport,
    pending: &mut Vec<u8>,
    draining: &mut watch::Receiver<()>,
    first: bool,
    site: &Site,
    peer: IpAddr,
) -> Option<(usize, usize)> {
    let read = read_request_head(stream, pending, draining, first);
    let default = site.routes.listener().default_files();
    let configured = site.routes.config.files()[default].client_header_timeout;
    let status = match timeout(configured.unwrap_or(HEAD_TIMEOUT), read).await {
        Ok(Ok(Some((end, length)))) => {
            let length = if site.routes.has_gateway || site.routes.body_limits {
                length
            } else {
                0
            };
            if length <= barbican_proxy::MAX_BODY {
                return Some((end, length));
            }
            StatusCode::PAYLOAD_TOO_LARGE
        }
        Ok(Ok(None)) => return None,
        Ok(Err(status)) => status,
        Err(_) => StatusCode::REQUEST_TIMEOUT,
    };
    reject_head(stream, site, peer, pending, status).await;
    None
}

// A reload retires keep-alive connections. An already accepted socket gets its
// first request within the header deadline, unless the whole process is quitting.
async fn process_shutdown(generation: &watch::Receiver<()>) {
    let mut changes = generation.clone();
    while changes.changed().await.is_ok() {}
}

async fn read_request_head(
    stream: &mut impl Transport,
    pending: &mut Vec<u8>,
    draining: &mut watch::Receiver<()>,
    first: bool,
) -> Result<Option<(usize, usize)>, StatusCode> {
    read_head(stream, pending, first.then_some(draining)).await
}

async fn reject_head(
    stream: &mut impl Transport,
    site: &Site,
    peer: IpAddr,
    pending: &[u8],
    status: StatusCode,
) {
    let detail = if status == StatusCode::REQUEST_TIMEOUT {
        "timed out while reading request headers"
    } else {
        "sent invalid request headers"
    };
    let logs = &site.logs;
    let default = site.routes.listener().default_files();
    logs.connection_info(default, peer, detail).await;
    if status != StatusCode::REQUEST_TIMEOUT
        || site.routes.config.files()[default]
            .client_header_timeout
            .is_none()
    {
        let _ = timeout(RESPONSE_TIMEOUT, reject(stream, status)).await;
    }
    logs.record(default, peer, pending, status.as_u16(), 0)
        .await;
}

// The scratch array lives on the polling thread, never in the suspended task.
fn read_ready<'a>(
    stream: &'a mut impl Transport,
    pending: &'a mut Vec<u8>,
) -> impl std::future::Future<Output = io::Result<usize>> + 'a {
    std::future::poll_fn(move |cx| {
        let mut scratch = [0; 512];
        let mut input = tokio::io::ReadBuf::new(&mut scratch);
        std::task::ready!(std::pin::Pin::new(&mut *stream).poll_read(cx, &mut input))?;
        pending.extend_from_slice(input.filled());
        std::task::Poll::Ready(Ok(input.filled().len()))
    })
}

async fn read_head(
    stream: &mut impl Transport,
    bytes: &mut Vec<u8>,
    first: Option<&watch::Receiver<()>>,
) -> Result<Option<(usize, usize)>, StatusCode> {
    let mut start = 0;
    loop {
        if let Some(offset) = bytes[start..].windows(4).position(|s| s == b"\r\n\r\n") {
            let end = start + offset + 4;
            let length = validate_framing(&bytes[..end])?;
            return Ok(Some((end, length)));
        }
        let previous = bytes.len();
        let room = 1024.min(MAX_HEAD_BYTES - previous);
        if room == 0 {
            return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
        }
        let mut input = (&mut *stream).take(room as u64);
        let read = input.read_buf(bytes);
        let n = if let Some(generation) = first.filter(|_| previous == 0) {
            tokio::select! {
                biased;
                () = process_shutdown(generation) => return Ok(None),
                result = read => result,
            }
        } else {
            read.await
        }
        .map_err(|_| StatusCode::BAD_REQUEST)?;
        if n == 0 {
            return if bytes.is_empty() {
                Ok(None)
            } else {
                Err(StatusCode::BAD_REQUEST)
            };
        }
        start = previous.saturating_sub(3);
    }
}

fn validate_framing(head: &[u8]) -> Result<usize, StatusCode> {
    let mut lines = head.split_inclusive(|&b| b == b'\n');
    let request_line = lines.next().ok_or(StatusCode::BAD_REQUEST)?;
    if request_line == b"\r\n" || !request_line.ends_with(b"\r\n") {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut content_length = None;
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
            if content_length.is_some()
                || length.is_empty()
                || !length.iter().all(u8::is_ascii_digit)
            {
                return Err(StatusCode::BAD_REQUEST);
            }
            content_length = Some(
                std::str::from_utf8(length)
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .ok_or(StatusCode::BAD_REQUEST)?,
            );
        }
    }
    Ok(content_length.unwrap_or(0))
}

async fn reject(stream: &mut impl Transport, status: StatusCode) -> io::Result<()> {
    let wire = format!(
        "HTTP/1.1 {status}\r\nServer: Barbican\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
    );
    stream.write_all(wire.as_bytes()).await?;
    stream.shutdown().await
}

fn persistent(request: &Request<Incoming>) -> bool {
    let tokens = request
        .headers()
        .get_all(CONNECTION)
        .iter()
        .flat_map(|v| v.as_bytes().split(|b| *b == b',').map(<[u8]>::trim_ascii));
    let mut persistent = request.version() != Version::HTTP_10;
    for token in tokens {
        if token.eq_ignore_ascii_case(b"close") {
            persistent = false;
            break;
        }
        if token.eq_ignore_ascii_case(b"keep-alive") {
            persistent = true;
        }
    }
    persistent
}

async fn handle(
    request: Request<Incoming>,
    site: Arc<Site>,
    reuse: &AtomicBool,
    within_budget: bool,
) -> StaticResponse {
    let mut response = match validate_request(&request, &site.routes) {
        Ok(authority) => {
            reuse.store(persistent(&request) && within_budget, Ordering::Relaxed);
            if let Some(reply) = site
                .challenges
                .response(&site, &request, authority.as_ref())
            {
                reply
            } else {
                let host = normalized_host(&site.routes, authority.as_ref());
                let listen = site.routes.listener().listen;
                let encrypted = site.tls.is_some();
                let (mut parts, incoming) = request.into_parts();
                if encrypted {
                    parts.extensions.insert(Encrypted);
                }
                let body_expected = parts
                    .headers
                    .get(CONTENT_LENGTH)
                    .is_some_and(|h| h.as_bytes().iter().any(|&b| b != b'0'))
                    || (parts.version == Version::HTTP_2
                        && !hyper::body::Body::is_end_stream(&incoming));
                let mut response = if body_expected
                    && (site.routes.body_limits
                        || (site.routes.client.admission && site.routes.has_gateway))
                {
                    parts.extensions.insert(error_page::AwaitUpload);
                    let mut upload = Some(incoming);
                    let response = read_response(parts, site, host, None, &mut upload).await;
                    if upload.is_some() || response.extensions().get::<BodyReadFailed>().is_some() {
                        reuse.store(false, Ordering::Relaxed);
                    }
                    response
                } else {
                    if body_expected
                        && (site.routes.has_gateway || parts.version == Version::HTTP_2)
                    {
                        if !site.routes.has_gateway {
                            return empty(StatusCode::BAD_REQUEST);
                        }
                        match read_upload(incoming, barbican_proxy::MAX_BODY, None).await {
                            Ok(body) => {
                                parts.extensions.insert(proxy::Payload(body));
                            }
                            Err(status) => {
                                reuse.store(false, Ordering::Relaxed);
                                let mut response = empty(status);
                                response
                                    .headers_mut()
                                    .insert(CONNECTION, HeaderValue::from_static("close"));
                                return response;
                            }
                        }
                    }
                    serve_file(parts, site, host).await
                };
                redirect::set_location(&mut response, listen, encrypted, authority.as_ref());
                response
            }
        }
        Err(status) => {
            let mut response = empty(status);
            let fields = site.routes.config.files();
            if site.logs.needs_scope || fields.iter().any(|f| f.response_headers.is_some()) {
                let mut scope = site.routes.listener().default_files();
                if let Ok(authority) = request_authority(&request) {
                    let host = normalized_host(&site.routes, authority.as_ref());
                    let uri = request.uri().clone();
                    let routes = site.routes.clone();
                    scope = tokio::task::spawn_blocking(move || {
                        let mut id = scope;
                        let _ = routes.resolve(&host, uri.path(), &mut id);
                        id
                    })
                    .await
                    .unwrap_or(scope);
                }
                static_policy::response_headers(&fields[scope], &mut response);
                if site.logs.needs_scope {
                    response.extensions_mut().insert(LogScope(scope));
                }
            }
            if status == StatusCode::METHOD_NOT_ALLOWED && request.method() != Method::CONNECT {
                response
                    .headers_mut()
                    .insert(ALLOW, HeaderValue::from_static("GET, HEAD"));
            }
            response
        }
    };
    if !reuse.load(Ordering::Relaxed) && response.status() != StatusCode::SWITCHING_PROTOCOLS {
        response
            .headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("close"));
    }
    response
}

fn normalized_host(routes: &Routes, authority: Option<&Authority>) -> String {
    if routes.needs_host() {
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

fn check_client_auth(
    peer: &TlsPeer,
    routes: &Routes,
    authority: Option<&Authority>,
) -> Result<(), StatusCode> {
    use barbican_config::ClientVerification;
    let listener = routes.listener();
    let host = authority.map(|a| a.host().trim_end_matches('.').to_ascii_lowercase());
    let index = listener
        .server_index(host.as_deref())
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let identity = listener
        .tls
        .get(index)
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
    let mode = identity.policy.client_auth.mode;
    if mode == ClientVerification::Off {
        return Ok(());
    }
    let negotiated = listener
        .server_index(peer.name.as_deref())
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if index != negotiated
        || (peer.name.is_some() && host.is_some() && peer.name.as_deref() != host.as_deref())
    {
        return Err(StatusCode::MISDIRECTED_REQUEST);
    }
    if mode == ClientVerification::Required && !peer.verified {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(())
}

fn validate_request(
    request: &Request<Incoming>,
    routes: &Routes,
) -> Result<Option<Authority>, StatusCode> {
    if request.method() == Method::CONNECT {
        return Err(if request.uri().authority().is_some() {
            StatusCode::BAD_REQUEST
        } else {
            StatusCode::METHOD_NOT_ALLOWED
        });
    }
    if representation::repeated_condition(request.headers()) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let authority = request_authority(request)?;
    if let Some(peer) = request.extensions().get::<TlsPeer>() {
        check_client_auth(peer, routes, authority.as_ref())?;
    }
    if routes.rewrites == routing::RewriteMode::None
        && !routes.client.admission
        && !routes.body_limits
        && !routes.has_gateway
        && !matches!(*request.method(), Method::GET | Method::HEAD)
    {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    if !routes.has_gateway
        && !routes.body_limits
        && request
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

#[derive(Clone, Copy)]
struct BodyReadFailed;

fn failed_upload(status: StatusCode) -> StaticResponse {
    let mut response = empty(status);
    response.extensions_mut().insert(BodyReadFailed);
    response
}

async fn read_upload(
    incoming: Incoming,
    maximum: usize,
    idle: Option<Duration>,
) -> Result<Bytes, StatusCode> {
    let mut body = Limited::new(incoming, maximum);
    let status = |error: Box<dyn std::error::Error + Send + Sync>| {
        if error.is::<http_body_util::LengthLimitError>() {
            StatusCode::PAYLOAD_TOO_LARGE
        } else {
            StatusCode::BAD_REQUEST
        }
    };
    let Some(interval) = idle else {
        return body
            .collect()
            .await
            .map(http_body_util::Collected::to_bytes)
            .map_err(status);
    };
    let mut data = Vec::new();
    let mut deadline = tokio::time::Instant::now() + interval;
    while let Some(frame) = tokio::time::timeout_at(deadline, body.frame())
        .await
        .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
    {
        if let Ok(chunk) = frame.map_err(status)?.into_data()
            && !chunk.is_empty()
        {
            data.extend_from_slice(&chunk);
            deadline = tokio::time::Instant::now() + interval;
        }
    }
    Ok(Bytes::from(data))
}

async fn serve_file(
    parts: hyper::http::request::Parts,
    site: Arc<Site>,
    host: String,
) -> StaticResponse {
    if !site.routes.has_gateway
        && !site.routes.client.admission
        && !site.routes.client.real_ip
        && site.routes.rewrites != routing::RewriteMode::ByRequest
        && parts.method == Method::GET
        && !representation::has_range_or_condition(&parts.headers)
    {
        // Origin-form paths start with '/', and a validated authority cannot contain '/'.
        let path = parts.uri.path_and_query().map_or("/", |pq| pq.as_str());
        let key = if site.routes.negotiates_gzip {
            Some(format!(
                "{}|{host}{path}",
                u8::from(static_policy::accepts_gzip(&parts))
            ))
        } else {
            site.routes.needs_host().then(|| format!("{host}{path}"))
        };
        #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
        if site.routes.rewrites == routing::RewriteMode::None
            && !site.routes.body_limits
            && let Some(delivery) =
                static_batch::submit(&site, key.as_deref().unwrap_or(path), &host, &parts)
            && let Some(response) = delivery.receive().await
        {
            return response;
        }
        let group = site.pending.join(key.as_deref().unwrap_or(path));
        group
            .get_or_init(|| {
                Box::pin(async {
                    read_response(
                        parts,
                        site,
                        host,
                        Some((Arc::clone(&group), key)),
                        &mut None,
                    )
                    .await
                })
            })
            .await;
        // The last consumer takes ownership of the response header map.
        return match Arc::try_unwrap(group) {
            Ok(cell) => cell.into_inner(),
            Err(shared) => shared.get().cloned(),
        }
        .unwrap_or_else(|| empty(StatusCode::INTERNAL_SERVER_ERROR));
    }
    read_response(parts, site, host, None, &mut None).await
}

struct Lookup {
    outcome: Result<StaticResponse, error_page::Work>,
    site: Arc<Site>,
    host: String,
    scope: usize,
    issues: diagnostics::Issues,
}

async fn initial_lookup(
    parts: hyper::http::request::Parts,
    site: Arc<Site>,
    host: String,
    group: Option<(Arc<tokio::sync::OnceCell<StaticResponse>>, Option<String>)>,
) -> Result<Lookup, StatusCode> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    if group.is_some() {
        tokio::task::yield_now().await;
    }
    // Let requests accumulate for the next fresh read while this key is busy.
    // Acquire the per-key gate first so other paths can use the disk permits.
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    let turn = if let Some((_, key)) = &group
        && site.responses.available_permits() <= RESPONSE_BUDGET - 3 * site.response_units as usize
    {
        let path = key
            .as_deref()
            .unwrap_or_else(|| parts.uri.path_and_query().map_or("/", |pq| pq.as_str()));
        Some(site.pending.read_gate(path).lock_owned().await)
    } else {
        None
    };
    if site.routes.has_gateway && site.routes.rewrites == routing::RewriteMode::None {
        let mut scope = site.routes.listener().default_files();
        if let Ok(resolved) = site.routes.resolve(&host, parts.uri.path(), &mut scope)
            && site.routes.config.files()[scope].proxy_pass.is_some()
        {
            // This route cannot redirect into a file lookup. Authentication and
            // upload processing still pass through the usual deferred work.
            let mut issues = diagnostics::Issues::default();
            let outcome =
                site.routes
                    .resolved_response(&host, parts, resolved, &mut scope, &mut issues);
            return Ok(Lookup {
                outcome,
                site,
                host,
                scope,
                issues,
            });
        }
    }
    let file_reads = Arc::clone(&site.file_reads);
    let lookup = move || {
        if let Some((group, key)) = group {
            site.pending.seal(
                key.as_deref()
                    .unwrap_or_else(|| parts.uri.path_and_query().map_or("/", |pq| pq.as_str())),
                &group,
            );
        }
        let mut scope = site.routes.listener().default_files();
        let mut issues = diagnostics::Issues::default();
        let routed = site.routes.response(&host, parts, &mut scope, &mut issues);
        Lookup {
            outcome: routed,
            site,
            host,
            scope,
            issues,
        }
    };
    let Ok(permit) = file_reads.acquire_owned().await else {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    };
    let Ok(result) = tokio::task::spawn_blocking(move || {
        let _read = permit;
        #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
        let _turn = turn;
        lookup()
    })
    .await
    else {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    };
    Ok(result)
}

async fn read_response(
    parts: hyper::http::request::Parts,
    site: Arc<Site>,
    host: String,
    group: Option<(Arc<tokio::sync::OnceCell<StaticResponse>>, Option<String>)>,
    upload: &mut Option<Incoming>,
) -> StaticResponse {
    let origin = parts.extensions.get::<watch::Sender<bool>>().cloned();
    // Let runnable GETs join before the blocking worker seals this disk read.
    // The Debian comparison found a sustained gain on x86-64.
    let Lookup {
        mut outcome,
        site,
        host,
        mut scope,
        mut issues,
    } = match initial_lookup(parts, site, host, group).await {
        Ok(lookup) => lookup,
        Err(status) => return empty(status),
    };
    let response = loop {
        let next = match outcome {
            Ok(response) => break response,
            Err(error_page::Work::Backend(upstream)) => {
                if let Some(tx) = &origin {
                    tx.send_replace(true);
                }
                // Only gateway requests need the origin protocol state.
                let (response, resume) = Box::pin(upstream.execute(&site, scope)).await;
                if let Some(tx) = &origin {
                    tx.send_replace(false);
                }
                let Some(resume) = resume else {
                    break response;
                };
                Box::new(error_page::Deferred::after_response(resume, response))
            }
            Err(error_page::Work::Authenticate(policy, resume)) => {
                match resume.authenticate(policy).await {
                    Ok(checked) => checked,
                    Err(status) => break empty(status),
                }
            }
            Err(error_page::Work::Upload(mut resume)) => {
                let Some(incoming) = upload.take() else {
                    break empty(StatusCode::INTERNAL_SERVER_ERROR);
                };
                let files = &site.routes.config.files()[scope];
                let max = files
                    .client_max_body_size
                    .unwrap_or(barbican_proxy::MAX_BODY);
                match read_upload(incoming, max, files.client_body_timeout).await {
                    Ok(bytes) => {
                        resume.attach_body(bytes);
                        resume
                    }
                    Err(status) => break failed_upload(status),
                }
            }
        };
        let Ok(permit) = Arc::clone(&site.file_reads).acquire_owned().await else {
            break empty(StatusCode::SERVICE_UNAVAILABLE);
        };
        let routes = site.routes.clone();
        let host = host.clone();
        let next = tokio::task::spawn_blocking(move || {
            let _read = permit;
            let next = next.apply(&routes, &host, &mut scope, &mut issues);
            (next, scope, issues)
        })
        .await;
        let Ok(result) = next else {
            return empty(StatusCode::INTERNAL_SERVER_ERROR);
        };
        (outcome, scope, issues) = result;
    };
    finish_response(&site, scope, issues, response)
}

fn finish_response(
    site: &Site,
    scope: usize,
    issues: diagnostics::Issues,
    mut response: StaticResponse,
) -> StaticResponse {
    static_policy::response_headers(&site.routes.config.files()[scope], &mut response);
    if !issues.0.is_empty() {
        response.extensions_mut().insert(issues);
    }
    if site.logs.needs_scope {
        response.extensions_mut().insert(LogScope(scope));
    }
    response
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
            (64, Ok(0)),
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
            ("", Ok(0)),
            ("Content-Length: 0\r\n", Ok(0)),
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
    fn static_and_gateway_responses_share_the_same_capacity() {
        let root = support::TempDir::new();
        let routes = |location| {
            let text = format!(
                "events {{}} http {{ server {{ listen 127.0.0.1:18081; root .; {location} }} }}"
            );
            let ast = barbican_config::parse(std::path::Path::new("local.conf"), text.as_bytes())
                .unwrap();
            let config = barbican_config::compile_static(&ast.directives, root.path()).unwrap();
            Routes::open(config, None).unwrap()
        };
        let files = routes("");
        let proxy = routes("location / { proxy_pass http://127.0.0.1:18082; }");
        let ordinary = response_units(&proxy, false);
        assert_eq!(ordinary, response_units(&files, true));
        assert_eq!(RESPONSE_BUDGET / ordinary as usize, 32);
        let static_cost = response_units(&files, false);
        let static_count = if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
            20
        } else {
            32
        };
        let pool = Semaphore::new(RESPONSE_BUDGET);
        let occupied = pool.try_acquire_many(static_count * static_cost).unwrap();
        assert_eq!(pool.available_permits(), 0);
        assert!(pool.try_acquire_many(ordinary).is_err());
        drop(occupied);
        assert_eq!(pool.available_permits(), RESPONSE_BUDGET);
    }

    #[test]
    fn queued_gets_survive_cancellation_and_keep_range_and_file_replacements_independent() {
        let root = support::TempDir::new();
        root.write("photo.jpg", b"first");
        let ast = barbican_config::parse(
            std::path::Path::new("local.conf"),
            b"error_log stderr; events {} http { access_log off; server { listen 127.0.0.1:18081; root .; } }",
        )
        .unwrap();
        let config = barbican_config::compile_static(&ast.directives, root.path()).unwrap();
        let site = Arc::new(Site {
            challenges: acme_http::Challenges::default(),
            tls: None,
            logs: Arc::new(access::Logs::open(&config).unwrap()),
            routes: Routes::open(config, None).unwrap(),
            file_reads: Arc::new(Semaphore::new(1)),
            responses: Arc::new(Semaphore::new(RESPONSE_BUDGET)),
            response_units: DEFAULT_RESPONSE_UNITS,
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
        tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .build()
            .unwrap()
            .block_on(async {
                for saturated in [true, false] {
                    root.write("photo.jpg", b"first");
                    let occupied = if saturated {
                        Some(site.file_reads.acquire().await.unwrap())
                    } else {
                        None
                    };
                    let (release, parked) = std::sync::mpsc::channel();
                    let worker = tokio::task::spawn_blocking(move || parked.recv().unwrap());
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
                    release.send(()).unwrap();
                    worker.await.unwrap();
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
                }
            });
    }
}
