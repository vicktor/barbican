//! ALPN-selected HTTP/2 with stream-local request routing and bounded admission.
use super::{
    HEAD_TIMEOUT, IDLE_TIMEOUT, MAX_HEADERS, MAX_REQUESTS, RESPONSE_TIMEOUT, Reply, Site, TlsPeer,
    access, exchange,
};
use hyper::{
    Request, Response, StatusCode,
    body::{Body, Bytes, Frame, Incoming, SizeHint},
    header::{HOST, HeaderValue},
};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use std::{
    collections::BTreeMap,
    io,
    net::IpAddr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
};
use tokio::{
    net::TcpStream,
    sync::{OwnedSemaphorePermit, watch},
    time::{Instant, sleep_until},
};

struct Activity {
    count: usize,
    idle: Instant,
    streams: BTreeMap<usize, Instant>,
}
impl Activity {
    fn deadline(&self) -> Instant {
        self.streams.values().copied().min().unwrap_or(self.idle)
    }
}
struct Stream {
    id: usize,
    activity: watch::Sender<Activity>,
}
impl Stream {
    fn new(activity: watch::Sender<Activity>) -> io::Result<Self> {
        let mut id = None;
        activity.send_modify(|s| {
            if s.count < MAX_REQUESTS {
                s.count += 1;
                id = Some(s.count);
                s.streams.insert(s.count, Instant::now() + RESPONSE_TIMEOUT);
            }
        });
        Ok(Self {
            id: id.ok_or_else(|| io::Error::other("HTTP/2 request limit"))?,
            activity,
        })
    }
    fn progress(&self) {
        self.activity.send_modify(|s| {
            s.streams.insert(self.id, Instant::now() + RESPONSE_TIMEOUT);
        });
    }
}
impl Drop for Stream {
    fn drop(&mut self) {
        self.activity.send_modify(|s| {
            s.streams.remove(&self.id);
            s.idle = Instant::now() + IDLE_TIMEOUT;
        });
    }
}

pub(super) async fn serve(
    stream: &mut barbican_tls::TlsStream<TcpStream>,
    site: Arc<Site>,
    peer: std::net::SocketAddr,
    mut drain: watch::Receiver<()>,
    identity: TlsPeer,
) {
    let default = site.routes.listener().default_files();
    let initial = site.routes.config.files()[default]
        .client_header_timeout
        .unwrap_or(HEAD_TIMEOUT);
    let (activity, mut changes) = watch::channel(Activity {
        count: 0,
        idle: Instant::now() + initial,
        streams: BTreeMap::new(),
    });
    let service = hyper::service::service_fn(move |request| {
        respond(
            request,
            Arc::clone(&site),
            peer,
            identity.clone(),
            activity.clone(),
        )
    });
    let mut builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
    builder
        .timer(TokioTimer::new())
        .max_concurrent_streams(16)
        .max_header_list_size(8192)
        .max_send_buf_size(32 * 1024)
        .max_frame_size(16384)
        .max_pending_accept_reset_streams(16)
        .max_local_error_reset_streams(32);
    let conn = builder.serve_connection(TokioIo::new(stream), service);
    tokio::pin!(conn);
    let mut retiring = false;
    loop {
        let (limit, deadline) = {
            let s = changes.borrow_and_update();
            (s.count >= MAX_REQUESTS, s.deadline())
        };
        if limit && !retiring {
            conn.as_mut().graceful_shutdown();
            retiring = true;
        }
        tokio::select! {
            _ = &mut conn => return,
            _ = drain.changed(), if !retiring => {conn.as_mut().graceful_shutdown();retiring=true;}
            observed = changes.changed() => if observed.is_err() {return;},
            ()=sleep_until(deadline)=>return,
        }
    }
}

fn normalize(req: &mut Request<Incoming>) -> Result<(), StatusCode> {
    if req.method() == hyper::Method::CONNECT {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    if req.uri().scheme_str() != Some("https") || req.headers().len() > MAX_HEADERS {
        return Err(StatusCode::BAD_REQUEST);
    }
    let authority = req
        .uri()
        .authority()
        .ok_or(StatusCode::BAD_REQUEST)?
        .as_str();
    if let Some(host) = req.headers().get(HOST) {
        if !authority.eq_ignore_ascii_case(host.to_str().map_err(|_| StatusCode::BAD_REQUEST)?) {
            return Err(StatusCode::BAD_REQUEST);
        }
    } else {
        let host = HeaderValue::from_str(authority).map_err(|_| StatusCode::BAD_REQUEST)?;
        req.headers_mut().insert(HOST, host);
    }
    let path = req
        .uri()
        .path_and_query()
        .filter(|p| p.path().starts_with('/'))
        .ok_or(StatusCode::BAD_REQUEST)?
        .clone();
    *req.uri_mut() = hyper::Uri::from(path);
    Ok(())
}

fn log_head(req: &Request<Incoming>) -> Vec<u8> {
    let path = req.uri().path_and_query().map_or("/", |p| p.as_str());
    let mut head = format!("{} {path} HTTP/2.0\r\n", req.method()).into_bytes();
    for (name, value) in req.headers() {
        head.extend_from_slice(name.as_str().as_bytes());
        head.extend_from_slice(b": ");
        head.extend_from_slice(value.as_bytes());
        head.extend_from_slice(b"\r\n");
    }
    head
}

async fn respond(
    mut req: Request<Incoming>,
    site: Arc<Site>,
    address: std::net::SocketAddr,
    identity: TlsPeer,
    activity: watch::Sender<Activity>,
) -> io::Result<Response<StreamBody>> {
    let peer = address.ip();
    let stream = Stream::new(activity)?;
    let permit = Arc::clone(&site.responses)
        .acquire_many_owned(site.response_units)
        .await
        .map_err(io::Error::other)?;
    let timing = site.routes.has_gateway.then(exchange::Timing::new);
    if let Some(timing) = &timing {
        timing.attach(req.extensions_mut());
    }
    let head = log_head(&req);
    let scope = AtomicUsize::new(site.routes.listener().default_files());
    let reply = Reply::new(&site, peer);
    req.extensions_mut().insert(identity);
    let mut response = match normalize(&mut req) {
        Ok(()) => match reply.serve(req, &site, address, &head, &scope, true).await {
            Ok(response) => response,
            Err(error) => {
                site.logs
                    .record(
                        scope.load(Ordering::Relaxed),
                        reply.client(peer),
                        &head,
                        reply.logged_status(0, false),
                        0,
                    )
                    .await;
                return Err(error);
            }
        },
        Err(status) => super::empty(status).map(|body| exchange::WireBody::Fixed {
            body,
            incomplete: false,
        }),
    };
    for key in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "upgrade",
    ] {
        response.headers_mut().remove(key);
    }
    *response.version_mut() = hyper::Version::HTTP_2;
    let status = response.status().as_u16();
    let log = site.logs.has_access.then(|| Log {
        logs: Arc::clone(&site.logs),
        scope: scope.load(Ordering::Relaxed),
        peer: reply.client(peer),
        head,
        status,
    });
    Ok(response.map(|body| StreamBody {
        body,
        _connection: reply.connection,
        stream,
        permit: Some(permit),
        log,
        bytes: 0,
        remainder: Bytes::new(),
        timing,
    }))
}

struct Log {
    logs: Arc<access::Logs>,
    scope: usize,
    peer: IpAddr,
    head: Vec<u8>,
    status: u16,
}
struct StreamBody {
    _connection: Option<super::ConnectionSlot>,
    body: exchange::WireBody,
    stream: Stream,
    permit: Option<OwnedSemaphorePermit>,
    log: Option<Log>,
    bytes: usize,
    remainder: Bytes,
    timing: Option<exchange::Timing>,
}
impl Body for StreamBody {
    type Data = Bytes;
    type Error = io::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        if let Some(timing) = &self.timing {
            timing.pressure.send_replace(false);
        }
        if self.remainder.is_empty() {
            match Pin::new(&mut self.body).poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                    Ok(data) => self.remainder = data,
                    Err(frame) => return Poll::Ready(Some(Ok(frame))),
                },
                result => return result,
            }
        }
        let count = self.remainder.len().min(16384);
        self.bytes += count;
        self.stream.progress();
        if let Some(timing) = &self.timing {
            timing.pressure.send_replace(true);
        }
        Poll::Ready(Some(Ok(Frame::data(self.remainder.split_to(count)))))
    }
    fn is_end_stream(&self) -> bool {
        self.remainder.is_empty() && self.body.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        let mut hint = self.body.size_hint();
        if let Some(n) = hint.exact() {
            hint.set_exact(n + self.remainder.len() as u64);
        }
        hint
    }
}
impl Drop for StreamBody {
    fn drop(&mut self) {
        if let Some(log) = self.log.take() {
            let bytes = self.bytes;
            let permit = self.permit.take();
            tokio::spawn(async move {
                log.logs
                    .record(log.scope, log.peer, &log.head, log.status, bytes)
                    .await;
                drop(permit);
            });
        }
    }
}
