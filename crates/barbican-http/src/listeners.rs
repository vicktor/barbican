//! Prepare a whole socket set and multiplex acceptance under one admission budget.
use crate::{ServeError, Site};
use std::{collections::HashMap, future::poll_fn, io, net::SocketAddr, sync::Arc, task::Poll};
use tokio::net::{TcpListener, TcpStream};

pub(super) struct Bound {
    pub(super) socket: Arc<TcpListener>,
    pub(super) target: Target,
}

#[derive(Clone)]
pub(super) enum Target {
    Http(Arc<Site>),
    Tcp(Arc<StreamEndpoint>),
}

pub(super) struct StreamEndpoint {
    pub(super) config: barbican_config::StreamServer,
    pub(super) zones: Arc<[Arc<barbican_limits::ConnectionZone>]>,
}
impl std::ops::Deref for StreamEndpoint {
    type Target = barbican_config::StreamServer;
    fn deref(&self) -> &Self::Target {
        &self.config
    }
}
impl StreamEndpoint {
    pub(super) fn admit(
        &self,
        ip: std::net::IpAddr,
    ) -> Result<Option<super::routing::ConnectionPermits>, ()> {
        if self.limits.is_empty() {
            return Ok(None);
        }
        super::routing::ConnectionPermits::acquire(&self.limits, &self.zones, ip)
            .map(Some)
            .ok_or(())
    }
}

impl Target {
    pub(super) fn address(&self) -> SocketAddr {
        match self {
            Self::Http(s) => s.routes.listener().listen,
            Self::Tcp(s) => s.listen,
        }
    }
    pub(super) fn backlog(&self) -> Option<i32> {
        match self {
            Self::Http(s) => s.routes.listener().listen_backlog,
            Self::Tcp(_) => None,
        }
    }
}

fn set_backlog(listener: &TcpListener, configured: Option<i32>) -> io::Result<()> {
    let default = if cfg!(target_os = "macos") { -1 } else { 511 };
    Ok(rustix::net::listen(
        listener,
        configured.unwrap_or(default),
    )?)
}

pub(super) type Prebound = HashMap<SocketAddr, std::net::TcpListener>;

pub(super) async fn prepare(
    targets: &[Target],
    previous: &[Bound],
    mut prebound: Prebound,
    activated: Option<SocketAddr>,
) -> Result<Vec<Bound>, ServeError> {
    if activated.is_some_and(|addr| !targets.iter().any(|s| s.address() == addr)) {
        return Err(io::Error::other(
            "activated listener differs from configured listen addresses",
        )
        .into());
    }
    let old: HashMap<_, _> = previous.iter().map(|b| (b.target.address(), b)).collect();
    let mut listeners = Vec::with_capacity(targets.len());
    for target in targets {
        let addr = target.address();
        let socket = if let Some(current) = old.get(&addr) {
            Arc::clone(&current.socket)
        } else {
            let socket = if let Some(socket) = prebound.remove(&addr) {
                socket.set_nonblocking(true)?;
                TcpListener::from_std(socket)?
            } else {
                TcpListener::bind(addr).await?
            };
            if Some(addr) != activated || target.backlog().is_some() {
                set_backlog(&socket, target.backlog())?;
            }
            Arc::new(socket)
        };
        listeners.push(Bound {
            socket,
            target: target.clone(),
        });
    }
    if !prebound.is_empty() {
        return Err(io::Error::other("prebound listener differs from configuration").into());
    }
    Ok(listeners)
}

pub(super) fn update_backlogs(
    previous: &[Bound],
    next: &[Bound],
    activated: Option<SocketAddr>,
) -> io::Result<()> {
    let old: HashMap<_, _> = previous
        .iter()
        .map(|b| (b.target.address(), b.target.backlog()))
        .collect();
    let mut changed = Vec::new();
    // Update the inherited socket last: its original queue can be manager-defined.
    let ordered = next
        .iter()
        .filter(|b| Some(b.target.address()) != activated)
        .chain(
            next.iter()
                .filter(|b| Some(b.target.address()) == activated),
        );
    for bound in ordered {
        if let Some(&prior) = old.get(&bound.target.address())
            && prior != bound.target.backlog()
        {
            if let Err(error) = set_backlog(&bound.socket, bound.target.backlog()) {
                for (socket, backlog) in changed {
                    set_backlog(socket, backlog)?;
                }
                return Err(error);
            }
            changed.push((bound.socket.as_ref(), prior));
        }
    }
    Ok(())
}

pub(super) async fn accept(
    listeners: &[Bound],
    start: usize,
) -> io::Result<(usize, TcpStream, SocketAddr)> {
    poll_fn(|cx| {
        for idx in (start..listeners.len()).chain(0..start) {
            if let Poll::Ready(result) = listeners[idx].socket.poll_accept(cx) {
                return Poll::Ready(result.map(|(socket, peer)| (idx, socket, peer)));
            }
        }
        Poll::Pending
    })
    .await
}
