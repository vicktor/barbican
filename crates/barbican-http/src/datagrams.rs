//! Receive from the listener set without losing a datagram across a control event.
use super::listeners::StreamEndpoint;
use barbican_config::StreamRoute;
use std::{collections::HashMap, future::poll_fn, io, net::SocketAddr, sync::Arc, task::Poll};
use tokio::{
    io::ReadBuf,
    net::UdpSocket,
    sync::{Semaphore, mpsc},
};
type Clients = HashMap<SocketAddr, mpsc::Sender<Vec<u8>>>;

pub(super) struct Bound {
    config: Arc<StreamEndpoint>,
    socket: Arc<UdpSocket>,
    clients: Arc<std::sync::Mutex<Clients>>,
}

pub(super) async fn prepare(
    servers: &[Arc<StreamEndpoint>],
    previous: &[Bound],
) -> io::Result<Vec<Bound>> {
    let mut listeners = Vec::new();
    for config in servers {
        let (socket, clients) =
            if let Some(old) = previous.iter().find(|b| b.config.listen == config.listen) {
                (Arc::clone(&old.socket), Arc::clone(&old.clients))
            } else {
                (
                    Arc::new(UdpSocket::bind(config.listen).await?),
                    Arc::default(),
                )
            };
        listeners.push(Bound {
            config: Arc::clone(config),
            socket,
            clients,
        });
    }
    Ok(listeners)
}

pub(super) async fn accept(listeners: &mut [Bound], budget: &Arc<Semaphore>) -> io::Result<()> {
    let mut bytes = vec![0; 65535];
    let mut start = 0;
    loop {
        let mut buf = ReadBuf::new(&mut bytes);
        let (index, peer) = poll_fn(|cx| {
            for i in (start..listeners.len()).chain(0..start) {
                if let Poll::Ready(result) = listeners[i].socket.poll_recv_from(cx, &mut buf) {
                    return Poll::Ready(result.map(|addr| (i, addr)));
                }
            }
            Poll::Pending
        })
        .await?;
        start = (index + 1) % listeners.len();
        listeners[index].receive(peer, buf.filled(), budget)?;
    }
}

impl Bound {
    fn receive(&self, peer: SocketAddr, data: &[u8], budget: &Arc<Semaphore>) -> io::Result<()> {
        if self
            .config
            .access
            .as_ref()
            .is_some_and(|a| !a.permits(peer.ip()))
        {
            return Ok(());
        }
        let mut clients = self
            .clients
            .lock()
            .map_err(|_| io::Error::other("UDP client registry unavailable"))?;
        if let Some(sender) = clients.get(&peer)
            && !sender.is_closed()
        {
            if let Ok(permit) = sender.try_reserve() {
                permit.send(data.to_vec());
            }
            return Ok(());
        }
        clients.retain(|_, tx| !tx.is_closed());
        let Ok(permit) = Arc::clone(budget).try_acquire_owned() else {
            return Ok(());
        };
        let Ok(limits) = self.config.admit(peer.ip()) else {
            return Ok(());
        };
        let StreamRoute::Fixed(origin) = self.config.upstream else {
            return Err(io::Error::other("UDP requires a fixed origin"));
        };
        let (tx, rx) = mpsc::channel(2);
        let first = data.to_vec();
        clients.insert(peer, tx);
        let socket = Arc::clone(&self.socket);
        let idle = self.config.timeout;
        tokio::spawn(async move {
            let _slot = (permit, limits);
            if let Err(error) =
                barbican_stream::datagrams(socket, peer, origin, idle, first, rx).await
            {
                tracing::debug!(%error,"UDP session ended");
            }
        });
        Ok(())
    }
}
