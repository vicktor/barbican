//! Poll three plaintext static connections on one task to coalesce file-worker wakeups.
use super::{Site, routing::RewriteMode, serve_connection};
use std::{net::SocketAddr, sync::Arc};
use tokio::{
    net::TcpStream,
    sync::{OwnedSemaphorePermit, oneshot, watch},
};

pub(super) fn eligible(site: &Site) -> bool {
    site.tls.is_none()
        && !site.routes.has_gateway
        && !site.routes.client.admission
        && !site.routes.client.real_ip
        && !site.routes.body_limits
        && site.routes.rewrites == RewriteMode::None
        && !site.routes.listener().proxy_protocol
}

struct Connection {
    stream: TcpStream,
    site: Arc<Site>,
    peer: SocketAddr,
    draining: watch::Receiver<()>,
    permit: OwnedSemaphorePermit,
}

impl Connection {
    async fn serve(self) {
        let _connection = self.permit;
        serve_connection(self.stream, self.site, self.peer, self.draining).await;
    }
}

async fn serve_next(slot: oneshot::Receiver<Connection>) {
    if let Ok(connection) = slot.await {
        connection.serve().await;
    }
}

#[derive(Default)]
pub(super) struct Groups {
    spare: Vec<oneshot::Sender<Connection>>,
}

impl Groups {
    pub(super) fn spawn(
        &mut self,
        stream: TcpStream,
        site: Arc<Site>,
        peer: SocketAddr,
        draining: watch::Receiver<()>,
        permit: OwnedSemaphorePermit,
    ) {
        let mut connection = Connection {
            stream,
            site,
            peer,
            draining,
            permit,
        };
        if let Some(slot) = self.spare.pop() {
            match slot.send(connection) {
                Ok(()) => return,
                Err(returned) => connection = returned,
            }
        }
        // The first connection starts immediately. Dropping the accept loop closes
        // unfilled slots while established connections finish their own drain.
        let (second, next) = oneshot::channel();
        let (third, last) = oneshot::channel();
        self.spare.extend([third, second]);
        tokio::spawn(async move {
            tokio::join!(connection.serve(), serve_next(next), serve_next(last));
        });
    }
}
