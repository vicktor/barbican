//! Idle local PHP-FPM connections for one named upstream in a serving generation.
use barbican_config::{FastcgiEndpoint, Keepalive};
use barbican_fastcgi::{Error, Params, Reply};
use std::{
    collections::VecDeque,
    io,
    sync::{Arc, Mutex, MutexGuard, Weak},
};
use tokio::{
    net::{TcpStream, UnixStream},
    task::AbortHandle,
    time::Instant,
};

enum Socket {
    Tcp(TcpStream),
    Unix(UnixStream),
}

impl Socket {
    async fn connect(endpoint: &FastcgiEndpoint) -> io::Result<Self> {
        Ok(match endpoint {
            FastcgiEndpoint::Tcp(address) => Self::Tcp(TcpStream::connect(address).await?),
            FastcgiEndpoint::Unix(path) => Self::Unix(UnixStream::connect(path).await?),
        })
    }

    fn quiet(&self) -> bool {
        let mut byte = [0];
        let result = match self {
            Self::Tcp(s) => s.try_read(&mut byte),
            Self::Unix(s) => s.try_read(&mut byte),
        };
        result.is_err_and(|e| e.kind() == io::ErrorKind::WouldBlock)
    }
}

struct Connection {
    socket: Socket,
    created: Instant,
    requests: u64,
}

#[derive(Default)]
struct Idle {
    retired: bool,
    sockets: VecDeque<(Instant, Connection)>,
    expiry: Option<AbortHandle>,
}

pub(super) struct Cache {
    limits: Keepalive,
    idle: Mutex<Idle>,
}

impl Cache {
    pub(super) fn new(limits: Keepalive) -> Arc<Self> {
        Arc::new(Self {
            limits,
            idle: Mutex::default(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Idle> {
        self.idle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn retire(&self) {
        let mut idle = self.lock();
        idle.retired = true;
        idle.sockets.clear();
        if let Some(task) = idle.expiry.take() {
            task.abort();
        }
    }

    fn take(&self) -> Option<Connection> {
        let mut idle = self.lock();
        while let Some((since, conn)) = idle.sockets.pop_back() {
            if since.elapsed() < self.limits.idle && conn.socket.quiet() {
                return Some(conn);
            }
        }
        None
    }

    fn store(self: &Arc<Self>, conn: Connection) {
        if conn.requests >= self.limits.requests
            || conn.created.elapsed() >= self.limits.age
            || self.limits.idle.is_zero()
        {
            return;
        }
        let mut idle = self.lock();
        if idle.retired {
            return;
        }
        if idle.sockets.len() == self.limits.capacity {
            idle.sockets.pop_front();
        }
        idle.sockets.push_back((Instant::now(), conn));
        if idle.expiry.is_none() {
            idle.expiry = Some(tokio::spawn(Self::expire(Arc::downgrade(self))).abort_handle());
        }
    }

    async fn expire(weak: Weak<Self>) {
        loop {
            let delay = {
                let Some(cache) = weak.upgrade() else { return };
                let mut idle = cache.lock();
                while idle
                    .sockets
                    .front()
                    .is_some_and(|(t, _)| t.elapsed() >= cache.limits.idle)
                {
                    idle.sockets.pop_front();
                }
                let Some((since, _)) = idle.sockets.front() else {
                    idle.expiry = None;
                    return;
                };
                cache.limits.idle.saturating_sub(since.elapsed())
            };
            tokio::time::sleep(delay).await;
        }
    }
}

impl Drop for Cache {
    fn drop(&mut self) {
        if let Some(task) = self.lock().expiry.take() {
            task.abort();
        }
    }
}

pub(super) async fn execute(
    endpoint: &FastcgiEndpoint,
    cache: Option<&Arc<Cache>>,
    params: &Params,
    body: &[u8],
    head: bool,
    keep: bool,
) -> Result<Reply, Error> {
    let mut conn = match cache.and_then(|cache| cache.take()) {
        Some(ready) => ready,
        None => Connection {
            socket: Socket::connect(endpoint).await?,
            created: Instant::now(),
            requests: 0,
        },
    };
    let reply = match &mut conn.socket {
        Socket::Tcp(s) => barbican_fastcgi::exchange(s, params, body, head, keep).await?,
        Socket::Unix(s) => barbican_fastcgi::exchange(s, params, body, head, keep).await?,
    };
    if keep && let Some(cache) = cache {
        conn.requests += 1;
        cache.store(conn);
    }
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn failed_post_is_never_replayed_or_returned_to_the_cache() {
        let dir = crate::support::TempDir::new();
        let path = dir.path().join("fpm.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let cache = Cache::new(Keepalive {
            capacity: 1,
            requests: 100,
            idle: Duration::from_secs(60),
            age: Duration::from_secs(60),
        });
        let (client, mut origin) = UnixStream::pair().unwrap();
        cache.store(Connection {
            socket: Socket::Unix(client),
            created: Instant::now(),
            requests: 1,
        });
        let backend = async {
            // BEGIN_REQUEST, empty PARAMS, stdin record with the POST body, empty stdin.
            let mut request = [0; 44];
            origin.read_exact(&mut request).await.unwrap();
            assert_eq!(&request[32..36], b"POST");
            drop(origin);
        };
        let endpoint = FastcgiEndpoint::Unix(path);
        let params = Params::default();
        let ((), outcome) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(
                backend,
                execute(&endpoint, Some(&cache), &params, b"POST", false, true)
            )
        })
        .await
        .unwrap();
        assert!(outcome.is_err());
        assert!(cache.take().is_none());
        assert!(
            tokio::time::timeout(Duration::from_millis(20), listener.accept())
                .await
                .is_err()
        );
    }
}
