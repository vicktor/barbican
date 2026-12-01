//! Coordinate management calls with the daemon's serialized generation transitions.
use barbican_control::rpc::{Call, Endpoint, Operation, Outcome, SOCKET_ENV};
use std::io;

pub(super) struct Control {
    endpoint: Option<Endpoint>,
    pending: Option<Call>,
    generation: u64,
    auto_renew: bool,
}

impl Control {
    pub(super) fn start(cli: bool, successor: bool, auto_renew: bool) -> io::Result<Self> {
        let endpoint = if cli {
            std::env::var_os(SOCKET_ENV)
                .map(|p| Endpoint::bind(p.into()))
                .transpose()?
        } else {
            None
        };
        let predecessor = successor
            .then(rustix::process::getppid)
            .flatten()
            .map(|p| p.as_raw_pid().cast_unsigned());
        if let Some(server) = &endpoint {
            server.publish(predecessor)?;
        }
        Ok(Self {
            endpoint,
            pending: None,
            generation: 1,
            auto_renew,
        })
    }

    pub(super) async fn receive(&mut self) -> Option<Call> {
        match &mut self.endpoint {
            Some(server) => server.receive().await,
            None => std::future::pending().await,
        }
    }

    pub(super) fn dispatch(
        &mut self,
        call: Call,
        sites: &[std::sync::Arc<super::Site>],
        busy: bool,
    ) -> bool {
        let Some(server) = &self.endpoint else {
            return false;
        };
        match &call.operation {
            Operation::PublishHttp { name, token, value } => {
                let allowed = !busy
                    && sites.iter().any(|site| {
                        site.tls.is_none() && site.routes.listener().named_server(name).is_some()
                    });
                let accepted = allowed
                    && sites[0]
                        .challenges
                        .publish(name, token, value, call.lifetime.clone());
                call.finish(
                    server.instance(),
                    self.generation,
                    self.auto_renew,
                    if accepted {
                        Outcome::Success
                    } else {
                        Outcome::Rejected
                    },
                );
            }
            Operation::Status => call.finish(
                server.instance(),
                self.generation,
                self.auto_renew,
                Outcome::Success,
            ),
            Operation::Reload if busy => {
                call.finish(
                    server.instance(),
                    self.generation,
                    self.auto_renew,
                    Outcome::Busy,
                );
            }
            Operation::Reload => {
                self.pending = Some(call);
                return true;
            }
        }
        false
    }

    pub(super) fn complete(&mut self, success: bool, auto_renew: bool) {
        self.auto_renew = auto_renew;
        if success {
            self.generation = self.generation.saturating_add(1);
        }
        if let (Some(call), Some(server)) = (self.pending.take(), &self.endpoint) {
            call.finish(
                server.instance(),
                self.generation,
                self.auto_renew,
                if success {
                    Outcome::Success
                } else {
                    Outcome::ReloadFailed
                },
            );
        }
    }

    pub(super) fn reclaim(&self) -> io::Result<()> {
        if let Some(server) = &self.endpoint {
            server.publish(None)?;
        }
        Ok(())
    }
}
