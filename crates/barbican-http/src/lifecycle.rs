//! Prepare and switch a foreground generation with all of its listeners.
use super::{
    MAX_FILE_READS, RESPONSE_BUDGET, ServeError, Site, accept_connections, access::Logs,
    connection_limit, pending::PendingGets, privileged, routing::Routes,
};
use super::{admin_control::Control, systemd::Manager};
use barbican_config::{LogLevel, StaticConfig};
use barbican_control::PidFile;
use std::{io, net::SocketAddr, path::PathBuf, sync::Arc};
use tokio::{
    runtime::Builder,
    signal::unix::{SignalKind, signal},
    sync::{Semaphore, watch},
    task::JoinSet,
};

type PolicySender = watch::Sender<barbican_config::AcmePolicy>;

struct Generation {
    acme: barbican_config::AcmePolicy,
    logs: Arc<Logs>,
    pid_path: PathBuf,
    sites: Vec<Arc<Site>>,
    targets: Vec<super::listeners::Target>,
    datagrams: Vec<Arc<super::listeners::StreamEndpoint>>,
    routes: Routes,
    reads: Arc<Semaphore>,
    responses: Arc<Semaphore>,
    challenges: super::acme_http::Challenges,
}

impl Generation {
    fn connection_limit(&self) -> usize {
        connection_limit(
            self.routes.root_count
                + barbican_config::MAX_FASTCGI_IDLE
                + self.logs.file_count()
                + self.targets.len()
                + self.datagrams.len(),
        )
    }

    fn prepare(
        config: StaticConfig,
        previous: Option<&Routes>,
        challenges: &super::acme_http::Challenges,
        reads: &Arc<Semaphore>,
        responses: &Arc<Semaphore>,
    ) -> Result<Self, ServeError> {
        let mut addresses = std::collections::HashSet::new();
        if config
            .listeners()
            .iter()
            .any(|e| !e.listen.ip().is_loopback() || e.listen.port() == 0)
            || privileged()
        {
            return Err(ServeError::UnsafeListener);
        }
        if config
            .listeners()
            .iter()
            .any(|e| !addresses.insert(e.listen))
        {
            return Err(io::Error::other("duplicate compiled listen address").into());
        }
        let logs = Arc::new(Logs::open(&config)?);
        for warning in config.warnings() {
            if warning.severity == barbican_config::compatibility::Severity::Notice {
                tracing::info!(source = %warning.span, "{}", warning.message);
            } else {
                tracing::warn!(source = %warning.span, "{}", warning.message);
            }
        }
        let pid_path = config.pid_path.clone();
        let acme = config.acme.clone();
        if acme.enabled && std::env::var_os(barbican_control::rpc::SOCKET_ENV).is_none() {
            return Err(
                io::Error::other("barbican_acme on requires a daemon control socket").into(),
            );
        }
        let mut zones = barbican_tls::SessionZones::default();
        let routes = Routes::open(config, previous)?;
        let (datagrams, streams): (Vec<_>, Vec<_>) = routes
            .config
            .streams
            .iter()
            .cloned()
            .map(|config| {
                Arc::new(super::listeners::StreamEndpoint {
                    config,
                    zones: Arc::clone(&routes.connection_zones),
                })
            })
            .partition(|s| s.transport == barbican_config::StreamTransport::Udp);
        let sites = routes
            .clone()
            .for_listeners()
            .map(|routes| {
                let tls = super::tls_listener(routes.listener(), &mut zones)?;
                Ok(Arc::new(Site {
                    challenges: challenges.clone(),
                    response_units: super::response_units(&routes, tls.is_some()),
                    tls,
                    logs: Arc::clone(&logs),
                    pending: PendingGets::default(),
                    routes,
                    file_reads: Arc::clone(reads),
                    responses: Arc::clone(responses),
                }))
            })
            .collect::<Result<Vec<_>, ServeError>>()?;
        let targets = sites
            .iter()
            .cloned()
            .map(super::listeners::Target::Http)
            .chain(streams.into_iter().map(super::listeners::Target::Tcp))
            .collect();
        Ok(Self {
            routes,
            targets,
            datagrams,
            reads: Arc::clone(reads),
            responses: Arc::clone(responses),
            challenges: challenges.clone(),
            acme,
            logs,
            pid_path,
            sites,
        })
    }

    fn publish_pid(&self) -> Result<PidFile, ServeError> {
        PidFile::publish(self.pid_path.clone()).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("PID file {}: {error}", self.pid_path.display()),
            )
            .into()
        })
    }
}

/// Run the ordinary listeners for the duration of a bounded local deployment probe.
/// The verifier never publishes a daemon PID, a control socket or a scheduler.
///
/// # Errors
/// Returns the startup, bind or health failure to the enclosing transaction.
pub async fn verify_offline(
    mut config: StaticConfig,
    listeners: Vec<std::net::TcpListener>,
    check: impl Future<Output = io::Result<()>>,
) -> Result<(), ServeError> {
    if config.sandbox_dir.is_some() {
        return Err(io::Error::other(
            "sandboxed sites require a running daemon for deployment health checks",
        )
        .into());
    }
    config.acme.enabled = false;
    let generation = Generation::prepare(
        config,
        None,
        &super::acme_http::Challenges::default(),
        &Arc::new(Semaphore::new(MAX_FILE_READS)),
        &Arc::new(Semaphore::new(RESPONSE_BUDGET)),
    )?;
    let prebound = listeners
        .into_iter()
        .map(|s| Ok((s.local_addr()?, s)))
        .collect::<io::Result<_>>()?;
    let bound = super::listeners::prepare(&generation.targets, &[], prebound, None).await?;
    let (_shutdown, draining) = watch::channel(());
    let budget = Arc::new(Semaphore::new(generation.connection_limit()));
    tokio::select! {
        result = accept_connections(&bound, &budget, draining) => result,
        result = tokio::time::timeout(std::time::Duration::from_secs(10), check) =>
            Ok(result.map_err(io::Error::other)??),
    }
}

/// Serve a fixed configuration. A HUP reopens resources from that configuration.
///
/// # Errors
/// Returns an error if startup or socket admission fails.
pub fn serve(config: StaticConfig) -> Result<(), ServeError> {
    let fixed = config.clone();
    serve_with_reload(config, move || Ok(fixed.clone()))
}

/// Serve in the foreground and re-read the configuration through `load` on HUP.
///
/// # Errors
/// Returns an error when startup or admission fails. Reload failures retain the live generation.
pub fn serve_with_reload(
    config: StaticConfig,
    load: impl Fn() -> io::Result<StaticConfig> + Send + Sync + 'static,
) -> Result<(), ServeError> {
    serve_with_listener(config, None, load)
}

/// Serve an optional listener bound before dropping process credentials.
///
/// # Errors
/// Returns an error on listener mismatch, setup failure or failed admission.
pub fn serve_with_listener(
    config: StaticConfig,
    listener: Option<std::net::TcpListener>,
    load: impl Fn() -> io::Result<StaticConfig> + Send + Sync + 'static,
) -> Result<(), ServeError> {
    serve_with_listeners(config, listener.into_iter().collect(), load)
}

/// Serve sockets bound before dropping credentials, binding other configured addresses at startup.
///
/// # Errors
/// Returns an error if an address cannot be served or a supplied socket is not configured.
pub fn serve_with_listeners(
    config: StaticConfig,
    listeners: Vec<std::net::TcpListener>,
    load: impl Fn() -> io::Result<StaticConfig> + Send + Sync + 'static,
) -> Result<(), ServeError> {
    serve_process(config, listeners, load, None, None)
}

/// Serve from the CLI with foreground binary replacement enabled.
///
/// # Errors
/// Returns an error when startup resources, binary discovery or socket admission fails.
pub fn serve_cli(
    config: StaticConfig,
    listeners: Vec<std::net::TcpListener>,
    dropped: bool,
    load: impl Fn() -> io::Result<StaticConfig> + Send + Sync + 'static,
) -> Result<(), ServeError> {
    let binary = super::upgrade::Binary::current(dropped)?;
    serve_process(config, listeners, load, Some(binary), None)
}

/// Serve from the CLI and publish the active renewal policy after successful generation changes.
///
/// # Errors
/// Returns an error if startup or listener admission fails.
pub fn serve_cli_with_policy(
    config: StaticConfig,
    listeners: Vec<std::net::TcpListener>,
    dropped: bool,
    policy: watch::Sender<barbican_config::AcmePolicy>,
    load: impl Fn() -> io::Result<StaticConfig> + Send + Sync + 'static,
) -> Result<(), ServeError> {
    serve_process(
        config,
        listeners,
        load,
        Some(super::upgrade::Binary::current(dropped)?),
        Some(policy),
    )
}

fn serve_process(
    config: StaticConfig,
    listeners: Vec<std::net::TcpListener>,
    load: impl Fn() -> io::Result<StaticConfig> + Send + Sync + 'static,
    binary: Option<super::upgrade::Binary>,
    policy: Option<PolicySender>,
) -> Result<(), ServeError> {
    let sandbox = super::sandbox::Policy::derive(&config)?;
    let channels = ServiceChannels {
        manager: Manager::detect()?,
        control: if binary.is_some() {
            std::env::var_os(barbican_control::rpc::SOCKET_ENV)
                .map(|path| barbican_control::rpc::BoundEndpoint::bind(path.into()))
                .transpose()?
        } else {
            None
        },
    };
    super::sandbox::Policy::install(sandbox.as_ref())?;
    let binary = binary.filter(|_| sandbox.is_none());
    let load = move || {
        let next = load()?;
        if super::sandbox::Policy::derive(&next)? != sandbox {
            return Err(io::Error::other(
                "changing sandbox permissions requires a restart",
            ));
        }
        Ok(next)
    };
    let mut prebound = super::listeners::Prebound::new();
    for socket in listeners {
        if prebound.insert(socket.local_addr()?, socket).is_some() {
            return Err(io::Error::other("duplicate prebound listener").into());
        }
    }
    let incoming = if binary.is_some() {
        super::upgrade::receive(&config, &mut prebound)?
    } else {
        None
    };
    // The static macOS profile uses one I/O thread. A PHP exchange drives
    // both a frontend and a backend socket, alongside fresh script lookups.
    let php_on_mac =
        cfg!(target_os = "macos") && config.files().iter().any(|f| f.fastcgi.is_some());
    let readers = if php_on_mac { 4 } else { MAX_FILE_READS };
    let initial = Generation::prepare(
        config,
        None,
        &super::acme_http::Challenges::default(),
        &Arc::new(Semaphore::new(readers)),
        &Arc::new(Semaphore::new(RESPONSE_BUDGET)),
    )?;
    let mut runtime = Builder::new_multi_thread();
    #[cfg(target_os = "macos")]
    if std::env::var_os("TOKIO_WORKER_THREADS").is_none() {
        let cpus = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
        runtime.worker_threads(if php_on_mac { cpus.min(4) } else { 1 });
    }
    runtime
        .enable_io()
        .enable_time()
        .max_blocking_threads(readers)
        .build()?
        .block_on(run(
            initial,
            prebound,
            Arc::new(load),
            binary,
            incoming,
            policy,
            channels,
        ))
}

struct ServiceChannels {
    manager: Manager,
    control: Option<barbican_control::rpc::BoundEndpoint>,
}

struct Live {
    generation: Generation,
    listeners: Vec<super::listeners::Bound>,
    udp: Vec<super::datagrams::Bound>,
    activated: Option<SocketAddr>,
    pid: PidFile,
    manager: Manager,
    drain: watch::Sender<()>,
}

impl Live {
    async fn start(
        initial: Generation,
        mut prebound: super::listeners::Prebound,
        incoming: Option<&super::upgrade::Incoming>,
        manager: Manager,
    ) -> Result<Self, ServeError> {
        let mut activated = None;
        if let Some(incoming) = incoming {
            activated = incoming.activated;
            if manager.activated != activated.is_some()
                || activated.is_some_and(|addr| !prebound.contains_key(&addr))
            {
                return Err(io::Error::other(
                    "activated listener differs from binary handoff or configured listen addresses",
                )
                .into());
            }
        } else if manager.activated {
            let socket = super::inherited_listener()?;
            let address = socket.local_addr()?;
            activated = Some(address);
            if prebound.insert(address, socket).is_some() {
                return Err(io::Error::other("duplicate activated listener").into());
            }
        }
        let listeners =
            super::listeners::prepare(&initial.targets, &[], prebound, activated).await?;
        let udp = super::datagrams::prepare(&initial.datagrams, &[]).await?;
        Ok(Self {
            listeners,
            udp,
            activated,
            manager,
            pid: initial.publish_pid()?,
            generation: initial,
            drain: watch::channel(()).0,
        })
    }

    fn prepare_reload(
        &self,
        load: &Arc<impl Fn() -> io::Result<StaticConfig> + Send + Sync + 'static>,
        preparing: &mut JoinSet<Result<Generation, ServeError>>,
    ) {
        if let Err(error) = self.manager.reloading() {
            tracing::warn!(%error,"notifying reload start");
        }
        let load = Arc::clone(load);
        let reads = Arc::clone(&self.generation.reads);
        let responses = Arc::clone(&self.generation.responses);
        let challenges = self.generation.challenges.clone();
        let previous = self.generation.routes.clone();
        preparing.spawn_blocking(move || {
            Generation::prepare(load()?, Some(&previous), &challenges, &reads, &responses)
        });
    }

    async fn finish_reload(
        &mut self,
        result: Result<Result<Generation, ServeError>, tokio::task::JoinError>,
        logs: &mut Vec<std::sync::Weak<Logs>>,
        upgrading: bool,
    ) -> bool {
        let ready = result
            .map_err(io::Error::other)
            .map_err(ServeError::from)
            .and_then(|next| next);
        let result = match ready {
            Ok(next) if upgrading && next.pid_path != self.generation.pid_path => {
                Err(io::Error::other("cannot change the PID path during binary replacement").into())
            }
            Ok(next) => self.switch(next).await,
            Err(error) => Err(error),
        };
        let success = result.is_ok();
        let status = match result {
            Ok(()) => {
                logs.retain(|old| old.strong_count() > 0);
                logs.push(Arc::downgrade(&self.generation.logs));
                self.generation
                    .logs
                    .daemon(LogLevel::Notice, "configuration reloaded");
                "READY=1\nSTATUS=Serving reloaded configuration"
            }
            Err(error) => {
                self.generation.logs.daemon(
                    LogLevel::Emerg,
                    &format!("reload failed; retaining active configuration: {error}"),
                );
                "READY=1\nSTATUS=Reload failed; serving previous configuration"
            }
        };
        if let Err(error) = self.manager.notify(status) {
            tracing::warn!(%error, "notifying reload completion");
        }
        success
    }

    fn announce_control(
        &self,
        bound: Option<barbican_control::rpc::BoundEndpoint>,
        incoming: Option<super::upgrade::Incoming>,
    ) -> io::Result<Control> {
        let control = Control::start(bound, incoming.is_some(), self.generation.acme.enabled)?;
        self.announce(incoming)?;
        Ok(control)
    }

    fn announce(&self, incoming: Option<super::upgrade::Incoming>) -> io::Result<()> {
        self.generation.logs.daemon(
            LogLevel::Notice,
            &format!("static HTTP listeners ready: {}", self.listeners.len()),
        );
        if let Some(incoming) = incoming {
            barbican_control::sockets::acknowledge_ready(&incoming.channel)?;
        } else {
            self.manager.notify("READY=1\nSTATUS=Serving HTTP")?;
        }
        Ok(())
    }

    async fn drain(
        self,
        replaced: bool,
        connections: &Semaphore,
        limit: usize,
        terminate: &mut tokio::signal::unix::Signal,
        interrupt: &mut tokio::signal::unix::Signal,
    ) -> Result<(), ServeError> {
        if !replaced && let Err(error) = self.manager.notify("STOPPING=1") {
            tracing::warn!(%error, "notifying graceful shutdown");
        }
        drop(self.listeners);
        drop(self.udp);
        drop(self.drain);
        tokio::select! {
            _ = connections.acquire_many(u32::try_from(limit).map_err(io::Error::other)?) => {}
            _ = terminate.recv() => {}
            _ = interrupt.recv() => {}
        }
        Ok(())
    }

    fn reap(
        &mut self,
        successor: &mut Option<super::upgrade::Successor>,
        transfer: &mut JoinSet<io::Result<()>>,
    ) {
        if let Some(child) = successor.as_mut() {
            match child.stopped(&mut self.pid) {
                Ok(true) => {
                    *transfer = JoinSet::new();
                    *successor = None;
                    self.generation
                        .logs
                        .daemon(LogLevel::Notice, "successor exited; original PID restored");
                }
                Ok(false) => {}
                Err(error) => self.generation.logs.daemon(
                    LogLevel::Error,
                    &format!("restoring PID after upgrade: {error}"),
                ),
            }
        }
    }

    fn start_upgrade(
        &mut self,
        binary: Option<&super::upgrade::Binary>,
        successor: &mut Option<super::upgrade::Successor>,
        transfer: &mut JoinSet<io::Result<()>>,
        reloading: bool,
    ) -> io::Result<()> {
        if successor.is_some() || !transfer.is_empty() || reloading {
            return Err(io::Error::other("another process transition is active"));
        }
        if !self.udp.is_empty() {
            return Err(io::Error::other("UDP listener handoff requires a restart"));
        }
        let binary =
            binary.ok_or_else(|| io::Error::other("binary replacement requires a CLI process"))?;
        *successor = Some(super::upgrade::Successor::start(
            binary,
            &self.listeners,
            self.activated,
            &mut self.pid,
            &self.generation.pid_path,
            transfer,
        )?);
        Ok(())
    }

    async fn switch(&mut self, next: Generation) -> Result<(), ServeError> {
        let listeners = super::listeners::prepare(
            &next.targets,
            &self.listeners,
            super::listeners::Prebound::new(),
            self.activated,
        )
        .await?;
        let udp = super::datagrams::prepare(&next.datagrams, &self.udp).await?;
        let pid = (next.pid_path != self.generation.pid_path)
            .then(|| next.publish_pid())
            .transpose()?;
        super::listeners::update_backlogs(&self.listeners, &listeners, self.activated)?;
        if let Some(pid) = pid {
            self.pid = pid;
        }
        self.listeners = listeners;
        self.udp = udp;
        self.generation.routes.retire_fastcgi_caches();
        self.generation = next;
        self.drain.send_replace(());
        Ok(())
    }
}

fn publish_policy(policy: Option<&PolicySender>, active: &barbican_config::AcmePolicy) {
    if let Some(tx) = policy {
        tx.send_if_modified(|old| {
            if old == active {
                return false;
            }
            old.clone_from(active);
            true
        });
    }
}

async fn run(
    initial: Generation,
    prebound: super::listeners::Prebound,
    load: Arc<impl Fn() -> io::Result<StaticConfig> + Send + Sync + 'static>,
    binary: Option<super::upgrade::Binary>,
    incoming: Option<super::upgrade::Incoming>,
    policy: Option<PolicySender>,
    channels: ServiceChannels,
) -> Result<(), ServeError> {
    let mut upgrade = signal(SignalKind::user_defined2())?;
    let mut children = signal(SignalKind::child())?;
    let mut reopen = signal(SignalKind::user_defined1())?;
    let mut reload = signal(SignalKind::hangup())?;
    let mut quit = signal(SignalKind::quit())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let limit = initial.connection_limit();
    let connections = Arc::new(Semaphore::new(limit));
    let mut live = Live::start(initial, prebound, incoming.as_ref(), channels.manager).await?;
    let mut quitting = false;
    let mut fast = false;
    let mut successor: Option<super::upgrade::Successor> = None;
    let mut transfer = JoinSet::new();
    let mut preparing = JoinSet::new();
    let mut reopening = JoinSet::new();
    let mut logs = vec![Arc::downgrade(&live.generation.logs)];
    let mut control = live.announce_control(channels.control, incoming)?;
    publish_policy(policy.as_ref(), &live.generation.acme);
    let exit = loop {
        if fast || (quitting && transfer.is_empty()) {
            if let Some(pid) = successor
                .as_ref()
                .and_then(super::upgrade::Successor::ready_pid)
                && let Err(error) = live.manager.replace_main(pid).await
            {
                live.generation.logs.daemon(
                    LogLevel::Error,
                    &format!("supervised handoff failed: {error}"),
                );
                quitting = false;
                fast = false;
            } else {
                break fast.then_some(Ok(()));
            }
        }
        tokio::select! {
            _ = terminate.recv() => fast = true,
            _ = interrupt.recv() => fast = true,
            _ = quit.recv() => { live.generation.logs.daemon(LogLevel::Notice, "gracefully shutting down"); quitting = true; },
            _ = reload.recv(), if preparing.is_empty() => {
                live.prepare_reload(&load,&mut preparing);
            }
            Some(call)=control.receive()=>{
                if control.dispatch(call,&live.generation.sites,!preparing.is_empty() || successor.is_some() || quitting || fast){
                    live.prepare_reload(&load,&mut preparing);
                }
            }
            Some(result) = preparing.join_next() => {
                let success=live.finish_reload(result, &mut logs, successor.is_some()).await;
                control.complete(success,live.generation.acme.enabled);
                if success {publish_policy(policy.as_ref(),&live.generation.acme); }
            }
            _ = upgrade.recv() => {
                if let Err(error) = live.start_upgrade(binary.as_ref(), &mut successor, &mut transfer, !preparing.is_empty()) {
                    live.generation.logs.daemon(LogLevel::Error, &format!("binary upgrade failed: {error}"));
                }
            }
            Some(result) = transfer.join_next() => {
                if let Some(child) = successor.as_mut() {
                    child.acknowledged(result, &live.generation.logs);
                }
            }
            _ = children.recv(), if successor.is_some() => {
                live.reap(&mut successor, &mut transfer);
                if successor.is_none() && let Err(error)=control.reclaim(){tracing::error!(%error,"restoring primary control endpoint");}
            }
            _ = reopen.recv(), if reopening.is_empty() => {
                live.generation.logs.daemon(LogLevel::Notice, "reopening logs");
                let active: Vec<_> = logs.iter().filter_map(std::sync::Weak::upgrade).collect();
                reopening.spawn_blocking(move || { for log in active { log.reopen(); } });
            }
            Some(result) = reopening.join_next() => {
                if let Err(error) = result { tracing::error!(%error, "access log reopen task failed"); }
            }
            result = super::datagrams::accept(&mut live.udp, &connections), if !live.udp.is_empty() => break Some(result.map_err(ServeError::from)),
            result = accept_connections(&live.listeners, &connections, live.drain.subscribe()), if !live.listeners.is_empty() => break Some(result),
        }
    };
    if let Some(child) = successor.as_mut() {
        child.cancel_pending(&mut live.pid)?;
    }
    if let Some(result) = exit {
        return result;
    }
    live.drain(
        successor
            .as_ref()
            .and_then(super::upgrade::Successor::ready_pid)
            .is_some(),
        &connections,
        limit,
        &mut terminate,
        &mut interrupt,
    )
    .await
}
