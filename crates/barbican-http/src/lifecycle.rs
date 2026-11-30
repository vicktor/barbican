//! Prepare and switch a foreground generation with all of its listeners.
use super::systemd::Manager;
use super::{
    MAX_FILE_READS, MAX_RESPONSES, ServeError, Site, accept_connections, access::Logs,
    connection_limit, pending::PendingGets, privileged, routing::Routes,
};
use barbican_config::{LogLevel, StaticConfig};
use barbican_control::PidFile;
use std::{io, net::SocketAddr, path::PathBuf, sync::Arc};
use tokio::{
    runtime::Builder,
    signal::unix::{SignalKind, signal},
    sync::{Semaphore, watch},
    task::JoinSet,
};

struct Generation {
    logs: Arc<Logs>,
    pid_path: PathBuf,
    sites: Vec<Arc<Site>>,
}

impl Generation {
    fn prepare(
        config: StaticConfig,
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
            tracing::warn!(source = %warning.span, "{}", warning.message);
        }
        let pid_path = config.pid_path.clone();
        let sites = Routes::open(config)?
            .for_listeners()
            .map(|routes| {
                Arc::new(Site {
                    logs: Arc::clone(&logs),
                    pending: PendingGets::default(),
                    routes,
                    file_reads: Arc::clone(reads),
                    responses: Arc::clone(responses),
                })
            })
            .collect();
        Ok(Self {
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
    let mut prebound = super::listeners::Prebound::new();
    for socket in listeners {
        if prebound.insert(socket.local_addr()?, socket).is_some() {
            return Err(io::Error::other("duplicate prebound listener").into());
        }
    }
    let initial = Generation::prepare(
        config,
        &Arc::new(Semaphore::new(MAX_FILE_READS)),
        &Arc::new(Semaphore::new(MAX_RESPONSES)),
    )?;
    let mut runtime = Builder::new_multi_thread();
    #[cfg(target_os = "macos")]
    if std::env::var_os("TOKIO_WORKER_THREADS").is_none() {
        runtime.worker_threads(1);
    }
    runtime
        .enable_io()
        .enable_time()
        .max_blocking_threads(MAX_FILE_READS)
        .build()?
        .block_on(run(initial, prebound, Arc::new(load)))
}

struct Live {
    generation: Generation,
    listeners: Vec<super::listeners::Bound>,
    activated: Option<SocketAddr>,
    pid: PidFile,
    manager: Manager,
    drain: watch::Sender<()>,
}

impl Live {
    async fn switch(&mut self, next: Generation) -> Result<(), ServeError> {
        let listeners = super::listeners::prepare(
            &next.sites,
            &self.listeners,
            super::listeners::Prebound::new(),
            self.activated,
        )
        .await?;
        let pid = (next.pid_path != self.generation.pid_path)
            .then(|| next.publish_pid())
            .transpose()?;
        super::listeners::update_backlogs(&self.listeners, &listeners, self.activated)?;
        if let Some(pid) = pid {
            self.pid = pid;
        }
        self.listeners = listeners;
        self.generation = next;
        self.drain = watch::channel(()).0;
        Ok(())
    }
}

async fn run(
    initial: Generation,
    mut prebound: super::listeners::Prebound,
    load: Arc<impl Fn() -> io::Result<StaticConfig> + Send + Sync + 'static>,
) -> Result<(), ServeError> {
    let mut reopen = signal(SignalKind::user_defined1())?;
    let mut reload = signal(SignalKind::hangup())?;
    let mut quit = signal(SignalKind::quit())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let limit = connection_limit(
        initial.sites[0].routes.root_count + initial.logs.file_count() + initial.sites.len(),
    );
    let connections = Arc::new(Semaphore::new(limit));
    let manager = Manager::detect()?;
    let mut activated = None;
    if manager.activated {
        let socket = super::inherited_listener()?;
        let address = socket.local_addr()?;
        activated = Some(address);
        if prebound.insert(address, socket).is_some() {
            return Err(io::Error::other("duplicate activated listener").into());
        }
    }
    let listeners = super::listeners::prepare(&initial.sites, &[], prebound, activated).await?;
    let mut live = Live {
        listeners,
        activated,
        manager,
        pid: initial.publish_pid()?,
        generation: initial,
        drain: watch::channel(()).0,
    };
    let mut preparing = JoinSet::new();
    let mut reopening = JoinSet::new();
    let mut logs = vec![Arc::downgrade(&live.generation.logs)];
    live.generation.logs.daemon(
        LogLevel::Notice,
        &format!("static HTTP listeners ready: {}", live.listeners.len()),
    );
    live.manager.notify("READY=1\nSTATUS=Serving HTTP")?;
    loop {
        tokio::select! {
            _ = terminate.recv() => return Ok(()),
            _ = interrupt.recv() => return Ok(()),
            _ = quit.recv() => { live.generation.logs.daemon(LogLevel::Notice, "gracefully shutting down"); break; },
            _ = reload.recv(), if preparing.is_empty() => {
                if let Err(error) = live.manager.reloading() { tracing::warn!(%error, "notifying reload start"); }
                let load = Arc::clone(&load);
                let reads = Arc::clone(&live.generation.sites[0].file_reads);
                let responses = Arc::clone(&live.generation.sites[0].responses);
                preparing.spawn_blocking(move || Generation::prepare(load()?, &reads, &responses));
            }
            Some(result) = preparing.join_next() => {
                let ready = result.map_err(io::Error::other).map_err(ServeError::from).and_then(|next| next);
                let result = match ready {
                    Ok(next) => live.switch(next).await,
                    Err(error) => Err(error),
                };
                let status = match result {
                    Ok(()) => {
                        logs.retain(|old| old.strong_count() > 0);
                        logs.push(Arc::downgrade(&live.generation.logs));
                        live.generation.logs.daemon(LogLevel::Notice, "configuration reloaded");
                        "READY=1\nSTATUS=Serving reloaded configuration"
                    }
                    Err(error) => {
                        live.generation.logs.daemon(LogLevel::Emerg, &format!("reload failed; retaining active configuration: {error}"));
                        "READY=1\nSTATUS=Reload failed; serving previous configuration"
                    }
                };
                if let Err(error) = live.manager.notify(status) { tracing::warn!(%error, "notifying reload completion"); }
            }
            _ = reopen.recv(), if reopening.is_empty() => {
                live.generation.logs.daemon(LogLevel::Notice, "reopening logs");
                let active: Vec<_> = logs.iter().filter_map(std::sync::Weak::upgrade).collect();
                reopening.spawn_blocking(move || { for log in active { log.reopen(); } });
            }
            Some(result) = reopening.join_next() => {
                if let Err(error) = result { tracing::error!(%error, "access log reopen task failed"); }
            }
            result = accept_connections(&live.listeners, &connections, live.drain.subscribe()) => return result,
        }
    }
    if let Err(error) = live.manager.notify("STOPPING=1") {
        tracing::warn!(%error, "notifying graceful shutdown");
    }
    drop(live.listeners);
    drop(live.drain);
    tokio::select! {
        _ = connections.acquire_many(u32::try_from(limit).map_err(io::Error::other)?) => {}
        _ = terminate.recv() => {}
        _ = interrupt.recv() => {}
    }
    Ok(())
}
