//! Prepare complete generations before switching a foreground listener.
use super::systemd::Manager;
use super::{
    MAX_FILE_READS, MAX_RESPONSES, ServeError, Site, accept_connections, access::Logs,
    connection_limit, pending::PendingGets, privileged, routing::Routes,
};
use barbican_config::{LogLevel, StaticConfig};
use barbican_control::PidFile;
use std::{io, net::SocketAddr, path::PathBuf, sync::Arc};
use tokio::{
    net::TcpListener,
    runtime::Builder,
    signal::unix::{SignalKind, signal},
    sync::{Semaphore, watch},
    task::JoinSet,
};

struct Generation {
    address: SocketAddr,
    backlog: Option<i32>,
    pid_path: PathBuf,
    site: Arc<Site>,
}

impl Generation {
    fn prepare(
        config: StaticConfig,
        reads: Arc<Semaphore>,
        responses: Arc<Semaphore>,
    ) -> Result<Self, ServeError> {
        if !config.listen.ip().is_loopback() || privileged() {
            return Err(ServeError::UnsafeListener);
        }
        let logs = Arc::new(Logs::open(&config)?);
        for warning in config.warnings() {
            tracing::warn!(source = %warning.span, "{}", warning.message);
        }
        Ok(Self {
            address: config.listen,
            backlog: config.listen_backlog,
            pid_path: config.pid_path.clone(),
            site: Arc::new(Site {
                logs,
                pending: PendingGets::default(),
                routes: Routes::open(config)?,
                file_reads: reads,
                responses,
            }),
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
    if listener
        .as_ref()
        .is_some_and(|s| s.local_addr().ok() != Some(config.listen))
    {
        return Err(io::Error::other("prebound listener differs from configuration").into());
    }
    let initial = Generation::prepare(
        config,
        Arc::new(Semaphore::new(MAX_FILE_READS)),
        Arc::new(Semaphore::new(MAX_RESPONSES)),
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
        .block_on(run(initial, listener, Arc::new(load)))
}

struct Live {
    generation: Generation,
    listener: TcpListener,
    pid: PidFile,
    manager: Manager,
    drain: watch::Sender<()>,
}

impl Live {
    async fn switch(&mut self, next: Generation) -> Result<(), ServeError> {
        let listener = if next.address == self.generation.address {
            None
        } else {
            if self.manager.activated {
                return Err(io::Error::other(
                    "change the socket unit before changing an activated listener",
                )
                .into());
            }
            Some(TcpListener::bind(next.address).await?)
        };
        let pid = (next.pid_path != self.generation.pid_path)
            .then(|| next.publish_pid())
            .transpose()?;
        if listener.is_some() || self.generation.backlog != next.backlog {
            set_backlog(listener.as_ref().unwrap_or(&self.listener), next.backlog)?;
        }
        if let Some(pid) = pid {
            self.pid = pid;
        }
        if let Some(listener) = listener {
            self.listener = listener;
        }
        self.generation = next;
        self.drain = watch::channel(()).0;
        Ok(())
    }
}

fn set_backlog(listener: &TcpListener, configured: Option<i32>) -> io::Result<()> {
    // nginx uses the kernel maximum on Darwin and 511 on Linux.
    let default = if cfg!(target_os = "macos") { -1 } else { 511 };
    Ok(rustix::net::listen(
        listener,
        configured.unwrap_or(default),
    )?)
}

async fn run(
    initial: Generation,
    prebound: Option<std::net::TcpListener>,
    load: Arc<impl Fn() -> io::Result<StaticConfig> + Send + Sync + 'static>,
) -> Result<(), ServeError> {
    let mut reopen = signal(SignalKind::user_defined1())?;
    let mut reload = signal(SignalKind::hangup())?;
    let mut quit = signal(SignalKind::quit())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let limit = connection_limit(initial.site.routes.root_count + initial.site.logs.file_count());
    let connections = Arc::new(Semaphore::new(limit));
    let manager = Manager::detect()?;
    let listener = if let Some(socket) = prebound {
        socket.set_nonblocking(true)?;
        TcpListener::from_std(socket)?
    } else {
        manager.listener(initial.address).await?
    };
    if !manager.activated || initial.backlog.is_some() {
        set_backlog(&listener, initial.backlog)?;
    }
    let mut live = Live {
        listener,
        manager,
        pid: initial.publish_pid()?,
        generation: initial,
        drain: watch::channel(()).0,
    };
    let mut preparing = JoinSet::new();
    let mut reopening = JoinSet::new();
    let mut logs = vec![Arc::downgrade(&live.generation.site.logs)];
    live.generation.site.logs.daemon(
        LogLevel::Notice,
        &format!("static HTTP listener ready on {}", live.generation.address),
    );
    live.manager.notify("READY=1\nSTATUS=Serving HTTP")?;
    loop {
        tokio::select! {
            _ = terminate.recv() => return Ok(()),
            _ = interrupt.recv() => return Ok(()),
            _ = quit.recv() => { live.generation.site.logs.daemon(LogLevel::Notice, "gracefully shutting down"); break; },
            _ = reload.recv(), if preparing.is_empty() => {
                if let Err(error) = live.manager.reloading() { tracing::warn!(%error, "notifying reload start"); }
                let load = Arc::clone(&load);
                let reads = Arc::clone(&live.generation.site.file_reads);
                let responses = Arc::clone(&live.generation.site.responses);
                preparing.spawn_blocking(move || Generation::prepare(load()?, reads, responses));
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
                        logs.push(Arc::downgrade(&live.generation.site.logs));
                        live.generation.site.logs.daemon(LogLevel::Notice, "configuration reloaded");
                        "READY=1\nSTATUS=Serving reloaded configuration"
                    }
                    Err(error) => {
                        live.generation.site.logs.daemon(LogLevel::Emerg, &format!("reload failed; retaining active configuration: {error}"));
                        "READY=1\nSTATUS=Reload failed; serving previous configuration"
                    }
                };
                if let Err(error) = live.manager.notify(status) { tracing::warn!(%error, "notifying reload completion"); }
            }
            _ = reopen.recv(), if reopening.is_empty() => {
                live.generation.site.logs.daemon(LogLevel::Notice, "reopening logs");
                let active: Vec<_> = logs.iter().filter_map(std::sync::Weak::upgrade).collect();
                reopening.spawn_blocking(move || { for log in active { log.reopen(); } });
            }
            Some(result) = reopening.join_next() => {
                if let Err(error) = result { tracing::error!(%error, "access log reopen task failed"); }
            }
            result = accept_connections(&live.listener, Arc::clone(&live.generation.site), &connections, live.drain.subscribe()) => return result,
        }
    }
    if let Err(error) = live.manager.notify("STOPPING=1") {
        tracing::warn!(%error, "notifying graceful shutdown");
    }
    drop(live.listener);
    drop(live.drain);
    tokio::select! {
        _ = connections.acquire_many(u32::try_from(limit).map_err(io::Error::other)?) => {}
        _ = terminate.recv() => {}
        _ = interrupt.recv() => {}
    }
    Ok(())
}
