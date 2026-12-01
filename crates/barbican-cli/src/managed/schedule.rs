//! Wake a single in-process renewal worker when the active policy changes.
use super::{
    Command,
    args::{Op, Trigger},
    execute,
};
use crate::options::{Action, Options};
use barbican_config::AcmePolicy;
use std::{
    io,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::watch;

pub(crate) fn start(opts: &Options) -> io::Result<watch::Sender<AcmePolicy>> {
    let (tx, rx) = watch::channel(AcmePolicy::default());
    let opts = Options {
        prefix: opts.prefix.clone(),
        config: opts.config.clone(),
        globals: opts.globals.clone(),
        action: Action::Run,
        quiet: true,
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    std::thread::Builder::new()
        .name("barbican-renew".into())
        .spawn(move || worker(&rt, &opts, rx))?;
    Ok(tx)
}

fn worker(rt: &tokio::runtime::Runtime, opts: &Options, mut policy: watch::Receiver<AcmePolicy>) {
    let mut cmd = Command::new(Op::Renew);
    cmd.all = true;
    cmd.trigger = Trigger::Daemon;
    loop {
        if !policy.borrow_and_update().enabled {
            if rt.block_on(policy.changed()).is_err() {
                return;
            }
            continue;
        }
        let delay = match execute(rt, opts, &cmd) {
            Ok(results) => {
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                results
                    .iter()
                    .filter_map(|row| row["next_check"].as_u64())
                    .min()
                    .map_or(3600, |next| next.saturating_sub(now).clamp(1, 3600))
            }
            Err(error) => {
                tracing::warn!(%error, "scheduled certificate check failed");
                60
            }
        };
        let closed = rt.block_on(async {
            tokio::select! {
                result = policy.changed() => result.is_err(),
                () = tokio::time::sleep(Duration::from_secs(delay)) => false,
            }
        });
        if closed {
            return;
        }
    }
}
