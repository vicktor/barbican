//! Refresh public edge address data without modifying enabled sites.
use crate::options::Action;
use std::{ffi::OsString, path::Path};

pub(crate) fn parse(mut args: impl Iterator<Item = OsString>) -> Result<Action, String> {
    let (mut state, _) = crate::managed::administration_paths();
    let (mut dry, mut json) = (false, false);
    while let Some(flag) = args.next() {
        match flag.to_str() {
            Some("--state-dir") => {
                state = args
                    .next()
                    .filter(|v| !v.is_empty() && !v.as_encoded_bytes().starts_with(b"-"))
                    .ok_or("expected state directory")?
                    .into();
            }
            Some("--dry-run") => dry = true,
            Some("--json") => json = true,
            _ => return Err(
                "use secure --update-cloudflare-ips [--state-dir DIRECTORY] [--dry-run] [--json]"
                    .into(),
            ),
        }
    }
    Ok(Action::CloudflareRanges { state, dry, json })
}

pub(crate) fn refresh(state: &Path, dry: bool, json: bool) -> Result<(), String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let (count, changed) = rt
        .block_on(barbican_acme::cloudflare::ranges::refresh(state, dry))
        .map_err(|e| e.to_string())?;
    let action = match (changed, dry) {
        (false, _) => "unchanged",
        (true, true) => "would_update",
        (true, false) => "updated",
    };
    if json {
        println!(
            "{}",
            serde_json::json!({"action":action,"ranges":count,"dry_run":dry})
        );
    } else {
        println!("{action}: {count} Cloudflare address ranges");
    }
    Ok(())
}
