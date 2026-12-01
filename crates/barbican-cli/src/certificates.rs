use std::{
    io::{self, Write},
    time::{SystemTime, UNIX_EPOCH},
};

pub(super) fn print(
    config: &barbican_config::StaticConfig,
    prefix: &std::path::Path,
    state: &std::path::Path,
    name: Option<&str>,
    json: bool,
) -> Result<(), String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();
    let chains = barbican_tls::inventory::inventory(
        config,
        name,
        i64::try_from(now).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    if name.is_some() && chains.is_empty() {
        return Err("no configured certificate covers the requested name".into());
    }
    let mut plans = Vec::new();
    for cert in &chains {
        let profile =
            crate::managed::inventory_policy(prefix, &cert.path).map_err(|e| e.to_string())?;
        let plan = match (profile, cert.chain.first()) {
            (Some(p), _) if p.revoked => (None, "revoked"),
            (Some(p), Some(leaf)) => barbican_acme::cached_renewal(state, &p, &leaf.sha256)
                .map_err(|e| e.to_string())?
                .map_or(
                    (Some(cert.expiry_renewal_threshold), "expiry_threshold"),
                    |t| (Some(t), "scheduler_cache"),
                ),
            _ => (Some(cert.expiry_renewal_threshold), "expiry_threshold"),
        };
        plans.push(plan);
    }
    write(
        &chains,
        &plans,
        name.is_some(),
        json,
        &mut io::stdout().lock(),
    )
    .map_err(|e| e.to_string())
}

fn write(
    chains: &[barbican_tls::inventory::Chain],
    plans: &[(Option<i64>, &str)],
    details: bool,
    json: bool,
    out: &mut impl Write,
) -> io::Result<()> {
    if json {
        let mut rows = Vec::new();
        for (chain, (at, source)) in chains.iter().zip(plans) {
            let mut row = serde_json::to_value(chain)?;
            row["renew_at"] = serde_json::json!(at);
            row["renewal_source"] = serde_json::json!(source);
            rows.push(row);
        }
        serde_json::to_writer(&mut *out, &rows)?;
        return writeln!(out);
    }
    if chains.is_empty() {
        return writeln!(out, "No configured TLS certificates.");
    }
    for (cert, (at, source)) in chains.iter().zip(plans) {
        writeln!(
            out,
            "{}  {} days remaining",
            cert.path.to_string_lossy().escape_default(),
            cert.remaining_days
        )?;
        if details {
            for entry in &cert.chain {
                writeln!(
                    out,
                    "  Subject {:?}\n  Issuer {:?}\n  Serial {}\n  SHA-256 {}",
                    entry.subject, entry.issuer, entry.serial, entry.sha256
                )?;
                writeln!(
                    out,
                    "  Valid (Unix UTC) {} to {}\n  SANs {:?}\n  OCSP responders {:?}",
                    entry.not_before, entry.not_after, entry.sans, entry.ocsp_responders
                )?;
            }
            writeln!(
                out,
                "  Expiry renewal threshold (Unix UTC) {}",
                cert.expiry_renewal_threshold
            )?;
        } else if let Some(leaf) = cert.chain.first() {
            writeln!(
                out,
                "  {:?}\n  Issuer {:?}\n  Expires (Unix UTC) {}",
                leaf.sans, leaf.issuer, leaf.not_after
            )?;
        }
        if let Some(at) = at {
            writeln!(out, "  Planned renewal (Unix UTC) {at} ({source})")?;
        } else {
            writeln!(out, "  Renewal disabled ({source})")?;
        }
    }
    Ok(())
}
