use std::{
    io::{self, Write},
    time::{SystemTime, UNIX_EPOCH},
};

pub(super) fn print(
    config: &barbican_config::StaticConfig,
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
    write(&chains, name.is_some(), json, &mut io::stdout().lock()).map_err(|e| e.to_string())
}

fn write(
    chains: &[barbican_tls::inventory::Chain],
    details: bool,
    json: bool,
    out: &mut impl Write,
) -> io::Result<()> {
    if json {
        serde_json::to_writer(&mut *out, chains)?;
        return writeln!(out);
    }
    if chains.is_empty() {
        return writeln!(out, "No configured TLS certificates.");
    }
    for cert in chains {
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
            writeln!(out, "  {:?}", leaf.sans)?;
        }
    }
    Ok(())
}
