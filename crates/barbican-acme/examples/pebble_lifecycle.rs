//! Exercise the standalone ACME certificate lifecycle on loopback.
#![forbid(unsafe_code)]
use barbican_acme::{KeyType, RevocationReason, account, issue_http, revoke};
use std::{fs, io::Write, os::unix::fs::OpenOptionsExt, path::Path};
use tokio::net::TcpListener;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [state, directory, trust, port, output, action, domains @ ..] = args.as_slice() else {
        return Err("expected STATE LOCAL_DIRECTORY TRUST_PEM PORT OUTPUT ACTION [NAMES]".into());
    };
    let uri: http::Uri = directory.parse()?;
    if uri.scheme_str() != Some("https") || uri.host() != Some("127.0.0.1") {
        return Err("this test requires an IPv4 loopback HTTPS directory".into());
    }
    let active = account(
        Path::new(state),
        directory,
        "default",
        Some(&fs::read(trust)?),
    )
    .await?;
    let dir = Path::new(output);
    if action == "revoke" {
        revoke(
            &active,
            &fs::read_to_string(dir.join("chain.pem"))?,
            Some(RevocationReason::Superseded),
        )
        .await?;
        return Ok(());
    }
    let key = match action.as_str() {
        "p256" => KeyType::P256,
        "rsa2048" => KeyType::Rsa2048,
        "rsa3072" => KeyType::Rsa3072,
        _ => return Err("unknown key algorithm".into()),
    };
    let listener = TcpListener::bind(("127.0.0.1", port.parse::<u16>()?)).await?;
    let certificate = issue_http(&active, domains, key, listener).await?;
    for (name, data) in [
        ("key.pem", certificate.key.as_bytes()),
        ("chain.pem", certificate.chain.as_bytes()),
    ] {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dir.join(name))?
            .write_all(data)?;
    }
    Ok(())
}
