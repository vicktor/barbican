//! Test existing HTTP servers against Pebble or the exact Let's Encrypt staging directory.
//! The parent publishes each token, acknowledges visibility and removes it when released.
#![forbid(unsafe_code)]
use barbican_acme::{
    Error, KeyType, RevocationReason, account, issue_daemon_http, issue_published_http, revoke,
};
use serde_json::json;
use std::{
    io::{self, BufRead, Write},
    path::Path,
};

const STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";

fn event(value: &serde_json::Value) -> io::Result<()> {
    let mut out = io::stdout().lock();
    serde_json::to_writer(&mut out, value)?;
    writeln!(out)?;
    out.flush()
}

struct Lease(String);
impl Drop for Lease {
    fn drop(&mut self) {
        let _ = event(&json!({"remove": self.0}));
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [state, directory, trust, name, extra @ ..] = args.as_slice() else {
        return Err("expected STATE DIRECTORY CA_PEM_OR_PUBLIC NAME".into());
    };
    let uri: http::Uri = directory.parse()?;
    let bundle = if directory == STAGING && trust == "public" {
        None
    } else if uri.host() == Some("127.0.0.1") && uri.scheme_str() == Some("https") {
        Some(std::fs::read(trust)?)
    } else {
        return Err("test directory must be Pebble on loopback or Let's Encrypt staging".into());
    };
    let socket = match extra {
        [] => None,
        [path] if directory != STAGING => Some(Path::new(path)),
        _ => return Err("optional control socket is for loopback tests".into()),
    };
    let client = account(Path::new(state), directory, "reference", bundle.as_deref()).await?;
    let names = [name.clone()];
    let publish = async |name: String, token: &str, value: &str| {
        event(&json!({"publish": token, "name": name, "value": value}))?;
        let lease = Lease(token.to_owned());
        let mut ack = String::new();
        io::stdin().lock().read_line(&mut ack)?;
        if ack.trim_end() != "ready" {
            return Err(Error::Invalid("challenge publication failed"));
        }
        Ok(lease)
    };
    let issue = async |predecessor: Option<&str>| {
        if let Some(path) = socket {
            issue_daemon_http(&client, &names, KeyType::P256, predecessor, path).await
        } else {
            issue_published_http(&client, &names, KeyType::P256, predecessor, publish).await
        }
    };
    let first = issue(None).await?;
    let second = issue(Some(&first.chain)).await;
    let first_result = revoke(&client, &first.chain, Some(RevocationReason::Superseded)).await;
    let second = second?;
    let second_result = revoke(
        &client,
        &second.chain,
        Some(RevocationReason::CessationOfOperation),
    )
    .await;
    first_result?;
    second_result?;
    event(&json!({"revoked": [first.chain, second.chain]}))?;
    Ok(())
}
