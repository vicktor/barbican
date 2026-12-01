//! Test wildcard and base-domain ordering against a private Pebble authority.
#![forbid(unsafe_code)]
use barbican_acme::{Error, KeyType, account, issue_published_dns};
use serde_json::json;
use std::{
    io::{self, Write},
    path::Path,
};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [state, directory, trust] = args.as_slice() else {
        return Err("expected STATE LOCAL_DIRECTORY CA_PEM".into());
    };
    let uri: http::Uri = directory.parse()?;
    if uri.host() != Some("127.0.0.1") || uri.scheme_str() != Some("https") {
        return Err("expected loopback".into());
    }
    let client = account(
        Path::new(state),
        directory,
        "default",
        Some(&std::fs::read(trust)?),
    )
    .await?;
    let names = [
        "wild.example.test".to_owned(),
        "*.wild.example.test".to_owned(),
    ];
    let publish = async |name, owner, value| {
        writeln!(
            io::stdout().lock(),
            "{}",
            json!({"name":name, "owner":owner, "value":value})
        )?;
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        if line.trim_end() != "ready" {
            return Err(Error::Invalid("failed to publish test TXT"));
        }
        Ok(())
    };
    let cert = issue_published_dns(&client, &names, KeyType::P256, None, publish).await?;
    println!("{}", json!({"chain": cert.chain}));
    Ok(())
}
