//! Exercise signing with a stored account against a local Pebble directory.
#![forbid(unsafe_code)]
use instant_acme::{Identifier, NewOrder};
use std::path::Path;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [state, directory, trust] = args.as_slice() else {
        return Err("expected STATE LOCAL_DIRECTORY TRUST_PEM".into());
    };
    let uri: http::Uri = directory.parse()?;
    if uri.scheme_str() != Some("https") || uri.host() != Some("127.0.0.1") {
        return Err("this test requires an IPv4 loopback HTTPS directory".into());
    }
    let pem = std::fs::read(trust)?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let active =
                barbican_acme::account(Path::new(state), directory, "default", Some(&pem)).await?;
            active
                .new_order(&NewOrder::new(&[Identifier::Dns(
                    "account.example.test".to_owned(),
                )]))
                .await
                .map_err(|_| "Pebble rejected the signed order")?;
            println!("{}", active.id());
            Ok(())
        })
}
