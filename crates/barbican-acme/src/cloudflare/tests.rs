use super::*;
use crate::{KeyType, account};
use std::path::PathBuf;

// The Python harness owns the offline HTTPS API and local Pebble DNS state.
#[tokio::test]
#[ignore = "run tests/acme/cloudflare_dns.py with a local Pebble authority"]
async fn offline_cloudflare_lifecycle() -> Result<(), Box<dyn std::error::Error>> {
    let base = PathBuf::from(std::env::var("BARBICAN_DNS_TEST_STATE")?);
    let directory = std::env::var("BARBICAN_DNS_TEST_CA")?;
    let origin = std::env::var("BARBICAN_DNS_TEST_ORIGIN")?;
    for endpoint in [&directory, &origin] {
        let uri: http::Uri = endpoint.parse()?;
        assert_eq!(uri.scheme_str(), Some("https"));
        assert_eq!(uri.host(), Some("127.0.0.1"));
    }
    let trust = std::fs::read(base.join("root.pem"))?;
    let client = account(&base.join("state"), &directory, "test", Some(&trust)).await?;
    let provider = Cloudflare::with_endpoints(
        "example.test",
        "01010101010101010101010101010101",
        &base.join("credentials"),
        &format!("{origin}/client/v4"),
        &format!("{origin}/dns-query"),
        Some(&trust),
    )?;
    let names = [
        "wild.example.test".to_owned(),
        "*.wild.example.test".to_owned(),
    ];
    let issued = provider.issue(&client, &names, KeyType::P256, None).await?;
    std::fs::write(base.join("cloudflare-chain.pem"), issued.chain)?;
    assert!(
        provider
            .issue(&client, &["outside.test".into()], KeyType::P256, None)
            .await
            .is_err()
    );
    Ok(())
}

#[test]
fn rejects_broad_permissions_symlinks_and_global_keys() -> Result<(), Box<dyn std::error::Error>> {
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
    };
    let mut random = [0; 16];
    aws_lc_rs::rand::fill(&mut random).map_err(|_| "test entropy unavailable")?;
    let dir = std::env::temp_dir().join(format!(
        "barbican-provider-{:032x}",
        u128::from_be_bytes(random)
    ));
    fs::create_dir(&dir)?;
    let file = dir.join("token");
    fs::write(&file, "dns_cloudflare_api_token = fake-unused-token")?;
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644))?;
    assert!(credential::read(&file).is_err());
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600))?;
    assert!(credential::read(&file)?.is_sensitive());
    symlink(&file, dir.join("link"))?;
    assert!(credential::read(&dir.join("link")).is_err());
    fs::write(&file, "dns_cloudflare_api_key = fake-unused-global")?;
    let error = credential::read(&file)
        .err()
        .ok_or("accepted global credential")?
        .to_string();
    assert!(error.contains("zone-scoped") && !error.contains("fake-unused-global"));
    fs::remove_dir_all(dir)?;
    Ok(())
}
