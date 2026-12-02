//! Verified public Cloudflare edge ranges, cached separately from API credentials.
use crate::{Error, store, transport};
use instant_acme::HttpClient;
use serde::Deserialize;
use std::{collections::BTreeSet, net::IpAddr, path::Path};

const CACHE: &str = "ips.json";
const ENDPOINT: &str = "https://api.cloudflare.com/client/v4/ips";

#[derive(Deserialize)]
struct Answer {
    success: bool,
    result: Ranges,
}
#[derive(Deserialize)]
struct Ranges {
    ipv4_cidrs: Vec<String>,
    ipv6_cidrs: Vec<String>,
}

fn parse(raw: &[u8]) -> Result<Vec<String>, Error> {
    let invalid = || Error::Invalid("invalid Cloudflare edge ranges");
    if raw.len() > 16 * 1024 {
        return Err(invalid());
    }
    let response: Answer = serde_json::from_slice(raw).map_err(|_| invalid())?;
    let ranges = response.result;
    if !response.success
        || ranges.ipv4_cidrs.is_empty()
        || ranges.ipv6_cidrs.is_empty()
        || ranges.ipv4_cidrs.len() + ranges.ipv6_cidrs.len() > 256
    {
        return Err(invalid());
    }
    let mut networks = BTreeSet::new();
    for (v4, entries) in [(true, ranges.ipv4_cidrs), (false, ranges.ipv6_cidrs)] {
        for cidr in entries {
            let (ip, width) = cidr.split_once('/').ok_or_else(invalid)?;
            let ip: IpAddr = ip.parse().map_err(|_| invalid())?;
            let width: u32 = width.parse().map_err(|_| invalid())?;
            let (address, bits) = match ip {
                IpAddr::V4(v) => (u128::from(v.to_bits()), 32),
                IpAddr::V6(v) => (v.to_bits(), 128),
            };
            if ip.is_ipv4() != v4
                || width == 0
                || width > bits
                || ip.is_unspecified()
                || ip.is_multicast()
                || address & ((1u128 << (bits - width)) - 1) != 0
                || format!("{ip}/{width}") != cidr
                || !networks.insert(cidr)
            {
                return Err(invalid());
            }
        }
    }
    Ok(networks.into_iter().collect())
}

/// Load and validate the last privately cached address list.
///
/// # Errors
/// Returns an error if the cache is absent, untrusted or invalid.
pub fn cached(state: &Path) -> Result<Vec<String>, Error> {
    let dir = store::provider_cache(state, false)?;
    let bytes = store::read(&dir, CACHE)?
        .ok_or(Error::Invalid("run secure --update-cloudflare-ips first"))?;
    parse(&bytes)
}

/// Fetch the public list over verified HTTPS. Return its size and whether the cache differs.
/// A dry run performs the fetch without creating state.
///
/// # Errors
/// Returns an error for transport, provider validation or private storage failures.
pub async fn refresh(state: &Path, dry: bool) -> Result<(usize, bool), Error> {
    let slot = if dry {
        match store::provider_cache(state, false) {
            Ok(dir) => Some(dir),
            Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        }
    } else {
        Some(store::provider_cache(state, true)?)
    };
    let mut response = transport::https(None)?
        .request(
            http::Request::get(ENDPOINT)
                .header("accept", "application/json")
                .body(Vec::new().into())
                .map_err(|_| Error::Invalid("invalid Cloudflare endpoint"))?,
        )
        .await
        .map_err(|_| Error::Remote("Cloudflare public range download"))?;
    if response.parts.status != http::StatusCode::OK {
        return Err(Error::Remote("Cloudflare public range response"));
    }
    let raw = response
        .body
        .into_bytes()
        .await
        .map_err(|_| Error::Remote("Cloudflare response body"))?;
    accept(slot.as_ref(), &raw, dry)
}

fn accept(slot: Option<&std::fs::File>, raw: &[u8], dry: bool) -> Result<(usize, bool), Error> {
    let ranges = parse(raw)?;
    let old = slot
        .map(|dir| store::read(dir, CACHE))
        .transpose()?
        .flatten();
    let changed = old.as_ref().is_none_or(|v| v.as_slice() != raw);
    if let Some(dir) = slot
        && changed
        && !dry
    {
        store::publish(dir, CACHE, raw)?;
    }
    Ok((ranges.len(), changed))
}

#[cfg(test)]
mod tests {
    #[test]
    fn rejected_response_preserves_the_published_cache() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let state =
            std::env::temp_dir().join(format!("barbican-provider-{}-{nonce}", std::process::id()));
        let slot = crate::store::provider_cache(&state, true).unwrap();
        let good=br#"{"success":true,"result":{"ipv4_cidrs":["192.0.2.0/24"],"ipv6_cidrs":["2001:db8::/32"]}}"#;
        assert_eq!(super::accept(Some(&slot), good, false).unwrap(), (2, true));
        assert!(super::accept(Some(&slot), b"{}", false).is_err());
        assert_eq!(super::accept(Some(&slot), good, false).unwrap(), (2, false));
        assert_eq!(
            std::fs::read(state.join("cloudflare/ips.json")).unwrap(),
            good
        );
        std::fs::remove_dir_all(state).unwrap();
    }
    #[test]
    fn rejects_invalid_provider_trust_sets() {
        let response = |ip: &str| {
            serde_json::to_vec(&serde_json::json!({"success":true,"result":{"ipv4_cidrs":[ip],"ipv6_cidrs":["2001:db8::/32"]}})).unwrap()
        };
        assert!(super::parse(&response("192.0.2.0/24")).is_ok());
        for v in [
            "0.0.0.0/0",
            "192.0.2.12/24",
            "2001:db8::/32",
            "192.0.2.0/33",
            "::/0",
            "192.0.2.0/024",
        ] {
            assert!(super::parse(&response(v)).is_err(), "{v}");
        }
    }
}
