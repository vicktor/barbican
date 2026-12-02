//! Zone-scoped Cloudflare DNS-01 records. Only the exact challenge TXT is modified.
mod credential;
mod order;
pub mod ranges;
#[cfg(test)]
mod tests;
use crate::{
    Error,
    transport::{self, Https},
};
use http::{HeaderValue, Method, Request, StatusCode};
use instant_acme::HttpClient;
use rustls::pki_types::DnsName;
use serde_json::{Value, json};
use std::{path::Path, time::Duration};

const API: &str = "https://api.cloudflare.com/client/v4";
const RESOLVER: &str = "https://cloudflare-dns.com/dns-query";

/// Client restricted to the configured zone and the Cloudflare HTTPS API.
#[derive(Clone)]
pub struct Cloudflare {
    http: Https,
    auth: HeaderValue,
    zone: String,
    records: String,
    resolver: String,
}

/// A single created record. Its ID and original contents are checked before cleanup.
struct Record {
    id: String,
    owner: String,
    content: String,
    marker: String,
}

fn identifier(value: &str) -> bool {
    value.len() == 32 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

impl Cloudflare {
    /// Load an owner-only credentials file with `dns_cloudflare_api_token` and select one zone.
    ///
    /// # Errors
    /// Fails for invalid zone inputs, unsafe files and global keys.
    pub fn new(zone: &str, id: &str, credentials: &Path) -> Result<Self, Error> {
        Self::with_endpoints(zone, id, credentials, API, RESOLVER, None)
    }

    fn with_endpoints(
        zone: &str,
        id: &str,
        credentials: &Path,
        api: &str,
        resolver: &str,
        trust: Option<&[u8]>,
    ) -> Result<Self, Error> {
        if DnsName::try_from(zone).is_err()
            || zone.ends_with('.')
            || zone.contains('_')
            || !identifier(id)
        {
            return Err(Error::Invalid("invalid Cloudflare zone name or id"));
        }
        Ok(Self {
            http: transport::https(trust)?,
            auth: credential::read(credentials)?,
            zone: zone.to_ascii_lowercase(),
            records: format!("{api}/zones/{id}/dns_records"),
            resolver: resolver.to_owned(),
        })
    }

    fn owner(&self, domain: &str) -> Result<String, Error> {
        let host = domain
            .strip_prefix("*.")
            .unwrap_or(domain)
            .to_ascii_lowercase();
        if DnsName::try_from(host.as_str()).is_err()
            || host.contains('_')
            || host.ends_with('.')
            || (host != self.zone
                && !host
                    .strip_suffix(&self.zone)
                    .is_some_and(|p| p.ends_with('.')))
        {
            return Err(Error::Invalid(
                "DNS identifier lies outside the configured zone",
            ));
        }
        Ok(format!("_acme-challenge.{host}"))
    }

    async fn request(
        &self,
        method: Method,
        url: &str,
        body: Option<&Value>,
        dns: bool,
    ) -> Result<(StatusCode, Value), Error> {
        let mut req = Request::builder().method(method).uri(url);
        req = if dns {
            req.header("accept", "application/dns-json")
        } else {
            req.header("authorization", self.auth.clone())
                .header("content-type", "application/json")
        };
        let bytes = body
            .map(serde_json::to_vec)
            .transpose()
            .map_err(|_| Error::Invalid("invalid DNS request"))?
            .unwrap_or_default();
        let mut response = self
            .http
            .request(
                req.body(bytes.into())
                    .map_err(|_| Error::Invalid("invalid DNS endpoint"))?,
            )
            .await
            .map_err(|_| Error::Remote("DNS provider transport"))?;
        let status = response.parts.status;
        let payload = response
            .body
            .into_bytes()
            .await
            .map_err(|_| Error::Remote("DNS provider read"))?;
        let value =
            serde_json::from_slice(&payload).map_err(|_| Error::Remote("DNS provider response"))?;
        Ok((status, value))
    }

    async fn api(&self, method: Method, url: &str, body: Option<&Value>) -> Result<Value, Error> {
        let (status, data) = self.request(method, url, body, false).await?;
        if !status.is_success() || data["success"] != true {
            return Err(Error::Remote("Cloudflare DNS operation"));
        }
        Ok(data["result"].clone())
    }

    /// Create an isolated TXT record for this authorization, preserving all other values.
    ///
    /// # Errors
    /// Fails if the target is outside the configured zone, the digest is invalid or the provider refuses.
    async fn create(&self, domain: &str, content: &str) -> Result<Record, Error> {
        let owner = self.owner(domain)?;
        if content.len() != 43
            || !content
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return Err(Error::Invalid("invalid DNS-01 digest"));
        }
        let mut entropy = [0; 16];
        aws_lc_rs::rand::fill(&mut entropy)
            .map_err(|_| Error::Invalid("DNS operation entropy unavailable"))?;
        let marker = format!("barbican-acme-{:032x}", u128::from_be_bytes(entropy));
        let body = json!({"type":"TXT", "name":owner, "content":content,"ttl":60,"comment":marker});
        let created = self.api(Method::POST, &self.records, Some(&body)).await;
        // A dropped POST response can follow a committed creation. Look for only
        // this operation's unique marker before classifying it as a failure.
        let result = match created {
            Ok(record) => record,
            Err(original) => {
                let url = format!(
                    "{}?type=TXT&name.exact={owner}&comment.exact={marker}",
                    self.records
                );
                let found = self.api(Method::GET, &url, None).await?;
                let [record] = found.as_array().map_or(&[][..], Vec::as_slice) else {
                    return Err(original);
                };
                record.clone()
            }
        };
        let record = Record {
            id: result["id"]
                .as_str()
                .filter(|s| identifier(s))
                .ok_or(Error::Remote("Cloudflare DNS creation identity"))?
                .to_owned(),
            owner,
            content: content.to_owned(),
            marker,
        };
        if !record.matches(&result) {
            return Err(Error::Remote("Cloudflare DNS creation identity"));
        }
        Ok(record)
    }

    /// Wait for this specific TXT digest to appear in the recursive DNS response.
    ///
    /// # Errors
    /// Returns an error if the record is outside the zone or does not propagate in time.
    async fn propagated(&self, record: &Record) -> Result<(), Error> {
        let url = format!("{}?name={}&type=TXT", self.resolver, record.owner);
        let visible = async {
            loop {
                if let Ok((status, answer)) = self.request(Method::GET, &url, None, true).await
                    && status.is_success()
                    && answer["Status"] == 0
                    && answer["Answer"].as_array().is_some_and(|rows| {
                        rows.iter().any(|r| {
                            r["type"] == 16
                                && r["name"].as_str().is_some_and(|s| {
                                    s.trim_end_matches('.').eq_ignore_ascii_case(&record.owner)
                                })
                                && r["data"]
                                    .as_str()
                                    .is_some_and(|s| s.trim_matches('"') == record.content)
                        })
                    })
                {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(90), visible)
            .await
            .map_err(|_| Error::Remote("DNS propagation deadline"))
    }

    /// Remove only a record whose provider ID, type, owner, digest and creation marker match.
    ///
    /// # Errors
    /// Refuses to delete a changed record or an unexpected provider result.
    async fn remove(&self, record: &Record) -> Result<(), Error> {
        let url = format!("{}/{}", self.records, record.id);
        let (status, data) = self.request(Method::GET, &url, None, false).await?;
        if status == StatusCode::NOT_FOUND {
            return Ok(());
        }
        if !status.is_success() || data["success"] != true || !record.matches(&data["result"]) {
            return Err(Error::Invalid(
                "Cloudflare DNS record changed before cleanup",
            ));
        }
        if self.api(Method::DELETE, &url, None).await?["id"] != record.id {
            return Err(Error::Remote("Cloudflare DNS cleanup"));
        }
        Ok(())
    }
}

impl Record {
    fn matches(&self, value: &Value) -> bool {
        value["id"] == self.id
            && value["type"] == "TXT"
            && value["name"] == self.owner
            && value["content"]
                .as_str()
                .is_some_and(|s| s.trim_matches('"') == self.content)
            && value["comment"] == self.marker
    }
}
