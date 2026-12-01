//! ACME v2 accounts shared by administrative commands and daemon renewals.
#![forbid(unsafe_code)]

pub mod certbot;
pub mod cloudflare;
pub mod eab;
mod http01;
mod issuance;
pub mod profile;
mod renewal;
mod responder;
mod store;
mod tls_alpn;
mod transport;

pub use instant_acme::RevocationReason;
use instant_acme::{Account, Key};
pub use issuance::{
    Certificate, KeyType, issue_daemon_http, issue_http, issue_published_dns, issue_published_http,
    issue_standalone, renew_http, revoke,
};
pub use renewal::{RenewalPlan, ScheduleSource, cached_renewal, next_check, renewal_plan};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::{Deserialize, Serialize};
use std::{io, path::Path};
use zeroize::Zeroizing;

/// ACME operations expose categories without returning credentials or response payloads.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Local state could not be opened or synchronized.
    #[error("ACME state: {0}")]
    Io(#[from] io::Error),
    /// Validation or cryptographic failure.
    #[error("{0}")]
    Invalid(&'static str),
    /// A remote operation did not succeed.
    #[error("ACME {0} failed")]
    Remote(&'static str),
}

impl From<rustix::io::Errno> for Error {
    fn from(value: rustix::io::Errno) -> Self {
        Self::Io(value.into())
    }
}

#[derive(Serialize, Deserialize)]
struct Metadata {
    version: u32,
    directory: String,
    account: String,
}

fn secure_url(url: &str) -> bool {
    url.len() <= 2048
        && url.parse::<http::Uri>().is_ok_and(|uri| {
            uri.scheme_str() == Some("https")
                && uri
                    .authority()
                    .is_some_and(|a| !a.as_str().contains('@') && !a.host().is_empty())
        })
        && !url.contains('#')
}

/// Register or restore a named P-256 account. Persist the key before sending the
/// first registration so retries can recover the same remote account.
/// Passing a private CA bundle replaces the public roots for this operation.
///
/// # Errors
/// Returns an error if state is unsafe, another writer holds the account, or
/// the directory rejects the operation. Only HTTPS directory URLs are accepted.
pub async fn account(
    state: &Path,
    directory: &str,
    name: &str,
    trust: Option<&[u8]>,
) -> Result<Account, Error> {
    account_with_binding(state, directory, name, trust, None).await
}

async fn account_with_binding(
    state: &Path,
    directory: &str,
    name: &str,
    trust: Option<&[u8]>,
    binding: Option<&eab::Binding>,
) -> Result<Account, Error> {
    if !secure_url(directory) {
        return Err(Error::Invalid("invalid HTTPS ACME directory"));
    }
    let builder = transport::builder(trust)?;
    let dir = store::acquire(state, directory, name)?;
    let metadata = store::read(&dir, "account.json")?
        .map(|data| {
            serde_json::from_slice::<Metadata>(&data)
                .map_err(|_| Error::Invalid("invalid ACME account metadata"))
        })
        .transpose()?;
    if metadata
        .as_ref()
        .is_some_and(|m| m.version != 1 || m.directory != directory || !secure_url(&m.account))
    {
        return Err(Error::Invalid("incompatible ACME account metadata"));
    }
    let key = match store::read(&dir, "key.pk8")? {
        Some(bytes) => bytes,
        None if metadata.is_some() => {
            return Err(Error::Invalid("registered ACME account key is missing"));
        }
        None => {
            let (_, der) = Key::generate_pkcs8()
                .map_err(|_| Error::Invalid("generating ACME account key failed"))?;
            let der = Zeroizing::new(der);
            let bytes = Zeroizing::new(der.secret_pkcs8_der().to_vec());
            store::publish(&dir, "key.pk8", &bytes)?;
            bytes
        }
    };
    if let Some(record) = metadata {
        return builder
            .from_parts(
                record.account,
                PrivatePkcs8KeyDer::from(key.as_slice()),
                directory.to_owned(),
            )
            .await
            .map_err(|_| Error::Remote("account restoration"));
    }
    let active = if let Some(binding) = binding {
        let id = eab::register(&transport::https(trust)?, directory, &key, binding).await?;
        builder
            .from_parts(
                id,
                PrivatePkcs8KeyDer::from(key.as_slice()),
                directory.to_owned(),
            )
            .await
            .map_err(|_| Error::Remote("bound account restoration"))?
    } else {
        let signer = Key::from_pkcs8_der(PrivatePkcs8KeyDer::from(key.as_slice()))
            .map_err(|_| Error::Invalid("invalid ACME account key"))?;
        let (account, _) = builder
            .create_from_key(
                (
                    signer,
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec())),
                ),
                directory.to_owned(),
            )
            .await
            .map_err(|error| match error {
                instant_acme::Error::Api(problem) if problem.r#type.as_deref() == Some("urn:ietf:params:acme:error:externalAccountRequired") =>
                    Error::Invalid("CA requires external account binding; provide --eab-kid and --eab-key-file"),
                _ => Error::Remote("account registration"),
            })?;
        account
    };
    if !secure_url(active.id()) {
        return Err(Error::Invalid("CA returned an invalid account identifier"));
    }
    let metadata = Metadata {
        version: 1,
        directory: directory.to_owned(),
        account: active.id().to_owned(),
    };
    store::publish(
        &dir,
        "account.json",
        &serde_json::to_vec(&metadata)
            .map_err(|_| Error::Invalid("encoding ACME metadata failed"))?,
    )?;
    Ok(active)
}

pub use responder::StandaloneChallenge;
