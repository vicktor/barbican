//! Inspect only the public certificate chains in a compiled configuration.
use crate::{Error, pem};
use serde::Serialize;
use std::{
    collections::BTreeSet,
    fmt::Write,
    path::{Path, PathBuf},
};
use tokio_rustls::rustls::{
    client::verify_server_name,
    pki_types::{CertificateDer, ServerName, pem::PemObject},
    server::ParsedCertificate,
};
use x509_parser::{
    extensions::{GeneralName, ParsedExtension},
    oid_registry::OID_PKIX_ACCESS_DESCRIPTOR_OCSP,
};

/// One public certificate from the configured chain, in leaf-first order.
#[derive(Serialize)]
pub struct Entry {
    /// Subject distinguished name.
    pub subject: String,
    /// Issuer distinguished name.
    pub issuer: String,
    /// Serial number, as hexadecimal bytes.
    pub serial: String,
    /// SHA-256 digest of the DER certificate.
    pub sha256: String,
    /// UTC Unix timestamp of the validity start.
    pub not_before: i64,
    /// UTC Unix timestamp of expiry.
    pub not_after: i64,
    /// Subject alternative names.
    pub sans: Vec<String>,
    /// OCSP responder URIs advertised in the certificate.
    pub ocsp_responders: Vec<String>,
}

/// Configured public chain with its expiry-based renewal threshold.
#[derive(Serialize)]
pub struct Chain {
    /// Configured PEM file path.
    pub path: PathBuf,
    /// Leaf first, followed by any supplied issuers.
    pub chain: Vec<Entry>,
    /// Whole days until leaf expiry, zero after expiry.
    pub remaining_days: i64,
    /// Local expiry threshold, independent of any CA recommendation.
    pub expiry_renewal_threshold: i64,
}

fn entry(path: &Path, der: &[u8]) -> Result<Entry, Error> {
    let invalid = || Error::Invalid(path.into());
    let (tail, cert) = x509_parser::parse_x509_certificate(der).map_err(|_| invalid())?;
    if !tail.is_empty() {
        return Err(invalid());
    }
    let mut sha256 = String::with_capacity(64);
    for byte in aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, der).as_ref() {
        write!(sha256, "{byte:02x}").map_err(|_| invalid())?;
    }
    let sans = cert
        .subject_alternative_name()
        .map_err(|_| invalid())?
        .map_or_else(Vec::new, |e| {
            e.value
                .general_names
                .iter()
                .map(ToString::to_string)
                .collect()
        });
    let mut ocsp_responders = Vec::new();
    for ext in cert.extensions() {
        if let ParsedExtension::AuthorityInfoAccess(info) = ext.parsed_extension() {
            for desc in &info.accessdescs {
                if desc.access_method == OID_PKIX_ACCESS_DESCRIPTOR_OCSP
                    && let GeneralName::URI(uri) = desc.access_location
                {
                    ocsp_responders.push(uri.to_owned());
                }
            }
        }
    }
    Ok(Entry {
        sha256,
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        serial: cert.raw_serial_as_string(),
        not_before: cert.validity().not_before.timestamp(),
        not_after: cert.validity().not_after.timestamp(),
        sans,
        ocsp_responders,
    })
}

/// Read each unique configured certificate path once, optionally limiting the result
/// to leaves covering a requested DNS name or IP address.
///
/// # Errors
/// Returns an error on an unreadable or malformed chain or an invalid filter.
pub fn inventory(
    config: &barbican_config::StaticConfig,
    name: Option<&str>,
    now: i64,
) -> Result<Vec<Chain>, Error> {
    let paths: BTreeSet<_> = config
        .listeners()
        .iter()
        .flat_map(|l| l.tls.iter().map(|id| &id.certificate))
        .collect();
    let mut result = Vec::new();
    for path in paths {
        let (chain, matched) = inspect(path, name, now)?;
        if matched {
            result.push(chain);
        }
    }
    Ok(result)
}

/// Inspect one configured public PEM chain and check the optional DNS or IP identity.
///
/// # Errors
/// Returns an error on an unreadable or malformed chain or an invalid name.
pub fn inspect(path: &Path, name: Option<&str>, now: i64) -> Result<(Chain, bool), Error> {
    let name = name
        .map(ServerName::try_from)
        .transpose()
        .map_err(|_| Error::Name)?;
    let bytes = pem(path)?;
    let mut chain = Vec::new();
    let mut matched = name.is_none();
    for cert in CertificateDer::pem_slice_iter(&bytes) {
        let der = cert.map_err(|_| Error::Invalid(path.to_owned()))?;
        if chain.is_empty()
            && let Some(filter) = name.as_ref()
        {
            let leaf =
                ParsedCertificate::try_from(&der).map_err(|_| Error::Invalid(path.to_owned()))?;
            matched = verify_server_name(&leaf, filter).is_ok();
        }
        chain.push(entry(path, &der)?);
    }
    let expiry = chain
        .first()
        .ok_or_else(|| Error::Invalid(path.to_owned()))?
        .not_after;
    Ok((
        Chain {
            path: path.to_owned(),
            chain,
            remaining_days: expiry.saturating_sub(now).max(0) / 86400,
            expiry_renewal_threshold: expiry.saturating_sub(30 * 86400),
        },
        matched,
    ))
}
