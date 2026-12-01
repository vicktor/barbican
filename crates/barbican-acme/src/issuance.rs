//! Native HTTP-01 ordering and account-signed revocation.
use crate::{
    Error,
    responder::{Responder, StandaloneChallenge},
};
use instant_acme::{
    Account, AuthorizationStatus, CertificateIdentifier, ChallengeType, Identifier,
    KeyAuthorization, NewOrder, OrderStatus, RetryPolicy, RevocationReason, RevocationRequest,
};
use rcgen::{CertificateParams, DistinguishedName, KeyPair, PublicKeyData, RsaKeySize};
use rustls::{
    pki_types::{CertificateDer, DnsName, pem::PemObject},
    server::ParsedCertificate,
};
use std::{collections::BTreeSet, time::Duration};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

/// Private key algorithm for a new leaf certificate.
#[derive(Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum KeyType {
    /// ECDSA with the P-256 curve.
    #[default]
    #[serde(rename = "ecdsa-p256")]
    P256,
    /// 2048-bit RSA.
    #[serde(rename = "rsa2048")]
    Rsa2048,
    /// 3072-bit RSA.
    #[serde(rename = "rsa3072")]
    Rsa3072,
}

/// A PEM certificate chain and its matching private PKCS#8 key.
pub struct Certificate {
    /// PEM leaf and CA-provided intermediate certificates.
    pub chain: String,
    /// Secret PEM key. Wiped when dropped.
    pub key: Zeroizing<String>,
}

/// Issue a certificate for a set of DNS names on a bound standalone listener.
/// The listener and its active connections are released when the order finishes.
///
/// # Errors
/// Returns an error on an invalid name, failed validation, key mismatch or timeout.
pub async fn issue_http(
    account: &Account,
    domains: &[String],
    key_type: KeyType,
    listener: TcpListener,
) -> Result<Certificate, Error> {
    issue_standalone(
        account,
        domains,
        key_type,
        listener,
        StandaloneChallenge::Http,
        None,
    )
    .await
}

/// Obtain a fresh leaf and key, linking the predecessor on CAs that advertise ARI.
///
/// # Errors
/// Returns an error for an invalid predecessor, rejected replacement or failed issuance.
pub async fn renew_http(
    account: &Account,
    domains: &[String],
    key_type: KeyType,
    listener: TcpListener,
    predecessor: &str,
) -> Result<Certificate, Error> {
    issue_standalone(
        account,
        domains,
        key_type,
        listener,
        StandaloneChallenge::Http,
        Some(predecessor),
    )
    .await
}

/// Obtain a new or replacement certificate with a temporary HTTP-01 or TLS-ALPN-01 listener.
///
/// # Errors
/// Returns an error if names or certificate inputs are invalid, validation fails, or the order times out.
pub async fn issue_standalone(
    account: &Account,
    domains: &[String],
    key_type: KeyType,
    listener: TcpListener,
    challenge: StandaloneChallenge,
    predecessor: Option<&str>,
) -> Result<Certificate, Error> {
    let predecessor = replacement_id(predecessor)?;
    let names = names(domains, false)?;
    let table = Responder::new(challenge)?;
    tokio::select! {
        result = tokio::time::timeout(Duration::from_secs(300), issue(account, &names, key_type, table.kind(), predecessor,
            async |name, token, key| table.insert(name, token, key))) =>
            result.map_err(|_| Error::Remote("order deadline"))?,
        result = table.serve(listener) => Err(result.err().unwrap_or(Error::Invalid("challenge listener stopped"))),
    }
}

/// Order or renew using an existing HTTP server. The publisher must make the
/// token visible before returning. Its lease is held until validation finishes
/// and is dropped on failure or cancellation as well.
///
/// # Errors
/// Returns an error if publication, validation or certificate issuance fails.
pub async fn issue_published_http<G>(
    account: &Account,
    domains: &[String],
    key_type: KeyType,
    predecessor: Option<&str>,
    mut publish: impl AsyncFnMut(String, &str, &str) -> Result<G, Error>,
) -> Result<Certificate, Error> {
    let names = names(domains, false)?;
    let id = replacement_id(predecessor)?;
    tokio::time::timeout(
        Duration::from_secs(300),
        issue(
            account,
            &names,
            key_type,
            ChallengeType::Http01,
            id,
            async |name, token, key| {
                crate::http01::validate_token(token)?;
                publish(name, token, key.as_str()).await
            },
        ),
    )
    .await
    .map_err(|_| Error::Remote("order deadline"))?
}

/// Order or renew HTTP-01 certificates through an existing Barbican control socket.
///
/// # Errors
/// Returns an error if a name has no matching HTTP virtual server, the socket rejects
/// publication, or the CA rejects the order.
pub async fn issue_daemon_http(
    account: &Account,
    domains: &[String],
    key_type: KeyType,
    predecessor: Option<&str>,
    socket: &std::path::Path,
) -> Result<Certificate, Error> {
    let mut id = 0;
    issue_published_http(
        account,
        domains,
        key_type,
        predecessor,
        async |name, token, value| {
            id += 1;
            Ok(barbican_control::rpc::publish_http(socket, id, name, token, value).await?)
        },
    )
    .await
}

/// Order or renew DNS names, including wildcards, using a DNS-01 publisher.
/// The publisher receives the ACME name, fully qualified TXT owner and digest.
/// It must confirm propagation before acknowledging. Multiple TXT records can
/// coexist at one owner. Each returned lease owns only its own record.
///
/// # Errors
/// Returns an error on an invalid name or a failed publication, validation or issuance.
pub async fn issue_published_dns<G>(
    account: &Account,
    domains: &[String],
    key_type: KeyType,
    predecessor: Option<&str>,
    mut publish: impl AsyncFnMut(String, String, String) -> Result<G, Error>,
) -> Result<Certificate, Error> {
    let names = names(domains, true)?;
    let id = replacement_id(predecessor)?;
    tokio::time::timeout(
        Duration::from_secs(300),
        issue(
            account,
            &names,
            key_type,
            ChallengeType::Dns01,
            id,
            async |name, _token, key| {
                let zone_name = name.strip_prefix("*.").unwrap_or(&name);
                let owner = format!("_acme-challenge.{zone_name}.");
                publish(name, owner, key.dns_value()).await
            },
        ),
    )
    .await
    .map_err(|_| Error::Remote("order deadline"))?
}

pub(super) fn replacement_id(
    predecessor: Option<&str>,
) -> Result<Option<CertificateIdentifier<'static>>, Error> {
    predecessor
        .map(|pem| {
            let old = leaf(pem)?;
            ParsedCertificate::try_from(&old)
                .map_err(|_| Error::Invalid("invalid predecessor certificate"))?;
            Ok::<_, Error>(
                CertificateIdentifier::try_from(&old)
                    .ok()
                    .map(CertificateIdentifier::into_owned),
            )
        })
        .transpose()
        .map(Option::flatten)
}

pub(super) fn names(domains: &[String], allow_wildcards: bool) -> Result<BTreeSet<String>, Error> {
    if domains.is_empty() || domains.len() > 100 {
        return Err(Error::Invalid("expected 1 to 100 DNS names"));
    }
    domains
        .iter()
        .map(|name| {
            let host = if allow_wildcards {
                name.strip_prefix("*.").unwrap_or(name)
            } else {
                name
            };
            if host.ends_with('.')
                || !host.contains('.')
                || host.contains('_')
                || DnsName::try_from(host).is_err()
            {
                return Err(Error::Invalid(
                    "expected a DNS name; wildcards require DNS-01",
                ));
            }
            Ok(name.to_ascii_lowercase())
        })
        .collect()
}

async fn issue<G>(
    account: &Account,
    names: &BTreeSet<String>,
    key_type: KeyType,
    kind: ChallengeType,
    predecessor: Option<CertificateIdentifier<'_>>,
    publish: impl AsyncFnMut(String, &str, &KeyAuthorization) -> Result<G, Error>,
) -> Result<Certificate, Error> {
    let order = authorize(account, names, kind, predecessor, publish).await?;
    finalize(order, names, key_type).await
}

pub(super) async fn authorize<G>(
    account: &Account,
    names: &BTreeSet<String>,
    kind: ChallengeType,
    predecessor: Option<CertificateIdentifier<'_>>,
    mut publish: impl AsyncFnMut(String, &str, &KeyAuthorization) -> Result<G, Error>,
) -> Result<instant_acme::Order, Error> {
    let ids: Vec<_> = names.iter().cloned().map(Identifier::Dns).collect();
    let request = NewOrder::new(&ids);
    let response = if let Some(id) = predecessor {
        match account.new_order(&NewOrder::new(&ids).replaces(id)).await {
            // instant-acme checks the directory before sending a linked request.
            Err(instant_acme::Error::Unsupported(_)) => account.new_order(&request).await,
            // Rollback can reinstall a predecessor whose replacement was already issued.
            Err(instant_acme::Error::Api(problem))
                if problem.r#type.as_deref()
                    == Some("urn:ietf:params:acme:error:alreadyReplaced") =>
            {
                account.new_order(&request).await
            }
            other => other,
        }
    } else {
        account.new_order(&request).await
    };
    let mut order = response.map_err(|_| Error::Remote("new order"))?;
    let mut authorizations = order.authorizations();
    let mut seen = BTreeSet::new();
    let mut leases = Vec::new();
    while let Some(auth) = authorizations.next().await {
        let mut auth = auth.map_err(|_| Error::Remote("order authorization"))?;
        let name = auth.identifier().to_string().to_ascii_lowercase();
        if !names.contains(&name) || !seen.insert(name.clone()) {
            return Err(Error::Invalid("unexpected order identifier"));
        }
        match auth.status {
            AuthorizationStatus::Valid => continue,
            AuthorizationStatus::Pending => {}
            _ => return Err(Error::Remote("authorization status")),
        }
        let mut challenge = auth
            .challenge(kind.clone())
            .ok_or(Error::Remote("challenge selection"))?;
        leases.push(publish(name, &challenge.token, &challenge.key_authorization()).await?);
        challenge
            .set_ready()
            .await
            .map_err(|_| Error::Remote("challenge submission"))?;
    }
    if &seen != names {
        return Err(Error::Invalid("incomplete order identifiers"));
    }
    let retry = RetryPolicy::default().timeout(Duration::from_secs(120));
    if order
        .poll_ready(&retry)
        .await
        .map_err(|_| Error::Remote("challenge validation"))?
        != OrderStatus::Ready
    {
        return Err(Error::Remote("challenge validation"));
    }
    Ok(order)
}

pub(super) async fn finalize(
    mut order: instant_acme::Order,
    names: &BTreeSet<String>,
    key_type: KeyType,
) -> Result<Certificate, Error> {
    let retry = RetryPolicy::default().timeout(Duration::from_secs(120));
    let key = tokio::task::spawn_blocking(move || {
        match key_type {
            KeyType::P256 => KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256),
            KeyType::Rsa2048 => {
                KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, RsaKeySize::_2048)
            }
            KeyType::Rsa3072 => {
                KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, RsaKeySize::_3072)
            }
        }
        .map(Zeroizing::new)
    })
    .await
    .map_err(|_| Error::Invalid("certificate key generation interrupted"))?
    .map_err(|_| Error::Invalid("certificate key generation failed"))?;
    let mut params = CertificateParams::new(names.iter().cloned().collect::<Vec<_>>())
        .map_err(|_| Error::Invalid("invalid CSR names"))?;
    params.distinguished_name = DistinguishedName::new();
    let csr = params
        .serialize_request(&*key)
        .map_err(|_| Error::Invalid("CSR signing failed"))?;
    order
        .finalize_csr(csr.der())
        .await
        .map_err(|_| Error::Remote("order finalization"))?;
    let chain = order
        .poll_certificate(&retry)
        .await
        .map_err(|_| Error::Remote("certificate retrieval"))?;
    let leaf = leaf(&chain)?;
    let parsed =
        ParsedCertificate::try_from(&leaf).map_err(|_| Error::Invalid("invalid issued leaf"))?;
    if parsed.subject_public_key_info().as_ref() != key.subject_public_key_info() {
        return Err(Error::Invalid("issued certificate key mismatch"));
    }
    verify_names(&leaf, names)?;
    Ok(Certificate {
        key: Zeroizing::new(key.serialize_pem()),
        chain,
    })
}

fn verify_names(leaf: &CertificateDer<'_>, names: &BTreeSet<String>) -> Result<(), Error> {
    let invalid = || Error::Invalid("issued certificate name mismatch");
    let (_, parsed) = x509_parser::parse_x509_certificate(leaf).map_err(|_| invalid())?;
    let san = parsed
        .subject_alternative_name()
        .map_err(|_| invalid())?
        .ok_or_else(invalid)?;
    let mut received = BTreeSet::new();
    for entry in &san.value.general_names {
        let x509_parser::extensions::GeneralName::DNSName(name) = entry else {
            return Err(invalid());
        };
        received.insert(name.to_ascii_lowercase());
    }
    if &received != names {
        return Err(invalid());
    }
    Ok(())
}

pub(super) fn leaf(pem: &str) -> Result<CertificateDer<'static>, Error> {
    CertificateDer::from_pem_slice(pem.as_bytes())
        .map_err(|_| Error::Invalid("invalid PEM certificate"))
}

/// Revoke the first (leaf) PEM certificate using its issuing account.
///
/// # Errors
/// Returns an error for an invalid PEM certificate or if the CA refuses revocation.
pub async fn revoke(
    account: &Account,
    chain: &str,
    reason: Option<RevocationReason>,
) -> Result<(), Error> {
    match account
        .revoke(&RevocationRequest {
            certificate: &leaf(chain)?,
            reason,
        })
        .await
    {
        Ok(()) => Ok(()),
        Err(instant_acme::Error::Api(problem))
            if problem.r#type.as_deref() == Some("urn:ietf:params:acme:error:alreadyRevoked") =>
        {
            Ok(())
        }
        Err(_) => Err(Error::Remote("certificate revocation")),
    }
}
