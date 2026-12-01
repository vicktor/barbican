//! RFC 6960 binding of a signed status to the configured certificate and issuer.
use aws_lc_rs::digest::{self, SHA1_FOR_LEGACY_USE_ONLY, SHA256};
use x509_cert::der::{
    Decode, Encode,
    asn1::{ObjectIdentifier as Oid, OctetString},
};
use x509_ocsp::{
    BasicOcspResponse, CertId, CertStatus, OcspResponse, OcspResponseStatus, ResponderId,
};
use x509_parser::{asn1_rs::BitString, prelude::*};

const SHA1_OID: Oid = Oid::new_unwrap("1.3.14.3.2.26");
const SHA256_OID: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.1");
const BASIC: Oid = Oid::new_unwrap("1.3.6.1.5.5.7.48.1.1");

pub(super) fn parse(der: &[u8]) -> Option<X509Certificate<'_>> {
    let (tail, cert) = parse_x509_certificate(der).ok()?;
    tail.is_empty().then_some(cert)
}

pub(super) fn issued_by(cert: &X509Certificate<'_>, issuer: &X509Certificate<'_>) -> bool {
    issuer.is_ca()
        && cert.issuer() == issuer.subject()
        && issuer
            .key_usage()
            .is_ok_and(|ku| ku.is_none_or(|ku| ku.value.key_cert_sign()))
        && cert.verify_signature(Some(issuer.public_key())).is_ok()
}

pub(super) fn id(
    leaf: &X509Certificate<'_>,
    issuer: &X509Certificate<'_>,
    oid: Oid,
) -> Option<CertId> {
    let alg = match oid {
        SHA1_OID => &SHA1_FOR_LEGACY_USE_ONLY,
        SHA256_OID => &SHA256,
        _ => return None,
    };
    let hash = |data: &[u8]| OctetString::new(digest::digest(alg, data).as_ref()).ok();
    Some(CertId {
        hash_algorithm: x509_cert::spki::AlgorithmIdentifierOwned {
            oid,
            parameters: Some(x509_cert::der::Any::null()),
        },
        issuer_name_hash: hash(leaf.issuer().as_raw())?,
        issuer_key_hash: hash(&issuer.public_key().subject_public_key.data)?,
        serial_number: x509_cert::serial_number::SerialNumber::new(leaf.raw_serial()).ok()?,
    })
}

pub(super) fn request(leaf: &X509Certificate<'_>, issuer: &X509Certificate<'_>) -> Option<Vec<u8>> {
    x509_ocsp::OcspRequest {
        tbs_request: x509_ocsp::TbsRequest {
            request_list: vec![x509_ocsp::Request {
                req_cert: id(leaf, issuer, SHA1_OID)?,
                single_request_extensions: None,
            }],
            ..Default::default()
        },
        optional_signature: None,
    }
    .to_der()
    .ok()
}

fn signs(basic: &BasicOcspResponse, signer: &X509Certificate<'_>) -> Option<u64> {
    let data = &basic.tbs_response_data;
    let matches = match &data.responder_id {
        ResponderId::ByName(name) => name.to_der().ok()? == signer.subject().as_raw(),
        ResponderId::ByKey(hash) => {
            digest::digest(
                &SHA1_FOR_LEGACY_USE_ONLY,
                &signer.public_key().subject_public_key.data,
            )
            .as_ref()
                == hash.as_bytes()
        }
    };
    if !matches || !signer.validity().is_valid() {
        return None;
    }
    let alg = basic.signature_algorithm.to_der().ok()?;
    let (_, alg) = AlgorithmIdentifier::from_der(&alg).ok()?;
    if matches!(
        alg.algorithm.to_id_string().as_str(),
        "1.2.840.113549.1.1.5" | "1.3.14.3.2.29"
    ) {
        return None;
    }
    let sig = BitString {
        unused_bits: 0,
        data: basic.signature.as_bytes()?.into(),
    };
    x509_parser::verify::verify_signature(signer.public_key(), &alg, &sig, &data.to_der().ok()?)
        .ok()?;
    u64::try_from(signer.validity().not_after.timestamp()).ok()
}

fn has_critical(ext: Option<&x509_cert::ext::Extensions>) -> bool {
    ext.is_some_and(|ext| ext.iter().any(|e| e.critical))
}

/// Return the last usable timestamp only for a currently valid, authenticated good status.
pub(super) fn expires(bytes: &[u8], leaf: &[u8], issuer: &[u8], now: u64) -> Option<u64> {
    let leaf = parse(leaf)?;
    let issuer = parse(issuer)?;
    if bytes.len() > super::LIMIT || !leaf.validity().is_valid() || !issuer.validity().is_valid() {
        return None;
    }
    let response = OcspResponse::from_der(bytes).ok()?;
    let body = response.response_bytes?;
    if response.response_status != OcspResponseStatus::Successful || body.response_type != BASIC {
        return None;
    }
    let basic = BasicOcspResponse::from_der(body.response.as_bytes()).ok()?;
    let data = &basic.tbs_response_data;
    let produced = data.produced_at.0.to_unix_duration().as_secs();
    if produced > now || has_critical(data.response_extensions.as_ref()) {
        return None;
    }
    let mut matching = data.responses.iter().filter(|s| {
        let cert = &s.cert_id;
        id(&leaf, &issuer, cert.hash_algorithm.oid).is_some_and(|id| {
            cert.issuer_name_hash == id.issuer_name_hash
                && cert.issuer_key_hash == id.issuer_key_hash
                && cert.serial_number == id.serial_number
        })
    });
    let single = matching.next()?;
    if matching.next().is_some()
        || !matches!(single.cert_status, CertStatus::Good(_))
        || has_critical(single.single_extensions.as_ref())
    {
        return None;
    }
    let start = single.this_update.0.to_unix_duration().as_secs();
    let end = single.next_update.map_or_else(
        || start.saturating_add(86400),
        |t| t.0.to_unix_duration().as_secs(),
    );
    if start > now || end <= now {
        return None;
    }
    let signer_end = signs(&basic, &issuer).or_else(|| {
        basic.certs.as_ref()?.iter().take(8).find_map(|cert| {
            let der = cert.to_der().ok()?;
            let cert = parse(&der)?;
            if !issued_by(&cert, &issuer)
                || !cert.extended_key_usage().ok()??.value.ocsp_signing
                || !cert
                    .key_usage()
                    .ok()?
                    .is_none_or(|ku| ku.value.digital_signature())
                || cert.extensions().iter().any(|e| {
                    e.critical
                        && (e.parsed_extension().unsupported()
                            || e.parsed_extension().error().is_some())
                })
            {
                return None;
            }
            signs(&basic, &cert)
        })
    })?;
    Some(
        end.min(signer_end)
            .min(u64::try_from(leaf.validity().not_after.timestamp()).ok()?)
            .min(u64::try_from(issuer.validity().not_after.timestamp()).ok()?),
    )
}
