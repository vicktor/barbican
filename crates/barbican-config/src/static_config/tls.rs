use super::{argument, error, set_once};
use crate::{
    ConfigError, Directive,
    compatibility::{Diagnostic, Severity},
};
use std::path::{Path, PathBuf};

/// Protocol selection before the handshake supplies a server name.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TlsVersions {
    /// Permit only TLS 1.2.
    V12,
    /// Permit only TLS 1.3.
    V13,
    /// Permit TLS 1.2 and TLS 1.3.
    Both,
}

/// Approved TLS 1.2 ECDHE/AEAD suites, in administrator-specified order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TlsCipher {
    /// ECDSA with AES-128-GCM.
    EcdsaAes128,
    /// ECDSA with AES-256-GCM.
    EcdsaAes256,
    /// ECDSA with ChaCha20-Poly1305.
    EcdsaChacha,
    /// RSA with AES-128-GCM.
    RsaAes128,
    /// RSA with AES-256-GCM.
    RsaAes256,
    /// RSA with ChaCha20-Poly1305.
    RsaChacha,
}

/// Shared memory budget for stateful TLS sessions.
#[derive(Clone, Debug)]
pub struct SessionZone {
    /// Zone name shared by participating virtual hosts.
    pub name: String,
    /// Maximum accounted bytes in the zone.
    pub bytes: usize,
}

fn session_zone(node: &Directive) -> Result<Option<SessionZone>, ConfigError> {
    let value = argument(node)?;
    if matches!(value, b"off" | b"none") {
        return Ok(None);
    }
    let invalid = || {
        error(
            node,
            "specify off, none or shared:NAME:SIZE (32 KiB to 256 MiB)",
        )
    };
    let mut parts = value.split(|b| *b == b':');
    let (Some(b"shared"), Some(name), Some(size), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(invalid());
    };
    if name.is_empty()
        || name.len() > 128
        || !name
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(invalid());
    }
    let bytes = crate::proxy_pass::parse_size(size)
        .filter(|s| (32768..=268_435_456).contains(s))
        .ok_or_else(invalid)?;
    Ok(Some(SessionZone {
        name: String::from_utf8_lossy(name).into_owned(),
        bytes,
    }))
}

/// Whether the virtual server requests a verified client certificate.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub enum ClientVerification {
    /// Do not request a client certificate.
    #[default]
    Off,
    /// Accept an anonymous client or a verified certificate.
    Optional,
    /// Require a verified certificate for HTTP requests.
    Required,
}

#[derive(Clone, Debug, Default)]
/// Effective client authentication settings for a TLS identity.
pub struct ClientAuth {
    /// Authentication policy.
    pub mode: ClientVerification,
    /// CA certificates advertised to the client.
    pub client_ca: Option<PathBuf>,
    /// Additional trust anchors omitted from the advertised CA names.
    pub trusted_ca: Option<PathBuf>,
}

impl ClientAuth {
    fn compile(nodes: &[Directive], parent: &Self) -> Result<Self, ConfigError> {
        let mut mode = None;
        for node in nodes
            .iter()
            .filter(|n| n.name.value == b"ssl_verify_client")
        {
            let value = match argument(node)? {
                b"on" => ClientVerification::Required,
                b"optional" => ClientVerification::Optional,
                b"off" => ClientVerification::Off,
                _ => {
                    return Err(error(
                        node,
                        "specify on, optional or off; certificate chains must verify",
                    ));
                }
            };
            set_once(&mut mode, value, node)?;
        }
        Ok(Self {
            mode: mode.unwrap_or(parent.mode),
            client_ca: pem_path(nodes, b"ssl_client_certificate")?
                .or_else(|| parent.client_ca.clone()),
            trusted_ca: pem_path(nodes, b"ssl_trusted_certificate")?
                .or_else(|| parent.trusted_ca.clone()),
        })
    }
}

/// OCSP response source and trust policy.
#[derive(Clone, Debug, Default)]
pub struct Stapling {
    /// Enable delivery of current OCSP responses.
    pub enabled: bool,
    /// Require the server chain to validate against the configured trust file.
    pub verify: bool,
    /// Read a DER response at configuration load instead of using the leaf AIA.
    pub file: Option<PathBuf>,
}

/// Handshake policy inherited from http and overridden per virtual server.
#[derive(Clone, Debug)]
pub struct TlsPolicy {
    /// Offer HTTP/2 over TLS using ALPN.
    pub http2: bool,
    /// OCSP stapling policy.
    pub stapling: Stapling,
    /// Client authentication policy.
    pub client_auth: ClientAuth,
    /// Effective protocol versions.
    pub versions: TlsVersions,
    /// Approved TLS 1.2 suites; an empty table uses the provider defaults.
    pub ciphers: Vec<TlsCipher>,
    /// Optional named cache for stateful session resumption.
    pub session_zone: Option<SessionZone>,
    /// Offer encrypted resumption tickets on this virtual server.
    pub tickets: bool,
    /// Maximum age of a resumption ticket, in seconds.
    pub session_timeout: u32,
    /// Prefer the server's cipher order.
    pub prefer_server: bool,
}

impl Default for TlsPolicy {
    fn default() -> Self {
        Self {
            versions: TlsVersions::Both,
            client_auth: ClientAuth::default(),
            http2: false,
            stapling: Stapling::default(),
            ciphers: Vec::new(),
            prefer_server: false,
            tickets: true,
            session_zone: None,
            session_timeout: 300,
        }
    }
}

impl TlsPolicy {
    pub(super) fn compile(
        nodes: &[Directive],
        parent: &Self,
        warnings: &mut Vec<Diagnostic>,
    ) -> Result<Self, ConfigError> {
        let mut ciphers = None;
        let mut prefer = None;
        let mut tickets = None;
        let mut http2 = None;
        let mut stapling = None;
        let mut verify = None;
        let mut timeout = None;
        let mut zone = None;
        for node in nodes {
            match node.name.value.as_slice() {
                b"ssl_ciphers" => {
                    let mut list = Vec::new();
                    for name in argument(node)?.split(|b| *b == b':') {
                        let cipher = match name {
                            b"ECDHE-ECDSA-AES128-GCM-SHA256" => TlsCipher::EcdsaAes128,
                            b"ECDHE-ECDSA-AES256-GCM-SHA384" => TlsCipher::EcdsaAes256,
                            b"ECDHE-ECDSA-CHACHA20-POLY1305" => TlsCipher::EcdsaChacha,
                            b"ECDHE-RSA-AES128-GCM-SHA256" => TlsCipher::RsaAes128,
                            b"ECDHE-RSA-AES256-GCM-SHA384" => TlsCipher::RsaAes256,
                            b"ECDHE-RSA-CHACHA20-POLY1305" => TlsCipher::RsaChacha,
                            _ => {
                                return Err(error(
                                    node,
                                    "use an explicit colon-separated list of supported ECDHE AES-GCM or CHACHA20-POLY1305 suite names",
                                ));
                            }
                        };
                        if !list.contains(&cipher) {
                            list.push(cipher);
                        }
                    }
                    set_once(&mut ciphers, list, node)?;
                }
                b"ssl_prefer_server_ciphers"
                | b"ssl_session_tickets"
                | b"http2"
                | b"ssl_stapling"
                | b"ssl_stapling_verify" => {
                    let value = match argument(node)? {
                        b"on" => true,
                        b"off" => false,
                        _ => return Err(error(node, "specify on or off")),
                    };
                    let setting = match node.name.value.as_slice() {
                        b"http2" => &mut http2,
                        b"ssl_stapling" => &mut stapling,
                        b"ssl_stapling_verify" => &mut verify,
                        b"ssl_session_tickets" => &mut tickets,
                        _ => &mut prefer,
                    };
                    set_once(setting, value, node)?;
                }
                b"ssl_session_cache" => set_once(&mut zone, session_zone(node)?, node)?,
                b"ssl_session_timeout" => {
                    let seconds = crate::duration::seconds(argument(node)?)
                        .and_then(|d| u32::try_from(d.as_secs()).ok())
                        .filter(|s| (1..=604_800).contains(s))
                        .ok_or_else(|| {
                            error(node, "use a TLS session timeout from 1 second to 7 days")
                        })?;
                    set_once(&mut timeout, seconds, node)?;
                }
                _ => {}
            }
        }
        Ok(Self {
            http2: http2.unwrap_or(parent.http2),
            stapling: Stapling {
                enabled: stapling.unwrap_or(parent.stapling.enabled),
                verify: verify.unwrap_or(parent.stapling.verify),
                file: pem_path(nodes, b"ssl_stapling_file")?
                    .or_else(|| parent.stapling.file.clone()),
            },
            client_auth: ClientAuth::compile(nodes, &parent.client_auth)?,
            versions: versions(nodes, parent.versions, warnings)?,
            ciphers: ciphers.unwrap_or_else(|| parent.ciphers.clone()),
            prefer_server: prefer.unwrap_or(parent.prefer_server),
            tickets: tickets.unwrap_or(parent.tickets),
            session_zone: zone.unwrap_or_else(|| parent.session_zone.clone()),
            session_timeout: timeout.unwrap_or(parent.session_timeout),
        })
    }
}

/// A virtual server's certificate material and handshake policy.
#[derive(Clone, Debug)]
pub struct TlsIdentity {
    /// PEM certificate chain.
    pub certificate: PathBuf,
    /// PEM private key.
    pub key: PathBuf,
    /// Local and inherited policy.
    pub policy: TlsPolicy,
}

pub(super) fn versions(
    nodes: &[Directive],
    inherited: TlsVersions,
    warnings: &mut Vec<Diagnostic>,
) -> Result<TlsVersions, ConfigError> {
    let (mut v12, mut v13) = (false, false);
    for node in nodes.iter().filter(|n| n.name.value == b"ssl_protocols") {
        if node.arguments.is_empty() || node.children.is_some() {
            return Err(error(node, "specify TLSv1.2, TLSv1.3 or both"));
        }
        for arg in &node.arguments {
            let enabled = if arg.value.eq_ignore_ascii_case(b"TLSv1.2") {
                &mut v12
            } else if arg.value.eq_ignore_ascii_case(b"TLSv1.3") {
                &mut v13
            } else {
                return Err(error(node, "enable only TLSv1.2 or TLSv1.3"));
            };
            if *enabled {
                warnings.push(Diagnostic {
                    severity: Severity::Warning,
                    span: arg.span.clone(),
                    message: "duplicate ssl_protocols value".into(),
                });
            }
            *enabled = true;
        }
    }
    Ok(match (v12, v13) {
        (true, true) => TlsVersions::Both,
        (true, false) => TlsVersions::V12,
        (false, true) => TlsVersions::V13,
        (false, false) => inherited,
    })
}

pub(super) fn certificate_files(
    children: &[Directive],
) -> Result<Option<(PathBuf, PathBuf)>, ConfigError> {
    let cert = pem_path(children, b"ssl_certificate")?;
    let key = pem_path(children, b"ssl_certificate_key")?;
    if cert.is_some() != key.is_some() {
        let directive = children
            .iter()
            .find(|n| n.name.value == b"ssl_certificate" || n.name.value == b"ssl_certificate_key");
        if let Some(node) = directive {
            return Err(error(
                node,
                "provide both ssl_certificate and ssl_certificate_key",
            ));
        }
    }
    Ok(cert.zip(key))
}

fn pem_path(children: &[Directive], name: &[u8]) -> Result<Option<PathBuf>, ConfigError> {
    let mut path = None;
    for node in children.iter().filter(|n| n.name.value == name) {
        let bytes = argument(node)?;
        let value = Path::new(
            std::str::from_utf8(bytes)
                .map_err(|_| error(node, "use an absolute UTF-8 PEM path"))?,
        );
        if !value.is_absolute() || bytes.contains(&0) || bytes.contains(&b'$') {
            return Err(error(node, "use an absolute literal PEM path"));
        }
        set_once(&mut path, value.to_owned(), node)?;
    }
    Ok(path)
}
