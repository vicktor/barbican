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
    let path = |name| -> Result<Option<PathBuf>, ConfigError> {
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
    };
    let cert = path(b"ssl_certificate".as_slice())?;
    let key = path(b"ssl_certificate_key".as_slice())?;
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
