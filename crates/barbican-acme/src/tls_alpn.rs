//! RFC 8737 challenge certificates, confined to their active name and ALPN.
use crate::Error;
use rcgen::{CertificateParams, CustomExtension, DistinguishedName, KeyPair};
use rustls::{
    ServerConfig,
    pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
    server::{ClientHello, NoServerSessionStorage, ResolvesServerCert},
    sign::CertifiedKey,
};
use std::{
    collections::BTreeMap,
    sync::{Arc, RwLock},
};
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

const PROTOCOL: &[u8] = b"acme-tls/1";

#[derive(Default, Debug)]
struct Resolver(RwLock<BTreeMap<String, Arc<CertifiedKey>>>);

impl ResolvesServerCert for Resolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if !hello.alpn()?.eq([PROTOCOL]) {
            return None;
        }
        self.0
            .read()
            .ok()?
            .get(&hello.server_name()?.to_ascii_lowercase())
            .cloned()
    }
}

#[derive(Clone)]
pub(super) struct Challenges {
    acceptor: TlsAcceptor,
    resolver: Arc<Resolver>,
}

impl Challenges {
    pub(super) fn new() -> Result<Self, Error> {
        let resolver = Arc::new(Resolver::default());
        let mut config = ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|_| Error::Invalid("invalid challenge TLS policy"))?
        .with_no_client_auth()
        .with_cert_resolver(resolver.clone());
        config.alpn_protocols = vec![PROTOCOL.to_vec()];
        config.send_tls13_tickets = 0;
        config.session_storage = Arc::new(NoServerSessionStorage {});
        Ok(Self {
            acceptor: TlsAcceptor::from(Arc::new(config)),
            resolver,
        })
    }

    pub(super) fn insert(&self, name: String, digest: &[u8; 32]) -> Result<(), Error> {
        let mut params = CertificateParams::new(vec![name.clone()])
            .map_err(|_| Error::Invalid("invalid TLS-ALPN-01 name"))?;
        params.distinguished_name = DistinguishedName::new();
        params
            .custom_extensions
            .push(CustomExtension::new_acme_identifier(digest));
        let key = Zeroizing::new(
            KeyPair::generate().map_err(|_| Error::Invalid("challenge key generation failed"))?,
        );
        let cert = params
            .self_signed(&*key)
            .map_err(|_| Error::Invalid("challenge certificate signing failed"))?;
        let der = Zeroizing::new(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            key.serialize_der(),
        )));
        let signer = rustls::crypto::aws_lc_rs::sign::any_supported_type(&der)
            .map_err(|_| Error::Invalid("invalid challenge signing key"))?;
        let certified = CertifiedKey::new(vec![cert.der().clone()], signer);
        self.resolver
            .0
            .write()
            .map_err(|_| Error::Invalid("unavailable TLS-ALPN-01 responder"))?
            .insert(name, Arc::new(certified));
        Ok(())
    }

    pub(super) async fn accept(&self, stream: TcpStream) {
        if let Ok(mut tls) = self.acceptor.accept(stream).await {
            tokio::io::AsyncWriteExt::shutdown(&mut tls).await.ok();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::{
        ClientConfig, ClientConnection, RootCertStore, pki_types::ServerName, server::Acceptor,
    };

    #[test]
    fn restrict_challenge_certificate_to_the_requested_sni_and_protocol()
    -> Result<(), Box<dyn std::error::Error>> {
        let table = Challenges::new()?;
        table.insert("active.test".into(), &[17; 32])?;
        for (domain, sni, protocols, found) in [
            ("active.test", true, vec![PROTOCOL], true),
            ("other.test", true, vec![PROTOCOL], false),
            ("active.test", false, vec![PROTOCOL], false),
            ("active.test", true, vec![], false),
            ("active.test", true, vec![b"http/1.1".as_slice()], false),
            ("active.test", true, vec![PROTOCOL, b"h2".as_slice()], false),
        ] {
            let mut config = ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();
            config.enable_sni = sni;
            config.alpn_protocols = protocols.into_iter().map(<[u8]>::to_vec).collect();
            let mut client =
                ClientConnection::new(Arc::new(config), ServerName::try_from(domain)?)?;
            let mut wire = Vec::new();
            client.write_tls(&mut wire)?;
            let mut server = Acceptor::default();
            server.read_tls(&mut &wire[..])?;
            let accepted = server
                .accept()
                .map_err(|(error, _)| error)?
                .ok_or("missing hello")?;
            assert_eq!(
                table.resolver.resolve(accepted.client_hello()).is_some(),
                found
            );
        }
        Ok(())
    }
}
