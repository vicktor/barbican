//! Prepare a bounded local application exchange after route selection.
use crate::{StaticResponse, cgi::Environment, fastcgi, proxy::Payload, routing::RouteState};
use barbican_config::{FastcgiEndpoint, GatewayKind, GatewayPass, HttpMaps};
use barbican_uwsgi::{Packet, Protocol};
use hyper::{Method, StatusCode, body::Bytes, http::request::Parts};
use std::{net::SocketAddr, path::Path, sync::Arc, time::Duration};

pub(super) enum Local {
    Php(fastcgi::Request),
    Application(Request),
}

impl Local {
    pub(super) fn method(&self) -> &Method {
        match self {
            Self::Php(r) => &r.method,
            Self::Application(r) => &r.method,
        }
    }

    pub(super) async fn execute(
        &self,
        forced: Option<StatusCode>,
    ) -> Result<StaticResponse, StatusCode> {
        match self {
            Self::Php(r) => r.execute(forced).await,
            Self::Application(r) => r.execute(forced).await,
        }
    }
}

pub(super) struct Request {
    pass: Arc<GatewayPass>,
    packet: Packet,
    method: Method,
    body: Bytes,
}

impl Request {
    pub(super) fn prepare(
        pass: &Arc<GatewayPass>,
        root: &Path,
        address: SocketAddr,
        maps: &HttpMaps,
        route: &RouteState<'_>,
        parts: &mut Parts,
    ) -> Result<Self, StatusCode> {
        let body = parts
            .extensions
            .get::<Payload>()
            .map_or_else(Bytes::new, |p| p.0.clone());
        let kind = match pass.kind {
            GatewayKind::Scgi => Protocol::Scgi,
            GatewayKind::Uwsgi => Protocol::Uwsgi,
        };
        let mut packet =
            Packet::new(kind, body.len()).map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
        let env = Environment {
            root,
            script: &route.path.normalized(),
            address,
            maps,
            body_len: body.len(),
        };
        env.write(&pass.params, route, parts, true, |k, v| {
            if kind == Protocol::Scgi && k == b"SCGI" {
                return Ok(());
            }
            packet
                .push(k, v)
                .map_err(|_| StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE)
        })?;
        Ok(Self {
            pass: Arc::clone(pass),
            packet,
            method: parts.method.clone(),
            body,
        })
    }

    async fn execute(&self, forced: Option<StatusCode>) -> Result<StaticResponse, StatusCode> {
        let head = self.method == Method::HEAD;
        let reply = tokio::time::timeout(Duration::from_secs(15), async {
            match &self.pass.address {
                FastcgiEndpoint::Tcp(addr) => {
                    self.packet
                        .exchange(
                            tokio::net::TcpStream::connect(addr).await?,
                            &self.body,
                            head,
                        )
                        .await
                }
                FastcgiEndpoint::Unix(path) => {
                    self.packet
                        .exchange(
                            tokio::net::UnixStream::connect(path).await?,
                            &self.body,
                            head,
                        )
                        .await
                }
            }
        })
        .await
        .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
        .map_err(|error| {
            tracing::warn!(%error,"application gateway exchange failed");
            StatusCode::BAD_GATEWAY
        })?;
        let mut response = hyper::Response::new(http_body_util::Full::new(reply.body));
        *response.status_mut() = forced.unwrap_or(reply.status);
        *response.headers_mut() = reply.headers;
        response
            .headers_mut()
            .entry("server")
            .or_insert(hyper::header::HeaderValue::from_static("Barbican"));
        Ok(response)
    }
}
