//! HTTP/1.1 forward tunnelling on an explicitly configured TLS listener.
use super::{Site, StaticResponse, TlsPeer, basic_auth, empty, request_authority, websocket};
use hyper::{
    Request, StatusCode, Version,
    body::Incoming,
    header::{CONTENT_LENGTH, PROXY_AUTHENTICATE, PROXY_AUTHORIZATION, TRANSFER_ENCODING},
};
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

pub(super) async fn respond(
    request: Request<Incoming>,
    site: &Site,
    peer: IpAddr,
) -> StaticResponse {
    let listener = site.routes.listener();
    let policy = &site.routes.config.files()[listener.default_files()];
    let Some(auth) = policy.basic_auth.as_ref() else {
        return empty(StatusCode::FORBIDDEN);
    };
    let outcome = establish(request, site, peer, Arc::clone(auth)).await;
    match outcome {
        Ok(socket) => {
            let mut response = empty(StatusCode::OK);
            response.headers_mut().remove(CONTENT_LENGTH);
            response
                .extensions_mut()
                .insert(Arc::new(websocket::Tunnel::connected(socket)));
            response
        }
        Err(StatusCode::UNAUTHORIZED) => {
            let mut response = empty(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
            response
                .headers_mut()
                .insert(PROXY_AUTHENTICATE, auth.challenge.clone());
            response
        }
        Err(status) => empty(status),
    }
}

async fn establish(
    request: Request<Incoming>,
    site: &Site,
    peer: IpAddr,
    auth: Arc<barbican_config::BasicAuth>,
) -> Result<tokio::net::TcpStream, StatusCode> {
    let listener = site.routes.listener();
    let tls = request
        .extensions()
        .get::<TlsPeer>()
        .ok_or(StatusCode::FORBIDDEN)?;
    if listener.tls.first().is_none_or(|id| {
        id.policy.client_auth.mode == barbican_config::ClientVerification::Required && !tls.verified
    }) {
        return Err(StatusCode::FORBIDDEN);
    }
    if request.version() != Version::HTTP_11
        || request.headers().contains_key(CONTENT_LENGTH)
        || request.headers().contains_key(TRANSFER_ENCODING)
        || request.uri().scheme().is_some()
        || request.uri().path_and_query().is_some()
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let authority = request.uri().authority().ok_or(StatusCode::BAD_REQUEST)?;
    if request_authority(&request)?.as_ref() != Some(authority) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let policy = &site.routes.config.files()[listener.default_files()];
    if policy
        .address_access
        .as_ref()
        .is_some_and(|a| !a.permits(peer))
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let target: SocketAddr = authority
        .as_str()
        .parse()
        .map_err(|_| StatusCode::FORBIDDEN)?;
    let (parts, _) = request.into_parts();
    let slot = basic_auth::CHECKS
        .acquire()
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        basic_auth::check_field(&auth.file, &parts, PROXY_AUTHORIZATION)
    })
    .await
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)??;
    if !listener.connect_allow.contains(&target) {
        return Err(StatusCode::FORBIDDEN);
    }
    tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::TcpStream::connect(target),
    )
    .await
    .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
    .map_err(|_| StatusCode::BAD_GATEWAY)
}
