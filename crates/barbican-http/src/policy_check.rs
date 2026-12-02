//! Evaluate configured rewrite and access decisions without opening files or contacting applications.
use crate::{
    returned::Phase,
    routing::{RewriteUri, RouteState, Routes},
};
use barbican_config::{StaticConfig, StaticServer};
use barbican_static::RequestPath;
use hyper::{Request, StatusCode, header::LOCATION};
use std::net::{IpAddr, Ipv4Addr};

/// Outcome before content handlers, for a synthetic unauthenticated GET.
pub enum Decision {
    /// An immediate response unaffected by a configured error page.
    Response(u16, Option<hyper::header::HeaderValue>),
    /// The request reached a content handler or needs further evaluation.
    Content,
}

/// Evaluate a fixed path and query for a synthetic client using the serving rewrite evaluator.
/// Only the selected virtual host's in-memory configuration is consulted.
///
/// # Errors
/// Returns the routing status for a malformed input, expression error or excessive internal redirects.
pub fn evaluate(
    config: &StaticConfig,
    server: &StaticServer,
    host: &str,
    uri: &str,
    tls: bool,
) -> Result<Decision, StatusCode> {
    decide(config, server, host, uri, tls, false)
}

/// Check conventional telemetry paths with a synthetic unauthenticated GET.
/// A static path can pass when descriptor-relative metadata confirms it is absent.
/// Dynamic handlers require an access guard. No backend requests are made.
#[must_use]
pub fn telemetry_guarded(
    config: &StaticConfig,
    server: &StaticServer,
    host: &str,
    tls: bool,
) -> bool {
    [
        "/metrics",
        "/metrics/",
        "/stub_status",
        "/stub_status/",
        "/nginx_status",
        "/nginx_status/",
    ]
    .iter()
    .all(|uri| {
        matches!(
            decide(config, server, host, uri, tls, true),
            Ok(Decision::Response(401 | 403 | 404 | 444, _))
        )
    })
}

fn decide(
    config: &StaticConfig,
    server: &StaticServer,
    host: &str,
    uri: &str,
    tls: bool,
    inspect_static: bool,
) -> Result<Decision, StatusCode> {
    let (mut parts, ()) = Request::get(uri)
        .header("host", host)
        .body(())
        .map_err(|_| StatusCode::BAD_REQUEST)?
        .into_parts();
    let peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    parts.extensions.insert(peer);
    if tls {
        parts.extensions.insert(crate::Encrypted);
    }
    let path = RequestPath::parse(parts.uri.path()).map_err(|_| StatusCode::BAD_REQUEST)?;
    let mut route = RouteState {
        server,
        host: host.as_bytes(),
        query: std::borrow::Cow::Owned(parts.uri.query().unwrap_or_default().into()),
        scope: server
            .select(&path.normalized())
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
        path,
        server_rewrite: true,
        rewrite_uri: RewriteUri::Original,
        remaining: 11,
    };
    for _ in 0..11 {
        let phase = Routes::rewrite_phase(config, &mut route, &mut parts, None)?;
        let policy = &config.files()[route.scope];
        let status = match phase {
            Phase::Response(response) => {
                let status = response.status();
                if !policy.error_pages.contains_key(&status) {
                    return Ok(Decision::Response(
                        status.as_u16(),
                        response.headers().get(LOCATION).cloned(),
                    ));
                }
                return Ok(Decision::Content);
            }
            Phase::Reselect => {
                route.scope = server
                    .select(&route.path.normalized())
                    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
                continue;
            }
            Phase::Content | Phase::Break => {
                if policy
                    .address_access
                    .as_ref()
                    .is_some_and(|rules| !rules.permits(peer))
                {
                    StatusCode::FORBIDDEN
                } else if policy.basic_auth.is_some() {
                    StatusCode::UNAUTHORIZED
                } else if inspect_static && missing_static(policy, &route.path, server) {
                    StatusCode::NOT_FOUND
                } else {
                    return Ok(Decision::Content);
                }
            }
        };
        return Ok(if policy.error_pages.contains_key(&status) {
            Decision::Content
        } else {
            Decision::Response(status.as_u16(), None)
        });
    }
    Err(StatusCode::INTERNAL_SERVER_ERROR)
}

fn missing_static(
    policy: &barbican_config::StaticFiles,
    path: &RequestPath,
    server: &StaticServer,
) -> bool {
    use barbican_static::{DocumentRoot, StaticError};
    if policy.proxy_pass.is_some()
        || policy.fastcgi.is_some()
        || policy.gateway.is_some()
        || policy.try_files.is_some()
    {
        return false;
    }
    let Some(directory) = &policy.root else {
        return false;
    };
    let Ok(root) = DocumentRoot::open(directory) else {
        return false;
    };
    let mapped;
    let path = if let Some(alias) = &policy.alias {
        let Ok(value) = crate::routing::Files::map_alias(alias, path, server) else {
            return false;
        };
        mapped = value;
        &mapped
    } else {
        path
    };
    // NotFound is the only result that proves no regular file or directory exists.
    if !matches!(root.is_regular_file(path), Err(StaticError::NotFound)) {
        return false;
    }
    if policy.gzip_static != barbican_config::GzipStatic::Off && !path.directory() {
        let mut gz = path.normalized();
        gz.extend_from_slice(b".gz");
        return RequestPath::from_mapped(&gz)
            .is_ok_and(|p| matches!(root.is_regular_file(&p), Err(StaticError::NotFound)));
    }
    true
}
