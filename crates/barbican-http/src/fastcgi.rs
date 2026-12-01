//! Prepare a verified PHP script and execute its local `FastCGI` request.
use crate::{
    StaticResponse,
    proxy::Payload,
    routing::{Files, RouteState},
};
use barbican_config::{FastcgiEndpoint, FastcgiPass, FastcgiValue, HttpMaps};
use barbican_fastcgi::{Error, Params};
use barbican_static::RequestPath;
use hyper::{Method, StatusCode, Version, body::Bytes, http::request::Parts};
use std::os::unix::ffi::OsStrExt;
use std::{net::SocketAddr, path::Path, sync::Arc, time::Duration};

#[derive(Clone)]
pub(super) struct PathInfo(pub(super) Vec<u8>);

pub(super) fn split(uri: &[u8], enabled: bool) -> (&[u8], &[u8]) {
    if enabled && let Some(n) = uri.windows(5).position(|w| w == b".php/") {
        uri.split_at(n + 4)
    } else {
        (uri, &[])
    }
}

pub(super) struct Request {
    pass: Arc<FastcgiPass>,
    pub(super) cache: Option<Arc<super::fastcgi_cache::Cache>>,
    params: Params,
    body: Bytes,
    pub(super) method: Method,
}

impl Request {
    pub(super) async fn execute(
        &self,
        forced: Option<StatusCode>,
    ) -> Result<StaticResponse, StatusCode> {
        let head = self.method == Method::HEAD;
        let result = tokio::time::timeout(Duration::from_secs(15), async {
            if self.pass.keep_conn || self.cache.is_some() {
                return super::fastcgi_cache::execute(
                    &self.pass.endpoint,
                    self.cache.as_ref(),
                    &self.params,
                    &self.body,
                    head,
                    self.pass.keep_conn,
                )
                .await;
            }
            match &self.pass.endpoint {
                FastcgiEndpoint::Tcp(addr) => {
                    barbican_fastcgi::request(
                        tokio::net::TcpStream::connect(addr).await?,
                        &self.params,
                        &self.body,
                        head,
                    )
                    .await
                }
                FastcgiEndpoint::Unix(path) => {
                    barbican_fastcgi::request_unix(path, &self.params, &self.body, head).await
                }
            }
        })
        .await;
        let reply = match result {
            Ok(Ok(reply)) => reply,
            Ok(Err(error)) => {
                tracing::warn!(%error, "PHP-FPM exchange failed");
                return Err(StatusCode::BAD_GATEWAY);
            }
            Err(_) => return Err(StatusCode::GATEWAY_TIMEOUT),
        };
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

fn forwarded(params: &mut Params, parts: &Parts, pass: &FastcgiPass) -> Result<(), Error> {
    for name in parts.headers.keys() {
        let key = name.as_str();
        if key.contains('_')
            || matches!(
                key,
                "proxy" | "content-type" | "content-length" | "transfer-encoding"
            )
        {
            continue;
        }
        let env = format!("HTTP_{}", key.replace('-', "_").to_ascii_uppercase());
        if pass.params.iter().any(|p| p.name == env.as_bytes()) {
            continue;
        }
        let mut value = Vec::new();
        for field in parts.headers.get_all(name) {
            if !value.is_empty() {
                value.extend_from_slice(if key == "cookie" { b"; " } else { b", " });
            }
            value.extend_from_slice(field.as_bytes());
        }
        params.push(env.as_bytes(), &value)?;
    }
    Ok(())
}

fn checked_script(
    pass: &FastcgiPass,
    files: &Files,
    route: &mut RouteState<'_>,
    parts: &mut Parts,
) -> Result<Vec<u8>, StatusCode> {
    let uri = route.path.normalized();
    let (script, path_info) = split(&uri, pass.split);
    parts.extensions.insert(PathInfo(path_info.to_vec()));
    let mut script = script.to_vec();
    if script.ends_with(b"/")
        && let Some(index) = &pass.index
    {
        script.extend_from_slice(index.as_bytes());
    }
    if !script.ends_with(b".php") {
        return Err(StatusCode::NOT_FOUND);
    }
    let path = RequestPath::from_mapped(&script).map_err(crate::routing::status)?;
    if pass.check_script == Some(barbican_config::ScriptCheck::Uri) && uri != script {
        return Err(StatusCode::NOT_FOUND);
    }
    if !files.root.is_regular_file(&path).map_err(|error| {
        if pass.check_script.is_some() {
            StatusCode::NOT_FOUND
        } else {
            crate::routing::status(error)
        }
    })? {
        return Err(StatusCode::NOT_FOUND);
    }
    if pass.check_script.is_some() {
        route.path = path;
        parts.extensions.remove::<PathInfo>();
    }
    Ok(script)
}

pub(super) fn prepare(
    pass: &Arc<FastcgiPass>,
    files: &Files,
    root: &Path,
    address: SocketAddr,
    maps: &HttpMaps,
    route: &mut RouteState<'_>,
    parts: &mut Parts,
) -> Result<Request, StatusCode> {
    let script = checked_script(pass, files, route, parts)?;
    let body = parts
        .extensions
        .get::<Payload>()
        .map_or_else(Bytes::new, |p| p.0.clone());
    let absolute = std::path::absolute(root).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let root = absolute.as_path();
    let filename = root.join(std::ffi::OsStr::from_bytes(&script[1..]));
    let mut params = Params::default();
    for field in pass.params.iter() {
        let value = match &field.value {
            FastcgiValue::Filename => filename.as_os_str().as_encoded_bytes().to_vec(),
            FastcgiValue::Expression(expr) => {
                crate::variables::evaluate(maps, route, parts, None, |v| v.expression(expr, 8192))?
            }
            FastcgiValue::RealFilename => root
                .canonicalize()
                .map_err(|_| StatusCode::NOT_FOUND)?
                .join(std::ffi::OsStr::from_bytes(&script[1..]))
                .as_os_str()
                .as_encoded_bytes()
                .to_vec(),
            FastcgiValue::Script => script.clone(),
            FastcgiValue::Uri => route.path.normalized(),
            FastcgiValue::Root => root.as_os_str().as_encoded_bytes().to_vec(),
            FastcgiValue::ServerAddress => address.ip().to_string().into_bytes(),
            FastcgiValue::ServerPort => address.port().to_string().into_bytes(),
            FastcgiValue::ServerName => route.server.primary_name.clone(),
            FastcgiValue::RemotePort => parts
                .extensions
                .get::<SocketAddr>()
                .map_or_else(Vec::new, |a| a.port().to_string().into_bytes()),
            FastcgiValue::ContentType => parts
                .headers
                .get("content-type")
                .map_or_else(Vec::new, |v| v.as_bytes().to_vec()),
            FastcgiValue::ContentLength => parts.headers.get("content-length").map_or_else(
                || {
                    if body.is_empty() {
                        Vec::new()
                    } else {
                        body.len().to_string().into_bytes()
                    }
                },
                |v| v.as_bytes().to_vec(),
            ),
            FastcgiValue::Protocol => match parts.version {
                Version::HTTP_10 => b"HTTP/1.0".to_vec(),
                Version::HTTP_2 => b"HTTP/2.0".to_vec(),
                _ => b"HTTP/1.1".to_vec(),
            },
            FastcgiValue::Https => {
                if parts.extensions.get::<crate::Encrypted>().is_some() {
                    b"on".to_vec()
                } else {
                    Vec::new()
                }
            }
            FastcgiValue::Software => concat!("Barbican/", env!("CARGO_PKG_VERSION"))
                .as_bytes()
                .to_vec(),
        };
        if !field.if_not_empty || !value.is_empty() {
            params
                .push(&field.name, &value)
                .map_err(|_| StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE)?;
        }
    }
    forwarded(&mut params, parts, pass).map_err(|_| StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE)?;
    Ok(Request {
        pass: pass.clone(),
        cache: None,
        params,
        body,
        method: parts.method.clone(),
    })
}
