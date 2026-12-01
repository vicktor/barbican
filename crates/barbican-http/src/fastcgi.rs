//! Prepare a verified PHP script and execute its local `FastCGI` request.
use crate::{
    StaticResponse,
    proxy::Payload,
    routing::{Files, RouteState},
};
use barbican_config::{FastcgiEndpoint, FastcgiPass, HttpMaps};
use barbican_fastcgi::Params;
use barbican_static::RequestPath;
use hyper::{Method, StatusCode, body::Bytes, http::request::Parts};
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
        for name in self.pass.hide_headers.iter() {
            response.headers_mut().remove(name);
        }
        response
            .headers_mut()
            .entry("server")
            .or_insert(hyper::header::HeaderValue::from_static("Barbican"));
        Ok(response)
    }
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
    let mut params = Params::default();
    crate::cgi::Environment {
        root,
        script: &script,
        address,
        maps,
        body_len: body.len(),
    }
    .write(&pass.params, route, parts, false, |name, value| {
        params
            .push(name, value)
            .map_err(|_| StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE)
    })?;
    Ok(Request {
        pass: pass.clone(),
        cache: None,
        params,
        body,
        method: parts.method.clone(),
    })
}
