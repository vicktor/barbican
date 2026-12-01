//! Dispatch nginx special responses through the existing static router.
use crate::{
    StaticResponse, empty, redirect, representation,
    returned::{Special, special},
    routing::{RouteState, Routes, Target},
};
use barbican_config::{ErrorPage, ErrorStatus};
use barbican_static::{MAX_PATH_BYTES, RequestPath};
use hyper::{
    Method, StatusCode,
    header::{ALLOW, CONTENT_RANGE, ETAG, HeaderValue, LOCATION},
    http::request::Parts,
};
use std::borrow::Cow;

impl Routes {
    pub(super) fn response(
        &self,
        host: &str,
        mut parts: Parts,
        scope: &mut usize,
        issues: &mut crate::diagnostics::Issues,
    ) -> Result<StaticResponse, Box<crate::proxy::Upstream>> {
        let (server, path) = match self.resolve(host, parts.uri.path(), scope) {
            Ok(value) => value,
            Err(status) => return Ok(empty(status)),
        };
        let original = parts.uri.clone();
        let mut route = RouteState {
            server,
            host: if host.is_empty() {
                &server.primary_name
            } else {
                host.as_bytes()
            },
            path,
            query: Cow::Borrowed(original.query().unwrap_or_default()),
            scope: *scope,
            remaining: 11,
        };
        let mut forced = None;
        let mut previous = None;
        let mut allow_mapping = true;
        loop {
            let target = self.lookup(&mut route, &parts, forced, issues);
            *scope = route.scope;
            let mut response = match render(target, &parts, forced, previous.is_some()) {
                Ok(response) => response,
                Err((pass, path)) => {
                    let overrides = match crate::proxy::overrides(&pass, &route, &parts) {
                        Ok(fields) => fields,
                        Err(status) => return Ok(special(status, &parts.method)),
                    };
                    return Err(Box::new(crate::proxy::Upstream {
                        pass,
                        path,
                        parts,
                        forced,
                        overrides,
                    }));
                }
            };
            if let Some(prior) = previous.take() {
                inherit_headers(prior, &mut response);
            }
            if !allow_mapping || response.extensions().get::<Special>().is_none() {
                return Ok(response);
            }
            let policy = &self.config.files()[route.scope];
            let Some(page) = policy.error_pages.get(&response.status()) else {
                return Ok(response);
            };
            if route.remaining == 0 {
                return Ok(special(StatusCode::INTERNAL_SERVER_ERROR, &parts.method));
            }
            forced = match page.status {
                ErrorStatus::Original => Some(response.status()),
                ErrorStatus::Target => None,
                ErrorStatus::Fixed(code) => Some(code),
            };
            allow_mapping = policy.recursive_error_pages;
            match self.follow(page, &mut route, &mut parts) {
                Ok(Some(external)) => return Ok(external),
                Ok(None) => previous = Some(response),
                Err(status) => return Ok(special(status, &parts.method)),
            }
        }
    }

    fn follow(
        &self,
        page: &ErrorPage,
        route: &mut RouteState<'_>,
        parts: &mut Parts,
    ) -> Result<Option<StaticResponse>, StatusCode> {
        let value = page
            .target
            .expand_request(
                &route.path.normalized(),
                route.query.as_bytes(),
                route.host,
                parts
                    .uri
                    .path_and_query()
                    .map_or("/", |v| v.as_str())
                    .as_bytes(),
                parts.method.as_str().as_bytes(),
                MAX_PATH_BYTES,
            )
            .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
        match value.first() {
            Some(b'/') => {
                let (path, query) =
                    value.split_at(value.iter().position(|b| *b == b'?').unwrap_or(value.len()));
                route.path = RequestPath::from_mapped(path).map_err(crate::routing::status)?;
                route.query = Cow::Owned(
                    std::str::from_utf8(query.strip_prefix(b"?").unwrap_or(query))
                        .map_err(|_| StatusCode::BAD_REQUEST)?
                        .to_owned(),
                );
                route.scope = if self.config.files()[route.server.files]
                    .return_rule
                    .is_some()
                {
                    route.server.files
                } else {
                    route
                        .server
                        .select(&route.path.normalized())
                        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
                };
                if parts.method != Method::HEAD {
                    parts.method = Method::GET;
                }
            }
            Some(b'@') => {
                route.scope = route
                    .server
                    .named(&value)
                    .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
            }
            _ => {
                let status = match page.status {
                    ErrorStatus::Fixed(code)
                        if matches!(code.as_u16(), 301 | 302 | 303 | 307 | 308) =>
                    {
                        code
                    }
                    _ => StatusCode::FOUND,
                };
                let mut response = special(status, &parts.method);
                response.headers_mut().insert(
                    LOCATION,
                    HeaderValue::from_bytes(&value)
                        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
                );
                return Ok(Some(response));
            }
        }
        Ok(None)
    }
}

fn render(
    target: Result<Target, StatusCode>,
    parts: &Parts,
    forced: Option<StatusCode>,
    handling_error: bool,
) -> Result<
    StaticResponse,
    (
        std::sync::Arc<barbican_config::ProxyPass>,
        hyper::http::uri::PathAndQuery,
    ),
> {
    Ok(match target {
        Ok(Target::Proxy(pass, uri)) => return Err((pass, uri)),
        Ok(Target::Return(response)) => response,
        Ok(Target::Directory(path, query)) => {
            redirect::directory(&path, Some(&query), &parts.method)
        }
        Ok(Target::File(file, mime)) => {
            representation::respond(&parts.headers, &parts.method, file, mime, forced)
                .unwrap_or_else(|_| special(StatusCode::INTERNAL_SERVER_ERROR, &parts.method))
        }
        Err(status) if status.as_u16() >= 300 => {
            let mut response = special(status, &parts.method);
            if status == StatusCode::METHOD_NOT_ALLOWED && !handling_error {
                response
                    .headers_mut()
                    .insert(ALLOW, HeaderValue::from_static("GET, HEAD"));
            }
            response
        }
        Err(status) => empty(status),
    })
}

fn inherit_headers(mut prior: StaticResponse, response: &mut StaticResponse) {
    if !response.headers().contains_key(LOCATION)
        && response
            .extensions()
            .get::<redirect::LocalLocation>()
            .is_none()
    {
        if let Some(local) = prior.extensions_mut().remove::<redirect::LocalLocation>() {
            response.extensions_mut().insert(local);
        } else if let Some(location) = prior.headers_mut().remove(LOCATION) {
            response.headers_mut().insert(LOCATION, location);
        }
    }
    if let Some(range) = prior.headers_mut().remove(CONTENT_RANGE) {
        response.headers_mut().entry(CONTENT_RANGE).or_insert(range);
    }
    if let Some(representation::RangeTag(tag)) =
        prior.extensions_mut().remove::<representation::RangeTag>()
    {
        let target = response.headers_mut().remove(ETAG);
        response.headers_mut().insert(ETAG, tag);
        if let Some(target) = target {
            response.headers_mut().append(ETAG, target);
        }
    }
}
