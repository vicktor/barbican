//! Dispatch nginx special responses through the existing static router.
use crate::{
    StaticResponse, empty, redirect, representation,
    returned::{Special, special},
    routing::{Dispatch, RouteState, Routes, Target},
};
use barbican_config::{ErrorPage, ErrorStatus};
use barbican_static::{MAX_PATH_BYTES, RequestPath};
use hyper::{
    Method, StatusCode,
    header::{ALLOW, CONTENT_RANGE, ETAG, HeaderValue, LOCATION},
    http::request::Parts,
};
use std::borrow::Cow;

/// State retained only when an upstream response may enter a configured error page.
pub(super) struct Resume {
    parts: Parts,
    path: RequestPath,
    query: String,
    scope: usize,
    remaining: u8,
}

pub(super) enum Backend {
    Http(Box<crate::proxy::Upstream>),
    Local(
        Box<crate::gateway::Local>,
        Option<StatusCode>,
        Option<Box<Resume>>,
    ),
}

impl Backend {
    pub(super) async fn execute(
        self,
        site: &crate::Site,
        scope: usize,
    ) -> (StaticResponse, Option<Resume>) {
        match self {
            Self::Http(upstream) => upstream.execute(site, scope).await,
            Self::Local(request, forced, resume) => match request.execute(forced).await {
                Ok(response) => (response, None),
                Err(status) => (special(status, request.method()), resume.map(|r| *r)),
            },
        }
    }
}

impl Resume {
    pub(super) fn apply(
        self,
        routes: &Routes,
        host: &str,
        response: StaticResponse,
        scope: &mut usize,
        issues: &mut crate::diagnostics::Issues,
    ) -> Result<StaticResponse, Backend> {
        let Ok(server) = routes.listener().server(host) else {
            return Ok(empty(StatusCode::INTERNAL_SERVER_ERROR));
        };
        let route = RouteState {
            server,
            host: if host.is_empty() {
                &server.primary_name
            } else {
                host.as_bytes()
            },
            path: self.path,
            query: Cow::Owned(self.query),
            scope: self.scope,
            server_rewrite: false,
            rewrite_uri: crate::routing::RewriteUri::Changed,
            remaining: self.remaining,
        };
        let mut response = response;
        response.extensions_mut().insert(Special);
        routes.process(route, self.parts, scope, issues, Some(response))
    }
}

impl Routes {
    pub(super) fn response(
        &self,
        host: &str,
        mut parts: Parts,
        scope: &mut usize,
        issues: &mut crate::diagnostics::Issues,
    ) -> Result<StaticResponse, Backend> {
        let (server, path) = match self.resolve(host, parts.uri.path(), scope) {
            Ok(value) => value,
            Err(status) => return Ok(empty(status)),
        };
        if self.client.real_ip {
            super::real_ip::Identity::apply(&self.config.files()[server.files].real_ip, &mut parts);
        }
        let original = parts.uri.clone();
        let route = RouteState {
            server,
            host: if host.is_empty() {
                &server.primary_name
            } else {
                host.as_bytes()
            },
            path,
            query: Cow::Borrowed(original.query().unwrap_or_default()),
            scope: *scope,
            server_rewrite: true,
            rewrite_uri: crate::routing::RewriteUri::Original,
            remaining: 11,
        };
        self.process(route, parts, scope, issues, None)
    }

    fn process(
        &self,
        mut route: RouteState<'_>,
        mut parts: Parts,
        scope: &mut usize,
        issues: &mut crate::diagnostics::Issues,
        mut pending: Option<StaticResponse>,
    ) -> Result<StaticResponse, Backend> {
        let mut forced = None;
        let mut previous = None;
        let mut allow_mapping = true;
        loop {
            let mut response = if let Some(response) = pending.take() {
                response
            } else {
                let target = self.lookup(&mut route, &mut parts, forced, issues);
                *scope = route.scope;
                match render(target, &parts, forced, previous.is_some()) {
                    Ok(response) => response,
                    Err(dispatch) => {
                        let (pass, path) = match dispatch {
                            Dispatch::Proxy(pass, path) => (pass, path),
                            Dispatch::Local(request) => {
                                let resume = (allow_mapping
                                    && !self.config.files()[route.scope].error_pages.is_empty())
                                .then(|| Resume {
                                    parts,
                                    path: route.path,
                                    query: route.query.into_owned(),
                                    scope: route.scope,
                                    remaining: route.remaining,
                                });
                                return Err(Backend::Local(request, forced, resume.map(Box::new)));
                            }
                        };
                        let (overrides, hash_key) = match crate::proxy::request_options(
                            &self.config.maps,
                            &pass,
                            &route,
                            &mut parts,
                        ) {
                            Ok(fields) => fields,
                            Err(status) => return Ok(special(status, &parts.method)),
                        };
                        let resume = (allow_mapping
                            && !self.config.files()[route.scope].error_pages.is_empty())
                        .then(|| Resume {
                            parts: parts.clone(),
                            path: route.path,
                            query: route.query.into_owned(),
                            scope: route.scope,
                            remaining: route.remaining,
                        });
                        return Err(Backend::Http(Box::new(crate::proxy::Upstream {
                            pool: match &pass.endpoint {
                                barbican_config::Endpoint::Socket(_)
                                | barbican_config::Endpoint::Unix(_) => None,
                                barbican_config::Endpoint::Group(group) => {
                                    self.pools.get(&group.name).cloned()
                                }
                            },
                            pass,
                            path,
                            parts,
                            forced,
                            overrides,
                            hash_key,
                            resume,
                        })));
                    }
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
            .expand_with_scheme(
                &route.path.normalized(),
                route.query.as_bytes(),
                route.host,
                parts
                    .uri
                    .path_and_query()
                    .map_or("/", |v| v.as_str())
                    .as_bytes(),
                parts.method.as_str().as_bytes(),
                if parts.extensions.get::<crate::Encrypted>().is_some() {
                    b"https"
                } else {
                    b"http"
                },
                MAX_PATH_BYTES,
            )
            .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
        match value.first() {
            Some(b'/') => {
                route.server_rewrite = true;
                route.rewrite_uri = crate::routing::RewriteUri::Changed;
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
                    parts.extensions.remove::<crate::proxy::Payload>();
                    parts.headers.remove(hyper::header::CONTENT_LENGTH);
                }
            }
            Some(b'@') => {
                route.rewrite_uri = crate::routing::RewriteUri::Changed;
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
) -> Result<StaticResponse, Dispatch> {
    let mut response = match target {
        Ok(Target::Gateway(dispatch)) => return Err(dispatch),
        Ok(Target::Return(response)) => response,
        Ok(Target::Directory(path, query)) => {
            redirect::directory(&path, Some(&query), &parts.method)
        }
        Ok(Target::File(file, mime, gzip)) => {
            let mut response =
                representation::respond(&parts.headers, &parts.method, file, mime, forced)
                    .unwrap_or_else(|_| special(StatusCode::INTERNAL_SERVER_ERROR, &parts.method));
            if gzip && matches!(response.status().as_u16(), 200 | 206) {
                response.headers_mut().insert(
                    hyper::header::CONTENT_ENCODING,
                    HeaderValue::from_static("gzip"),
                );
            }
            response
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
    };
    if parts
        .extensions
        .get::<crate::static_policy::VaryGzip>()
        .is_some()
    {
        response.headers_mut().insert(
            hyper::header::VARY,
            HeaderValue::from_static("Accept-Encoding"),
        );
    }
    Ok(response)
}

fn inherit_headers(mut prior: StaticResponse, response: &mut StaticResponse) {
    if prior.status() == StatusCode::UNAUTHORIZED {
        for challenge in prior.headers().get_all(hyper::header::WWW_AUTHENTICATE) {
            response
                .headers_mut()
                .append(hyper::header::WWW_AUTHENTICATE, challenge.clone());
        }
    }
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
