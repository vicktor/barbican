//! Render terminal rewrite responses before the static content handler.
use super::{StaticResponse, empty, redirect::LocalLocation};
use barbican_config::ReturnRule;
use http_body_util::Full;
use hyper::{
    Method, StatusCode,
    header::{
        CONTENT_LENGTH, CONTENT_TYPE, HeaderValue, IF_MATCH, IF_MODIFIED_SINCE, IF_NONE_MATCH,
        IF_UNMODIFIED_SINCE, LOCATION,
    },
    http::request::Parts,
};

#[derive(Clone, Copy)]
pub(super) struct Special;

pub(super) fn from_scope(
    policy: &barbican_config::StaticFiles,
    route: &super::routing::RouteState<'_>,
    parts: &Parts,
    forced: Option<StatusCode>,
) -> Result<Option<StaticResponse>, StatusCode> {
    if policy.conditional_returns.is_empty() && policy.return_rule.is_none() {
        return Ok(None);
    }
    let path = route.path.normalized();
    let original = parts.uri.path_and_query().map_or("/", |pq| pq.as_str());
    let expand = |expr: &barbican_config::PathExpression| {
        expr.expand_request(
            &path,
            route.query.as_bytes(),
            route.host,
            original.as_bytes(),
            parts.method.as_str().as_bytes(),
            64 * 1024,
        )
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)
    };
    let mut selected = policy.return_rule.as_ref();
    for rule in &policy.conditional_returns {
        if rule.matches(expand)? {
            selected = Some(&rule.action);
            break;
        }
    }
    let Some(rule) = selected else {
        return Ok(None);
    };
    let mime = policy.content_type(route.path.extension().as_deref());
    Ok(Some(respond(
        rule,
        expand(&rule.value)?,
        mime,
        parts,
        forced,
    )))
}

fn respond(
    rule: &ReturnRule,
    value: Vec<u8>,
    mime: HeaderValue,
    parts: &Parts,
    forced: Option<StatusCode>,
) -> StaticResponse {
    let status = rule.status;
    if status.as_u16() == 444 {
        return empty(status);
    }
    if matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308) {
        let mut response = special(status, &parts.method);
        if value.starts_with(b"/") {
            response.extensions_mut().insert(LocalLocation(value));
        } else if let Ok(header) = HeaderValue::from_bytes(&value) {
            response.headers_mut().insert(LOCATION, header);
        } else {
            return empty(StatusCode::INTERNAL_SERVER_ERROR);
        }
        return response;
    }
    if status.as_u16() >= 400 && value.is_empty() && !rule.value.dynamic() {
        return special(status, &parts.method);
    }
    let status = forced.unwrap_or(status);
    if status == StatusCode::NO_CONTENT {
        return empty(status);
    }
    if status == StatusCode::OK {
        // Generated responses have neither a modification time nor an entity tag.
        if parts.headers.contains_key(IF_UNMODIFIED_SINCE)
            || parts.headers.get(IF_MATCH).is_some_and(|h| h != "*")
        {
            return special(StatusCode::PRECONDITION_FAILED, &parts.method);
        }
        if !parts.headers.contains_key(IF_MODIFIED_SINCE)
            && parts.headers.get(IF_NONE_MATCH).is_some_and(|h| h == "*")
        {
            return empty(StatusCode::NOT_MODIFIED);
        }
    }
    body(status, mime, value, &parts.method)
}

fn body(status: StatusCode, mime: HeaderValue, bytes: Vec<u8>, method: &Method) -> StaticResponse {
    let mut response = empty(status);
    response.headers_mut().insert(CONTENT_TYPE, mime);
    response
        .headers_mut()
        .insert(CONTENT_LENGTH, bytes.len().into());
    if method != Method::HEAD && status != StatusCode::NOT_MODIFIED {
        *response.body_mut() = Full::new(bytes.into());
    }
    response
}

pub(super) fn special(status: StatusCode, method: &Method) -> StaticResponse {
    let mut response = generated(status, method);
    response.extensions_mut().insert(Special);
    response
}

fn generated(status: StatusCode, method: &Method) -> StaticResponse {
    let reason = match status.as_u16() {
        401 => "Authorization Required",
        405 => "Not Allowed",
        408 => "Request Time-out",
        413 => "Request Entity Too Large",
        414 => "Request-URI Too Large",
        416 => "Requested Range Not Satisfiable",
        503 => "Service Temporarily Unavailable",
        504 => "Gateway Time-out",
        301..=303 | 307..=308 | 400..=406 | 409..=416 | 421 | 429 | 500..=505 | 507 => {
            status.canonical_reason().unwrap_or("")
        }
        _ => {
            let mut response = empty(status);
            response
                .headers_mut()
                .insert(CONTENT_LENGTH, HeaderValue::from_static("0"));
            return response;
        }
    };
    let title = format!("{} {reason}", status.as_u16());
    let html = format!(
        "<html>\r\n<head><title>{title}</title></head>\r\n<body>\r\n<center><h1>{title}</h1></center>\r\n<hr><center>Barbican</center>\r\n</body>\r\n</html>\r\n"
    );
    body(
        status,
        HeaderValue::from_static("text/html"),
        html.into_bytes(),
        method,
    )
}
