//! Preconditions and range selection for an existing static file.

use std::time::{Duration, UNIX_EPOCH};

use barbican_static::OpenedFile;
use http_body_util::Full;
use hyper::{
    HeaderMap, Method, Response, StatusCode,
    body::Bytes,
    header::{
        ACCEPT_RANGES, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, ETAG, HeaderValue, IF_MATCH,
        IF_MODIFIED_SINCE, IF_NONE_MATCH, IF_RANGE, IF_UNMODIFIED_SINCE, InvalidHeaderValue,
        LAST_MODIFIED, RANGE,
    },
};

use super::{
    empty,
    ranges::{self, Selection},
};

fn seconds(value: &HeaderValue) -> Option<i64> {
    let time = httpdate::parse_http_date(value.to_str().ok()?).ok()?;
    i64::try_from(time.duration_since(UNIX_EPOCH).ok()?.as_secs()).ok()
}

fn matches_tag(value: &HeaderValue, tag: &[u8], weak: bool) -> bool {
    let list = value.as_bytes();
    list == b"*"
        || list.split(|&b| b == b',').any(|entry| {
            let entry = entry.trim_ascii();
            (if weak {
                entry.strip_prefix(b"W/").unwrap_or(entry)
            } else {
                entry
            }) == tag
        })
}

const CONDITIONAL_FIELDS: [hyper::header::HeaderName; 5] = [
    IF_RANGE,
    IF_MATCH,
    IF_NONE_MATCH,
    IF_MODIFIED_SINCE,
    IF_UNMODIFIED_SINCE,
];

pub(super) fn repeated_condition(headers: &HeaderMap) -> bool {
    headers.len() > 1
        && CONDITIONAL_FIELDS
            .iter()
            .any(|name| headers.get_all(name).iter().nth(1).is_some())
}

pub(super) fn has_range_or_condition(headers: &HeaderMap) -> bool {
    if headers.len() == 1 && headers.contains_key(hyper::header::HOST) {
        return false;
    }
    headers.contains_key(RANGE)
        || CONDITIONAL_FIELDS
            .iter()
            .any(|name| headers.contains_key(name))
}

fn precondition(headers: &HeaderMap, modified: i64, tag: &[u8]) -> StatusCode {
    if headers
        .get(IF_UNMODIFIED_SINCE)
        .is_some_and(|v| modified == -1 || seconds(v).is_none_or(|t| t < modified))
        || headers
            .get(IF_MATCH)
            .is_some_and(|v| !matches_tag(v, tag, false))
    {
        return StatusCode::PRECONDITION_FAILED;
    }
    let date = headers.get(IF_MODIFIED_SINCE);
    let tags = headers.get(IF_NONE_MATCH);
    if (date.is_some() || tags.is_some())
        && date.is_none_or(|v| seconds(v) == Some(modified))
        && tags.is_none_or(|v| matches_tag(v, tag, true))
    {
        return StatusCode::NOT_MODIFIED;
    }
    StatusCode::OK
}

#[derive(Debug, thiserror::Error)]
pub(super) enum ResponseError {
    #[error(transparent)]
    Header(#[from] InvalidHeaderValue),
    #[error(transparent)]
    Read(#[from] std::io::Error),
}

fn file_body(
    response: &mut Response<Full<Bytes>>,
    method: &Method,
    file: &OpenedFile,
    interval: std::ops::Range<usize>,
) -> std::io::Result<()> {
    response
        .headers_mut()
        .insert(CONTENT_LENGTH, interval.len().into());
    if method != Method::HEAD {
        let mut bytes = Vec::new();
        file.append_range(interval, &mut bytes)?;
        *response.body_mut() = Full::new(bytes.into());
    }
    Ok(())
}

fn failure(status: StatusCode, method: &Method) -> Response<Full<Bytes>> {
    let mut response = super::returned::special(status, method);
    if status == StatusCode::RANGE_NOT_SATISFIABLE {
        response
            .extensions_mut()
            .insert(hyper::ext::ReasonPhrase::from_static(
                b"Requested Range Not Satisfiable",
            ));
    }
    response
}

#[derive(Clone)]
pub(super) struct RangeTag(pub(super) HeaderValue);

#[derive(Clone)]
struct Validators {
    modified: i64,
    length: usize,
    tag: HeaderValue,
    date: Option<HeaderValue>,
}

impl Validators {
    fn for_metadata(modified: i64, length: usize) -> Result<Self, InvalidHeaderValue> {
        thread_local! {
            static LAST: std::cell::RefCell<Option<Validators>> = const { std::cell::RefCell::new(None) };
        }
        LAST.with_borrow_mut(|last| {
            if let Some(value) = last
                && (value.modified, value.length) == (modified, length)
            {
                return Ok(value.clone());
            }
            // httpdate formats the four-digit years 1970 through 9999.
            let date = if modified == -1 {
                None
            } else {
                let seconds = modified.clamp(0, 253_402_300_799).unsigned_abs();
                let timestamp = UNIX_EPOCH + Duration::from_secs(seconds);
                Some(HeaderValue::try_from(httpdate::fmt_http_date(timestamp))?)
            };
            let value = Self {
                modified,
                length,
                date,
                tag: HeaderValue::try_from(format!("\"{modified:x}-{length:x}\""))?,
            };
            *last = Some(value.clone());
            Ok(value)
        })
    }
}

pub(super) fn respond(
    headers: &HeaderMap,
    method: &Method,
    file: OpenedFile,
    mime: HeaderValue,
    forced: Option<StatusCode>,
) -> Result<Response<Full<Bytes>>, ResponseError> {
    let modified = file.modified_seconds;
    let length = file.content_length();
    let Validators { tag, date, .. } = Validators::for_metadata(modified, length)?;
    let status = forced
        .filter(|s| *s != StatusCode::OK)
        .unwrap_or_else(|| precondition(headers, modified, tag.as_bytes()));
    if status == StatusCode::PRECONDITION_FAILED && forced != Some(status) {
        return Ok(failure(status, method));
    }
    let mut response = empty(status);
    if let Some(date) = date
        && matches!(status.as_u16(), 200 | 206 | 304)
    {
        response.headers_mut().insert(LAST_MODIFIED, date);
    }
    let use_range = headers
        .get(IF_RANGE)
        .is_none_or(|v| v == tag || seconds(v) == Some(modified));
    response.headers_mut().insert(ETAG, tag);
    if status == StatusCode::NOT_MODIFIED {
        return Ok(response);
    }

    if status != StatusCode::OK {
        if status != StatusCode::NO_CONTENT {
            response.headers_mut().insert(CONTENT_TYPE, mime);
            file_body(&mut response, method, &file, 0..length)?;
        }
        return Ok(response);
    }
    let selection = headers
        .get(RANGE)
        .filter(|_| use_range)
        .map_or(Selection::Full, |v| ranges::select(v.as_bytes(), length));
    match selection {
        Selection::Unsatisfiable => {
            let mut error = failure(StatusCode::RANGE_NOT_SATISFIABLE, method);
            if let Some(tag) = response.headers_mut().remove(ETAG) {
                error.extensions_mut().insert(RangeTag(tag));
            }
            error
                .headers_mut()
                .insert(CONTENT_RANGE, format!("bytes */{length}").parse()?);
            return Ok(error);
        }
        Selection::Partial(ranges) => {
            if let [r] = ranges.as_slice() {
                *response.status_mut() = StatusCode::PARTIAL_CONTENT;
                response.headers_mut().insert(CONTENT_TYPE, mime);
                response.headers_mut().insert(
                    CONTENT_RANGE,
                    format!("bytes {}-{}/{}", r.start, r.end - 1, length).parse()?,
                );
                file_body(&mut response, method, &file, r.clone())?;
                return Ok(response);
            }
            if let Ok(content_type) = mime.to_str()
                && let Some((multipart_type, multipart_length, body)) =
                    ranges::multipart(&file, &ranges, content_type, method == Method::HEAD)?
            {
                *response.status_mut() = StatusCode::PARTIAL_CONTENT;
                response
                    .headers_mut()
                    .insert(CONTENT_TYPE, multipart_type.parse()?);
                response
                    .headers_mut()
                    .insert(CONTENT_LENGTH, multipart_length.into());
                *response.body_mut() = Full::new(body);
                return Ok(response);
            }
        }
        Selection::Full => {}
    }
    response.headers_mut().insert(CONTENT_TYPE, mime);
    response
        .headers_mut()
        .insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    response.headers_mut().insert(CONTENT_LENGTH, length.into());
    if method != Method::HEAD {
        *response.body_mut() = Full::new(file.into_bytes()?.into());
    }
    Ok(response)
}
