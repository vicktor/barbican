//! Select precompressed files inside a pinned root and apply cache response headers.
use crate::{
    StaticResponse,
    routing::{Files, Target},
};
use barbican_config::{Expires, GzipStatic, StaticFiles, StaticServer};
use barbican_static::{OpenedFile, RequestPath};
use hyper::{
    Version,
    header::{ACCEPT_ENCODING, CACHE_CONTROL, EXPIRES, HeaderValue, VIA},
    http::request::Parts,
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(super) fn accepts_gzip(parts: &Parts) -> bool {
    if !matches!(parts.version, Version::HTTP_11 | Version::HTTP_2)
        || parts.headers.contains_key(VIA)
    {
        return false;
    }
    let Some(header) = parts.headers.get(ACCEPT_ENCODING) else {
        return false;
    };
    for token in header.as_bytes().split(|&b| b == b',') {
        let token = token.trim_ascii();
        let semicolon = token.iter().position(|&b| b == b';').unwrap_or(token.len());
        if !token[..semicolon]
            .trim_ascii()
            .eq_ignore_ascii_case(b"gzip")
        {
            continue;
        }
        let Some(params) = token.get(semicolon + 1..) else {
            return true;
        };
        let weight = params.trim_ascii();
        if weight.is_empty() {
            return true;
        }
        if weight.len() < 3 || !weight[..2].eq_ignore_ascii_case(b"q=") {
            return false;
        }
        let (whole, digits) = match weight[2..].split_first() {
            Some((&n, [])) => return n == b'1',
            Some((&n, [b'.', rest @ ..])) => (n, rest),
            _ => return false,
        };
        return digits.len() <= 3
            && digits.iter().all(u8::is_ascii_digit)
            && match whole {
                b'0' => digits.iter().any(|&b| b != b'0'),
                b'1' => digits.iter().all(|&b| b == b'0'),
                _ => false,
            };
    }
    false
}

#[derive(Clone, Copy)]
pub(super) struct VaryGzip;

pub(super) struct Variant {
    pub(super) gzip: Option<OpenedFile>,
    pub(super) vary: bool,
}

impl Files {
    pub(super) fn variant(
        &self,
        public: &RequestPath,
        mapped: Option<&RequestPath>,
        server: &StaticServer,
        cfg: &StaticFiles,
        parts: &Parts,
    ) -> Variant {
        let empty = Variant {
            gzip: None,
            vary: false,
        };
        if cfg.gzip_static == GzipStatic::Off || public.directory() {
            return empty;
        }
        let negotiated = cfg.gzip_static == GzipStatic::On;
        let send = !negotiated || accepts_gzip(parts);
        if !send && !cfg.gzip_vary {
            return empty;
        }
        let aliased;
        let local = if let Some(local) = mapped {
            local
        } else if let Some(alias) = &self.alias {
            let Ok(path) = Self::map_alias(alias, public, server) else {
                return empty;
            };
            aliased = path;
            &aliased
        } else {
            public
        };
        let mut bytes = local.normalized();
        bytes.extend_from_slice(b".gz");
        let Ok(path) = RequestPath::from_mapped(&bytes) else {
            return empty;
        };
        let Ok(mut file) = self.root.open_path(&path, &self.index) else {
            return empty;
        };
        file.extension = public.extension();
        Variant {
            gzip: send.then_some(file),
            vary: cfg.gzip_vary && negotiated,
        }
    }

    pub(super) fn static_target(
        &self,
        public: &RequestPath,
        existing: Option<(OpenedFile, &RequestPath)>,
        server: &StaticServer,
        cfg: &StaticFiles,
        parts: &mut Parts,
    ) -> Result<Target, barbican_static::StaticError> {
        let variant = self.variant(
            public,
            existing.as_ref().map(|(_, local)| *local),
            server,
            cfg,
            parts,
        );
        if variant.vary {
            parts.extensions.insert(VaryGzip);
        }
        if let Some(file) = variant.gzip {
            return Ok(Target::file(file, cfg, true));
        }
        let file = match existing {
            Some((file, _)) => file,
            None => self.open(public, server)?,
        };
        Ok(Target::file(file, cfg, false))
    }
}

pub(super) fn response_headers(config: &StaticFiles, response: &mut StaticResponse) {
    let eligible = matches!(
        response.status().as_u16(),
        200 | 201 | 204 | 206 | 301 | 302 | 303 | 304 | 307 | 308
    );
    if eligible && config.expires != Expires::Off {
        expires(config.expires, response);
    }
    if let Some(fields) = &config.response_headers {
        for field in fields
            .iter()
            .filter(|h| (eligible || h.always) && !h.value.is_empty())
        {
            response
                .headers_mut()
                .append(field.name.clone(), field.value.clone());
        }
    }
}

fn expires(policy: Expires, response: &mut StaticResponse) {
    let (date, cache) = match policy {
        Expires::Off => return,
        Expires::Epoch => (
            HeaderValue::from_static("Thu, 01 Jan 1970 00:00:01 GMT"),
            HeaderValue::from_static("no-cache"),
        ),
        Expires::Max => (
            HeaderValue::from_static("Thu, 31 Dec 2037 23:55:55 GMT"),
            HeaderValue::from_static("max-age=315360000"),
        ),
        Expires::Access(offset) => {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let at = now
                .saturating_add_signed(i64::from(offset))
                .min(253_402_300_799);
            let Ok(date) = HeaderValue::from_str(&httpdate::fmt_http_date(
                UNIX_EPOCH + Duration::from_secs(at),
            )) else {
                return;
            };
            let cache = if offset < 0 {
                HeaderValue::from_static("no-cache")
            } else {
                let Ok(cache) = HeaderValue::from_str(&format!("max-age={offset}")) else {
                    return;
                };
                cache
            };
            (date, cache)
        }
    };
    response.headers_mut().insert(EXPIRES, date);
    response.headers_mut().insert(CACHE_CONTROL, cache);
}
