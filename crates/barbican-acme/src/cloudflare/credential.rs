//! Token-only Certbot-style credentials. Never include a credential in an error.
use crate::Error;
use http::HeaderValue;
use rustix::fs::{Mode, OFlags, open};
use std::{fs::File, io::Read, path::Path};
use zeroize::Zeroizing;

pub(super) fn read(path: &Path) -> Result<HeaderValue, Error> {
    let file = File::from(open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    crate::store::check(&file, false)?;
    let mut data = Zeroizing::new(Vec::with_capacity(8193));
    file.take(8193).read_to_end(&mut data)?;
    if data.len() > 8192 {
        return Err(Error::Invalid("oversized DNS credentials file"));
    }
    let text =
        std::str::from_utf8(&data).map_err(|_| Error::Invalid("invalid DNS credentials file"))?;
    let mut token = None;
    for line in text
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
    {
        let (key, value) = line
            .split_once('=')
            .ok_or(Error::Invalid("expected a Cloudflare token file"))?;
        match key.trim() {
            "dns_cloudflare_api_token" if token.is_none() => token = Some(value.trim()),
            "dns_cloudflare_api_key" | "dns_cloudflare_email" => {
                return Err(Error::Invalid(
                    "global API keys are too broad; use a zone-scoped DNS edit token",
                ));
            }
            _ => {
                return Err(Error::Invalid(
                    "unexpected or repeated Cloudflare credential setting",
                ));
            }
        }
    }
    let value = token
        .filter(|s| {
            (1..=512).contains(&s.len())
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        })
        .ok_or(Error::Invalid("invalid Cloudflare token"))?;
    let text = Zeroizing::new(format!("Bearer {value}"));
    let mut header = HeaderValue::from_bytes(text.as_bytes())
        .map_err(|_| Error::Invalid("invalid Cloudflare token"))?;
    header.set_sensitive(true);
    Ok(header)
}
