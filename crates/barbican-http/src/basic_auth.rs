//! Verify htpasswd entries on the bounded blocking lookup path.
use base64::{
    Engine as _, alphabet,
    engine::{DecodePaddingMode, GeneralPurpose, general_purpose::PAD},
};
use hyper::{StatusCode, header::AUTHORIZATION, http::request::Parts};
use rustix::fs::{Mode, OFlags, open};
use std::{fs::File, io::Read, path::Path};
use zeroize::Zeroizing;

const BASIC: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    PAD.with_decode_padding_mode(DecodePaddingMode::Indifferent),
);
const MAX_FILE: u64 = 1024 * 1024;
// Each caller already holds a bounded frontend response slot.
pub(super) static CHECKS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);

#[derive(Clone, Copy)]
pub(super) struct Authorized;

pub(super) fn check(path: &Path, parts: &Parts) -> Result<(), StatusCode> {
    check_field(path, parts, AUTHORIZATION)
}

pub(super) fn check_field(
    path: &Path,
    parts: &Parts,
    field: hyper::header::HeaderName,
) -> Result<(), StatusCode> {
    let mut fields = parts.headers.get_all(field).iter();
    let value = fields.next().ok_or(StatusCode::UNAUTHORIZED)?.as_bytes();
    if fields.next().is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let space = value
        .iter()
        .position(|&b| b == b' ')
        .ok_or(StatusCode::UNAUTHORIZED)?;
    if !value[..space].eq_ignore_ascii_case(b"Basic") || value.len() > 4096 {
        return Err(StatusCode::UNAUTHORIZED);
    }

    let creds = Zeroizing::new(
        BASIC
            .decode(value[space..].trim_ascii_start())
            .map_err(|_| StatusCode::UNAUTHORIZED)?,
    );
    let colon = creds
        .iter()
        .position(|&b| b == b':')
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let user = &creds[..colon];
    let password = &creds[colon + 1..];
    if user.is_empty() || user.starts_with(b"#") || creds.contains(&0) || password.len() > 72 {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let file = File::from(
        open(
            path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|e| {
            if e == rustix::io::Errno::NOENT {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            }
        })?,
    );
    let meta = file
        .metadata()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if !meta.is_file() || meta.len() > MAX_FILE {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    }
    let mut data = Zeroizing::new(Vec::new());
    file.take(MAX_FILE + 1)
        .read_to_end(&mut data)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if data.len() as u64 > MAX_FILE {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    }
    for line in data.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let mut fields = line.split(|&b| b == b':');
        if fields.next() != Some(user) {
            continue;
        }
        let hash = fields.next().ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
        return verify(hash, password);
    }
    Err(StatusCode::UNAUTHORIZED)
}

fn verify(hash: &[u8], password: &[u8]) -> Result<(), StatusCode> {
    if hash.len() != 60 || !matches!(&hash[..4], b"$2a$" | b"$2b$" | b"$2y$") || hash[6] != b'$' {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    }
    let hash = std::str::from_utf8(hash).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if !hash.is_ascii() || !matches!(hash[4..6].parse::<u8>(), Ok(4..=14)) {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    }
    match bcrypt::verify(password, hash) {
        Ok(true) => Ok(()),
        Ok(false) => Err(StatusCode::UNAUTHORIZED),
        Err(_) => Err(StatusCode::INTERNAL_SERVER_ERROR),
    }
}
