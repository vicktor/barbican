//! Byte-oriented nginx combined access log formatting.
#![forbid(unsafe_code)]

use base64::{
    Engine as _, alphabet,
    engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
};
use std::{
    io::{self, Write},
    net::IpAddr,
    time::SystemTime,
};
use time::{OffsetDateTime, UtcOffset};

/// Format a completed HTTP exchange using the original request line and header bytes.
///
/// # Errors
/// Returns an error if the local time zone offset is unavailable.
pub fn combined(
    peer: IpAddr,
    completed: SystemTime,
    head: &[u8],
    status: u16,
    body_bytes: usize,
) -> io::Result<Vec<u8>> {
    let now = OffsetDateTime::from(completed);
    let offset = UtcOffset::local_offset_at(now).map_err(io::Error::other)?;
    let now = now.to_offset(offset);
    let mut fields = head
        .split(|&b| b == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line));
    let request = fields.next().filter(|line| !line.is_empty());
    let mut user = None;
    let mut referer = None;
    let mut agent = None;
    for line in fields.take_while(|line| !line.is_empty()) {
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            break;
        };
        let name = &line[..colon];
        let mut value = &line[colon + 1..];
        while let Some(rest) = value.strip_prefix(b" ") {
            value = rest;
        }
        while let Some(rest) = value.strip_suffix(b" ") {
            value = rest;
        }
        if name.eq_ignore_ascii_case(b"authorization") {
            user = basic_user(value);
        } else if name.eq_ignore_ascii_case(b"referer") {
            append_header(&mut referer, value);
        } else if name.eq_ignore_ascii_case(b"user-agent") {
            append_header(&mut agent, value);
        }
    }
    let mut line = Vec::with_capacity(192);
    write!(line, "{peer} - ")?;
    escape(&mut line, user.as_deref().unwrap_or(b"-"));
    let months = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let minutes = offset.whole_minutes().unsigned_abs();
    write!(
        line,
        " [{:02}/{}/{:04}:{:02}:{:02}:{:02} {}{:02}{:02}] \"",
        now.day(),
        months[usize::from(u8::from(now.month())) - 1],
        now.year(),
        now.hour(),
        now.minute(),
        now.second(),
        if offset.is_negative() { '-' } else { '+' },
        minutes / 60,
        minutes % 60
    )?;
    escape(&mut line, request.unwrap_or(b"-"));
    write!(line, "\" {status:03} {body_bytes} \"")?;
    escape(&mut line, referer.as_deref().unwrap_or(b"-"));
    line.extend_from_slice(b"\" \"");
    escape(&mut line, agent.as_deref().unwrap_or(b"-"));
    line.extend_from_slice(b"\"\n");
    Ok(line)
}

fn append_header(field: &mut Option<Vec<u8>>, bytes: &[u8]) {
    if let Some(value) = field {
        value.extend_from_slice(b", ");
        value.extend_from_slice(bytes);
    } else {
        *field = Some(bytes.to_vec());
    }
}

fn basic_user(value: &[u8]) -> Option<Vec<u8>> {
    const ENGINE: GeneralPurpose = GeneralPurpose::new(
        &alphabet::STANDARD,
        GeneralPurposeConfig::new()
            .with_decode_padding_mode(DecodePaddingMode::RequireNone)
            .with_decode_allow_trailing_bits(true),
    );

    if !value.get(..6)?.eq_ignore_ascii_case(b"basic ") {
        return None;
    }
    let mut value = &value[6..];
    while let Some(rest) = value.strip_prefix(b" ") {
        value = rest;
    }
    // nginx decodes the base64 prefix up to the first padding byte.
    let encoded = value.split(|&b| b == b'=').next()?;
    let decoded = ENGINE.decode(encoded).ok()?;
    let colon = decoded.iter().position(|&b| b == b':')?;
    (colon != 0).then(|| decoded[..colon].to_vec())
}

fn escape(out: &mut Vec<u8>, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &byte in bytes {
        if matches!(byte, b' '..=b'~') && !matches!(byte, b'"' | b'\\') {
            out.push(byte);
        } else {
            out.extend_from_slice(&[
                b'\\',
                b'x',
                HEX[usize::from(byte >> 4)],
                HEX[usize::from(byte & 15)],
            ]);
        }
    }
}

/// Format a daemon or request diagnostic with a local timestamp. Request lines
/// retain the method, path and version. Query strings and headers are omitted.
///
/// # Errors
/// Returns an error if local time is unavailable.
pub fn diagnostic(
    level: &str,
    detail: &str,
    request: Option<(IpAddr, &[u8], &[u8])>,
) -> io::Result<Vec<u8>> {
    let now = OffsetDateTime::now_utc();
    let now = now.to_offset(UtcOffset::local_offset_at(now).map_err(io::Error::other)?);
    let mut line = Vec::with_capacity(192);
    write!(
        line,
        "{:04}/{:02}/{:02} {:02}:{:02}:{:02} [{level}] {}: ",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second(),
        std::process::id()
    )?;
    escape(&mut line, detail.as_bytes());
    if let Some((peer, uri, head)) = request {
        line.extend_from_slice(b" for \"");
        escape(&mut line, uri);
        write!(line, "\", client: {peer}")?;
        if let Some(first) = head.split(|&b| b == b'\r').next() {
            let mut fields = first.split(|&b| b == b' ');
            if let (Some(method), Some(target), Some(version), None) =
                (fields.next(), fields.next(), fields.next(), fields.next())
                && target.starts_with(b"/")
            {
                line.extend_from_slice(b", request: \"");
                escape(&mut line, method);
                line.push(b' ');
                escape(
                    &mut line,
                    target.split(|&b| b == b'?').next().unwrap_or_default(),
                );
                line.push(b' ');
                escape(&mut line, version);
                line.push(b'"');
            }
        }
    }
    line.push(b'\n');
    Ok(line)
}
