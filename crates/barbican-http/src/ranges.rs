//! Byte ranges for the buffered static representation.

use hyper::body::Bytes;
use std::{
    ops::Range,
    sync::atomic::{AtomicU64, Ordering},
};

pub(super) enum Selection {
    Full,
    Partial(Vec<Range<usize>>),
    Unsatisfiable,
}

// nginx parses decimal offsets as signed off_t on our 64-bit targets.
fn offset(input: &[u8]) -> Option<usize> {
    if input.is_empty() || !input.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let value = std::str::from_utf8(input).ok()?.parse::<i64>().ok()?;
    usize::try_from(value).ok()
}

fn spaces(input: &[u8]) -> &[u8] {
    let first = input.iter().position(|&b| b != b' ').unwrap_or(input.len());
    let last = input
        .iter()
        .rposition(|&b| b != b' ')
        .map_or(first, |i| i + 1);
    &input[first..last]
}

fn interval(field: &[u8], length: usize) -> Option<Range<usize>> {
    let field = spaces(field);
    if let Some(suffix) = field.strip_prefix(b"-") {
        return Some(length.saturating_sub(offset(suffix)?)..length);
    }
    let dash = field.iter().position(|&b| b == b'-')?;
    let start = offset(spaces(&field[..dash]))?;
    let end = spaces(&field[dash + 1..]);
    let end = if end.is_empty() {
        length
    } else {
        offset(end)?.saturating_add(1).min(length)
    };
    Some(start..end)
}

pub(super) fn select(header: &[u8], length: usize) -> Selection {
    if header.len() < 7 || !header[..6].eq_ignore_ascii_case(b"bytes=") {
        return Selection::Full;
    }
    let mut ranges = Vec::new();
    let mut total = 0;
    for field in header[6..].split(|&b| b == b',') {
        let Some(range) = interval(field, length) else {
            return Selection::Unsatisfiable;
        };
        if !range.is_empty() {
            // Each interval is clipped to 1 MiB and the header is at most 8 KiB.
            total += range.len();
            ranges.push(range);
        } else if range.start == 0 {
            return Selection::Full;
        }
    }
    if ranges.is_empty() {
        Selection::Unsatisfiable
    } else if total > length {
        Selection::Full
    } else {
        Selection::Partial(ranges)
    }
}

/// A multipart body is bounded by the selected data plus a framing budget.
/// Decline the range if an unusually long configured MIME type exceeds it.
pub(super) fn multipart(
    file: &barbican_static::OpenedFile,
    ranges: &[Range<usize>],
    mime: &str,
    head: bool,
) -> std::io::Result<Option<(String, usize, Bytes)>> {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let framing_budget = 1024 * 1024;
    if ranges.len().saturating_mul(mime.len() + 128) > framing_budget {
        return Ok(None);
    }
    let boundary = format!("{:020}", NEXT.fetch_add(1, Ordering::Relaxed));
    let mut output = Vec::new();
    let mut length = 0;
    for range in ranges {
        let prefix = format!(
            "\r\n--{boundary}\r\nContent-Type: {mime}\r\nContent-Range: bytes {}-{}/{}\r\n\r\n",
            range.start,
            range.end - 1,
            file.content_length()
        );
        length += prefix.len() + range.len();
        if !head {
            output.extend_from_slice(prefix.as_bytes());
            file.append_range(range.clone(), &mut output)?;
        }
    }
    let trailer = format!("\r\n--{boundary}--\r\n");
    if !head {
        output.extend_from_slice(trailer.as_bytes());
    }
    Ok(Some((
        format!("multipart/byteranges; boundary={boundary}"),
        length + trailer.len(),
        Bytes::from(output),
    )))
}
