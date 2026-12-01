//! nginx time values with checked arithmetic and descending unit order.
use std::time::Duration;

pub(crate) fn seconds(input: &[u8]) -> Option<Duration> {
    parse(input, false).map(Duration::from_secs)
}

pub(crate) fn milliseconds(input: &[u8]) -> Option<Duration> {
    parse(input, true).map(Duration::from_millis)
}

fn parse(input: &[u8], milliseconds: bool) -> Option<u64> {
    let second = if milliseconds { 1000 } else { 1 };
    let mut total = 0_i64;
    let mut value = 0_i64;
    let mut digits = false;
    let mut previous = if milliseconds { 2 } else { 0 };
    let mut bytes = input.iter().copied().peekable();
    while let Some(c) = bytes.next() {
        if c.is_ascii_digit() {
            value = value.checked_mul(10)?.checked_add(i64::from(c - b'0'))?;
            digits = true;
            continue;
        }
        let (rank, scale) = match c {
            b'm' if milliseconds && bytes.next_if_eq(&b's').is_some() => (8, 1),
            b'y' => (1, 365 * 86400 * second),
            b'M' => (2, 30 * 86400 * second),
            b'w' => (3, 7 * 86400 * second),
            b'd' => (4, 86400 * second),
            b'h' => (5, 3600 * second),
            b'm' if bytes.peek() != Some(&b's') => (6, 60 * second),
            b's' => (7, second),
            b' ' if previous < 7 => (9, second),
            _ => return None,
        };
        if rank <= previous {
            return None;
        }
        previous = rank;
        total = total.checked_add(value.checked_mul(scale)?)?;
        value = 0;
        while bytes.next_if_eq(&b' ').is_some() {}
    }
    if !digits {
        return None;
    }
    u64::try_from(total.checked_add(value.checked_mul(second)?)?).ok()
}
