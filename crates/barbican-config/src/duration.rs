//! nginx time values with checked arithmetic and descending unit order.
use std::time::Duration;

pub(crate) fn seconds(input: &[u8]) -> Option<Duration> {
    let mut total = 0_i64;
    let mut value = 0_i64;
    let mut digits = false;
    let mut previous = 0;
    let mut bytes = input.iter().copied().peekable();
    while let Some(c) = bytes.next() {
        if c.is_ascii_digit() {
            value = value.checked_mul(10)?.checked_add(i64::from(c - b'0'))?;
            digits = true;
            continue;
        }
        let (rank, scale) = match c {
            b'y' => (1, 365 * 86400),
            b'M' => (2, 30 * 86400),
            b'w' => (3, 7 * 86400),
            b'd' => (4, 86400),
            b'h' => (5, 3600),
            b'm' if bytes.peek() != Some(&b's') => (6, 60),
            b's' => (7, 1),
            b' ' if previous < 7 => (8, 1),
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
    Some(Duration::from_secs(
        u64::try_from(total.checked_add(value)?).ok()?,
    ))
}
