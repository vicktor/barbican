//! Decode the connection preamble before passing the first request to Hyper.
use barbican_config::ProxyProtocolField;
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
};
use tokio::{io::AsyncReadExt, net::TcpStream, sync::watch};

const SIGNATURE: &[u8] = b"\r\n\r\n\0\r\nQUIT\n";

pub(super) struct Addresses {
    pub(super) source: IpAddr,
    source_text: String,
    destination_text: String,
    source_port: u16,
    destination_port: u16,
}

impl Addresses {
    pub(super) fn value(&self, field: ProxyProtocolField) -> Vec<u8> {
        let port = match field {
            ProxyProtocolField::Source => return self.source_text.as_bytes().to_vec(),
            ProxyProtocolField::Destination => return self.destination_text.as_bytes().to_vec(),
            ProxyProtocolField::SourcePort => self.source_port,
            ProxyProtocolField::DestinationPort => self.destination_port,
        };
        if port == 0 {
            Vec::new()
        } else {
            port.to_string().into_bytes()
        }
    }
}

fn invalid() -> io::Error {
    io::Error::from(io::ErrorKind::InvalidData)
}

pub(super) async fn receive(
    socket: &mut TcpStream,
    pending: &mut Vec<u8>,
    draining: &watch::Receiver<()>,
) -> io::Result<Option<Arc<Addresses>>> {
    // Match the reference listener's bounded first read. Bytes after the preamble belong to HTTP.
    let mut buffer = [0; 4096];
    let count = tokio::select! {
        biased;
        () = super::process_shutdown(draining) => return Err(io::ErrorKind::Interrupted.into()),
        read = tokio::time::timeout(super::HEAD_TIMEOUT, socket.read(&mut buffer)) =>
            read.map_err(|_| io::ErrorKind::TimedOut)??,
    };
    let bytes = &buffer[..count];
    let (length, addresses) = if bytes.starts_with(SIGNATURE) {
        binary(bytes)?
    } else {
        text(bytes)?
    };
    pending.extend_from_slice(&bytes[length..]);
    Ok(addresses.map(Arc::new))
}

fn text(bytes: &[u8]) -> io::Result<(usize, Option<Addresses>)> {
    let end = bytes
        .windows(2)
        .position(|w| w == b"\r\n")
        .ok_or_else(invalid)?;
    let line = bytes[..end].strip_prefix(b"PROXY ").ok_or_else(invalid)?;
    let line = std::str::from_utf8(line).map_err(|_| invalid())?;
    let mut words = line.split(' ');
    let kind = words.next().ok_or_else(invalid)?;
    if kind == "UNKNOWN" {
        return Ok((end + 2, None));
    }
    let source_text = words.next().ok_or_else(invalid)?;
    let destination_text = words.next().ok_or_else(invalid)?;
    let source: IpAddr = source_text.parse().map_err(|_| invalid())?;
    let dest: IpAddr = destination_text.parse().map_err(|_| invalid())?;
    if !matches!(
        (kind, source, dest),
        ("TCP4", IpAddr::V4(_), IpAddr::V4(_)) | ("TCP6", IpAddr::V6(_), IpAddr::V6(_))
    ) {
        return Err(invalid());
    }
    let port = |word: Option<&str>| {
        word.filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|s| s.parse().ok())
            .ok_or_else(invalid)
    };
    let source_port = port(words.next())?;
    let destination_port = port(words.next())?;
    if words.next().is_some() {
        return Err(invalid());
    }
    Ok((
        end + 2,
        Some(Addresses {
            source,
            source_text: source_text.to_owned(),
            destination_text: destination_text.to_owned(),
            source_port,
            destination_port,
        }),
    ))
}

fn binary(bytes: &[u8]) -> io::Result<(usize, Option<Addresses>)> {
    let [version, family, hi, lo, rest @ ..] = bytes.get(SIGNATURE.len()..).ok_or_else(invalid)?
    else {
        return Err(invalid());
    };
    if version >> 4 != 2 {
        return Err(invalid());
    }
    let len = usize::from(u16::from_be_bytes([*hi, *lo]));
    let data = rest.get(..len).ok_or_else(invalid)?;
    let end = 16 + len;
    if version & 15 != 1 {
        return Ok((end, None));
    }
    let (source, dest, ports) = match *family {
        0x11 => {
            let addr = |s: &[u8]| {
                <[u8; 4]>::try_from(s)
                    .map(|a| IpAddr::V4(Ipv4Addr::from(a)))
                    .map_err(|_| invalid())
            };
            let addresses = data.get(..8).ok_or_else(invalid)?;
            (addr(&addresses[..4])?, addr(&addresses[4..])?, &data[8..])
        }
        0x21 => {
            let addr = |s: &[u8]| {
                <[u8; 16]>::try_from(s)
                    .map(|a| IpAddr::V6(Ipv6Addr::from(a)))
                    .map_err(|_| invalid())
            };
            let addresses = data.get(..32).ok_or_else(invalid)?;
            (
                addr(&addresses[..16])?,
                addr(&addresses[16..])?,
                &data[32..],
            )
        }
        _ => return Ok((end, None)),
    };
    let [a, b, c, d, ..] = ports else {
        return Err(invalid());
    };
    Ok((
        end,
        Some(Addresses {
            source,
            source_text: source.to_string(),
            destination_text: dest.to_string(),
            source_port: u16::from_be_bytes([*a, *b]),
            destination_port: u16::from_be_bytes([*c, *d]),
        }),
    ))
}
