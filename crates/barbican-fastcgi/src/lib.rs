//! Bounded `FastCGI` v1 responder client.
#![forbid(unsafe_code)]
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// A response decoded from CGI headers and stdout.
pub struct Reply {
    /// Effective CGI status, including Location redirects.
    pub status: StatusCode,
    /// End-to-end response headers.
    pub headers: HeaderMap,
    /// Complete bounded application response.
    pub body: Bytes,
}

/// `FastCGI` transport or framing failure.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Connection or stream IO failed.
    #[error("FastCGI transport: {0}")]
    Io(#[from] io::Error),
    /// Invalid or oversized protocol or CGI response.
    #[error("invalid or oversized FastCGI exchange")]
    Protocol,
}

const LIMIT: usize = 1024 * 1024;
const HEAD: usize = 8192;

/// Bounded `FastCGI` name-value stream.
#[derive(Default)]
pub struct Params(Vec<u8>);

impl Params {
    /// Append an entry using one- or four-octet lengths.
    ///
    /// # Errors
    /// Rejects an empty key or more than 64 KiB of parameters.
    pub fn push(&mut self, name: &[u8], value: &[u8]) -> Result<(), Error> {
        if name.is_empty()
            || name
                .len()
                .saturating_add(value.len())
                .saturating_add(self.0.len())
                > 65528
        {
            return Err(Error::Protocol);
        }
        for n in [name.len(), value.len()] {
            if n < 128 {
                self.0.push(u8::try_from(n).map_err(|_| Error::Protocol)?);
            } else {
                self.0.extend_from_slice(
                    &(u32::try_from(n).map_err(|_| Error::Protocol)? | 0x8000_0000).to_be_bytes(),
                );
            }
        }
        self.0.extend_from_slice(name);
        self.0.extend_from_slice(value);
        Ok(())
    }
}

fn header(kind: u8, size: usize) -> Result<[u8; 8], Error> {
    let [hi, lo] = u16::try_from(size)
        .map_err(|_| Error::Protocol)?
        .to_be_bytes();
    Ok([1, kind, 0, 1, hi, lo, 0, 0])
}

async fn record(w: &mut (impl AsyncWrite + Unpin), kind: u8, data: &[u8]) -> Result<(), Error> {
    w.write_all(&header(kind, data.len())?).await?;
    w.write_all(data).await?;
    Ok(())
}

fn preamble(params: &Params, empty_body: bool, keep: bool) -> Result<Vec<u8>, Error> {
    let mut frame = Vec::with_capacity(params.0.len() + 48);
    frame.extend_from_slice(&header(1, 8)?);
    frame.extend_from_slice(&[0, 1, u8::from(keep), 0, 0, 0, 0, 0]);
    for data in params.0.chunks(usize::from(u16::MAX)) {
        frame.extend_from_slice(&header(4, data.len())?);
        frame.extend_from_slice(data);
    }
    frame.extend_from_slice(&header(4, 0)?);
    if empty_body {
        frame.extend_from_slice(&header(5, 0)?);
    }
    Ok(frame)
}

async fn send(
    mut w: impl AsyncWrite + Unpin,
    params: &Params,
    body: &[u8],
    keep: bool,
) -> Result<(), Error> {
    w.write_all(&preamble(params, body.is_empty(), keep)?)
        .await?;
    if !body.is_empty() {
        for chunk in body.chunks(usize::from(u16::MAX)) {
            record(&mut w, 5, chunk).await?;
        }
        record(&mut w, 5, &[]).await?;
    }
    w.flush().await?;
    Ok(())
}

async fn receive(r: impl AsyncRead + Unpin, keep: bool) -> Result<Vec<u8>, Error> {
    let mut r = tokio::io::BufReader::with_capacity(4096, r);
    let mut out = Vec::new();
    let mut total = 0usize;
    let mut ended = false;
    let mut scratch = [0; 512];
    for _ in 0..4096 {
        let mut h = [0; 8];
        r.read_exact(&mut h).await?;
        if h[0] != 1 || h[2..4] != [0, 1] {
            return Err(Error::Protocol);
        }
        let len = usize::from(u16::from_be_bytes([h[4], h[5]]));
        total += len + usize::from(h[6]);
        if total > LIMIT + HEAD + 65536 {
            return Err(Error::Protocol);
        }
        match h[1] {
            6 if !ended && out.len() + len <= LIMIT + HEAD => {
                ended = len == 0;
                let start = out.len();
                out.resize(start + len, 0);
                r.read_exact(&mut out[start..]).await?;
            }
            7 => {
                // Consume diagnostics without retaining or forwarding them.
                let mut left = len;
                while left > 0 {
                    let n = left.min(scratch.len());
                    r.read_exact(&mut scratch[..n]).await?;
                    left -= n;
                }
            }
            3 if len == 8 => {
                r.read_exact(&mut scratch[..8]).await?;
                if scratch[..5] != [0; 5] {
                    return Err(Error::Protocol);
                }
                r.read_exact(&mut scratch[..usize::from(h[6])]).await?;
                if keep && !r.buffer().is_empty() {
                    return Err(Error::Protocol);
                }
                return Ok(out);
            }
            _ => return Err(Error::Protocol),
        }
        r.read_exact(&mut scratch[..usize::from(h[6])]).await?;
    }
    Err(Error::Protocol)
}

/// Validate CGI response headers, status, framing and bounded body for a local gateway.
///
/// # Errors
/// Returns a protocol error for malformed or ambiguous headers or an oversized response.
pub fn parse_reply(data: Vec<u8>, head: bool) -> Result<Reply, Error> {
    let mut fields = [httparse::EMPTY_HEADER; 64];
    let httparse::Status::Complete((end, fields)) =
        httparse::parse_headers(&data[..data.len().min(HEAD)], &mut fields)
            .map_err(|_| Error::Protocol)?
    else {
        return Err(Error::Protocol);
    };
    let mut headers = HeaderMap::new();
    let mut status = None;
    for field in fields {
        let name = HeaderName::from_bytes(field.name.as_bytes()).map_err(|_| Error::Protocol)?;
        let value = HeaderValue::from_bytes(field.value).map_err(|_| Error::Protocol)?;
        match name.as_str() {
            "status" => {
                let code = field
                    .value
                    .split(|b| *b == b' ')
                    .next()
                    .ok_or(Error::Protocol)?;
                let code = StatusCode::from_bytes(code).map_err(|_| Error::Protocol)?;
                if code.as_u16() < 200 || code.as_u16() > 599 || status.replace(code).is_some() {
                    return Err(Error::Protocol);
                }
            }
            "connection" | "transfer-encoding" | "trailer" | "upgrade" | "keep-alive"
            | "proxy-connection" => return Err(Error::Protocol),
            name if name.starts_with("x-accel-") => return Err(Error::Protocol),
            _ => {
                headers.append(name, value);
            }
        }
    }
    let status = status.unwrap_or_else(|| {
        if headers.contains_key("location") {
            StatusCode::FOUND
        } else {
            StatusCode::OK
        }
    });
    let body = Bytes::from(data).slice(end..);
    if body.len() > LIMIT {
        return Err(Error::Protocol);
    }
    let no_body = head || matches!(status, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED);
    if let Some(length) = headers.get("content-length") {
        let bytes = length.as_bytes();
        let size = length
            .to_str()
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or(Error::Protocol)?;
        if !bytes.iter().all(u8::is_ascii_digit)
            || headers.get_all("content-length").iter().count() != 1
            || (!no_body && size != body.len() as u64)
        {
            return Err(Error::Protocol);
        }
    }
    if status == StatusCode::NO_CONTENT {
        headers.remove("content-length");
    }
    Ok(Reply {
        status,
        headers,
        body: if no_body { Bytes::new() } else { body },
    })
}

/// Execute a request on a nonblocking local Unix socket.
///
/// # Errors
/// Returns a connect, framing, transport or size error. The caller owns the deadline.
pub async fn request_unix(
    path: &std::path::Path,
    params: &Params,
    body: &[u8],
    head: bool,
) -> Result<Reply, Error> {
    use socket2::{Domain, SockAddr, Socket, Type};
    use std::io::Write;
    use tokio::net::UnixStream;

    // Large exchanges still read and write concurrently. A short empty-stdin
    // request can be sent as soon as the kernel accepts the local connection.
    if !body.is_empty() || params.0.len() > 4000 {
        return request(UnixStream::connect(path).await?, params, body, head).await;
    }
    let socket = Socket::new(Domain::UNIX, Type::STREAM, None)?;
    socket.set_nonblocking(true)?;
    if let Err(e) = socket.connect(&SockAddr::unix(path)?) {
        if rustix::io::Errno::from_io_error(&e) != Some(rustix::io::Errno::INPROGRESS) {
            return Err(e.into());
        }
        let stream = UnixStream::from_std(socket.into())?;
        stream.writable().await?;
        if let Some(e) = stream.take_error()? {
            return Err(e.into());
        }
        return request(stream, params, body, head).await;
    }
    let frame = preamble(params, true, false)?;
    let mut socket: std::os::unix::net::UnixStream = socket.into();
    let sent = match socket.write(&frame) {
        Ok(n) => n,
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) =>
        {
            0
        }
        Err(e) => return Err(e.into()),
    };
    let mut stream = UnixStream::from_std(socket)?;
    stream.write_all(&frame[sent..]).await?;
    parse_reply(receive(stream, false).await?, head)
}

/// Exchange one request with an already connected PHP-FPM responder.
///
/// # Errors
/// Returns a transport, size or protocol error. The caller owns the deadline.
pub async fn request(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    params: &Params,
    body: &[u8],
    head: bool,
) -> Result<Reply, Error> {
    exchange(stream, params, body, head, false).await
}

/// Execute one request, setting `FCGI_KEEP_CONN` when requested. A failed
/// exchange leaves the stream unusable.
///
/// # Errors
/// Returns a transport, framing, size or CGI header error.
pub async fn exchange(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    params: &Params,
    body: &[u8],
    head: bool,
    keep: bool,
) -> Result<Reply, Error> {
    if body.len() > LIMIT {
        return Err(Error::Protocol);
    }
    let (r, w) = tokio::io::split(stream);
    let ((), data) = tokio::try_join!(send(w, params, body, keep), receive(r, keep))?;
    parse_reply(data, head)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preamble_splits_a_full_parameter_stream_before_closing_stdin() {
        let params = Params(vec![b'x'; 65_536]);
        let frame = preamble(&params, true, false).unwrap();
        assert_eq!(
            &frame[..16],
            &[1, 1, 0, 1, 0, 8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(&frame[16..24], &[1, 4, 0, 1, 255, 255, 0, 0]);
        let next = 24 + 65_535;
        assert_eq!(&frame[next..next + 9], &[1, 4, 0, 1, 0, 1, 0, 0, b'x']);
        assert_eq!(
            &frame[next + 9..],
            &[1, 4, 0, 1, 0, 0, 0, 0, 1, 5, 0, 1, 0, 0, 0, 0]
        );
        let persistent = preamble(&params, true, true).unwrap();
        assert_eq!(persistent[10], 1);
        assert_eq!(&persistent[11..], &frame[11..]);
        let post = preamble(&params, false, false).unwrap();
        assert_eq!(post, frame[..frame.len() - 8]);
    }

    #[tokio::test]
    async fn buffered_records_consume_padding_diagnostics_and_the_complete_end_record() {
        let mut wire = Vec::new();
        // Stdout spans two records, with a larger padded stderr record in between.
        record(&mut wire, 6, b"Content-Type: text/plain\r\n\r\nfirst")
            .await
            .unwrap();
        wire.extend_from_slice(&[1, 7, 0, 1, 4, 0, 5, 0]);
        wire.resize(wire.len() + 1024 + 5, 0xff);
        record(&mut wire, 6, b" second").await.unwrap();
        record(&mut wire, 6, &[]).await.unwrap();
        wire.extend_from_slice(&[1, 3, 0, 1, 0, 8, 2, 0]);
        wire.extend_from_slice(&[0; 10]);
        let reply = parse_reply(receive(wire.as_slice(), false).await.unwrap(), false).unwrap();
        assert_eq!(&reply.body[..], b"first second");
        assert!(receive(wire.as_slice(), true).await.is_ok());
        wire.push(1);
        assert!(receive(wire.as_slice(), true).await.is_err());
        wire.pop();
        wire.pop();
        assert!(receive(wire.as_slice(), false).await.is_err());
    }

    #[test]
    fn response_headers_preserve_repeated_fields_and_head_length() {
        let reply = parse_reply(b"Status: 202 Accepted\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\nContent-Length: 42\r\n\r\n".to_vec(), true).unwrap();
        assert_eq!(reply.status, StatusCode::ACCEPTED);
        assert!(reply.body.is_empty());
        assert_eq!(reply.headers["content-length"], "42");
        assert_eq!(reply.headers.get_all("set-cookie").iter().count(), 2);
    }

    #[test]
    fn reject_ambiguous_cgi_framing() {
        for reply in [
            &b"Content-Length: 3\r\n\r\nab"[..],
            b"Content-Length: 0\r\nContent-Length: 0\r\n\r\n",
            b"Status: 201 OK\r\nStatus: 202 OK\r\n\r\n",
            b"Transfer-Encoding: chunked\r\n\r\n",
            b"Location: /unfinished",
        ] {
            assert!(parse_reply(reply.to_vec(), false).is_err());
        }
    }

    #[test]
    fn encode_long_param_and_enforce_aggregate_budget() {
        let mut params = Params::default();
        params.push(b"key", &[b'a'; 128]).unwrap();
        assert_eq!(&params.0[..8], b"\x03\x80\x00\x00\x80key");
        assert!(params.push(b"oversized", &vec![0; 65535]).is_err());
        assert_eq!(params.0.len(), 136);
    }
}
