//! Bounded `FastCGI` v1 responder client. One request per backend connection.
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

async fn record(w: &mut (impl AsyncWrite + Unpin), kind: u8, data: &[u8]) -> Result<(), Error> {
    let [hi, lo] = u16::try_from(data.len())
        .map_err(|_| Error::Protocol)?
        .to_be_bytes();
    w.write_all(&[1, kind, 0, 1, hi, lo, 0, 0]).await?;
    w.write_all(data).await?;
    Ok(())
}

async fn send(mut w: impl AsyncWrite + Unpin, params: &Params, body: &[u8]) -> Result<(), Error> {
    record(&mut w, 1, &[0, 1, 0, 0, 0, 0, 0, 0]).await?;
    for (kind, data) in [(4, params.0.as_slice()), (5, body)] {
        for chunk in data.chunks(usize::from(u16::MAX)) {
            record(&mut w, kind, chunk).await?;
        }
        record(&mut w, kind, &[]).await?;
    }
    w.flush().await?;
    Ok(())
}

async fn receive(mut r: impl AsyncRead + Unpin) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    let mut total = 0usize;
    let mut ended = false;
    let mut scratch = vec![0; usize::from(u16::MAX)];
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
        let data = &mut scratch[..len];
        r.read_exact(data).await?;
        match h[1] {
            6 if !ended && out.len() + len <= LIMIT + HEAD => {
                ended = len == 0;
                out.extend_from_slice(data);
            }
            7 => {} // PHP diagnostics must never enter the HTTP response.
            3 if len == 8 && data[..5] == [0; 5] => {
                r.read_exact(&mut scratch[..usize::from(h[6])]).await?;
                return Ok(out);
            }
            _ => return Err(Error::Protocol),
        }
        r.read_exact(&mut scratch[..usize::from(h[6])]).await?;
    }
    Err(Error::Protocol)
}

fn parse(data: Vec<u8>, head: bool) -> Result<Reply, Error> {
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
    if body.len() > LIMIT {
        return Err(Error::Protocol);
    }
    let (r, w) = tokio::io::split(stream);
    let ((), data) = tokio::try_join!(send(w, params, body), receive(r))?;
    parse(data, head)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_headers_preserve_repeated_fields_and_head_length() {
        let reply = parse(b"Status: 202 Accepted\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\nContent-Length: 42\r\n\r\n".to_vec(), true).unwrap();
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
            assert!(parse(reply.to_vec(), false).is_err());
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
