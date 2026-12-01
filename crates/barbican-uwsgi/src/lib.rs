//! Bounded request framing for local WSGI and SCGI application sockets.
#![forbid(unsafe_code)]
use std::{collections::HashSet, io};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Application request format.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Protocol {
    /// Standard WSGI request (both modifiers zero).
    Uwsgi,
    /// Netstring containing NUL-delimited CGI parameters.
    Scgi,
}

/// A local application exchange failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The socket could not complete its operation.
    #[error("gateway I/O: {0}")]
    Io(#[from] io::Error),
    /// Malformed data or resource limit.
    #[error("invalid or oversized gateway frame")]
    Frame,
    /// The backend did not return valid CGI headers and body framing.
    #[error("invalid gateway response")]
    Response,
}

const LIMIT: usize = 1024 * 1024;
const HEAD: usize = 8192;

/// Bounded environment and its framing metadata for one request.
pub struct Packet {
    protocol: Protocol,
    data: Vec<u8>,
    names: HashSet<Vec<u8>>,
    body_len: usize,
}

impl Packet {
    /// Start a request with a known body length.
    ///
    /// # Errors
    /// Rejects requests exceeding the bounded body size.
    pub fn new(protocol: Protocol, body_len: usize) -> Result<Self, Error> {
        if body_len > LIMIT {
            return Err(Error::Frame);
        }
        let mut packet = Self {
            protocol,
            data: Vec::new(),
            names: HashSet::new(),
            body_len,
        };
        if protocol == Protocol::Scgi {
            packet.push(b"CONTENT_LENGTH", body_len.to_string().as_bytes())?;
            packet.push(b"SCGI", b"1")?;
        }
        Ok(packet)
    }

    /// Append a literal CGI field.
    ///
    /// # Errors
    /// Rejects embedded NUL, duplicate fields and lengths outside the packet budget.
    pub fn push(&mut self, name: &[u8], value: &[u8]) -> Result<(), Error> {
        let n = u16::try_from(name.len()).map_err(|_| Error::Frame)?;
        let v = u16::try_from(value.len()).map_err(|_| Error::Frame)?;
        if name.is_empty()
            || name.contains(&0)
            || value.contains(&0)
            || self.names.len() >= 256
            || self.data.len() + name.len() + value.len() + 4 > usize::from(u16::MAX)
            || !self.names.insert(name.to_vec())
        {
            return Err(Error::Frame);
        }
        match self.protocol {
            Protocol::Uwsgi => {
                self.data.extend(n.to_le_bytes());
                self.data.extend(name);
                self.data.extend(v.to_le_bytes());
                self.data.extend(value);
            }
            Protocol::Scgi => {
                self.data.extend(name);
                self.data.push(0);
                self.data.extend(value);
                self.data.push(0);
            }
        }
        Ok(())
    }

    /// Transmit the request while reading a bounded CGI or HTTP-status-line response.
    ///
    /// # Errors
    /// Returns socket, request framing or response validation errors.
    pub async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: S,
        body: &[u8],
        head: bool,
    ) -> Result<barbican_fastcgi::Reply, Error> {
        if body.len() != self.body_len {
            return Err(Error::Frame);
        }
        let (reader, mut writer) = tokio::io::split(stream);
        let write = async {
            match self.protocol {
                Protocol::Uwsgi => {
                    let n = u16::try_from(self.data.len())
                        .map_err(|_| Error::Frame)?
                        .to_le_bytes();
                    writer.write_all(&[0, n[0], n[1], 0]).await?;
                    writer.write_all(&self.data).await?;
                }
                Protocol::Scgi => {
                    writer
                        .write_all(format!("{}:", self.data.len()).as_bytes())
                        .await?;
                    writer.write_all(&self.data).await?;
                    writer.write_all(b",").await?;
                }
            }
            writer.write_all(body).await?;
            writer.flush().await?;
            Ok::<_, Error>(())
        };
        let read = async {
            let mut data = Vec::new();
            reader
                .take((LIMIT + HEAD + 1) as u64)
                .read_to_end(&mut data)
                .await?;
            if data.len() > LIMIT + HEAD {
                return Err(Error::Response);
            }
            if data.starts_with(b"HTTP/") {
                if !data.starts_with(b"HTTP/1.1 ") && !data.starts_with(b"HTTP/1.0 ") {
                    return Err(Error::Response);
                }
                // "Status: " uses one fewer byte than "HTTP/1.x ".
                data.splice(..9, b"Status: ".iter().copied());
            }
            barbican_fastcgi::parse_reply(data, head).map_err(|_| Error::Response)
        };
        tokio::pin!(read);
        tokio::select! {
            reply = &mut read => reply,
            result = write => {
                result?;
                read.await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framing_uses_byte_lengths_and_bounds_parameters() {
        let mut uwsgi = Packet::new(Protocol::Uwsgi, 0).unwrap();
        uwsgi.push(b"APP", b"ok").unwrap();
        assert_eq!(uwsgi.data, b"\x03\0APP\x02\0ok");
        assert!(uwsgi.push(b"APP", b"repeat").is_err());
        assert!(uwsgi.push(b"BIG", &vec![0x41; 65535]).is_err());
        let mut scgi = Packet::new(Protocol::Scgi, 7).unwrap();
        assert_eq!(scgi.data, b"CONTENT_LENGTH\x007\x00SCGI\x001\x00");
        assert!(scgi.push(b"X", b"a\0b").is_err());
        assert!(Packet::new(Protocol::Scgi, LIMIT + 1).is_err());
    }
}
