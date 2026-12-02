//! Inspect an initial `ClientHello` without terminating TLS or changing the bytes sent to the origin.
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio_rustls::rustls::server::Acceptor;

pub(super) async fn hello(
    client: &mut (impl AsyncRead + Unpin),
) -> io::Result<(Vec<u8>, Option<String>)> {
    const LIMIT: usize = 16 * 1024;
    let mut parser = Acceptor::default();
    let mut prefix = Vec::new();
    let mut chunk = [0; 2048];
    loop {
        let space = chunk.len().min(LIMIT - prefix.len());
        if space == 0 {
            return Err(io::Error::other("stream preread buffer full"));
        }
        let n = client.read(&mut chunk[..space]).await?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        prefix.extend_from_slice(&chunk[..n]);
        if prefix.len() >= 5 && (prefix[0] != 22 || prefix[1] != 3) {
            return Ok((prefix, None));
        }
        let mut input = &chunk[..n];
        while !input.is_empty() {
            if parser.read_tls(&mut input)? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            match parser.accept() {
                Ok(Some(accepted)) => {
                    return Ok((
                        prefix,
                        accepted.client_hello().server_name().map(str::to_owned),
                    ));
                }
                Ok(None) => {}
                Err(_) => return Ok((prefix, None)),
            }
        }
    }
}
