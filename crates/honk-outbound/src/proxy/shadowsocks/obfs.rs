//! Native simple-obfs client framing for encrypted SS streams.
mod tls;

use super::AsyncReadWrite;
use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::{Buf, Bytes};
use honk_config::node::SimpleObfs;
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const LIMIT: usize = 8192;

struct Http<T> {
    inner: T,
    request: Option<String>,
    pending: Bytes,
    response: Option<Vec<u8>>,
    extra: Bytes,
}

impl<T> std::fmt::Debug for Http<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ShadowsocksHttp")
    }
}

pub(super) fn wrap<T: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    inner: T,
    mode: SimpleObfs,
    port: u16,
) -> Box<dyn AsyncReadWrite> {
    let (mut host, method, uri) = match mode {
        SimpleObfs::Tls { host } => return Box::new(tls::Tls::new(inner, host)),
        SimpleObfs::Http { host, method, uri } => (host, method, uri),
    };
    if port != 80 && !host.rsplit(']').next().unwrap_or_default().contains(':') {
        host.push_str(&format!(":{port}"));
    }
    Box::new(Http {
        inner,
        request: Some(format!("{method} {uri} HTTP/1.1\r\nHost: {host}")),
        pending: Bytes::new(),
        response: Some(Vec::new()),
        extra: Bytes::new(),
    })
}

impl<T: AsyncWrite + Unpin> Http<T> {
    fn drain_first(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.pending.is_empty() {
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.pending))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.pending.advance(n);
        }
        self.pending = Bytes::new();
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Http<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let Some(request) = self.request.take() {
            let key = STANDARD.encode(rand::random::<[u8; 16]>());
            let n = buf.len().min(16384);
            let mut req = format!("{request}\r\nUser-Agent: curl/7.88.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nContent-Length: {n}\r\n\r\n").into_bytes();
            req.extend_from_slice(&buf[..n]);
            self.pending = req.into();
            // Both SS prologues flush before returning the stream.
            return Poll::Ready(Ok(n));
        }
        ready!(self.drain_first(cx))?;
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain_first(cx))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain_first(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Http<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while let Some(header) = &mut this.response {
            let mut scratch = [0; 1024];
            let mut read = ReadBuf::new(&mut scratch);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut read))?;
            if read.filled().is_empty() {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            let start = header.len().saturating_sub(3);
            header.extend_from_slice(read.filled());
            if let Some(pos) = header[start..].windows(4).position(|w| w == b"\r\n\r\n") {
                let end = start + pos + 4;
                if end > LIMIT || !header.starts_with(b"HTTP/1.1 101 ") {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid simple-obfs HTTP upgrade",
                    )));
                }
                this.extra = Bytes::copy_from_slice(&header[end..]);
                this.response = None;
            } else if header.len() >= LIMIT {
                return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
            }
        }
        if !this.extra.is_empty() {
            let n = dst.remaining().min(this.extra.len());
            dst.put_slice(&this.extra.split_to(n));
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, dst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn simple_obfs_custom_request() {
        let mode = SimpleObfs::parse(r"obfs=http;obfs-uri=/abc\;d?q\=1;http-method=POST").unwrap();
        let (a, mut b) = tokio::io::duplex(512);
        let mut client = wrap(a, mode, 80);
        client.write_all(b"abc").await.unwrap();
        client.shutdown().await.unwrap();
        let mut req = String::new();
        b.read_to_string(&mut req).await.unwrap();
        assert!(req.starts_with("POST /abc;d?q=1 HTTP/1.1\r\nHost: cloudfront.net\r\n"));
        assert!(req.ends_with("\r\n\r\nabc"));
    }

    #[tokio::test]
    async fn simple_obfs_dae_aliases_and_ipv6() {
        for (host, path) in [("2001:db8::1", "path"), ("[2001:db8::1]", "obfs-path")] {
            let mode =
                SimpleObfs::parse(&format!("mode=http;HOST={host};{path}=video?q=1")).unwrap();
            let (a, mut b) = tokio::io::duplex(512);
            let mut client = wrap(a, mode, 8080);
            client.write_all(b"abc").await.unwrap();
            client.shutdown().await.unwrap();
            let mut req = String::new();
            b.read_to_string(&mut req).await.unwrap();
            assert!(req.starts_with("GET /video?q=1 HTTP/1.1\r\nHost: [2001:db8::1]:8080\r\n"));
        }
        assert!(SimpleObfs::parse("mode=http;obfs=tls").is_err());
        assert!(SimpleObfs::parse("mode=http;host=a;obfs-host=b").is_err());
        assert!(SimpleObfs::parse("mode=http;path=a;obfs-uri=/b").is_err());
    }

    fn reply() -> Vec<u8> {
        let mut reply = vec![22, 3, 1, 0, 91, 2];
        reply.resize(96, 0);
        reply.extend_from_slice(&[20, 3, 3, 0, 1, 1, 22, 3, 3, 0, 2, 1, 2, 23, 3, 3, 0, 1, 3]);
        reply
    }

    #[tokio::test]
    async fn simple_obfs_tls_partial_io() {
        let (a, mut b) = tokio::io::duplex(3);
        let mut client = wrap(
            a,
            SimpleObfs::parse("obfs=tls;obfs-host=test.example").unwrap(),
            443,
        );
        let peer = tokio::spawn(async move {
            let mut buf = vec![];
            b.read_to_end(&mut buf).await.unwrap();
            let len = 5 + u16::from_be_bytes([buf[3], buf[4]]) as usize;
            assert_eq!(&buf[138..145], &[0, 35, 0, 3, 7, 8, 9]);
            assert_eq!(&buf[len - 12..len], b"test.example");
            assert_eq!(&buf[len..len + 5], &[23, 3, 3, 64, 0]);
            assert_eq!(&buf[len + 5 + 16384..], &[23, 3, 3, 0, 1, 6]);
            b.write_all(&reply()).await.unwrap();
        });
        client.write_all(&[7, 8, 9]).await.unwrap();
        client.write_all(&vec![6; 16385]).await.unwrap();
        client.shutdown().await.unwrap();
        let mut result = vec![];
        client.read_to_end(&mut result).await.unwrap();
        peer.await.unwrap();
        assert_eq!(result, [1, 2, 3]);
    }

    #[tokio::test]
    async fn simple_obfs_tls_rejects_truncated_and_bad_records() {
        for pos in [0, 3, 5, 95, 96, 101, 102, 106, 108, 110, 114] {
            let (a, mut b) = tokio::io::duplex(256);
            let mut client = wrap(a, SimpleObfs::parse("obfs=tls").unwrap(), 443);
            b.write_all(&reply()[..pos]).await.unwrap();
            drop(b);
            assert_eq!(
                client
                    .read_to_end(&mut Vec::new())
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::UnexpectedEof
            );
        }
        for pos in [0, 4, 5, 96, 101, 102, 109] {
            let (a, mut b) = tokio::io::duplex(256);
            let mut client = wrap(a, SimpleObfs::parse("obfs=tls").unwrap(), 443);
            let mut data = reply();
            data[pos] ^= 1;
            b.write_all(&data).await.unwrap();
            drop(b);
            assert_eq!(
                client
                    .read_to_end(&mut Vec::new())
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
        }
    }
}
