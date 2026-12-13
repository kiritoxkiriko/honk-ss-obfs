//! One simple-obfs HTTP upgrade per SS TCP connection. The bytes after the
//! header are ciphertext, without WebSocket frames.
use super::AsyncReadWrite;
use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::{Buf, Bytes};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const LIMIT: usize = 8192;

pub(super) fn authority(options: &str, port: u16) -> anyhow::Result<String> {
    let mut mode = None;
    let mut host = None;
    for field in options.split(';').filter(|s| !s.is_empty()) {
        match field.split_once('=') {
            Some(("obfs", value)) if mode.is_none() => mode = Some(value),
            Some(("obfs-host", value)) if host.is_none() => host = Some(value),
            _ => anyhow::bail!("invalid or unsupported simple-obfs option"),
        }
    }
    anyhow::ensure!(mode == Some("http"), "only simple-obfs HTTP is supported");
    let host = host.unwrap_or("www.bing.com");
    anyhow::ensure!(
        host.len() <= 255 && !host.contains('@'),
        "invalid obfs-host"
    );
    let authority = host
        .parse::<http::uri::Authority>()
        .map_err(|_| anyhow::anyhow!("invalid obfs-host"))?;
    if port == 80 || authority.port().is_some() {
        Ok(host.to_owned())
    } else {
        Ok(format!("{host}:{port}"))
    }
}

pub(super) struct Http<T> {
    inner: T,
    host: Option<String>,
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
    host: String,
) -> Box<dyn AsyncReadWrite> {
    Box::new(Http {
        inner,
        host: Some(host),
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
        if let Some(host) = self.host.take() {
            let key = STANDARD.encode(rand::random::<[u8; 16]>());
            let n = buf.len().min(16384);
            let mut req = format!("GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: curl/7.88.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nContent-Length: {n}\r\n\r\n").into_bytes();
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
