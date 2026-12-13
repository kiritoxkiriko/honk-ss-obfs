//! simple-obfs "tls" is a record format, not authenticated TLS.
//! The reference peer reads a session ticket at byte 138 of the first record.
use bytes::{Buf, BufMut, BytesMut};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const MAX_DATA: usize = 16384;

fn hello(out: &mut BytesMut, host: &str, data: &[u8]) {
    // The peer expects a fixed 32-byte session id and 28 cipher suites.
    let extensions = 4 + data.len() + 9 + host.len();
    let len = 138 + extensions;
    out.put_slice(&[22, 3, 1]);
    out.put_u16((len - 5) as u16);
    out.put_slice(&[1, 0]);
    out.put_u16((len - 9) as u16);
    out.put_slice(&[3, 3]);
    out.put_slice(&rand::random::<[u8; 32]>());
    out.put_u8(32);
    out.put_slice(&rand::random::<[u8; 32]>());
    out.put_u16(56);
    for suite in [
        0xcca8, 0xcca9, 0xc02f, 0xc030, 0xc02b, 0xc02c, 0xc013, 0xc014, 0xc009, 0xc00a, 0xc023,
        0xc024, 0xc027, 0xc028, 0x009c, 0x009d, 0x009e, 0x009f, 0x003c, 0x003d, 0x0033, 0x0039,
        0x002f, 0x0035, 0x0067, 0x006b, 0xccaa, 0x00ff,
    ] {
        out.put_u16(suite);
    }
    out.put_slice(&[1, 0]);
    out.put_u16(extensions as u16);
    out.put_u16(35);
    out.put_u16(data.len() as u16);
    out.put_slice(data);
    out.put_u16(0);
    out.put_u16((host.len() + 5) as u16);
    out.put_u16((host.len() + 3) as u16);
    out.put_u8(0);
    out.put_u16(host.len() as u16);
    out.put_slice(host.as_bytes());
}

#[derive(Debug, Clone, Copy)]
enum Phase {
    Hello,
    Change,
    Handshake,
    Data,
}

pub(super) struct Tls<T> {
    inner: T,
    host: Option<String>,
    pending: BytesMut,
    input: BytesMut,
    phase: Phase,
    remaining: usize,
}

impl<T> std::fmt::Debug for Tls<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SimpleObfsTls")
    }
}

impl<T> Tls<T> {
    pub(super) fn new(inner: T, host: String) -> Self {
        Self {
            inner,
            host: Some(host),
            pending: BytesMut::new(),
            input: BytesMut::new(),
            phase: Phase::Hello,
            remaining: 0,
        }
    }

    // Only consume complete control records. Stream the two payload types.
    fn header(&mut self) -> io::Result<bool> {
        if self.input.len() < 5 {
            return Ok(false);
        }
        let len = u16::from_be_bytes([self.input[3], self.input[4]]) as usize;
        let invalid = io::ErrorKind::InvalidData;
        match (self.phase, &self.input[..3]) {
            (Phase::Hello, [22, 3, 1]) if len == 91 => {
                if self.input.len() < 5 + len {
                    return Ok(false);
                }
                if self.input[5] != 2 {
                    return Err(invalid.into());
                }
                self.input.advance(5 + len);
                self.phase = Phase::Change;
            }
            (Phase::Change, [20, 3, 3]) if len == 1 => {
                if self.input.len() < 6 {
                    return Ok(false);
                }
                if self.input[5] != 1 {
                    return Err(invalid.into());
                }
                self.input.advance(6);
                self.phase = Phase::Handshake;
            }
            (Phase::Handshake, [22, 3, 3]) | (Phase::Data, [23, 3, 3]) => {
                self.input.advance(5);
                self.remaining = len;
                self.phase = Phase::Data;
            }
            _ => return Err(invalid.into()),
        }
        Ok(true)
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Tls<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        while dst.remaining() > 0 {
            if s.remaining > 0 && !s.input.is_empty() {
                let n = s.remaining.min(s.input.len()).min(dst.remaining());
                dst.put_slice(&s.input.split_to(n));
                s.remaining -= n;
                break;
            }
            if s.remaining == 0 && s.header()? {
                continue;
            }
            let mut buf = [0; 4096];
            let mut read = ReadBuf::new(&mut buf);
            ready!(Pin::new(&mut s.inner).poll_read(cx, &mut read))?;
            if read.filled().is_empty() {
                if s.remaining != 0 || !s.input.is_empty() || !matches!(s.phase, Phase::Data) {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                break;
            }
            s.input.extend_from_slice(read.filled());
        }
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncWrite + Unpin> Tls<T> {
    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.pending.is_empty() {
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.pending))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.pending.advance(n);
        }
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Tls<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let s = self.get_mut();
        ready!(s.drain(cx))?;
        let n = buf.len().min(MAX_DATA);
        if n == 0 {
            return Poll::Ready(Ok(0));
        }
        if let Some(host) = s.host.take() {
            hello(&mut s.pending, &host, &buf[..n]);
        } else {
            s.pending.put_slice(&[23, 3, 3]);
            s.pending.put_u16(n as u16);
            s.pending.put_slice(&buf[..n]);
        }
        // The stream owns the frame even if the socket accepts only a prefix.
        if let Poll::Ready(Err(err)) = s.drain(cx) {
            return Poll::Ready(Err(err));
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
