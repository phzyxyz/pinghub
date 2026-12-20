//! Plain TCP transport for Pingora. A complete, already filtered small HTTP/1
//! reply can send its header and body with a single vectored socket write.
//! No socket-wide cork, body copy, additional task or timer is needed.
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::{Arc, atomic::{AtomicBool, Ordering}};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant, SystemTime};

use async_trait::async_trait;
use pingora_core::protocols::{
    GetProxyDigest, GetSocketDigest, GetTimingDigest, Peek, Shutdown, SocketDigest,
    Ssl, TimingDigest, UniqueID, UniqueIDType, raw_connect::ProxyDigest,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

const CAPACITY: usize = if cfg!(windows) { 176 } else { 216 };

#[derive(Debug, Default)]
struct Wait {
    since: Option<Instant>,
    elapsed: Duration,
}

impl Wait {
    fn update(&mut self, pending: bool) {
        if pending {
            self.since.get_or_insert_with(Instant::now);
        } else if let Some(since) = self.since.take() {
            self.elapsed += since.elapsed();
        }
    }
}

#[derive(Debug)]
pub(super) struct Plain {
    socket: TcpStream,
    established: SystemTime,
    peer: Option<Arc<SocketDigest>>,
    proxy: Option<Arc<ProxyDigest>>,
    read: Wait,
    write: Wait,
    // Preface replay and response assembly never need the slot together.
    bytes: [u8; CAPACITY],
    replay: u8,
    offset: u8,
    end: u8,
    armed: AtomicBool,
}

impl From<TcpStream> for Plain {
    fn from(socket: TcpStream) -> Self {
        Self {
            socket, established: SystemTime::now(), peer: None, proxy: None,
            read: Wait::default(), write: Wait::default(), bytes: [0; CAPACITY],
            replay: 0, offset: 0, end: 0, armed: AtomicBool::new(false),
        }
    }
}

impl Plain {
    // Called only during method classification and preface detection.
    pub(super) fn rewind(&mut self, buf: &[u8]) {
        let len = self.replay as usize;
        self.bytes.copy_within(..len, buf.len());
        self.bytes[..buf.len()].copy_from_slice(buf);
        self.replay += buf.len() as u8;
    }

    pub(super) fn arm(&self, enabled: bool) {
        self.armed.store(enabled, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(super) fn armed(&self) -> bool {
        self.armed.load(Ordering::Relaxed)
    }

    fn send(&mut self, cx: &mut Context<'_>, src: &[u8]) -> Poll<io::Result<usize>> {
        if src.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.armed.load(Ordering::Relaxed) {
            self.arm(false);
            if self.replay == 0 && self.end == 0 && src.len() <= CAPACITY && src.starts_with(b"HTTP/1.") {
                self.bytes[..src.len()].copy_from_slice(src);
                self.end = src.len() as u8;
                return Poll::Ready(Ok(src.len()));
            }
        }
        while self.end != 0 {
            let header = &self.bytes[self.offset as usize..self.end as usize];
            let slices = [IoSlice::new(header), IoSlice::new(src)];
            let n = ready!(Pin::new(&mut self.socket).poll_write_vectored(cx, &slices))?;
            if let Some(accepted) = consume(&mut self.offset, &mut self.end, n)? {
                return Poll::Ready(Ok(accepted));
            }
        }
        Pin::new(&mut self.socket).poll_write(cx, src)
    }
}

// A partial write may stop inside the header. Report only body bytes to
// Pingora. Keep the exact unsent suffix across Pending and cancellation.
fn consume(offset: &mut u8, end: &mut u8, n: usize) -> io::Result<Option<usize>> {
    if n == 0 {
        return Err(io::ErrorKind::WriteZero.into());
    }
    let pending = (*end - *offset) as usize;
    if n < pending {
        *offset += n as u8;
        return Ok(None);
    }
    *offset = 0;
    *end = 0;
    Ok((n > pending).then_some(n - pending))
}

impl AsyncRead for Plain {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.replay != 0 {
            let len = self.replay as usize;
            let n = len.min(buf.remaining());
            buf.put_slice(&self.bytes[..n]);
            self.bytes.copy_within(n..len, 0);
            self.replay -= n as u8;
            return Poll::Ready(Ok(()));
        }
        let result = Pin::new(&mut self.socket).poll_read(cx, buf);
        self.read.update(result.is_pending());
        result
    }
}

impl AsyncWrite for Plain {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, src: &[u8]) -> Poll<io::Result<usize>> {
        let result = self.send(cx, src);
        self.write.update(result.is_pending() || matches!(result, Poll::Ready(Ok(n)) if n < src.len()));
        result
    }

    fn is_write_vectored(&self) -> bool {
        self.socket.is_write_vectored()
    }

    fn poll_write_vectored(mut self: Pin<&mut Self>, cx: &mut Context<'_>, bufs: &[IoSlice<'_>]) -> Poll<io::Result<usize>> {
        // Finish any scalar header first. Never reorder buffered bytes.
        if self.end != 0 {
            let first = bufs.iter().find(|buf| !buf.is_empty()).map_or(&[][..], |buf| &buf[..]);
            return self.poll_write(cx, first);
        }
        self.arm(false);
        let result = Pin::new(&mut self.socket).poll_write_vectored(cx, bufs);
        self.write.update(result.is_pending() || matches!(result, Poll::Ready(Ok(n)) if n < bufs.iter().map(|b| b.len()).sum::<usize>()));
        result
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.arm(false);
        while this.end != 0 {
            let header = &this.bytes[this.offset as usize..this.end as usize];
            let result = Pin::new(&mut this.socket).poll_write(cx, header);
            this.write.update(result.is_pending());
            consume(&mut this.offset, &mut this.end, ready!(result)?)?;
        }
        Pin::new(&mut this.socket).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.socket).poll_shutdown(cx)
    }
}

#[async_trait]
impl Peek for Plain {
    async fn try_peek(&mut self, buf: &mut [u8]) -> io::Result<bool> {
        if buf.len() > CAPACITY || self.end != 0 {
            return Ok(false);
        }
        self.read_exact(buf).await?;
        self.rewind(buf);
        Ok(true)
    }
}

#[async_trait]
impl Shutdown for Plain {
    async fn shutdown(&mut self) {
        let _ = AsyncWriteExt::shutdown(self).await;
    }
}

impl Ssl for Plain {}
impl UniqueID for Plain {
    #[cfg(unix)]
    fn id(&self) -> UniqueIDType {
        use std::os::fd::AsRawFd;
        self.socket.as_raw_fd()
    }

    #[cfg(windows)]
    fn id(&self) -> UniqueIDType {
        use std::os::windows::io::AsRawSocket;
        self.socket.as_raw_socket() as UniqueIDType
    }
}
impl GetSocketDigest for Plain {
    fn get_socket_digest(&self) -> Option<Arc<SocketDigest>> { self.peer.clone() }
    fn set_socket_digest(&mut self, digest: SocketDigest) { self.peer = Some(Arc::new(digest)); }
}
impl GetProxyDigest for Plain {
    fn get_proxy_digest(&self) -> Option<Arc<ProxyDigest>> { self.proxy.clone() }
    fn set_proxy_digest(&mut self, digest: ProxyDigest) { self.proxy = Some(Arc::new(digest)); }
}
impl GetTimingDigest for Plain {
    fn get_timing_digest(&self) -> Vec<Option<TimingDigest>> {
        vec![Some(TimingDigest { established_ts: self.established, ..Default::default() })]
    }
    fn get_read_pending_time(&self) -> Duration { self.read.elapsed }
    fn get_write_pending_time(&self) -> Duration { self.write.elapsed }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_fits_the_original_connection_budget() {
        let current = size_of::<Plain>();
        let previous = size_of::<pingora_core::protocols::l4::stream::Stream>();
        assert!(current <= previous, "{current} > {previous}");
    }

    #[test]
    fn short_writes_never_double_count_header_bytes() {
        let (mut pos, mut end) = (0, 27);
        assert_eq!(consume(&mut pos, &mut end, 0).unwrap_err().kind(), io::ErrorKind::WriteZero);
        assert_eq!(consume(&mut pos, &mut end, 5).unwrap(), None);
        assert_eq!(pos, 5);
        assert_eq!(consume(&mut pos, &mut end, 22).unwrap(), None);
        assert_eq!((pos, end), (0, 0));
        end = 20;
        assert_eq!(consume(&mut pos, &mut end, 29).unwrap(), Some(9));
        assert_eq!((pos, end), (0, 0));
    }

    #[tokio::test]
    async fn vectored_writes_preserve_pending_header_order() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut reader = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let mut out = Plain::from(listener.accept().await.unwrap().0);
        let head = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n";
        for pending in [false, true] {
            out.arm(true);
            if pending {
                out.write_all(head).await.unwrap();
            }
            let mut pair = [IoSlice::new(if pending { &[] } else { head }), IoSlice::new(b"ok")];
            let mut remaining = &mut pair[..];
            while !remaining.is_empty() {
                let n = out.write_vectored(remaining).await.unwrap();
                assert!(n > 0);
                IoSlice::advance_slices(&mut remaining, n);
            }
            assert!(!out.armed());
            assert_eq!(out.end, 0);
            let mut wire = vec![0; head.len() + 2];
            reader.read_exact(&mut wire).await.unwrap();
            assert_eq!(wire, [head.as_slice(), b"ok"].concat());
        }
    }

    #[tokio::test]
    async fn replay_then_combine_once_and_flush_on_demand() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut reader = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let mut out = Plain::from(listener.accept().await.unwrap().0);
        out.rewind(b"GET ");
        reader.write_all(b"/test").await.unwrap();
        let mut peek = [0; 6];
        assert!(out.try_peek(&mut peek).await.unwrap());
        assert_eq!(&peek, b"GET /t");
        let mut read = [0; 9];
        out.read_exact(&mut read).await.unwrap();
        assert_eq!(&read, b"GET /test");
        let head = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n";
        out.arm(true);
        out.write_all(head).await.unwrap();
        assert!(!out.armed());
        assert_eq!(out.end as usize, head.len());
        out.write_all(b"ok").await.unwrap();
        assert_eq!(out.end, 0);
        out.arm(true);
        out.write_all(head).await.unwrap();
        out.flush().await.unwrap();
        let mut got = vec![0; head.len()*2 + 2];
        reader.read_exact(&mut got).await.unwrap();
        assert_eq!(got, [head.as_slice(), b"ok", head].concat());
        let large = [head.as_slice(), &[b'x'; CAPACITY]].concat();
        out.arm(true);
        out.write_all(&large).await.unwrap();
        assert_eq!(out.end, 0);
        out.arm(true);
        out.write_all(head).await.unwrap();
        AsyncWriteExt::shutdown(&mut out).await.unwrap();
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, [large.as_slice(), head].concat());
    }
}
