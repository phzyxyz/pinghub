//! Move a listening socket to another process. Windows has no Unix file-descriptor
//! passing, so the listen socket is duplicated with `WSADuplicateSocket` and rebuilt
//! in the process that should accept next.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use tokio::net::TcpListener;

pub struct ListenerShare {
    // Keep the connection reactors alive until both services have drained.
    // A standalone tunnel never initializes the pool.
    #[cfg(target_os = "linux")]
    pub(crate) workers: std::sync::OnceLock<crate::workers::Workers>,
    pending: Mutex<HashMap<SocketAddr, std::net::TcpListener>>,
    live: Mutex<Vec<LiveSocket>>,
    ready_file: Mutex<Option<std::path::PathBuf>>,
    udp_pending: Mutex<HashMap<SocketAddr, std::net::UdpSocket>>,
    udp_live: Mutex<std::collections::HashSet<SocketAddr>>,
}

struct LiveSocket {
    addr: SocketAddr,
    listener: Arc<TcpListener>,
    release: Arc<AtomicBool>,
}

impl ListenerShare {
    pub fn new() -> Self {
        Self {
            #[cfg(target_os = "linux")]
            workers: std::sync::OnceLock::new(),
            pending: Mutex::new(HashMap::new()),
            live: Mutex::new(Vec::new()),
            ready_file: Mutex::new(None),
            udp_pending: Mutex::new(HashMap::new()),
            udp_live: Mutex::new(std::collections::HashSet::new()),
        }
    }

    pub fn stage(self: &Arc<Self>, next: &pinghub_config::CompiledSnapshot) -> Result<Box<dyn FnOnce() + Send>, String> {
        let live = self.live.lock().unwrap();
        let pending = self.pending.lock().unwrap();
        let udp_live = self.udp_live.lock().unwrap();
        let udp_pending = self.udp_pending.lock().unwrap();
        let mut tcp = HashMap::new();
        let mut udp = HashMap::new();
        for entry in next.entry_points.values() {
            if !entry.client_ca_pem.is_empty() {
                pingora_rustls::install_default_crypto_provider();
                crate::tls::client_verifier(&entry.client_ca_pem)
                    .map_err(|error| format!("{}: {error}", entry.name))?;
            }
            let addr = entry.listen;
            if !live.iter().any(|item| item.addr == addr) && !pending.contains_key(&addr) && !tcp.contains_key(&addr) {
                tcp.insert(addr, bind_tcp(addr).map_err(|error| format!("TCP {addr}: {error}"))?);
            }
            if entry.tls && entry.tcp_target.is_none() && entry.client_ca_pem.is_empty()
                && !udp_live.contains(&addr) && !udp_pending.contains_key(&addr) && !udp.contains_key(&addr)
            {
                let socket = std::net::UdpSocket::bind(addr).map_err(|error| format!("UDP {addr}: {error}"))?;
                socket.set_nonblocking(true).map_err(|error| error.to_string())?;
                udp.insert(addr, socket);
            }
        }
        let share = self.clone();
        let addresses: std::collections::HashSet<_> = next.entry_points.values().map(|entry| entry.listen).collect();
        let quic_addresses: std::collections::HashSet<_> = next.entry_points.values()
            .filter(|entry| entry.tls && entry.tcp_target.is_none() && entry.client_ca_pem.is_empty())
            .map(|entry| entry.listen).collect();
        Ok(Box::new(move || {
            let mut pending = share.pending.lock().unwrap();
            pending.retain(|addr, _| addresses.contains(addr));
            pending.extend(tcp);
            let mut pending = share.udp_pending.lock().unwrap();
            pending.retain(|addr, _| quic_addresses.contains(addr));
            pending.extend(udp);
        }))
    }

    // Keep the same lock order as stage(). A concurrent Apply must see
    // either the reservation or the live endpoint, even during startup.
    pub(crate) fn activate_udp<T>(
        &self,
        addr: SocketAddr,
        bind: impl FnOnce(Option<std::net::UdpSocket>) -> Result<T, String>,
    ) -> Result<T, String> {
        let mut live = self.udp_live.lock().unwrap();
        if live.contains(&addr) {
            return Err(format!("UDP {addr} is still active"));
        }
        let socket = self.udp_pending.lock().unwrap().remove(&addr);
        let endpoint = bind(socket)?;
        live.insert(addr);
        Ok(endpoint)
    }

    pub(crate) fn release_udp(&self, addr: SocketAddr) {
        self.udp_live.lock().unwrap().remove(&addr);
    }

    pub fn set_ready_file(&self, path: std::path::PathBuf) {
        *self.ready_file.lock().unwrap_or_else(|poison| poison.into_inner()) = Some(path);
    }

    pub fn insert_pending(&self, addr: SocketAddr, listener: std::net::TcpListener) {
        self.pending.lock().unwrap_or_else(|poison| poison.into_inner()).insert(addr, listener);
    }

    fn mark_ready(&self) {
        let path = self.ready_file.lock().unwrap_or_else(|poison| poison.into_inner()).clone();
        if let Some(path) = path {
            let _ = std::fs::write(path, b"ok");
        }
    }

    pub(crate) fn untrack(&self, release: &Arc<AtomicBool>) {
        self.live.lock().unwrap_or_else(|poison| poison.into_inner())
            .retain(|item| !Arc::ptr_eq(&item.release, release));
    }

    pub fn release(&self) {
        for item in self.live.lock().unwrap_or_else(|poison| poison.into_inner()).iter() {
            item.release.store(true, Ordering::Release);
        }
    }

    #[cfg(windows)]
    pub fn export_for(&self, pid: u32) -> io::Result<Vec<(SocketAddr, Vec<u8>)>> {
        let live = self.live.lock().unwrap_or_else(|poison| poison.into_inner());
        let mut out = Vec::with_capacity(live.len());
        for item in live.iter() {
            out.push((item.addr, export_listener(&item.listener, pid)?));
        }
        Ok(out)
    }

    #[cfg(windows)]
    pub fn save_handoff(&self, path: &std::path::Path, pid: u32) -> io::Result<()> {
        let items = self.export_for(pid)?;
        if items.is_empty() {
            return Err(io::Error::new(io::ErrorKind::NotFound, "no listeners to hand off"));
        }
        let mut text = String::new();
        for (addr, bytes) in items {
            text.push_str(&addr.to_string());
            text.push(' ');
            text.push_str(&hex(&bytes));
            text.push('\n');
        }
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, text)?;
        std::fs::rename(tmp, path)
    }

    #[cfg(unix)]
    pub fn duplicate_for_child(&self) -> io::Result<Vec<(SocketAddr, i32)>> {
        use std::os::unix::io::IntoRawFd;
        let live = self.live.lock().unwrap_or_else(|poison| poison.into_inner());
        if live.is_empty() {
            return Err(io::Error::new(io::ErrorKind::NotFound, "no listeners to hand off"));
        }
        let mut out = Vec::with_capacity(live.len());
        for item in live.iter() {
            let dup = socket2::SockRef::from(item.listener.as_ref()).try_clone()?;
            dup.set_cloexec(false)?;
            out.push((item.addr, dup.into_raw_fd()));
        }
        Ok(out)
    }

    #[cfg(unix)]
    pub fn save_fd_handoff(path: &std::path::Path, items: &[(SocketAddr, i32)]) -> io::Result<()> {
        if items.is_empty() {
            return Err(io::Error::new(io::ErrorKind::NotFound, "no listeners to hand off"));
        }
        let mut text = String::new();
        for (addr, fd) in items {
            text.push_str(&addr.to_string());
            text.push(' ');
            text.push_str(&fd.to_string());
            text.push('\n');
        }
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, text)?;
        std::fs::rename(tmp, path)
    }

    #[cfg(unix)]
    pub fn load_handoff(&self, path: &std::path::Path) -> io::Result<()> {
        let text = std::fs::read_to_string(path)?;
        for line in text.lines().filter(|line| !line.is_empty()) {
            let Some((addr, encoded)) = line.split_once(' ') else {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "handoff line is missing the socket"));
            };
            let addr: SocketAddr = addr.parse().map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
            let fd: i32 = encoded.parse().map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
            self.insert_pending(addr, adopt_fd(fd)?);
        }
        Ok(())
    }

    #[cfg(windows)]
    pub fn load_handoff(&self, path: &std::path::Path) -> io::Result<()> {
        let text = std::fs::read_to_string(path)?;
        for line in text.lines().filter(|line| !line.is_empty()) {
            let Some((addr, encoded)) = line.split_once(' ') else {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "handoff line is missing the socket"));
            };
            let addr: SocketAddr = addr.parse().map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
            let bytes = unhex(encoded).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "handoff socket is not hex"))?;
            self.insert_pending(addr, adopt_listener(&bytes)?);
        }
        Ok(())
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    (0..text.len()).step_by(2).map(|index| u8::from_str_radix(&text[index..index + 2], 16).ok()).collect()
}

impl Default for ListenerShare {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(windows)]
pub fn export_listener(listener: &TcpListener, pid: u32) -> io::Result<Vec<u8>> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{WSADuplicateSocketW, WSAPROTOCOL_INFOW, SOCKET_ERROR};

    let mut info = unsafe { std::mem::zeroed::<WSAPROTOCOL_INFOW>() };
    let rc = unsafe { WSADuplicateSocketW(listener.as_raw_socket() as usize, pid, &mut info) };
    if rc == SOCKET_ERROR {
        return Err(io::Error::last_os_error());
    }
    let bytes = unsafe {
        std::slice::from_raw_parts((&info as *const WSAPROTOCOL_INFOW).cast::<u8>(), std::mem::size_of::<WSAPROTOCOL_INFOW>())
    };
    Ok(bytes.to_vec())
}

#[cfg(unix)]
pub fn adopt_fd(fd: i32) -> io::Result<std::net::TcpListener> {
    use std::os::unix::io::FromRawFd;
    if fd < 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "listener handoff fd is negative"));
    }
    let listener = unsafe { std::net::TcpListener::from_raw_fd(fd) };
    listener.set_nonblocking(true)?;
    Ok(listener)
}

#[cfg(unix)]
pub fn close_inherited(fd: i32) {
    use std::os::unix::io::FromRawFd;
    if fd >= 0 {
        unsafe { drop(std::net::TcpListener::from_raw_fd(fd)) };
    }
}

#[cfg(windows)]
pub fn adopt_listener(bytes: &[u8]) -> io::Result<std::net::TcpListener> {
    use std::os::windows::io::FromRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        WSASocketW, WSAStartup, FROM_PROTOCOL_INFO, INVALID_SOCKET, WSA_FLAG_OVERLAPPED, WSADATA, WSAPROTOCOL_INFOW,
    };

    let mut data = unsafe { std::mem::zeroed::<WSADATA>() };
    unsafe { WSAStartup(0x0202, &mut data); }

    if bytes.len() != std::mem::size_of::<WSAPROTOCOL_INFOW>() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "listener handoff is the wrong size"));
    }
    let mut info = unsafe { std::mem::zeroed::<WSAPROTOCOL_INFOW>() };
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), (&mut info as *mut WSAPROTOCOL_INFOW).cast::<u8>(), bytes.len());
    }
    let sock = unsafe { WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, &info, 0, WSA_FLAG_OVERLAPPED) };
    if sock == INVALID_SOCKET {
        return Err(io::Error::last_os_error());
    }
    let std_listener = unsafe { std::net::TcpListener::from_raw_socket(sock as u64) };
    std_listener.set_nonblocking(true)?;
    Ok(std_listener)
}

/// Queued handshakes waiting for `accept`. A short storm stays in the kernel
/// until admission control decides, instead of being dropped at the door.
pub(crate) const LISTEN_BACKLOG: i32 = 4096;

pub(crate) fn bind_tcp(addr: SocketAddr) -> io::Result<std::net::TcpListener> {
    let domain = match addr {
        SocketAddr::V4(_) => socket2::Domain::IPV4,
        SocketAddr::V6(_) => socket2::Domain::IPV6,
    };
    let socket = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    #[cfg(not(windows))]
    socket.set_reuse_address(true)?;
    if addr.is_ipv6() {
        let _ = socket.set_only_v6(false);
    }
    socket.bind(&addr.into())?;
    socket.listen(LISTEN_BACKLOG)?;
    socket.set_nonblocking(true)?;
    Ok(std::net::TcpListener::from(socket))
}

pub(crate) async fn bind_or_inherit(share: &ListenerShare, listen: SocketAddr) -> io::Result<(Arc<TcpListener>, Arc<AtomicBool>)> {
    // No await between taking a staged socket and publishing it.
    let mut live = share.live.lock().unwrap();
    let mut pending = share.pending.lock().unwrap();
    let listener = if let Some(listener) = pending.remove(&listen) {
        Arc::new(TcpListener::from_std(listener)?)
    } else if let Some(item) = live.iter().find(|item| item.addr == listen && !released(&item.release)) {
        item.listener.clone()
    } else {
        Arc::new(TcpListener::from_std(bind_tcp(listen)?)?)
    };
    let release = Arc::new(AtomicBool::new(false));
    live.push(LiveSocket { addr: listen, listener: listener.clone(), release: release.clone() });
    if pending.is_empty() { share.mark_ready(); }
    Ok((listener, release))
}

pub(crate) fn released(flag: &AtomicBool) -> bool {
    flag.load(Ordering::Acquire)
}

#[cfg(test)]
mod activation_tests {
    use super::*;

    #[test]
    fn stage_cannot_observe_a_gap_while_udp_is_starting() {
        let share = ListenerShare::new();
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        share.udp_pending.lock().unwrap().insert(addr, socket);
        let endpoint = share.activate_udp(addr, |reserved| {
            assert!(matches!(share.udp_live.try_lock(), Err(std::sync::TryLockError::WouldBlock)));
            Ok(reserved.unwrap())
        }).unwrap();
        assert_eq!(endpoint.local_addr().unwrap(), addr);
        assert!(share.udp_live.lock().unwrap().contains(&addr));
        assert!(share.activate_udp(addr, |_| Ok(())).is_err());
        drop(endpoint);
        share.release_udp(addr);
        assert!(share.activate_udp::<()>(addr, |_| Err("failed".into())).is_err());
        assert!(!share.udp_live.lock().unwrap().contains(&addr));
    }

    #[tokio::test]
    async fn tcp_activation_preserves_the_reserved_listener_and_shared_owners() {
        let share = ListenerShare::new();
        let socket = bind_tcp("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = socket.local_addr().unwrap();
        share.insert_pending(addr, socket);
        let (first, a) = bind_or_inherit(&share, addr).await.unwrap();
        let (second, b) = bind_or_inherit(&share, addr).await.unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        assert!(share.pending.lock().unwrap().is_empty());
        share.untrack(&a);
        assert_eq!(share.live.lock().unwrap().len(), 1);
        share.untrack(&b);
        assert!(share.live.lock().unwrap().is_empty());
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn a_duplicated_listener_accepts_after_the_original_is_closed() {
        let original = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = original.local_addr().unwrap();
        let bytes = export_listener(&original, std::process::id()).unwrap();
        let adopted = TcpListener::from_std(adopt_listener(&bytes).unwrap()).unwrap();
        drop(original);
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (mut server, _) = adopted.accept().await.unwrap();
        client.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
    }

    #[tokio::test]
    async fn a_listen_socket_holds_a_burst_until_accept() {
        let raw = bind_tcp("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = TcpListener::from_std(raw).unwrap();
        let addr = listener.local_addr().unwrap();
        let mut clients = Vec::new();
        for _ in 0..96 {
            clients.push(tokio::net::TcpStream::connect(addr).await.unwrap());
        }
        for _ in 0..96 {
            let _accepted = listener.accept().await.unwrap();
        }
        assert_eq!(clients.len(), 96);
    }
}
