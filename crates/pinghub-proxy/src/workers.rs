//! Linux connection locality. Each active worker owns a reactor for both
//! directions of a TCP session. Keep the proxy, its global idle limit and
//! every admission, routing and telemetry object shared across workers.
use std::cell::OnceCell;
use std::future::Future;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Weak};

use nix::sched::{sched_getaffinity, sched_setaffinity, CpuSet};
use nix::unistd::{sysconf, Pid, SysconfVar};
use pingora::apps::{HttpServerApp, HttpServerOptions, ReusedHttpStream};
use pingora::protocols::http::{v2::server::H2Options, ServerSession};
use pingora::proxy::HttpProxy;
use pingora::server::ShutdownWatch;

use tokio::net::TcpStream;
use tokio::runtime::{Builder, Handle};
use tokio::sync::{oneshot, OnceCell as AsyncCell};

thread_local! {
    // Only set on our dedicated, single-thread reactors. Pingora also
    // spawns per-stream tasks, so a downstream task-local would not suffice.
    static LOCAL: OnceCell<(u64, Handle)> = const { OnceCell::new() };
}

pub(super) fn group() -> u64 {
    LOCAL.with(|local| local.get().map_or(0, |(group, _)| *group))
}

// DNS, forward auth and mirrors share the service's original blocking budget.
pub(super) fn blocking<F, T>(f: F) -> tokio::task::JoinHandle<T>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    LOCAL.with(|local| match local.get() {
        Some((_, service)) => service.spawn_blocking(f),
        None => tokio::task::spawn_blocking(f),
    })
}

/// Runs only on a negotiated H2 connection. Pingora still owns the socket,
/// handshake, connection task, stream limits, idle guards and graceful drain.
/// Only an individual stream handler may leave the socket's reactor.
pub(super) struct Multiplexed {
    proxy: Arc<HttpProxy<crate::Hub>>,
    slots: Weak<[Slot]>,
}

impl Multiplexed {
    pub(super) fn new(proxy: &Arc<HttpProxy<crate::Hub>>, workers: &Workers) -> Arc<Self> {
        Arc::new(Self {
            proxy: proxy.clone(),
            slots: Arc::downgrade(&workers.0),
        })
    }
}

// Moving a handler does not move TLS, HTTP/2 framing or flow control.
// Reserve a smaller share on the socket owner. A driver charged a third
// of each stream on a four-worker service eventually dispatches almost
// every handler remotely, even when local processing would be cheaper.
// Use the existing counters and no request-local allocations. These are
// placement hints only. Stream and connection limits are independent.
const DRIVER: usize = 1;
const HANDLER: usize = 8;
const LOCAL_STREAM: usize = HANDLER + DRIVER;

struct StreamWork {
    _handler: Held,
    _driver: Option<Held>,
}

fn account(owner: &Slot, handler: &Slot) -> StreamWork {
    if std::ptr::eq(owner, handler) {
        StreamWork {
            _handler: Held::take(&owner.streams, LOCAL_STREAM),
            _driver: None,
        }
    } else {
        StreamWork {
            _handler: Held::take(&handler.streams, HANDLER),
            _driver: Some(Held::take(&owner.streams, DRIVER)),
        }
    }
}

// Preserve locality for the first two streams at light load. Never
// wake a cold reactor or retain a supervisor from a connection task.
fn place(slots: &Weak<[Slot]>) -> Option<(StreamWork, Option<Handle>)> {
    let owner = group().checked_sub(1)? as usize;
    let slots = slots.upgrade()?;
    let local = slots.get(owner)?;
    let mut selected = local;
    let mut handle = None;
    if local.streams.load(Ordering::Relaxed) >= 2 * LOCAL_STREAM {
        // A remote handler has to wake the owner for data and flow control.
        // Require more than two handlers of spare capacity before moving.
        let mut load = local.load().saturating_sub(2 * HANDLER);
        for (index, slot) in slots.iter().enumerate() {
            if index == owner {
                continue;
            }
            let Some(Some(reactor)) = slot.reactor.get() else {
                continue;
            };
            let other = slot.load();
            if other < load {
                selected = slot;
                handle = Some(&reactor.handle);
                load = other;
                if load == 0 {
                    break;
                }
            }
        }
    }
    Some((account(local, selected), handle.cloned()))
}

// One stream, one task. The task owns both the placement count and
// Pingora's idle guard. Runtime shutdown drops both even before first poll.
fn dispatch_stream<T: Send + 'static>(
    slots: &Weak<[Slot]>,
    task: impl Future<Output = T> + Send + 'static,
) -> tokio::task::JoinHandle<T> {
    let Some((held, target)) = place(slots) else {
        return tokio::spawn(task);
    };
    let run = async move {
        let _held = held;
        task.await
    };
    match target {
        Some(handle) => handle.spawn(run),
        None => tokio::spawn(run),
    }
}

#[async_trait::async_trait]
impl HttpServerApp for Multiplexed {
    fn h2_options(&self) -> Option<H2Options> {
        self.proxy.h2_options()
    }

    fn server_options(&self) -> Option<&HttpServerOptions> {
        self.proxy.server_options()
    }

    async fn process_new_http(
        self: &Arc<Self>,
        session: ServerSession,
        shutdown: &ShutdownWatch,
    ) -> Option<ReusedHttpStream> {
        self.proxy.process_new_http(session, shutdown).await
    }

    fn spawn_h2<F: Future<Output = ()> + Send + 'static>(&self, task: F) {
        drop(dispatch_stream(&self.slots, task));
    }
}

struct Reactor {
    handle: Handle,
    // The listener supervisor owns this sender through graceful drain.
    // Connection tasks never own it, even if they stall during shutdown.
    _stop: oneshot::Sender<()>,
}

// Preserve the scheduler's default on unrestricted machines and quota-only
// containers. When the service already has a restricted CPU set with one CPU
// per reactor, give each reactor a distinct member of that set. Never widen
// affinity or change process priority. Startup is the only placement point.
fn worker_cpu(mask: &CpuSet, online: usize, count: usize, index: usize) -> Option<usize> {
    if count < 2 || online <= count || index >= count {
        return None;
    }
    let mut seen = 0;
    let mut selected = None;
    for cpu in 0..CpuSet::count() {
        if mask.is_set(cpu).ok()? {
            if seen == index {
                selected = Some(cpu);
            }
            seen += 1;
            if seen > count {
                return None;
            }
        }
    }
    selected.filter(|_| seen == count)
}

fn place_reactor(index: usize, count: usize) -> Option<()> {
    let current = Pid::from_raw(0);
    let online = usize::try_from(sysconf(SysconfVar::_NPROCESSORS_ONLN).ok()??).ok()?;
    let allowed = sched_getaffinity(current).ok()?;
    let cpu = worker_cpu(&allowed, online, count, index)?;
    let mut target = CpuSet::new();
    target.set(cpu).ok()?;
    sched_setaffinity(current, &target).ok()
}

impl Reactor {
    async fn start(index: usize, count: usize) -> io::Result<Self> {
        let group = index as u64 + 1;
        let service = Handle::current();
        let (ready, receive) = oneshot::channel();
        let (stop, stopped) = oneshot::channel();
        std::thread::Builder::new()
            .name(format!("http-io-{group}"))
            .spawn(move || {
                // A system that disallows affinity changes keeps normal scheduling.
                let _ = place_reactor(index, count);
                let rt = match Builder::new_current_thread()
                    .enable_all()
                    .max_blocking_threads(1)
                    .build()
                {
                    Ok(rt) => rt,
                    Err(error) => {
                        let _ = ready.send(Err(error));
                        return;
                    }
                };
                LOCAL.with(|local| {
                    let _ = local.set((group, service));
                });
                if ready.send(Ok(rt.handle().clone())).is_ok() {
                    let _ = rt.block_on(stopped);
                }
                rt.shutdown_background();
            })?;
        let handle = receive.await.map_err(io::Error::other)??;
        Ok(Self {
            handle,
            _stop: stop,
        })
    }
}

#[derive(Default)]
struct Slot {
    active: Arc<AtomicUsize>,
    streams: Arc<AtomicUsize>,
    reactor: AsyncCell<Option<Reactor>>,
}

impl Slot {
    fn load(&self) -> usize {
        self.active.load(Ordering::Relaxed) * HANDLER + self.streams.load(Ordering::Relaxed)
    }
}

struct Held(Arc<AtomicUsize>, usize);

impl Held {
    fn take(counter: &Arc<AtomicUsize>, units: usize) -> Self {
        counter.fetch_add(units, Ordering::Relaxed);
        Self(Arc::clone(counter), units)
    }
}
impl Drop for Held {
    fn drop(&mut self) {
        self.0.fetch_sub(self.1, Ordering::Relaxed);
    }
}

#[derive(Clone)]
pub(super) struct Workers(Arc<[Slot]>);

impl Workers {
    pub(super) fn new(workers: usize) -> Self {
        // With a single CPU all sockets already run on one service worker.
        let n = if workers <= 1 { 0 } else { workers.min(32) };
        Self((0..n).map(|_| Slot::default()).collect())
    }

    pub(super) async fn dispatch<F, Fut>(&self, socket: TcpStream, serve: F)
    where
        F: FnOnce(TcpStream) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        // Balance once at accept, never on the request path. Favor an
        // already started worker on ties to avoid growing at low load.
        let Some((index, slot)) = self.0.iter().enumerate().min_by_key(|(_, s)| s.load()) else {
            tokio::spawn(serve(socket));
            return;
        };
        let held = Held::take(&slot.active, 1);
        let reactor = slot
            .reactor
            .get_or_init(|| async {
                match Reactor::start(index, self.0.len()).await {
                    Ok(reactor) => Some(reactor),
                    Err(error) => {
                        tracing::warn!(%error, "HTTP worker unavailable, using service runtime");
                        None
                    }
                }
            })
            .await;
        let Some(reactor) = reactor else {
            tokio::spawn(async move {
                let _held = held;
                serve(socket).await;
            });
            return;
        };

        Self::handoff(reactor, held, socket, serve);
    }

    // Database connections can otherwise queue behind every other TLS
    // tunnel on the background service's single thread. Only reuse running
    // reactors. Never start threads for a database listener or register a
    // worker against the tunnel supervisor's blocking pool.
    pub(super) fn dispatch_tunnel<F, Fut>(&self, socket: TcpStream, serve: F)
    where
        F: FnOnce(TcpStream) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let mut ready = self.0.iter().filter_map(|slot| {
            let reactor = slot.reactor.get()?.as_ref()?;
            Some((slot, reactor))
        });
        // Leave a lone HTTP worker dedicated to HTTP.
        let Some(first) = ready.next() else {
            tokio::spawn(serve(socket));
            return;
        };
        let Some(next) = ready.next() else {
            tokio::spawn(serve(socket));
            return;
        };
        let (slot, reactor) = [first, next]
            .into_iter()
            .chain(ready)
            .min_by_key(|(s, _)| s.load())
            .expect("two ready workers");
        Self::handoff(reactor, Held::take(&slot.active, 1), socket, serve);
    }

    fn handoff<F, Fut>(reactor: &Reactor, held: Held, socket: TcpStream, serve: F)
    where
        F: FnOnce(TcpStream) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        // Moving a Tokio stream alone would leave epoll on the acceptor.
        // Transfer the nonblocking descriptor before any protocol reads.
        let socket = match socket.into_std() {
            Ok(socket) => socket,
            Err(error) => {
                tracing::debug!(%error, "socket deregistration failed");
                return;
            }
        };
        reactor.handle.spawn(async move {
            let _held = held;
            match TcpStream::from_std(socket) {
                Ok(socket) => serve(socket).await,
                Err(error) => tracing::debug!(%error, "socket registration failed"),
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::time::{timeout, Duration};

    #[test]
    fn restricted_worker_placement_never_widens_or_overbooks_a_mask() {
        let mut mask = CpuSet::new();
        for cpu in [1, 3, 5, 7] {
            mask.set(cpu).unwrap();
        }
        for (index, cpu) in [1, 3, 5, 7].into_iter().enumerate() {
            assert_eq!(worker_cpu(&mask, 8, 4, index), Some(cpu));
        }
        for (online, count, index) in [(8, 2, 0), (8, 6, 0), (8, 4, 4), (4, 4, 1), (8, 1, 0)] {
            assert_eq!(worker_cpu(&mask, online, count, index), None);
        }
    }

    #[test]
    fn only_plain_unidentified_h1_uses_worker_groups() {
        use crate::{client_group, localize_pool, tune_upstream, Lane};
        use pingora::upstreams::peer::{HttpPeer, Peer};

        let peer = |tls, lane, key, worker| {
            let mut p = HttpPeer::new("127.0.0.1:8080", tls, String::new());
            p.group_key = key;
            tune_upstream(&mut p, Duration::from_secs(1), lane, tls);
            localize_pool(&mut p, worker);
            p
        };
        assert_ne!(
            peer(false, Lane::Http, 0, 1).reuse_hash(),
            peer(false, Lane::Http, 0, 2).reuse_hash()
        );
        assert_eq!(peer(false, Lane::Http, 0, 0).group_key, 0);
        assert_eq!(peer(true, Lane::Http, 0, 3).group_key, 0);
        assert_eq!(peer(false, Lane::Grpc, 0, 3).group_key, 0);
        for addr in ["0.0.0.0", "127.0.0.1", "::1"] {
            let key = client_group(addr.parse().unwrap());
            assert!(key > 32);
            assert_eq!(peer(false, Lane::Http, key, 1).group_key, key);
        }
    }

    async fn sockets() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        (peer, listener.accept().await.unwrap().0)
    }

    #[tokio::test]
    async fn one_worker_keeps_the_service_reactor() {
        let workers = Workers::new(1);
        assert!(workers.0.is_empty());
        assert_eq!(Workers::new(usize::MAX).0.len(), 32);
        let (_peer, socket) = sockets().await;
        let service = Handle::current().id();
        let (tx, rx) = oneshot::channel();
        workers
            .dispatch(socket, move |_| async move {
                tx.send((group(), Handle::current().id())).unwrap();
            })
            .await;
        assert_eq!(rx.await.unwrap(), (0, service));
    }

    #[test]
    fn multiplexed_work_follows_both_reactors_until_drop() {
        let owner = Slot::default();
        let remote = Slot::default();
        let conn = Held::take(&owner.active, 1);
        let local = account(&owner, &owner);
        let moved = account(&owner, &remote);
        assert_eq!(owner.load(), HANDLER + LOCAL_STREAM + DRIVER);
        assert_eq!(remote.load(), HANDLER);
        drop((local, conn));
        assert_eq!(owner.load(), DRIVER);
        drop(moved);
        assert_eq!((owner.load(), remote.load()), (0, 0));
    }

    #[tokio::test]
    async fn busy_streams_can_move_while_the_socket_stays_local() {
        timeout(Duration::from_secs(5), async {
            let workers = Workers::new(2);
            let slots = Arc::downgrade(&workers.0);
            let (ready, go) = oneshot::channel();
            let (sent, received) = oneshot::channel();
            let (mut client, socket) = sockets().await;
            workers
                .dispatch(socket, move |mut socket| async move {
                    let owner = group();
                    let first = place(&slots).unwrap();
                    let second = place(&slots).unwrap();
                    assert!(first.1.is_none() && second.1.is_none());
                    assert!(place(&slots).unwrap().1.is_none());
                    ready.send(()).unwrap();
                    assert_eq!(socket.read_u8().await.unwrap(), 42);
                    let remote = dispatch_stream(&slots, async { group() }).await.ok();
                    drop((first, second));
                    sent.send((owner, group(), remote)).unwrap();
                })
                .await;
            go.await.unwrap();
            let (_client2, socket2) = sockets().await;
            workers
                .dispatch(socket2, move |socket| async move {
                    std::future::pending::<()>().await;
                    drop(socket);
                })
                .await;
            client.write_u8(42).await.unwrap();
            assert_eq!(received.await.unwrap(), (1, 1, Some(2)));
            assert!(workers
                .0
                .iter()
                .all(|s| s.streams.load(Ordering::Relaxed) == 0));
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn cancelling_a_stream_releases_its_slot_and_guard() {
        timeout(Duration::from_secs(5), async {
            let workers = Workers::new(2);
            let slots = Arc::downgrade(&workers.0);
            let (done, finished) = oneshot::channel();
            let (_client, socket) = sockets().await;
            workers
                .dispatch(socket, move |_socket| async move {
                    let (ready, go) = oneshot::channel();
                    let (hold, ended) = oneshot::channel::<()>();
                    let job = dispatch_stream(&slots, async move {
                        ready.send(()).unwrap();
                        std::future::pending::<()>().await;
                        drop(hold);
                    });
                    go.await.unwrap();
                    job.abort();
                    assert!(job.await.unwrap_err().is_cancelled());
                    assert!(ended.await.is_err());
                    done.send(()).unwrap();
                })
                .await;
            finished.await.unwrap();
            assert!(workers
                .0
                .iter()
                .all(|s| s.streams.load(Ordering::Relaxed) == 0));
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn tunnels_share_only_running_workers_and_retain_early_bytes() {
        timeout(Duration::from_secs(5), async {
            let workers = Workers::new(4);
            let mut held = Vec::new();
            for (tunnel, expected) in [(true, 0), (false, 1), (true, 0), (false, 2), (true, 1), (true, 2)] {
                let (mut peer, socket) = sockets().await;
                peer.write_all(b"db").await.unwrap();
                let (tx, rx) = oneshot::channel();
                let serve = move |mut socket: TcpStream| async move {
                    let mut buf = [0; 2];
                    socket.read_exact(&mut buf).await.unwrap();
                    tx.send((group(), buf)).unwrap();
                    let _ = socket.read_u8().await;
                };
                if tunnel {
                    workers.dispatch_tunnel(socket, serve);
                } else {
                    workers.dispatch(socket, serve).await;
                }
                assert_eq!(rx.await.unwrap(), (expected, *b"db"));
                held.push(peer);
            }
            assert_eq!(workers.0.iter().filter(|s| s.reactor.get().is_some()).count(), 2);
            drop(held);
            while workers.0.iter().any(|s| s.load() != 0) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn connection_workers_keep_early_bytes_and_release_stalled_tasks() {
        timeout(Duration::from_secs(5), async {
            let service = Handle::current().id();
            let workers = Workers::new(2);
            let mut clients = Vec::new();
            let mut reactors = Vec::new();
            for expected in [1, 2, 1, 2] {
                let (mut peer, socket) = sockets().await;
                peer.write_all(b"early").await.unwrap();
                let (tx, rx) = oneshot::channel();
                workers
                    .dispatch(socket, move |mut stream| async move {
                        let mut data = [0; 5];
                        stream.read_exact(&mut data).await.unwrap();
                        let local = tokio::spawn(async { group() }).await.unwrap();
                        let blocking = blocking(|| Handle::current().id()).await.unwrap();
                        tx.send((local, Handle::current().id(), blocking, data))
                            .unwrap();
                        std::future::pending::<()>().await;
                        drop(stream);
                    })
                    .await;
                let (id, reactor, blocking, data) = rx.await.unwrap();
                assert_eq!(expected, id);
                assert_eq!(&data, b"early");
                assert_eq!(blocking, service);
                assert_ne!(reactor, service);
                clients.push(peer);
                reactors.push(reactor);
            }
            assert_eq!(reactors[0], reactors[2]);
            assert_eq!(reactors[1], reactors[3]);
            assert_ne!(reactors[0], reactors[1]);
            drop(workers);
            for mut peer in clients {
                assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
            }
        })
        .await
        .unwrap();
    }
}
