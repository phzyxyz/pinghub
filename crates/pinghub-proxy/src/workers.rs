//! Linux connection locality. Each active worker owns a reactor for both
//! directions of a TCP session. Keep the proxy, its global idle limit and
//! every admission, routing and telemetry object shared across workers.
use std::cell::OnceCell;
use std::future::Future;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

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

// One HTTP/2 connection can carry hundreds of streams. Pingora spawns
// its stream handlers on the runtime that polls the connection. Give those
// handlers the shared service scheduler while leaving H1 on its I/O owner.
pub(super) async fn multiplexed(future: impl Future<Output = ()> + Send + 'static) {
    let Some(handle) = LOCAL.with(|local| local.get().map(|(_, handle)| handle.clone())) else {
        future.await;
        return;
    };

    // A dropped JoinHandle normally detaches the task. A cancelled session
    // must also stop its driver before the worker goes away.
    struct Stop(tokio::task::AbortHandle);
    impl Drop for Stop {
        fn drop(&mut self) {
            self.0.abort();
        }
    }

    let driver = handle.spawn(future);
    let _stop = Stop(driver.abort_handle());
    if let Err(error) = driver.await {
        tracing::debug!(%error, "HTTP/2 driver stopped");
    }
}

struct Reactor {
    handle: Handle,
    // The listener supervisor owns this sender through graceful drain.
    // Connection tasks never own it, even if they stall during shutdown.
    _stop: oneshot::Sender<()>,
}

impl Reactor {
    async fn start(group: u64) -> io::Result<Self> {
        let service = Handle::current();
        let (ready, receive) = oneshot::channel();
        let (stop, stopped) = oneshot::channel();
        std::thread::Builder::new()
            .name(format!("http-io-{group}"))
            .spawn(move || {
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
        Ok(Self { handle, _stop: stop })
    }
}

#[derive(Default)]
struct Slot {
    active: Arc<AtomicUsize>,
    reactor: AsyncCell<Option<Reactor>>,
}

struct Held(Arc<AtomicUsize>);
impl Drop for Held {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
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
        let Some((index, slot)) = self
            .0
            .iter()
            .enumerate()
            .min_by_key(|(_, s)| s.active.load(Ordering::Relaxed))
        else {
            tokio::spawn(serve(socket));
            return;
        };
        slot.active.fetch_add(1, Ordering::Relaxed);
        let held = Held(slot.active.clone());
        let reactor = slot
            .reactor
            .get_or_init(|| async {
                match Reactor::start(index as u64 + 1).await {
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

        // Moving a Tokio stream alone would leave epoll on the acceptor.
        // Transfer the nonblocking descriptor before any protocol reads.
        let socket = match socket.into_std() {
            Ok(socket) => socket,
            Err(error) => {
                tracing::debug!(%error, "HTTP socket deregistration failed");
                return;
            }
        };
        reactor.handle.spawn(async move {
            let _held = held;
            match TcpStream::from_std(socket) {
                Ok(socket) => serve(socket).await,
                Err(error) => tracing::debug!(%error, "HTTP socket registration failed"),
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
        let peer = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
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

    #[tokio::test]
    async fn multiplexed_streams_share_the_service_and_stop_on_worker_drop() {
        timeout(Duration::from_secs(5), async {
            let service = Handle::current().id();
            let workers = Workers::new(2);
            let (mut client, socket) = sockets().await;
            let (sent, received) = oneshot::channel();
            workers.dispatch(socket, move |socket| async move {
                let owner = group();
                multiplexed(async move {
                    let stream = tokio::spawn(async { (Handle::current().id(), group()) });
                    sent.send((owner, stream.await.unwrap())).unwrap();
                    std::future::pending::<()>().await;
                    drop(socket);
                }).await;
            }).await;
            assert_eq!(received.await.unwrap(), (1, (service, 0)));
            drop(workers);
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        }).await.unwrap();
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
                        tx.send((local, Handle::current().id(), blocking, data)).unwrap();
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
