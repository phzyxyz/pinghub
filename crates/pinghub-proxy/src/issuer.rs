//! Issues certificates off the handshake path, then publishes them.

use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use pinghub_acme::{reconcile, CertStore, ChallengeStore};
use pinghub_config::CompiledSnapshot;
use pingora_core::server::ShutdownWatch;
use pingora_core::services::background::BackgroundService;
use pingora_core::services::ServiceReadyNotifier;

use crate::tls::CertResolver;

pub struct IssuerLoop {
    pub snapshot: Arc<ArcSwap<CompiledSnapshot>>,
    pub certs: Arc<CertStore>,
    pub challenges: Arc<ChallengeStore>,
    pub resolver: Arc<CertResolver>,
}

impl IssuerLoop {
    async fn once(&self, local_only: bool) {
        let snapshot = self.snapshot.load_full();
        reconcile(&snapshot, &self.certs, &self.challenges, local_only).await;
        self.resolver.publish(&self.certs);
    }

    async fn run(&self, mut shutdown: ShutdownWatch) {
        loop {
            self.once(false).await;
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                _ = tokio::time::sleep(Duration::from_secs(30)) => {}
            }
        }
    }
}

#[async_trait::async_trait]
impl BackgroundService for IssuerLoop {
    async fn start_with_ready_notifier(&self, shutdown: ShutdownWatch, ready: ServiceReadyNotifier) {
        self.once(true).await;
        ready.notify_ready();
        self.run(shutdown).await;
    }
}
