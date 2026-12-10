//! Loopback listener lifecycle: binding, the accept loop, and the
//! counting semaphore that bounds concurrent connection threads. Each
//! accepted connection is handed to [`super::http::handle_connection`]
//! on its own thread.

use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use crate::clock::Clock;

use super::http::handle_connection;
use super::service::DaemonService;
use super::MAX_CONNECTIONS;

/// Bind `127.0.0.1:0` and serve in a background thread until the process
/// exits (or the listener is dropped via process teardown). Returns the
/// bound address so hosts/tests can connect.
pub fn spawn_loopback<C: Clock + Send + 'static>(
    service: DaemonService<C>,
) -> std::io::Result<(SocketAddr, std::thread::JoinHandle<()>)> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let addr = listener.local_addr()?;
    let handle = std::thread::spawn(move || serve(listener, service));
    Ok((addr, handle))
}

/// Serve forever on a bound loopback listener (used by the daemon binary,
/// which binds its configured port through this same path). Each accepted
/// connection is handled on its own thread, bounded by
/// [`MAX_CONNECTIONS`]; excess connections are dropped immediately.
pub fn serve<C: Clock>(listener: TcpListener, service: DaemonService<C>) {
    let service = Arc::new(service);
    let semaphore = Arc::new(ConnectionSemaphore {
        active: Mutex::new(0),
    });
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let accepted_at = Instant::now();
        let Some(permit) = semaphore.try_acquire() else {
            // At capacity: drop the connection rather than queue unboundedly.
            continue;
        };
        let service = Arc::clone(&service);
        let spawned = std::thread::Builder::new()
            .name("sweeper-daemon-conn".to_string())
            .spawn(move || {
                let _permit = permit;
                if handle_connection(stream, &service, accepted_at).is_err() {
                    // Fixed string only: no peer or error detail crosses
                    // into daemon output (mirrors the spawn-failure log).
                    eprintln!("sweeper-daemon: connection handler failed");
                }
            });
        if spawned.is_err() {
            // Spawn failed: the closure was dropped un-run, which drops the
            // permit and releases the slot. The connection is simply lost;
            // log a fixed string (no peer or error detail) so the failure
            // is observable in daemon output.
            eprintln!("sweeper-daemon: failed to spawn connection thread");
        }
    }
}

/// Counting semaphore bounding concurrent connection threads.
struct ConnectionSemaphore {
    active: Mutex<usize>,
}

struct ConnectionPermit {
    semaphore: Arc<ConnectionSemaphore>,
}

impl ConnectionSemaphore {
    fn try_acquire(self: &Arc<Self>) -> Option<ConnectionPermit> {
        let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        if *active >= MAX_CONNECTIONS {
            return None;
        }
        *active += 1;
        Some(ConnectionPermit {
            semaphore: Arc::clone(self),
        })
    }
}

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        let mut active = self
            .semaphore
            .active
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *active = active.saturating_sub(1);
    }
}
