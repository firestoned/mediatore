// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! The user listener's bounds: how many connections it holds at once, how long a request may
//! take, and how large a body it reads. The sandbox listener has its own in `mediatore-tls`.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

/// Connections the user listener holds at once. One more is accepted and closed at once, so the
/// accept loop never waits on a slot (the sandbox listener's rule).
pub const USER_MAX_CONNECTIONS: usize = 1024;
/// How long one request on the user listener may take, its body read included. A log follow
/// stream is not bounded by it: its answer starts at once and the stream runs after.
pub const USER_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
/// The largest body the user listener reads. Only `POST /v1/claims` takes one, a claim request
/// of a few kilobytes; the room above that is for a long workload argument list.
pub const USER_BODY_LIMIT: usize = 256 * 1024;
/// At most one warning per this long while the listener is at its cap.
const CAP_WARN_INTERVAL: Duration = Duration::from_secs(10);

/// A [`TcpListener`] that holds at most `max` connections: a connection beyond that is closed
/// as it is accepted. Each accepted connection carries its slot and gives it back when dropped.
pub struct CappedListener {
    inner: TcpListener,
    slots: Arc<Semaphore>,
    max: usize,
    refused: u64,
    warned: Option<Instant>,
}

impl CappedListener {
    /// `inner`, holding at most `max` connections.
    #[must_use]
    pub fn new(inner: TcpListener, max: usize) -> Self {
        Self {
            inner,
            slots: Arc::new(Semaphore::new(max)),
            max,
            refused: 0,
            warned: None,
        }
    }
}

/// An accepted connection and the slot it holds.
pub struct Capped {
    stream: TcpStream,
    _slot: OwnedSemaphorePermit,
}

impl AsyncRead for Capped {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Capped {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
}

impl axum::serve::Listener for CappedListener {
    type Io = Capped;
    type Addr = std::net::SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (stream, addr) = axum::serve::Listener::accept(&mut self.inner).await;
            // None free: `stream` is dropped here, which closes it.
            let Ok(slot) = self.slots.clone().try_acquire_owned() else {
                self.refused += 1;
                let now = Instant::now();
                if self
                    .warned
                    .is_none_or(|at| now.duration_since(at) >= CAP_WARN_INTERVAL)
                {
                    tracing::warn!(
                        peer = %addr,
                        refused = self.refused,
                        max_connections = self.max,
                        "user listener: at its connection cap; new connections are closed"
                    );
                    self.warned = Some(now);
                    self.refused = 0;
                }
                continue;
            };
            return (
                Capped {
                    stream,
                    _slot: slot,
                },
                addr,
            );
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;

    #[tokio::test]
    async fn a_connection_past_the_cap_is_closed_and_a_freed_slot_is_reused() {
        let inner = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = inner.local_addr().unwrap();
        let mut listener = CappedListener::new(inner, 1);
        let held = TcpStream::connect(addr).await.unwrap();
        let (first, _) = axum::serve::Listener::accept(&mut listener).await;

        // The second is accepted and dropped inside `accept`, which keeps waiting.
        let mut over = TcpStream::connect(addr).await.unwrap();
        let waiting = tokio::time::timeout(
            Duration::from_millis(200),
            axum::serve::Listener::accept(&mut listener),
        )
        .await;
        assert!(waiting.is_err(), "no slot, so no connection is handed out");
        let mut byte = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(5), over.read(&mut byte))
            .await
            .expect("the refused connection is closed, not left hanging");
        assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");

        // The slot comes back with the connection that held it.
        drop(first);
        drop(held);
        let mut next = TcpStream::connect(addr).await.unwrap();
        let (mut served, _) = tokio::time::timeout(
            Duration::from_secs(5),
            axum::serve::Listener::accept(&mut listener),
        )
        .await
        .expect("a freed slot takes the next connection");
        served.write_all(b"x").await.unwrap();
        next.read_exact(&mut byte).await.unwrap();
        assert_eq!(&byte, b"x");
    }
}
