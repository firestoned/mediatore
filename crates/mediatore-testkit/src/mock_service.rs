// Copyright (c) 2026 Erick Bourgeois, mediatore (the changes to the copy)
// SPDX-License-Identifier: Apache-2.0 AND MIT
//
// Copied from tower-test 0.4.0 (MIT), src/mock/mod.rs, src/mock/future.rs and
// src/mock/error.rs, under ADR-0090.
// Copyright (c) 2019 Tower Contributors.
//
// Permission is hereby granted, free of charge, to any person obtaining a copy of this
// software and associated documentation files (the "Software"), to deal in the Software
// without restriction, including without limitation the rights to use, copy, modify, merge,
// publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons
// to whom the Software is furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all copies or
// substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED,
// INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR
// PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE
// FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR
// OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
// DEALINGS IN THE SOFTWARE.
//
// Trimmed to what the workspace calls: `pair`, `Handle::next_request` and
// `SendResponse::send_response`. Without `allow` and `send_error` (not copied) upstream's
// shared `State` only ever held "the handle is gone", which the channel itself reports, so
// it went; `ResponseFuture` polls an `Unpin` receiver without `pin-project`.

//! A mock `tower::Service` and the handle that answers its requests: the fake Kubernetes
//! API server under the kube clients' tests.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::sync::{mpsc, oneshot};

/// What the mock's calls fail with.
pub type Error = Box<dyn std::error::Error + Send + Sync>;

/// The handle was dropped: nothing will answer.
#[derive(Debug)]
pub struct Closed(());

impl fmt::Display for Closed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "service closed")
    }
}

impl std::error::Error for Closed {}

fn closed() -> Error {
    Box::new(Closed(()))
}

type Request<T, U> = (T, SendResponse<U>);

/// A service whose requests arrive at its [`Handle`].
#[derive(Debug)]
pub struct Mock<T, U> {
    tx: mpsc::UnboundedSender<Request<T, U>>,
}

impl<T, U> Clone for Mock<T, U> {
    fn clone(&self) -> Self {
        Self {
            tx: self.tx.clone(),
        }
    }
}

/// Receives the [`Mock`]'s requests.
#[derive(Debug)]
pub struct Handle<T, U> {
    rx: mpsc::UnboundedReceiver<Request<T, U>>,
}

/// Answers one request.
#[derive(Debug)]
pub struct SendResponse<T> {
    tx: oneshot::Sender<Result<T, Error>>,
}

/// A new mock service and its handle.
#[must_use]
pub fn pair<T, U>() -> (Mock<T, U>, Handle<T, U>) {
    let (tx, rx) = mpsc::unbounded_channel();
    (Mock { tx }, Handle { rx })
}

impl<T, U> tower::Service<T> for Mock<T, U> {
    type Response = U;
    type Error = Error;
    type Future = ResponseFuture<U>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        if self.tx.is_closed() {
            return Poll::Ready(Err(closed()));
        }
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: T) -> Self::Future {
        let (tx, rx) = oneshot::channel();
        match self.tx.send((request, SendResponse { tx })) {
            Ok(()) => ResponseFuture { rx: Some(rx) },
            Err(_) => ResponseFuture { rx: None },
        }
    }
}

impl<T, U> Handle<T, U> {
    /// The next request, or `None` once every [`Mock`] is dropped.
    pub async fn next_request(&mut self) -> Option<Request<T, U>> {
        self.rx.recv().await
    }
}

impl<T> SendResponse<T> {
    /// Resolve the request's future with `response`.
    pub fn send_response(self, response: T) {
        // The caller may have stopped waiting; upstream ignores that too.
        let _ = self.tx.send(Ok(response));
    }
}

/// The response to one call of the [`Mock`].
#[derive(Debug)]
pub struct ResponseFuture<T> {
    rx: Option<oneshot::Receiver<Result<T, Error>>>,
}

impl<T> Future for ResponseFuture<T> {
    type Output = Result<T, Error>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.get_mut().rx.as_mut() {
            Some(rx) => match Pin::new(rx).poll(cx) {
                Poll::Ready(Ok(r)) => Poll::Ready(r),
                Poll::Ready(Err(_)) => Poll::Ready(Err(closed())),
                Poll::Pending => Poll::Pending,
            },
            None => Poll::Ready(Err(closed())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tower::{Service as _, ServiceExt as _};

    #[tokio::test]
    async fn a_request_reaches_the_handle_and_its_answer_comes_back() {
        let (mut svc, mut handle) = pair::<&'static str, u32>();
        let answer = tokio::spawn(async move {
            let (req, send) = handle.next_request().await.expect("a request");
            assert_eq!(req, "ping");
            send.send_response(7);
        });
        let got = svc.ready().await.unwrap().call("ping").await.unwrap();
        assert_eq!(got, 7);
        answer.await.unwrap();
    }

    #[tokio::test]
    async fn a_clone_reaches_the_same_handle() {
        let (svc, mut handle) = pair::<u8, u8>();
        let mut other = svc.clone();
        let answer = tokio::spawn(async move {
            let (req, send) = handle.next_request().await.expect("a request");
            send.send_response(req + 1);
        });
        assert_eq!(other.ready().await.unwrap().call(1).await.unwrap(), 2);
        answer.await.unwrap();
    }

    /// Upstream's behaviour: with the handle gone, `poll_ready` fails `service closed`.
    #[tokio::test]
    async fn a_dropped_handle_fails_every_call_as_closed() {
        let (mut svc, handle) = pair::<u8, u8>();
        drop(handle);
        let err = svc.ready().await.unwrap_err();
        assert_eq!(err.to_string(), "service closed");
        let err = svc.call(1).await.unwrap_err();
        assert_eq!(err.to_string(), "service closed");
    }

    #[tokio::test]
    async fn a_request_dropped_unanswered_fails_as_closed() {
        let (mut svc, mut handle) = pair::<u8, u8>();
        let answer = tokio::spawn(async move {
            let (_req, send) = handle.next_request().await.expect("a request");
            drop(send);
        });
        let err = svc.ready().await.unwrap().call(1).await.unwrap_err();
        assert_eq!(err.to_string(), "service closed");
        answer.await.unwrap();
    }

    #[tokio::test]
    async fn the_handle_ends_when_every_mock_is_dropped() {
        let (svc, mut handle) = pair::<u8, u8>();
        drop(svc);
        assert!(handle.next_request().await.is_none());
    }
}
