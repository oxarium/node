//! The requests of a connection over HTTP/1.1 are served in turn: each when the answers before it have left.

use std::future::poll_fn;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};

use http::{Request, Response};
use hyper::body::{Body, Incoming};
use hyper::service::{Service, service_fn};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// What hyper serves a connection with: `stream`, and `service`, which gets a request when the answers before it have
/// left.
pub fn in_turn<S, T, B>(
    stream: S,
    service: T,
) -> (TokioIo<Noting<S>>, impl Service<Request<Incoming>, Response = Response<B>, Error = T::Error, Future: Send>)
where
    T: Service<Request<Incoming>, Response = Response<B>, Future: Send> + Send + Sync,
    T::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    B: Body,
{
    let unsent = Arc::new(Unsent::default());
    let io = TokioIo::new(Noting { stream, unsent: unsent.clone() });
    let turn = Arc::new((unsent, service));
    let service = service_fn(move |request| {
        let turn = turn.clone();
        async move {
            let (unsent, service) = &*turn;
            unsent.left().await;
            service.call(request).await
        }
    });
    (io, service)
}

/// Whether what was written to a stream has left.
#[derive(Default)]
struct Unsent {
    waits: AtomicBool,
}

impl Unsent {
    /// Resolves when all of it has left. For what is a part of the connection's own task, which is woken then
    /// ([`Noting`]).
    async fn left(&self) {
        poll_fn(|_| if self.waits.load(Ordering::Relaxed) { Poll::Pending } else { Poll::Ready(()) }).await;
    }

    /// `written` of `given` bytes were taken.
    fn wrote(&self, given: usize, written: &Poll<io::Result<usize>>) {
        if !matches!(written, Poll::Ready(Ok(taken)) if *taken == given) {
            self.waits.store(true, Ordering::Relaxed);
        }
    }

    /// `true`: something has waited, and now all of it has left.
    fn flushed(&self, all: bool) -> bool {
        let changed = self.waits.load(Ordering::Relaxed) == all;
        if changed {
            self.waits.store(!all, Ordering::Relaxed);
        }
        changed && all
    }
}

/// A stream that notes whether what was written to it has left.
pub struct Noting<S> {
    stream: S,
    unsent: Arc<Unsent>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Noting<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Noting<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let written = Pin::new(&mut self.stream).poll_write(cx, buf);
        self.unsent.wrote(buf.len(), &written);
        written
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let written = Pin::new(&mut self.stream).poll_write_vectored(cx, bufs);
        self.unsent.wrote(bufs.iter().map(|buf| buf.len()).sum(), &written);
        written
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let flushed = Pin::new(&mut self.stream).poll_flush(cx);
        if self.unsent.flushed(flushed.is_ready()) {
            // A request that was sent ahead may wait for this, and nothing else wakes its connection.
            cx.waker().wake_by_ref();
        }
        flushed
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::convert::Infallible;
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;

    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::server::conn::http1;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::timeout;

    use super::*;

    /// Whatever the two requests and the answer are like, and whether the body of a request is read.
    #[tokio::test]
    async fn a_request_sent_ahead_is_served_when_the_answer_before_it_has_left() {
        // What is on its way in one direction at most: both requests, and not the whole of an answer.
        const ROOM: usize = 256;
        let bodies =
            ["\r\n", "content-length: 4\r\n\r\nbody", "transfer-encoding: chunked\r\n\r\n4\r\nbody\r\n0\r\n\r\n"];
        for body in bodies {
            for (method, text) in [("POST", ""), ("POST", "text"), ("HEAD", "text")] {
                for reads in [false, true] {
                    let case = format!("{method}, {body:?}, the answer's text: {text:?}, the body is read: {reads}");
                    let served = Arc::new(AtomicUsize::new(0));
                    let count = served.clone();
                    let answer = move |request: Request<Incoming>| {
                        let count = count.clone();
                        async move {
                            count.fetch_add(1, Ordering::Relaxed);
                            let path = request.uri().path().to_owned();
                            if reads {
                                request.into_body().collect().await.unwrap();
                            }
                            let answer = Response::builder().header("path", path).header("long", "x".repeat(ROOM));
                            Ok::<_, Infallible>(answer.body(Full::new(Bytes::from(text))).unwrap())
                        }
                    };
                    let (mut client, server) = tokio::io::duplex(ROOM);
                    let requests = format!(
                        "{method} /1 HTTP/1.1\r\nhost: a\r\n{body}\
                         {method} /2 HTTP/1.1\r\nhost: a\r\nconnection: close\r\n{body}"
                    );
                    client.write_all(requests.as_bytes()).await.unwrap();
                    let (io, service) = in_turn(server, service_fn(answer));
                    // A task of its own, as with the listeners: only what wakes it brings it further.
                    let connection = tokio::spawn(http1::Builder::new().serve_connection(io, service));
                    // As far as it goes while nobody reads: everything here runs on one thread, in turns.
                    for _ in 0..100 {
                        tokio::task::yield_now().await;
                    }
                    assert!(!connection.is_finished(), "{case}");
                    assert_eq!(served.load(Ordering::Relaxed), 1, "nobody took the first answer yet: {case}");
                    let mut answers = String::new();
                    let read = timeout(Duration::from_secs(10), client.read_to_string(&mut answers)).await;
                    assert!(matches!(read, Ok(Ok(_))), "{case}: {read:?}, {answers}");
                    connection.await.unwrap().unwrap();
                    let paths: Vec<&str> = answers.lines().filter_map(|line| line.strip_prefix("path: ")).collect();
                    assert_eq!(paths, ["/1", "/2"], "{case}: {answers}");
                }
            }
        }
    }
}
