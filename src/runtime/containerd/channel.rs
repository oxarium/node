//! A minimal gRPC transport for containerd: HTTP/2 over the local unix
//! socket (hyper), reconnecting on demand, with the `containerd-namespace`
//! header set on every call. It replaces tonic's `transport` feature and its
//! dependency tree (load balancing, buffering, DNS) that a local socket
//! does not need.

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use http::{HeaderValue, Request, Response, Uri};
use hyper::body::Incoming;
use hyper::client::conn::http2::SendRequest;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::sync::Mutex;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

#[derive(Clone)]
pub struct UdsChannel {
    socket: Arc<PathBuf>,
    namespace: HeaderValue,
    sender: Arc<Mutex<Option<SendRequest<tonic::body::Body>>>>,
}

impl UdsChannel {
    pub fn new(socket: PathBuf, namespace: &str) -> Result<Self, BoxError> {
        Ok(Self {
            socket: Arc::new(socket),
            namespace: HeaderValue::from_str(namespace)?,
            sender: Arc::new(Mutex::new(None)),
        })
    }

    async fn sender(&self) -> Result<SendRequest<tonic::body::Body>, BoxError> {
        let mut guard = self.sender.lock().await;
        if let Some(sender) = guard.as_ref()
            && !sender.is_closed()
        {
            return Ok(sender.clone());
        }
        let stream =
            tokio::time::timeout(Duration::from_secs(5), tokio::net::UnixStream::connect(self.socket.as_ref()))
                .await
                .map_err(|_| "timed out connecting to containerd")??;
        let mut builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
        builder.max_frame_size(Some(1 << 20)).initial_stream_window_size(Some(1 << 20));
        // An error comes in a header. That of a command which cannot start repeats the whole command.
        builder.max_header_list_size(1 << 17);
        let (sender, connection) = builder.handshake(TokioIo::new(stream)).await?;
        tokio::spawn(async move {
            if let Err(e) = connection.await {
                tracing::debug!(error = %e, "containerd connection closed");
            }
        });
        *guard = Some(sender.clone());
        Ok(sender)
    }
}

impl tower_service::Service<Request<tonic::body::Body>> for UdsChannel {
    type Response = Response<Incoming>;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, mut request: Request<tonic::body::Body>) -> Self::Future {
        let this = self.clone();
        Box::pin(async move {
            let path = request.uri().path_and_query().map(|p| p.as_str().to_owned()).unwrap_or_else(|| "/".to_owned());
            *request.uri_mut() = Uri::try_from(format!("http://containerd{path}"))?;
            request.headers_mut().insert("containerd-namespace", this.namespace.clone());
            let mut sender = this.sender().await?;
            sender.ready().await?;
            Ok(sender.send_request(request).await?)
        })
    }
}
