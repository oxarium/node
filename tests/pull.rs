//! An image whose transfer breaks off is asked for again, and one that a registry refuses is not. One that comes for a
//! sandbox is given up when it is too large, and keeps nobody waiting for long.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::FakeRuntime;
use oxarium_node::runtime::{Fetched, Puller, RuntimeError};
use oxarium_node::sandbox::images::{Images, Room};
use oxarium_node::state::StateDir;
use oxarium_node::validate::ImageRef;
use tokio::time::{Instant, sleep};

fn image() -> ImageRef {
    "registry.example.com/app:1".parse().unwrap_or_else(|e| panic!("{e}"))
}

#[tokio::test(start_paused = true)]
async fn a_transfer_that_breaks_off_is_no_failure() {
    let runtime = Arc::new(FakeRuntime::default());
    let puller = Arc::new(Puller::new(runtime.clone()));
    runtime.break_pulls(3);
    let begun = Instant::now();
    // Two that want it wait for the same transfer.
    let (one, other) = (image(), image());
    let (one, other) = tokio::join!(puller.ensure(&one, None), puller.ensure(&other, None));
    assert_eq!((one, other), (Ok(()), Ok(())));
    assert_eq!(runtime.pulls(), 4);
    assert!(begun.elapsed() < Duration::from_secs(40), "{:?}", begun.elapsed());
}

#[tokio::test(start_paused = true)]
async fn one_that_always_breaks_off_is_said_after_half_a_minute() {
    let runtime = Arc::new(FakeRuntime::default());
    let puller = Arc::new(Puller::new(runtime.clone()));
    runtime.break_pulls(u32::MAX);
    let begun = Instant::now();
    let result = puller.ensure(&image(), None).await;
    let said = result.map_err(|e| e.to_string());
    assert_eq!(said, Err(format!("image: pull {}: read: connection reset by peer", image())));
    assert_eq!(runtime.pulls(), 4);
    assert!(begun.elapsed() < Duration::from_secs(40), "{:?}", begun.elapsed());
}

#[tokio::test(start_paused = true)]
async fn what_a_registry_refuses_is_asked_for_once() {
    let runtime = Arc::new(FakeRuntime::default());
    let puller = Arc::new(Puller::new(runtime.clone()));
    runtime.require_token(image().as_str(), "of somebody else");
    let result = puller.ensure(&image(), None).await;
    assert!(matches!(result, Err(RuntimeError::Image(_))), "{result:?}");
    assert_eq!(runtime.pulls(), 1);
}

/// A server that has images for sandboxes. Its disk is full at this share.
struct Server {
    runtime: Arc<FakeRuntime>,
    puller: Puller<FakeRuntime>,
    images: Images,
    _state: tempfile::TempDir,
}

/// What an image may be at most.
const MOST: Fetched = Fetched { packed: 100, unpacked: 400, files: 50 };

impl Server {
    fn new(full: f64) -> Self {
        let state = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let room = Room { disk: "/".into(), full, unpacked: MOST.unpacked, files: MOST.files };
        let images = Images::new(room, StateDir::open(state.path()).unwrap_or_else(|e| panic!("{e}")));
        let runtime = Arc::new(FakeRuntime::default());
        Self { puller: Puller::new(runtime.clone()), runtime, images, _state: state }
    }

    async fn load(&self, image: &ImageRef, container_id: &str) -> Result<(), RuntimeError> {
        self.images.load(&self.puller, image, None, MOST.packed, container_id).await
    }
}

fn given_up(why: &str) -> Result<(), RuntimeError> {
    Err(RuntimeError::Invalid(why.to_owned()))
}

#[tokio::test(start_paused = true)]
async fn one_for_a_sandbox_is_given_up_when_it_is_too_large() {
    let server = Server::new(2.0);
    server.runtime.pulls_take(Duration::from_secs(300));
    let too_large = [Fetched { packed: 101, ..MOST }, Fetched { unpacked: 401, ..MOST }, Fetched { files: 51, ..MOST }];
    for (before, has) in (0..).zip(too_large) {
        server.runtime.has_come(image().as_str(), has);
        let begun = Instant::now();
        assert_eq!(server.load(&image(), "s-1").await, given_up("image_too_large"), "{has:?}");
        assert!(begun.elapsed() < Duration::from_secs(12), "{:?}", begun.elapsed());
        assert_eq!((server.runtime.given_up(), server.runtime.pulls()), (before + 1, 0));
    }
    // One that is there before anybody looks is no better.
    server.runtime.pulls_take(Duration::ZERO);
    for _ in 0..2 {
        assert_eq!(server.load(&image(), "s-1").await, given_up("image_too_large"));
    }
    assert_eq!((server.runtime.given_up(), server.runtime.pulls()), (3, 2));
    server.runtime.has_come(image().as_str(), MOST);
    assert_eq!(server.load(&image(), "s-1").await, Ok(()));
    assert_eq!((server.runtime.pulls(), server.runtime.fetches().len()), (3, 0));
}

#[tokio::test(start_paused = true)]
async fn a_full_disk_takes_no_image_and_uses_those_that_it_has() {
    let server = Server::new(0.0);
    assert_eq!(server.load(&image(), "s-1").await, given_up("disk_full"));
    assert_eq!((server.runtime.given_up(), server.runtime.pulls()), (0, 0));
    server.runtime.put_image(image().as_str());
    assert_eq!(server.load(&image(), "s-1").await, Ok(()));
}

#[tokio::test(start_paused = true)]
async fn one_that_comes_slowly_keeps_nobody_waiting_for_long() {
    let server = Server::new(2.0);
    server.runtime.pulls_take(Duration::from_secs(300));
    let (slow, begun) = (image(), Instant::now());
    let quick: ImageRef = "registry.example.com/quick:1".parse().unwrap_or_else(|e| panic!("{e}"));
    let after_it = async {
        sleep(Duration::from_secs(1)).await;
        server.runtime.pulls_take(Duration::ZERO);
        let come = server.load(&quick, "s-2").await;
        (come, begun.elapsed().as_secs())
    };
    let (slow, quick) = tokio::join!(server.load(&slow, "s-1"), after_it);
    assert_eq!((slow, quick), (Ok(()), (Ok(()), 60)));
    assert_eq!(begun.elapsed().as_secs(), 300);
}

#[tokio::test(start_paused = true)]
async fn one_that_two_sandboxes_want_comes_once() {
    let server = Server::new(2.0);
    server.runtime.pulls_take(Duration::from_secs(5));
    let image = image();
    let both = tokio::join!(server.load(&image, "s-1"), server.load(&image, "s-2"));
    assert_eq!(both, (Ok(()), Ok(())));
    assert_eq!(server.runtime.pulls(), 1);
}
