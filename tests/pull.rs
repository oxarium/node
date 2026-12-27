//! An image whose transfer breaks off is asked for again, and one that a registry refuses is not.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::FakeRuntime;
use oxarium_node::runtime::{Puller, RuntimeError};
use oxarium_node::validate::ImageRef;
use tokio::time::Instant;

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
