//! Commands that a person runs in the container of an app (`instance.exec`, `exec.md`).
//!
//! An order comes with a desired state and starts only from one that has just come: it carries
//! secrets, so it is not kept with the state on the disk.

pub mod order;
