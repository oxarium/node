//! Sandboxes (`kind: "sandbox"`, fleet-protocol.md "Sandboxes"): containers for code that nobody has read yet. Always in
//! gVisor, started once, and gone with everything in them when their time is over.

pub mod group;
pub mod inside;
pub mod spec;
pub mod talk;
