//! Sandboxes (`kind: "sandbox"`, fleet-protocol.md "Sandboxes"): containers for code that nobody has read yet. Always in
//! gVisor, started once, and gone with everything in them when their time is over.
//!
//! [`all`] is what the reconciler has of them, [`instance`] looks after one, [`record`] and [`folder`] are what there is of
//! it on the server beside its container. [`inside`] is the program that runs in it, and [`talk`] how the agent speaks with
//! that. [`commands`] are what somebody has run in it, [`files`] what goes in and comes out, and [`door`] is where these find
//! it. [`images`] is about what they are made of.

pub mod all;
pub mod commands;
pub mod door;
pub mod files;
pub mod folder;
pub mod group;
pub mod images;
pub mod inside;
pub mod instance;
pub mod record;
pub mod spec;
pub mod talk;

/// How the id of a sandbox's container begins, and that of no other.
pub const ID_BEGINS: &str = "s-";
/// What it calls itself. It has no other name.
pub const HOSTNAME: &str = "sandbox";
/// What its container finds the agent's program as.
pub const PROGRAM: &str = "/.oxarium/inside";
/// An empty file that is there when a sandbox starts. gVisor puts a file system over a `/tmp` that has nothing in it, which
/// lies in memory and has a limit of its own. The first process removes it.
pub const KEEPS_TMP: &str = "/tmp/.oxarium-sandbox";

/// The container of a sandbox. It starts once, so there is no generation in it.
pub fn container_id(instance_id: &str) -> String {
    format!("{ID_BEGINS}{instance_id}")
}
