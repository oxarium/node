//! containerd gRPC bindings, generated from the vendored protos in
//! `proto/` by `tools/protogen` (protox + tonic-prost-build; no protoc).
//! Do not edit the generated files; re-run the generator instead.
//!
//! The protos are Copyright The containerd Authors, Apache-2.0.

#![allow(clippy::all, clippy::pedantic, clippy::unwrap_used, clippy::expect_used, missing_docs, dead_code)]
#![allow(rustdoc::all)]

pub mod containerd {
    pub mod types {
        include!("containerd.types.rs");
        pub mod transfer {
            include!("containerd.types.transfer.rs");
        }
    }
    pub mod v1 {
        pub mod types {
            include!("containerd.v1.types.rs");
        }
    }
    pub mod services {
        pub mod containers {
            pub mod v1 {
                include!("containerd.services.containers.v1.rs");
            }
        }
        pub mod content {
            pub mod v1 {
                include!("containerd.services.content.v1.rs");
            }
        }
        pub mod events {
            pub mod v1 {
                include!("containerd.services.events.v1.rs");
            }
        }
        pub mod images {
            pub mod v1 {
                include!("containerd.services.images.v1.rs");
            }
        }
        pub mod leases {
            pub mod v1 {
                include!("containerd.services.leases.v1.rs");
            }
        }
        pub mod snapshots {
            pub mod v1 {
                include!("containerd.services.snapshots.v1.rs");
            }
        }
        pub mod tasks {
            pub mod v1 {
                include!("containerd.services.tasks.v1.rs");
            }
        }
        pub mod transfer {
            pub mod v1 {
                include!("containerd.services.transfer.v1.rs");
            }
        }
        pub mod version {
            pub mod v1 {
                include!("containerd.services.version.v1.rs");
            }
        }
    }
}
