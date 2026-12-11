//! Regenerates `src/runtime/containerd/api/*.rs` from the vendored containerd
//! protos in `proto/` with a pure-Rust protobuf compiler (protox), so neither
//! the agent build nor this tool needs `protoc`.
//!
//! Usage (from `node/`): `cargo run --manifest-path tools/protogen/Cargo.toml`

use std::path::PathBuf;

const PROTOS: &[&str] = &[
    "github.com/containerd/containerd/api/services/containers/v1/containers.proto",
    "github.com/containerd/containerd/api/services/content/v1/content.proto",
    "github.com/containerd/containerd/api/services/events/v1/events.proto",
    "github.com/containerd/containerd/api/services/images/v1/images.proto",
    "github.com/containerd/containerd/api/services/leases/v1/leases.proto",
    "github.com/containerd/containerd/api/services/snapshots/v1/snapshots.proto",
    "github.com/containerd/containerd/api/services/tasks/v1/tasks.proto",
    "github.com/containerd/containerd/api/services/transfer/v1/transfer.proto",
    "github.com/containerd/containerd/api/services/version/v1/version.proto",
    "github.com/containerd/containerd/api/types/transfer/imagestore.proto",
    "github.com/containerd/containerd/api/types/transfer/registry.proto",
];

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let proto_dir = root.join("proto");
    let out_dir = root.join("src/runtime/containerd/api");
    std::fs::create_dir_all(&out_dir)?;

    let fds = protox::compile(PROTOS, [&proto_dir])?;

    let mut config = prost_build::Config::new();
    config.enable_type_names();
    tonic_prost_build::configure()
        .build_server(false)
        .build_client(true)
        .build_transport(false)
        .emit_rerun_if_changed(false)
        .out_dir(&out_dir)
        .compile_fds_with_config(fds, config)?;

    // `google.protobuf` types come from prost-types (extern path by default).
    let mut written: Vec<_> = std::fs::read_dir(&out_dir)?
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".rs") && n != "mod.rs")
        .collect();
    written.sort();
    println!("generated into {}:", out_dir.display());
    for name in written {
        println!("  {name}");
    }
    Ok(())
}
