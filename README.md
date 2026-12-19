# oxarium-node

[![ci](https://github.com/oxarium/node/actions/workflows/ci.yml/badge.svg)](https://github.com/oxarium/node/actions/workflows/ci.yml)

The agent that runs on an Oxarium server. It connects out to the control plane over mutual TLS,
receives the server's desired state and converges the host to it: containers (containerd),
managed Postgres databases, volumes, the instance network and the firewall. It also runs the
Postgres and HTTP routers. Workloads belong to containerd, so restarting or upgrading the agent
does not restart them.

**Status:** early development, version 0.1, with no release yet. APIs, configuration and the
self-host layout may still change before 1.0.

Using Oxarium? Start at **[oxarium/oxarium](https://github.com/oxarium/oxarium)**: installation, documentation and issues.

## Install Oxarium on a server

`dist/selfhost/` holds the one-server installer and `dist/compose/` a Docker Compose bundle; both
install the control plane, the dashboard and this agent on one machine. The installation guide
lives in oxarium/oxarium.

## Build and test

```sh
cargo build                        # subcommands: join, run, status, version
cargo test --workspace             # unit tests and the agent against a fake control plane (fakecp/)
dev/e2e.sh                         # end-to-end on real containerd, WireGuard and nftables (root, Linux)
```

Release builds are a single static musl binary (`x86_64-unknown-linux-musl`).

## Licence

[GNU Affero General Public License v3.0 only](LICENSE) (`AGPL-3.0-only`). If you run a modified
version as a network service, its users must be able to get its source. Contributions: see
[CONTRIBUTING.md](CONTRIBUTING.md).
