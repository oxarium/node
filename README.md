# oxarium-node — the node agent

`oxarium-node` runs on every server of the fleet. It dials out to the control
plane over mTLS, long-polls the desired state of its node, converges the host
to it (containers, WireGuard mesh, instance network, firewall) and reports
what it observes. The protocol is `contract/fleet-protocol.md`; this README
describes the agent side.

- Single static binary (musl, `x86_64-unknown-linux-musl`): **≈ 5.1 MB**,
  idle RSS **≈ 5 MB**, idle CPU **< 0.1 %** (see "Measurements").
- Subcommands: `join`, `run`, `status`, `version`.
- Workloads belong to containerd, never to the agent process: stopping,
  crashing or upgrading the agent does not restart them.

## Architecture

```
            control plane (agent listener, TLS 1.3, mTLS)
                 ▲ join / renew        ▲ long-poll         ▲ report
                 │                     │ desired           │
┌────────────────┴─────────────────────┴───────────────────┴──────────────┐
│ oxarium-node (one current-thread tokio runtime)                             │
│                                                                          │
│  poller ──validate──► desired.json (cache) ──watch──► reconciler ──┐     │
│  renewer (2/3 of lifetime, or on 401)        status ◄────────────┘ │     │
│  reporter (interval from server, debounced 1/s on change)          │     │
│  status writer (status.json for `oxarium-node status`)                 │     │
│                                                                    ▼     │
│        RuntimeDriver              NetworkDriver           StorageDriver  │
│   containerd gRPC (unix sock)  WireGuard + CNI + nftables   dir (ZFS: it.3)│
└──────────────────────────────────────────────────────────────────────────┘
```

| Module | Role |
| --- | --- |
| `protocol` | wire types (exact contract shapes) and the HTTP/1.1 + rustls client |
| `validate` | turns every untrusted control-plane document into typed values (UUIDs, image references, argv/env limits, CIDRs, peers); one bad instance/peer/operation is isolated, never poisons the snapshot |
| `identity`, `tls` | P-256 key + CSR (rcgen), certificate inspection, the CA-pin verifier, WireGuard keys |
| `state` | state dir (0700) with atomic 0600 writes: `node.json`, `node.key`, `node.crt`, `ca.crt`, `wireguard.key`, `desired.json`, `operations.json`, `runtime.json`, `status.json` |
| `agent` | `join`, the daemon tasks, fencing, local status |
| `reconciler` | level-triggered convergence loop, health checks, at-most-once operations |
| `runtime::containerd` | containerd 2.x driver (gRPC over the unix socket) |
| `network` | WireGuard (`oxarium0`) via netlink, per-container netns + CNI bridge (`oxarium-br0`), nftables table `inet oxarium_node` |
| `storage` | storage driver trait + `dir` implementation (ZFS comes with iteration 3) |
| `metrics` | usage from `/proc` and cgroup v2 |

### Join

`oxarium-node join --server URL --token T --ca-pin sha256:HEX` (token also from
`OXARIUM_NODE_JOIN_TOKEN`, which keeps it out of `ps`):

1. Generates the node's P-256 key and WireGuard key locally.
2. Connects with a custom rustls verifier: the server chain must contain a CA
   whose DER SubjectPublicKeyInfo SHA-256 equals the pin, and the whole chain
   (signatures, validity, server name) must verify against that CA as the only
   trust anchor. Only then is the token sent. TLS 1.3 only.
3. Checks the answer: certificate issued **for our key**, `CN` and SAN
   `urn:oxarium:node:<id>` match the returned node id, the returned CA matches the
   pin, addresses parse. Then writes keys (0600), certificates and `node.json`
   (written last: it marks the node as joined).

### Daemon (`oxarium-node run`)

- **Poller:** `GET /agent/v1/desired?since=…&wait=55`, first with `since=0`
  after every start. Valid documents are cached in `desired.json` before they
  are applied; invalid ones are rejected and the current state is kept.
- **Reconciler** (see `src/reconciler/mod.rs`): runs on every new desired
  state, task exit (containerd event stream), pull/health result, timer, and at
  least every 10 s. Nothing is touched until a desired state is known (cache
  or server): an unknown state never removes workloads.
  - adopts running containers after a restart (only containers in the
    `oxarium` namespace with `oxarium.managed=true` and a consistent id/label set);
  - replaces a changed generation make-before-break (new container started,
    old one removed once the new one ran or failed permanently);
  - stops and removes anything not listed (container, snapshot, netns, files);
  - restarts crashed tasks with exponential backoff (1 s → 5 min, reset after
    60 s of stable running); HTTP health checks (`health` spec) restart a task
    after `failure_threshold` consecutive failures;
  - `gvisor` runs through `io.containerd.runsc.v1` only if
    `containerd-shim-runsc-v1` is installed; otherwise the instance is
    `failed` / `sandbox_unavailable` (never downgraded);
  - operations: `instance.restart`; unknown kinds → `failed`
    `unsupported_operation`; past deadline → `deadline_exceeded`. Each id is
    recorded `running` on disk **before** execution; an id already in the log is
    never executed again; an agent crash mid-operation turns it into `failed`
    (`interrupted`) instead of a retry.
- **Reporter:** every `report_interval_seconds` (from the server, default 10)
  and, debounced to one per second, whenever an instance or operation changes.
- **Renewer:** renews the certificate at 2/3 of its lifetime (or the server's
  `renew_after` if earlier), or immediately on `401 client_certificate_required`
  / `certificate_expired`. Same key (the contract allows rotation; keeping the
  key avoids a key/cert mismatch window on disk).
- **Errors:** 429/5xx/network → exponential backoff with jitter 1 s → 60 s
  (honours `Retry-After`), cached state keeps being enforced. `403
  node_revoked` → **fence**: every managed container is stopped and removed,
  netns/CNI state released, `oxarium0` and the firewall table removed, keys,
  certificates and cached state shredded, status `fenced`, exit code **3**
  (systemd: `RestartPreventExitStatus=3`).
- **Signals:** SIGTERM/SIGINT stop only the agent.

### Containers (runtime driver)

- containerd 2.x native API over `/run/containerd/containerd.sock`, namespace
  `oxarium` (configurable), labels `oxarium.managed`, `oxarium.instance`,
  `oxarium.generation`, `oxarium.address`, `oxarium.spec-hash`, `oxarium.sandbox`. Container
  id `i-<instance uuid>-g<generation>`.
- Pull: Transfer service (registry → image store with `oxarium.managed=true`,
  host platform, unpack into overlayfs). Public registries only in iteration 2.
- Create: lease → resolve index → manifest → config from the content store
  (size-capped, digest-verified) → snapshot on the layer chain id → container
  with an OCI spec built by the agent: argv as in Kubernetes (`command`
  replaces ENTRYPOINT, `args` replaces CMD), image env + spec env, image
  USER (numeric, or names resolved from the image's `/etc/passwd`/`group`
  through a read-only view mount with symlink and size checks), cgroup v2
  limits from `resources` (`cpu.max`, `memory.max`, no swap, `pids.max` 4096),
  default capabilities minus `NET_RAW`, `noNewPrivileges`, a seccomp
  denylist (user namespaces, setns/unshare, mount, bpf, io_uring, kexec, keyctl …),
  masked/readonly `/proc` paths, read-only `/sys` and cgroupfs, read-only
  `resolv.conf`/`hosts`/`hostname`.
- Tasks: runc v2 shim or runsc shim; stdout/stderr written by the shim to
  `/var/log/oxarium-node/<id>.log` (capped at 16 MiB, one rotated copy), so the
  agent holds no pipes. runc gets a `file://` URI; the runsc shim has no
  `file://` support, so the agent pre-creates the file (0600) and passes the
  plain path. Before a runsc start the agent removes a stale
  `.gvisor.filestore.<id>` left in the writable layer by an interrupted
  sandbox (runsc refuses to start otherwise).
- Unused owned images are garbage-collected every 10 minutes.

### Network

- **Mesh:** `oxarium0` (WireGuard, kernel module) via rtnetlink + the WireGuard
  generic-netlink family. Key, port and peers are converged by diff: peers
  not listed are removed, changed peers get `REPLACE_ALLOWEDIPS`, unchanged
  peers keep their sessions. Overlay address on `oxarium0`, route for the whole
  instance range via `oxarium0` (the local /24 is more specific, on the bridge).
- **Instances:** each container gets a network namespace pinned by the agent
  (`/run/oxarium-node/netns/<id>`, created with `unshare` + bind mount, no helper
  process) before the container exists, so runc *and* gVisor see the
  interface at create time. The CNI `bridge` plugin (bridge `oxarium-br0`,
  gateway `.1`) with `static` IPAM gives it an address chosen by the agent
  (lowest free in `.2–.254`) and recorded on the container (`oxarium.address`):
  stable across task restarts, agent restarts and reboots.
- **Firewall** (`table inet oxarium_node`, replaced atomically with `nft -f -`):
  into the instance subnet only replies, traffic from the overlay/instance
  ranges **arriving on `oxarium0` or the bridge**, and the node itself; everything
  else is dropped and counted. Instances may not reach link-local addresses
  (cloud metadata), may not open connections to any node's host services
  (bridge input, overlay addresses). Outbound traffic to non-fleet addresses is
  masqueraded; fleet traffic keeps its source address.

## Configuration

Precedence: defaults < `/etc/oxarium-node/config.toml` < `OXARIUM_NODE_*`
environment < flags. Unknown TOML keys are rejected; all errors are reported
together.

| key (`config.toml`) | env | default |
| --- | --- | --- |
| `state_dir` | `OXARIUM_NODE_STATE_DIR` | `/var/lib/oxarium-node` |
| `run_dir` | `OXARIUM_NODE_RUN_DIR` | `/run/oxarium-node` |
| `log_dir` | `OXARIUM_NODE_LOG_DIR` | `/var/log/oxarium-node` |
| `containerd_socket` | `OXARIUM_NODE_CONTAINERD_SOCKET` | `/run/containerd/containerd.sock` |
| `containerd_namespace` | `OXARIUM_NODE_CONTAINERD_NAMESPACE` | `oxarium` |
| `snapshotter` | `OXARIUM_NODE_SNAPSHOTTER` | `overlayfs` |
| `cni_bin_dir` | `OXARIUM_NODE_CNI_BIN_DIR` | `/opt/cni/bin` |
| `nft_binary` | `OXARIUM_NODE_NFT_BINARY` | `/usr/sbin/nft` |
| `shim_search_path` | — | `/usr/local/bin`, `/usr/bin`, `/usr/local/sbin`, `/usr/sbin` |
| `storage_dir` | `OXARIUM_NODE_STORAGE_DIR` | `/var/lib/oxarium-node/volumes` |
| `disk_path` | `OXARIUM_NODE_DISK_PATH` | `/var/lib/containerd` |
| `instance_dns` | `OXARIUM_NODE_INSTANCE_DNS` (comma list) | `1.1.1.1, 9.9.9.9` |
| `advertise_address` | `OXARIUM_NODE_ADVERTISE_ADDRESS` | detected (route to the server) |
| `labels` (table) | — (`--label k=v`) | — |
| `wireguard_listen_port` | — | `51820` |
| `stop_timeout_seconds`, `pids_limit`, `max_log_bytes` | — | `10`, `4096`, 16 MiB |
| `log_format`, `log_level` | `OXARIUM_NODE_LOG_FORMAT`, `OXARIUM_NODE_LOG_LEVEL` | `json`, `info` |

`oxarium-node status [--json]` prints the local view (node, connection, last
report, certificate expiry, generations, instances) from `status.json`.

## How a real server joins

Prerequisites (not installed by the agent): Linux with cgroup v2, the
`wireguard` kernel module, containerd ≥ 2.3.8 (CRI may stay enabled; the agent
uses its own namespace), runc ≥ 1.6.0, CNI plugins ≥ 1.10.0 (`bridge`,
`static`) in `/opt/cni/bin`, nftables. Optional: gVisor (`runsc` +
`containerd-shim-runsc-v1`) for `sandbox: gvisor`. Versions: see SECURITY.md.

```sh
# 1. install (checksum from the release notes)
sudo dist/install.sh --url https://…/oxarium-node-x86_64 --sha256 <hex>
# 2. join: command shown once by the dashboard
sudo OXARIUM_NODE_JOIN_TOKEN=oxj_… oxarium-node join --server https://cp.example.com:8443 --ca-pin sha256:<hex>
# 3. run
sudo systemctl enable --now oxarium-node
oxarium-node status
```

`dist/oxarium-node.service` sandboxes the agent as far as its job allows: capability
bounding set `NET_ADMIN SYS_ADMIN NET_RAW`, `NoNewPrivileges`, syscall filter,
address families, namespace restriction to `net`, MDWE, memory/tasks limits.
It deliberately does **not** use options that create a private mount namespace
(`ProtectSystem=`, `PrivateTmp=` …): the agent's netns pins are bind mounts that
runc, started by containerd outside the unit, must see.

## Dev cluster (`dev/`)

Compose project `oxarium-nodes`, docker network `oxarium-fleet`, three privileged
"server" containers (kind-style: `privileged`, `cgroup: private`, `init`, no
host network or PID namespace, only `/lib/modules` mounted read-only), each
running containerd 2.3.8 + runc 1.6.0 + CNI 1.10.0 + nftables + WireGuard
tools + gVisor 20261207.3 + oxarium-node, and a fake control plane (`fakecp`,
admin API on `127.0.0.1:8491`).

```sh
dev/build.sh          # static binaries -> dev/.bin, images oxarium-nodes/{node,fakecp}:dev
dev/e2e.sh            # build, run the 8 scenarios, tear down (KEEP=1 keeps it running)
```

The node entrypoint moves itself into a child cgroup (cgroup v2 delegation),
starts containerd, joins when `OXARIUM_NODE_JOIN_TOKEN` is set, and supervises
`oxarium-node run` (restarted after a kill or crash, not after exit code 3).

**Joining the real control plane** instead of `fakecp`: the backend
publishes its agent listener on the host's loopback only (`127.0.0.1:8490`),
which containers cannot reach, so `dev/compose.backend.yaml` also attaches the
nodes to the backend's network (`oxarium_default`) and dials
`https://oxarium-backend-1:8443`. That name is already in the backend's
`AGENT_PUBLIC_HOSTS`, so it is in its server certificate.

```sh
OXARIUM_NODE_CA_PIN=sha256:<pin> NODE1_TOKEN=oxj_… NODE2_TOKEN=oxj_… NODE3_TOKEN=oxj_… \
  docker compose -f dev/compose.yaml -f dev/compose.backend.yaml up -d node1 node2 node3
```

`OXARIUM_NODE_SERVER` and `OXARIUM_BACKEND_NETWORK` override the URL and network name.

`dev/integration.sh` does all of that against the real backend and runs the
iteration-2 scenarios with assertions and timings: first-run setup with TOTP
(or sign-in with the operator it saved in `dev/.integration/`, git-ignored),
join tokens from the admin API (reused token and wrong CA pin rejected, the
token not sent), mesh = desired-state peers, a digest-pinned system workload
spread over two nodes and reached over WireGuard, `instance.restart` exactly
once, certificate renewal, node failure (agent frozen: `suspect` → `down` →
rescheduled; on return the stale instance is stopped), cordon/uncordon, drain
(make-before-break, `drained: true`) and removal (fenced, exit code 3, peers
drop it). It removes its workload, nodes and tokens again at the end.

```sh
dev/integration.sh                    # backend stack must be up
RESET_BACKEND=1 dev/integration.sh    # recreate it with an empty database first
```

## Tests

- `cargo test --workspace`: unit tests (validation of hostile input, CIDR
  math, image resolution, OCI spec, firewall ruleset, CNI config, health
  checks, operation log crash semantics, state-dir modes, config precedence …)
  and `tests/agent.rs`, which runs the real agent (join, daemon, renewal,
  fencing) against the **fake control plane** (`fakecp/`, the server side of
  the protocol: fleet CA and pin, single-use expiring tokens, mTLS, per-node
  generations with long-poll wake-up, report intake, revocation) with
  in-memory runtime/network drivers.
- `dev/e2e.sh`: the eight scenarios on real containerd/WireGuard/nftables.
- `dev/integration.sh`: the same dev nodes against the real control plane
  (`../backend`), see "Dev cluster".

## Driver and crate choices

| Need | Choice | Why |
| --- | --- | --- |
| containerd API | `tonic` (codegen only) + `prost` with containerd's protos vendored in `proto/` and the generated code checked in (`tools/protogen`, pure-Rust `protox`) + a 120-line unix-socket HTTP/2 channel | `containerd-client` needs `protoc` at build time and pulls tonic's transport stack; vendoring keeps the build hermetic and the binary small. MIT/Apache, actively maintained (tokio-rs). |
| WireGuard | `rtnetlink` 0.24 + `genetlink` 0.3 + `netlink-packet-wireguard` 0.5 (rust-netlink org) | MIT, maintained, no shelling out to `wg`/`ip`; diff-based peer updates. |
| Firewall | `nft -f -` with a generated ruleset (atomic table replace) | the only stable, documented interface; `nftables`-crate also shells out to `nft`, `rustables` is unmaintained. Only parsed CIDRs and fixed names are interpolated; no shell. |
| CNI | exec the plugins directly (CNI spec 1.0) | libcni is Go; the protocol is env + JSON on stdin. Cleared environment, timeout, output caps. |
| netns, mounts, statfs | `nix` 0.31 | MIT, maintained; `unsafe_code = forbid` in the agent itself. |
| TLS / PKI | `rustls` 0.23 (ring, TLS 1.3 only), `rcgen` 0.14, `x509-parser` 0.18, `rustls-webpki` | rustls-only like the backend; ring builds statically without cmake. |
| HTTP | `hyper` 1 + `hyper-util` + `hyper-rustls` | no reqwest; HTTP/1.1 to the control plane. |
| WireGuard keys | `x25519-dalek` 3 (static secrets, zeroize) | curve25519-dalek ≥ 5.1.0 (RUSTSEC-2026-0620 fixed). |
| CLI | hand-written parser | four subcommands do not justify clap's size. |

`cargo deny check` (same policy as `backend/deny.toml`; `h2` is allowed
because gRPC needs HTTP/2 — client-only, over the local socket) and
`cargo audit` are clean.

## Deviations from the contract (agent side)

1. **CNI IPAM:** the contract says "bridge + host-local IPAM". The agent uses
   the bridge plugin with **`static`** IPAM and allocates addresses itself
   (recorded on the container). host-local keeps its leases in files that do
   not follow container lifetimes across agent restarts and reboots, and does
   not let the agent know the address before the container is created.
   Addresses come from the same instance subnet; the observable behaviour
   (address in the node's /24, reported in `address`) is unchanged.
2. **Firewall additions:** besides the contract's default policy, instances
   cannot reach link-local/metadata addresses or any node's own services
   (overlay addresses, bridge input), and fleet source addresses are accepted
   only on `oxarium0`/`oxarium-br0` (anti-spoofing). The iteration-3 wake API on the
   overlay will need an explicit exception for routers.
3. **Peer validation:** a peer's `allowed_ips` must lie inside the overlay or
   instance ranges, may not overlap other peers or cover this node's own
   addresses; such peers are dropped (others kept).
4. **Certificate renewal keeps the key** (rotation is allowed, not required).
5. **Instance kinds other than `container`** are reported `failed`
   `unsupported_kind`; malformed specs `failed` `invalid_spec: …`.

## What the backend must match

- The agent listener must send the **fleet CA in its certificate chain**
  (leaf + CA); the pin is checked against a certificate in the presented chain.
- Node certificates: `CN=<node_id>`, SAN URI `urn:oxarium:node:<node_id>`,
  issued for the CSR's key, EKU clientAuth. `ca_pem` in the join answer must
  be the pinned CA.
- Problem documents need the `code` field (`node_revoked`,
  `client_certificate_required`, `certificate_expired`, `join_token_invalid`).
  An **expired client certificate**: the Oxarium backend accepts it during
  the TLS handshake (still checked against the fleet CA), answers other calls
  with `401 certificate_expired` and lets `POST /certificate` renew it for
  7 days after expiry; the agent renews on that 401. A server that rejects
  expired certificates during the handshake instead (no HTTP status) leaves
  the agent unable to renew: it keeps running its cached state and needs a
  rejoin.
- `GET /desired` must answer `200` immediately when `generation > since`
  (the agent always starts with `since=0`), `204` without body on timeout.
- Operations: the agent reports a final result for every listed id, also
  when listed again; stop listing ids with a final result.
- Instance ids and operation ids must be UUIDs; `generation` ≥ 1.
- `report_interval_seconds` is honoured within 1–300 s.

## Measurements

From `dev/e2e.sh` (section "idle footprint"), agent on node1 with one
instance, health check every 5 s, reports every 5 s, long-poll open:

| | |
| --- | --- |
| binary (static-pie, stripped, musl) | 5,115,120 bytes |
| RSS (`VmRSS`) | 5,064–5,084 kB (two runs) |
| CPU over 60 s (`utime+stime`) | 0.05–0.08 % |

## Known issue: gVisor in the dev cluster

The agent's gVisor path works up to a running sandbox (runtime selection,
log file, stale filestore cleanup, restart on exit), but in the dev nodes
(privileged Docker containers) the runsc shim of gVisor 20261207.3 and
20261130.0 hands the sentry a stdout/stderr pipe that has no reader. The
workload's first write gets `EPIPE`/SIGPIPE (exit 141). This also happens with
plain `ctr run --runtime io.containerd.runsc.v1` (FIFO, file or null stdio).
`runsc do` works. It is a shim/environment issue, not an agent one, so the
e2e script does not cover gVisor. Check it on a real host before offering
`sandbox: gvisor`.
