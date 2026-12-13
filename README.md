# oxarium-node — the node agent

`oxarium-node` runs on every server of the fleet. It dials out to the control
plane over mTLS, long-polls the desired state of its node, converges the host
to it (containers, managed Postgres databases, volumes, WireGuard mesh,
instance network, firewall) and reports what it observes. The protocol is `contract/fleet-protocol.md`; this README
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
│  wake API (overlay:8491, TLS 1.3, router certs) ──► instance tasks ◄───┘ │
│  volume usage (every 60 s)                   (one per database / app)    │
│                                                                    ▼     │
│        RuntimeDriver              NetworkDriver           StorageDriver  │
│   containerd gRPC (unix sock)  WireGuard + CNI + nftables     dir | zfs  │
└──────────────────────────────────────────────────────────────────────────┘
```

| Module | Role |
| --- | --- |
| `protocol` | wire types (exact contract shapes) and the HTTP/1.1 + rustls client |
| `validate` | turns every untrusted control-plane document into typed values (UUIDs, image references, argv/env limits, CIDRs, peers); one bad instance/peer/operation is isolated, never poisons the snapshot |
| `identity`, `tls` | P-256 key + CSR (rcgen), certificate inspection, the CA-pin verifier, WireGuard keys |
| `state` | state dir (0700) with atomic 0600 writes: `node.json`, `node.key`, `node.crt`, `ca.crt`, `wireguard.key`, `desired.json`, `operations.json`, `runtime.json`, `status.json` |
| `agent` | `join`, the daemon tasks, fencing, local status |
| `reconciler` | level-triggered convergence loop, health checks, at-most-once operations, service identities of system workloads |
| `postgres` | one supervisor task per `postgres` instance (`instance.rs`), the spec (`spec.rs`), rendered files (`files.rs`), idempotent SQL (`sql.rs`), a minimal wire-protocol client over the Unix socket (`wire.rs`), WAL-G commands (`walg.rs`) |
| `app` | one supervisor task per app instance (`instance.rs`), the iteration-4 spec fields (`spec.rs`), cron schedules (`cron.rs`), the idle rule (`idle.rs`), crash backoff and crash loops (`crash.rs`), the memory-pressure rule (`pressure.rs`), readiness and health probes (`probe.rs`), the hosts file (`files.rs`) |
| `wake` | the wake API for databases and apps (`db-router` certificates wake `postgres`, `http-router` certificates wake `container`) |
| `secret`, `cgroup` | the redacting secret type; the CPU boost of a starting task and the kernel's OOM counter |
| `runtime::containerd` | containerd 2.x driver (gRPC over the unix socket) |
| `network` | WireGuard (`oxarium0`) via netlink, per-container netns + CNI bridge (`oxarium-br0`), nftables tables `inet oxarium_node` and `bridge oxarium_node`, open connections per instance from conntrack (`conntrack.rs`) |
| `storage` | storage driver trait, `dir` (directories, usage measured) and `zfs` (one dataset per volume, `zfs` CLI behind a trait) |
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
- Tasks: runc v2 shim or runsc shim; stdout and stderr are written by the
  shim to `/var/log/oxarium-node/<id>.stdout.log` and `<id>.stderr.log`, so
  the agent holds no pipes and a workload never waits for the agent (see
  "Logs"). The agent creates the files (0600) and passes their plain
  paths: both shims then append to each file separately, while the runc
  shim's `file://` scheme sends both streams to the stdout file and the
  runsc shim has no such scheme. Under gVisor the OCI spec carries the annotation
  `io.kubernetes.cri.container-type: sandbox` (see "gVisor and the runsc
  shim"). Before a runsc start the agent removes a stale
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
- **App isolation** (`isolation` of an app instance; rules per instance
  address in the same table, plus `table bridge oxarium_node` for frames
  switched between two instances of one node, which never reach the `inet`
  hooks):
  - to the instance's ports: `ingress_from` and the node itself; everything
    else to the instance is dropped;
  - from the instance: its `egress_routers` on TCP 80 and 5432, DNS (UDP
    and TCP 53 to the configured resolvers), replies, and addresses outside
    the fleet (masqueraded). The overlay range, the instance range,
    `169.254.0.0/16` and all IPv6 on the bridge are dropped. That also
    keeps instances of different groups (and of the same group) from
    reaching each other directly: they talk through a router;
  - the agent's own probes carry the mark `0x6f787072`, copied to the
    connection, which the idle count skips.

### Postgres instances (`kind: postgres`)

One supervisor task per database (`src/postgres/instance.rs`); the
reconciler allocates its address, opens the firewall for it before it
starts, merges its view into the report and hands it operations.

- **Image:** `images/postgres/` builds `oxarium/postgres:18.7-1` from the
  digest-pinned `postgres:18-trixie` (18.7), WAL-G 3.0.10 (SHA-256 checked),
  pgvector 1.0.0 (PGDG). Only `plpgsql`, `vector`, `pg_stat_statements`,
  `pgcrypto`, `citext` and `pg_trgm` are installable; `gosu` is removed; the
  container runs as uid 999 with a read-only root, no capabilities and the
  agent's seccomp profile. `oxarium-pg-entry` initialises a new cluster or
  restores one (`backup-fetch` + `recovery.signal` with the restore target)
  and then `exec`s `postgres`.
- **Volume** (storage driver, quota from `storage.size_bytes`) mounted at
  `/var/lib/postgresql`: `data/` (PGDATA), `conf/` (rendered by the agent:
  `postgresql.conf` from `settings` and `resources`, `pg_hba.conf`,
  `pg_ident.conf`), `secrets/` (0700, uid 999: WAL-G JSON configs with the
  S3 keys and the libsodium key), `run/` (the Unix socket, 0700), `state/`.
- **Network:** `listen_addresses` is the instance address only. `pg_hba`:
  `scram-sha-256` from each `ingress_from` CIDR and the node (bridge
  gateway), `reject` otherwise; the superuser `postgres` is reachable only
  over the local socket (peer auth, mapped). The role `platform` (Unified
  Auth, iteration 5) has its own lines before the tenant ones: admitted
  from the DB routers' addresses only (every `ingress_from` entry is a
  router's overlay address, and a router on this node arrives from the
  bridge gateway), rejected from anywhere else. nftables: TCP 5432 only from
  `ingress_from` and the node (routed and bridged traffic), nothing else.
- **Convergence** over the socket (minimal wire-protocol client, no libpq):
  roles `app`/`migration`/`readonly` get the given SCRAM verifiers (never
  a password), database `main`, schemas `public`, `_platform` and
  `extensions`, grants, the migration tables, the event trigger that grants
  usage on new schemas, the `extensions` list (created in schema
  `extensions`; dropped only by `postgres.extension_drop`), settings with
  `pg_reload_conf()`.
  - `readonly` is a member of `pg_read_all_data` in a project database. In
    a Workspace DB (iteration 5) it is not: every convergence runs
    `REVOKE pg_read_all_data FROM readonly` when it is granted (also on a running database:
    it is plain SQL, no restart, open sessions stay) and grants `SELECT`
    on what `migration` owns instead (usage of its schemas, existing
    tables and sequences, default privileges, and a second event trigger
    `oxarium_grant_schema_usage_readonly` for schemas created later). The
    console keeps working before the control plane's `auth_0002` system
    migration has run, and that migration's grants are left in place.
  - The role `platform` is never touched: it is created and given its
    verifier by the control plane's system migration
    (`auth_0001_platform_role`); the spec cannot name it (`roles` takes
    `app`/`migration`/`readonly`, project roles match `project_…`), and
    project-role removal only matches `project_…` names.
  Restart only when a restart-only setting, the resources or the image change.
- **Sleep and wake:** with `sleep_after_s`, the task checks
  `pg_stat_activity` for client sessions; idle for that long →
  `pg_switch_wal()`, wait for the archiver, `CHECKPOINT` (so the shutdown
  checkpoint is small and never outlasts the stop grace on a slow disk,
  which would end in an immediate shutdown and a crash recovery on the
  next wake), smart then fast shutdown, task deleted, state `sleeping`
  (container, address and volume kept). A wake before the shutdown starts
  cancels the sleep. The wake API
  (`POST https://<overlay>:8491/node/v1/instances/{id}/wake`, TLS 1.3, node
  certificate as server certificate, client certificate from the fleet CA
  with SAN `urn:oxarium:service:db-router:<id>`) starts it; concurrent
  wakes coalesce into one start. `200 {address, port, woke, duration_ms}`,
  `404 instance_not_found`, `409 instance_not_wakeable` (stopped, failed,
  retiring), `503 wake_timeout` (15 s).
- **Start:** readiness is read from line 8 of `postmaster.pid`
  (`starting` / `ready`); the agent opens no connection while Postgres is
  starting (each attempt would fork a backend that answers "the database
  system is starting up"). A wake from a clean sleep returns as soon as the
  line says `ready`; a first start or a restore also converges over the
  socket. While the instance starts, its cgroup `cpu.max` is lifted to
  `max` and written back 2 s after it accepts connections, 15 s after the
  task started at the latest: a start needs about 80 ms of CPU at once and
  the first backend some more, which a 50 m quota stretched to 1.3-2.2 s
  for the start and about 0.4 s for the first session. The "postgres
  running" log line carries `prepare_ms`, `task_ms` and `ready_ms`.
- **Backups:** `archive_command` = `wal-g wal-push` when `backup` is set;
  base backups every `backup.full_every_s` (and with the `postgres.backup`
  operation) in a task of their own, retention by count, at most two
  concurrent base backups per node. Reported: `backups`, `last_archived_wal`, `archive_failing` (from
  `pg_stat_archiver`). `restore` (`latest`, a backup name or a time) runs
  only on an empty volume.
- **Stopped** (`run: stopped`): a first base backup if the instance has
  none yet (a move restores `latest` on the target, which needs one), WAL
  switch + archive flush, clean shutdown, `last_archived_wal` reported; removal keeps the volume (deleted only by
  `volume.delete`, refused with `volume_attached` while in use).
- **Quota (`dir` driver):** usage measured every 60 s; over the quota the
  database becomes read-only (`default_transaction_read_only`, tenant
  sessions terminated) and the report says `over_quota`; it becomes
  writable again once usage is below the quota (raised quota, or data
  removed by the platform). ZFS enforces `quota` itself.
- **Operations:** `postgres.backup`, `postgres.system_migration` (runs the
  given statements once in a transaction, records the name in
  `_platform.system_migrations`, result `{applied}`), `postgres.extension_drop`
  (no `CASCADE`; fails with the dependency error).

### App instances (`kind: container` with the iteration-4 fields)

A tenant container whose spec carries any of `image_pull`, `secret_env`,
`restart`, `stop_grace_s`, `sleep_after_s`, `service`, `isolation`,
`hosts`, `schedule` or `health.start_timeout_s` is an app instance. Like a
database it gets one supervisor task (`src/app/instance.rs`), which is the
only writer of its container; the reconciler allocates its address, puts
its isolation rules in place before it starts, merges its view into the
report and hands it operations. Containers without those fields (system
workloads) stay on the reconciler's own path.

- **Three kinds.** A *service* (`restart: always`) is started and kept
  running. A *one-off* (`restart: never`) runs once per generation and
  reports `stopped` with `exit_code`; it is not started again for that
  generation, also not after an agent or node restart (a run the agent did
  not see end reports `failed`, `interrupted`). A *cron instance*
  (`schedule`) has no container between runs and reports `running`
  meanwhile.
- **Pull.** `image_pull.token` is sent to that registry as
  `Authorization: Bearer` on the pull of this image (containerd's transfer
  service, header on the resolver); nothing is stored. A failed pull
  reports `failed`, `image_pull_failed: …` (token redacted) and is retried
  with backoff (2 s → 5 min).
- **Start and readiness.** `starting` until the health check passes once
  (HTTP 2xx/3xx on `http_path`, or a TCP accept on `health.port`; without
  `health`, a TCP accept on the first TCP port; without a port, at once).
  The agent probes every 10 ms for the first 3 s (150 ms per connection
  attempt), then every 50 ms, then every 250 ms. Not ready within
  `start_timeout_s` (default 60) counts as a failure. While it starts the
  CPU limit is lifted (`cgroup::StartBoost`, at most 15 s, until 2 s after
  it is ready), the same optimisation as for Postgres.
- **Health.** Every `interval_s`; `failure_threshold` failures in a row
  stop the task and count as a failure. Probes come from sockets with a
  firewall mark, so they do not count as clients.
- **Failures.** An exit of a service, a failed health check or a start
  timeout: restart after 1, 2, 4 … 60 s (reset after 60 s of running).
  Five failures in 10 minutes report `failed` with `crash_loop: …`; the
  agent keeps restarting at the capped backoff and the state stays
  `failed` until the instance has run for 60 s, gets a new generation or an
  `instance.restart`. A single failure reports `starting` with the reason
  in `message`. The reason of the last exit is in `app.last_exit` (`oom`
  when the cgroup's `oom_kill` counter moved, `signal` for exit codes above
  128 or a vanished task, `error` otherwise) with `app.exit_code`. The
  failure history survives an agent restart.
- **Stop.** SIGTERM, SIGKILL after `stop_grace_s` (default 10).
- **Sleep.** Every 15 s the agent counts the instance's open inbound TCP
  connections in the kernel's connection tracking table (handshake or
  established, destination = the instance's address and one of its TCP
  ports, without the probe mark). After `sleep_after_s` without any, a
  fresh count confirms it and the task is stopped: the container, its
  address, its network namespace and its image stay, the report says
  `sleeping`, health checks stop. An instance without a TCP port never
  sleeps (nothing could wake it).
- **Writable layer:** the overlay of an app container is mounted
  `volatile` (Linux 5.10 and later). Unmounting an overlay otherwise syncs
  the whole filesystem under it; on a node that is writing a lot this held
  one stop for 3 minutes in the dev cluster, and a wake waits for a stop
  in progress. The layer therefore does not survive a crash of the node.
  The kernel marks a volatile layer (`work/incompat/volatile`) and refuses
  to mount it again while the mark exists; the agent removes the mark when
  it deletes the task (an orderly unmount). A mark found at a start means
  the node went down with the layer mounted: the instance starts on an
  empty layer. Postgres and system containers are mounted as before.
- **Wake.** `POST /node/v1/instances/{id}/wake` on the overlay address
  (see "Wake API" below) starts the task and answers when the instance is
  ready as above, within 10 s. Concurrent wakes wait for the same start. A
  wake of a running instance answers at once and restarts its idle clock.
- **Memory pressure.** Before a wake starts a task, the agent compares
  `MemAvailable` with what the instance used last time (half its limit if
  unknown) plus a reserve (`wake_memory_reserve_bytes`, 64 MiB). If memory
  is short, the idle instance that may sleep (an app or a database with
  `sleep_after_s`) and has been idle longest is put to sleep first; the
  wake waits at most 2 s for the memory and then goes on in any case.
- **Cron.** Five fields, UTC, names and `*/n` steps, day-of-month OR
  day-of-week as in cron. The agent compares the current minute with the
  schedule and with the last minute it fired for, which it writes to disk
  before the run starts: never two runs for one minute, also across agent
  restarts. A due minute while a run is in progress is recorded as
  `skipped_overlap`. A run gets a fresh container (the previous one is
  kept until then, for its log), is stopped at `timeout_s` (default 900,
  state `timeout`) and ends as `succeeded` or `failed` with its exit code.
  Minutes missed while the agent was not running are not made up. The
  schedule starts with the first minute after the instance arrived.
  `app.runs` lists runs until a report that carried them was accepted (at
  most 20).
- **New container or in place.** The container's label holds a digest of
  image, command, args, `env`, `secret_env`, resources, ports, sandbox and
  `restart`. A new generation whose digest is the same converges in place
  (`hosts`, `isolation`, `sleep_after_s`, `health`, `schedule`,
  `stop_grace_s`, `image_pull`): the task keeps running. `hosts` is
  rewritten in the bind-mounted file (same inode), the firewall rules are
  replaced atomically. A different digest on the same id replaces the
  container break-before-make at the same address (the control plane does
  make-before-break with a new instance id).
- **Isolation** (`isolation`, see "Network"): nftables rules per instance,
  in place before the instance starts and kept until it is gone.
- **State.** `<state>/apps/<id>.json` (0600): generation, restart count,
  sleeping, one-off bookkeeping, last exit, failure times, last cron
  minute, unreported runs. No part of the spec.
- **Secrets.** `secret_env` is merged into the process environment in the
  OCI spec handed to containerd and exists in the cached desired state
  (0600); it is in no log, report, error message or state file of the
  agent. `Secret` values print as `<redacted>`.

`instance.run` starts a run of a cron instance now (`{ "started": true }`,
`false` while a run is in progress). `image.prune` removes every image
whose digest is not in `keep` and that no desired instance and no existing
container uses, and answers `{ "bytes_freed" }` (content store plus
unpacked snapshots).

### Wake API

`POST https://<overlay_address>:8491/node/v1/instances/{id}/wake`, TLS 1.3
with the node certificate, client certificate from the fleet CA required.
The SAN URI `urn:oxarium:service:<identity>:<uuid>` decides: `db-router`
may wake `postgres` instances, `http-router` may wake app instances,
every other combination (and every other certificate) gets `403`. Answers:
`200 { address, port, woke, duration_ms }` (`port`: 5432, or the app's
health port, else its first TCP port), `404 instance_not_found`,
`409 instance_not_wakeable` (stopped, failed, a cron instance, being
removed), `503 wake_timeout` (15 s for a database, 10 s for an app).

### Build instances (`kind: build`)

Contract: `fleet-protocol.md` "Build instances", `compute.md` "Limits of a
`build` instance". A build is a one-off app instance of the builder image
(`src/app/build.rs`, supervised by the app supervisor): it runs once per
generation, is never started twice, and ends `stopped` with `exit_code` in
the `app` block and the `build` block next to it.

- **Spec.** Checked field by field by hand: no error quotes a value of a
  secret field (`source.url`, a git `clone_url` and `token`, `push.token`,
  `build_env` values, `artifacts_url`), the spec is held as a secret, and
  it reaches the builder only as `spec.json`, never as environment or
  arguments. An unknown field is refused (`unsupported_field`).
- **Files.** `<run_dir>/build/<container>/` (0700, uid 1000) is mounted at
  `/run/oxarium/build` with `spec.json` (0400, uid 1000); the builder
  writes `status.json` there. `<build_dir>/<instance id>/` (0700, uid
  1000) is mounted at `/workspace` (executable: build steps run from it).
  Both are deleted with the instance. `run_dir` must be on a tmpfs
  (`/run` is on every systemd host).
- **Profile** (`BuilderProfile`): runc, uid/gid 1000, no capability held
  (the default bounding set stays, for the setuid `newuidmap` of BuildKit
  rootless), no seccomp filter and no AppArmor profile, `noNewPrivileges`
  off, masked and read-only `/proc` paths as for every container.
- **Limits.** `memory.max` = `memory_bytes`, no swap, `memory.oom.group`
  = 1, `pids.max` = `resources.pids`, `cpu.max` from `cpu_millis`,
  `cpu.weight` = `weights.cpu` (all in the OCI spec, set before the first
  process runs); `io.weight` = `weights.io` is written after the start and
  only logged when the I/O controller is not available. The CPU limit is
  not lifted at start, unlike for apps. At most `max_builds` builds run at
  a time; more stay `pending` with the message `queued: …`.
- **Ended by the agent:** `build_timeout` after `timeout_s` of wall time,
  `build_failed` (`no space left: …`) when the workspace holds more than
  `disk_bytes`, `build_out_of_memory` when the cgroup counted an OOM kill.
  The whole container is killed (SIGKILL to its PID 1).
- **Network.** The firewall rules of an isolated app with no router and no
  ingress: outside addresses only. No overlay, no instance or node
  address, no `169.254.0.0/16`, nothing inbound.
- **Report.** `status.json` is read every 2 s and at the end, as untrusted
  input: at most 64 KiB, no symlink, only the contract's fields and
  values, texts cut (detail 500 characters) and with the spec's secret
  values replaced. The two verdicts above are the agent's own; a builder
  that ends non-zero without a `failure` is reported as `build_failed`.
  Build output is in the instance's log like any other.

### Logs

Contract: `compute.md` "Logs". Nothing of an instance's output is kept in
the agent's memory beyond one read buffer.

- **Capture.** The shim appends to the two files above. Every second (twice
  a second while an instance is tailed) one blocking task reads what is new,
  cuts it into lines of at most 16 KiB and gives each line the time it was
  read (RFC 3339, nanoseconds, strictly increasing per instance). What was
  read is released at once with `fallocate(PUNCH_HOLE)`, so the file is the
  queue of unread output and takes no disk once read; after an agent
  restart reading resumes at the first data (`SEEK_DATA`), which neither
  loses nor repeats a line. A filesystem without hole punching gets the
  file truncated once it is read and larger than 1 MiB.
- **Limits.** 1 MiB of output per instance per minute is kept; what comes
  after is skipped unread and replaced by one `system` line
  `logs_dropped: N lines dropped (...)`, counted in the chunk's
  `dropped_lines`. A file that still holds 16 MiB of unread output (the
  agent was down, `max_log_bytes`) is emptied.
- **Chunks.** Lines go to a per-instance spool file as NDJSON
  (`{ts, stream, line}`). At 4 MiB or after 60 s (`log_chunk_seconds`) the
  spool is compressed (zstd, streaming, `ruzstd`) into
  `<state_dir>/logs/chunks/`. At most 64 MiB of chunks wait there; the
  oldest are dropped first.
- **Upload.** One chunk at a time: `POST /agent/v1/logs/chunks` →
  `{chunk_id, upload_url, headers}`, then `PUT` of the file to that URL
  (TLS 1.3, web PKI roots; the URL and headers are never logged). The id of
  an uploaded chunk is sent in `log_chunks` of every report until one is
  accepted, then the file is deleted. A failed request or upload is retried
  with a new grant (2 s to 5 min backoff); `400`, `404`, `410`, `413` and
  `422` from the control plane drop the chunk with one warning.
- **Live tail.** While `log_tails` of the desired state lists an instance
  with `until` in the future, new lines are also posted to
  `POST /agent/v1/logs/tail` (NDJSON with `instance_id`, one streamed
  request of at most 55 s, a new one after it; flushed with every read,
  i.e. at least twice a second). A full tail buffer drops tail lines, never
  holds up chunks.
- **`system` lines** come from the supervisors: `started`, `woke`,
  `slept`, `exited with code N`, `oom_killed: …`, and the notices above.
- The agent's own log never contains instance output.

### gVisor and the runsc shim

`containerd-shim-runsc-v1` (gVisor 20261130.0 and 20261207.3) connects the
workload's stdout and stderr to the files containerd names only when the
container is the *sandbox* container of the shim. It decides that from the
CRI annotation `io.kubernetes.cri.container-type`; without it the container
type is "unspecified", the shim starts the sandbox with its own temporary
pipe as stdio, Go closes that pipe 5 s later, and the workload dies at its
first write with `EPIPE` (exit 141). This is how the shim treats every
client that is not the CRI plugin, on any host: it was reproduced with
plain `ctr run --runtime io.containerd.runsc.v1` and is not a property of
the dev containers. The agent therefore sets
`io.kubernetes.cri.container-type: sandbox` in the OCI spec of every
`sandbox: gvisor` container.

A second property of gVisor: when a sandbox starts, runsc moves the
addresses and routes of the network namespace into its own network stack
and deletes them from the kernel interface. A container that is started
again (wake after sleep, restart after a crash, a cron run) would find the
interface bare and have no network. The app supervisor therefore gives a
gVisor container a new network namespace (CNI DEL and ADD, the same
address) before every start but the first; a runc container keeps its
namespace. Plain `kind: container` instances without any iteration-4 field
(system workloads, which run under runc) do not do this.

`dev/e2e-apps.sh` step 10 runs two apps under gVisor (health, isolation,
stdout and stderr in the log chunks, sleep and wake).

### The static server (`images/static/`)

`oxarium-static` is the base image of static services: one static binary
(crate `images/static`, std only plus `nix` for signals) on an empty root
filesystem, user 65532. It serves `/srv` on `$PORT` (default 8080): `GET`
and `HEAD`, content type by extension, `index.html` for a directory (a
directory without the final `/` redirects to it), no directory listing, no
dot-files except `.well-known`, nothing outside `/srv` (`..` is refused
with 400 before the filesystem is asked, and the resolved path, links
included, must be inside the root). It writes nothing, so the root
filesystem can be read-only, and it ends on SIGTERM after the responses in
flight. `OXARIUM_STATIC_SPA=1` answers paths without an extension that
name no file with `/index.html` (client-side routing; off by default).
`images/static/build.sh [registry]` builds (and pushes) it.

### The builder image (`builder/`, `images/builder/`)

`oxarium-builder` is the image of a `build` instance (contract:
`fleet-protocol.md` "Build instances", `compute.md` "Build"). It is
BuildKit rootless (`moby/buildkit:v0.35.2-rootless`, pinned by digest:
buildkitd, buildctl, rootlesskit, git) plus one static binary,
`oxarium-build` (crate `builder/`, no async runtime, no `unsafe`), and the
framework Dockerfile templates (`images/builder/templates/`). It replaces
the stand-in `dev/apps/builder-standin` and follows the same in-instance
contract: `spec.json` in, `status.json` out, `/workspace`, exit code.

What `oxarium-build` does, as PID 1 and uid 1000:

1. **Spec.** Reads `/run/oxarium/build/spec.json` and checks it again
   (the values become arguments of other programs): registry hosts,
   repositories and the deployment id have the characters a BuildKit
   option list cannot misread, URLs are http(s). No error quotes a value.
   Unknown fields are ignored (a newer control plane does not break an
   older image).
2. **Fetching.** `archive`: the `tar.zst` is downloaded (no redirects, at
   most 100 MiB), its SHA-256 compared, and unpacked entry by entry: only
   regular files, directories and links that stay inside; no absolute
   name, no `..`, nothing written through a link, no entry twice, the
   unpacked size bounded by `disk_bytes`. `git`: `git init`, `fetch
   --depth=1 origin <sha>`, `checkout`, and the commit id is compared. git
   reads one configuration file (0600, on the instance's tmpfs, deleted
   after the fetch) that holds the URL and the token (`Authorization:
   Basic x-access-token:<token>`, bound to the clone URL's host), allows
   only the URL's protocol, follows no redirect, runs no hook
   (`core.hooksPath=/dev/null`, no template) and never fetches
   submodules. `.git` is removed before anything is built.
3. **Detecting.** `oxarium.toml` (at most 64 KiB; an unknown key or a
   wrong type is `config_invalid` with the key) is merged with the spec's
   `services[]`: the file wins field by field, a service only in the file
   is built too and pushed to `<repository_prefix>/<name>`, no service
   anywhere means one service `web` at the root. Detection follows the
   contract's order. Every path of the repository (`root`, `dockerfile`,
   `output`, `migrations`, `seed`, `package.json`…) is resolved with its
   links and must end inside the checkout; a link out is refused or, for
   a detection signal, counts as absent.
4. **Building, pushing.** `rootlesskit buildkitd` with its state under
   `/workspace/.oxarium`, then one `buildctl build` per service, in name
   order: the template's Dockerfile (or the user's) with the service root
   as context, `type=image,push=true` to `<repository>:d-<deployment id>`,
   and with `cache: true` import from and export to
   `<repository>:buildcache` (`mode=max`). The registry credentials are a
   Docker `config.json` (0600) and the `build_env` values a BuildKit
   secret file (`oxarium_build_env`, `KEY='value'` lines, the id the CLI's
   templates use), both in `/run/oxarium/build/.secrets` (the tmpfs;
   removed at the end). A service whose `oxarium.toml` entry has
   `build_env` sees only the variables it lists. After the push the
   registry is asked for the manifest under the reported digest (token
   or basic authentication as the registry asks): its bytes must hash to
   that digest, and `image_bytes` is the compressed size it lists
   (configuration and layers). More than `max_image_bytes` is
   `build_failed` (`image_too_large: …`).
5. **Done.** The artefact archive (`result.json`, and from the source
   `oxarium.toml`, `migrations/*.sql` in name order and `seed.sql`; at
   most 2 MiB) is `PUT` to `artifacts_url`, then `status.json` says
   `done` and the exit code is 0. After a failure the archive is uploaded
   best effort with the failed result.

- **Status.** `status.json` is written to a temporary file in the same
  directory and renamed. Service states: `pending`, `building`,
  `succeeded`, `failed`. Exit codes: 2 `config_invalid`, 3
  `detection_failed`, 4 `start_command_required`, 5 `source_fetch_failed`,
  6 `build_failed`, 7 `build_out_of_memory`, 8 `build_timeout`.
- **Log.** Everything printed (its own lines and the output of git,
  buildkitd and buildctl) passes a filter that replaces the spec's secret
  values (the token and its Basic form, the URLs and their query values,
  `build_env` values of 4 bytes and more) and drops control characters.
- **Limits.** A watchdog ends the build a few seconds before `timeout_s`
  (`build_timeout`); the agent's own limit stays the authority. When
  `buildctl` fails and the cgroup's `memory.events` counted an `oom_kill`
  meanwhile, the failure is `build_out_of_memory` (with
  `memory.oom.group` the agent sees it first); `no space left on device`
  in the output becomes `build_failed` (`no space left: …`).
- **Plain-HTTP registries** exist only in development. The spec cannot
  ask for one: the image is built with the list
  (`HTTP_REGISTRIES=regauth:5000 images/builder/build.sh`, stored as
  `OXARIUM_BUILD_HTTP_REGISTRIES`), which is empty in a release image.

Templates (`images/builder/templates/<builder>/Dockerfile`, base images
pinned by digest, the same Node and Alpine digests as the CLI's
templates; all end in a non-root user and listen on `$PORT`):

| Builder | Build | Runtime image | Start |
| --- | --- | --- | --- |
| `static` | none; context is `output` (default the root) | `static_base` | — |
| `vite` | install by lockfile, `build` or `npm run build` | `static_base` with `output` (default `dist`) | — |
| `nextjs` | install by lockfile, `build` or `npm run build` (standalone) | Alpine + the node binary, uid 10001 | `node server.js` |
| `node` | install by lockfile, `build` or the build script if present, dev dependencies pruned | Alpine + the node binary, uid 10001 | `start`, else the `start` script |
| `bun` | `bun install --frozen-lockfile`, `build` or the build script | the bun image, uid 10001 | `start`, else the `start` script |
| `go` | `go build` of the main package in the root (`CGO_ENABLED=0`) | Alpine, uid 10001 | `start`, else `/app/server` |
| `rust` | `cargo build --release`, the one binary of `target/release` | Alpine, uid 10001 | `start`, else `/app/server` |
| `python` | venv, `requirements.txt` or `pip install .`, then `build` | `python:3.14-slim`, uid 10001 | `start` (required) |
| `dockerfile` | the user's Dockerfile, context the service root | its own | its `CMD` |

Built and started by `dev/e2e-builder.sh` (2026-12-12; each image
answers on `$PORT` as a non-root user): `static`; `node` (a package
without dependencies, and the CLI's Hono template with `npm ci`); `vite`
(the CLI's template); `go`, `rust`, `python` and `bun` (small programs
without dependencies; `bun` with the builder named, because bun keeps no
lockfile for such a package); `nextjs` (the CLI's template, `npm ci`
and `next build` to the standalone server). The `dockerfile` builder ran
in the timeout and probe cases. Not run: the pnpm and yarn branches of the
install step, `pip install .` from a `pyproject.toml`, a Go or Rust
program with dependencies, and `build`/`output` overrides other than in
the unit tests.

The start command is stored in the image (`OXARIUM_START`) and read by
the shell at start (`eval "exec $OXARIUM_START"`), so quotes and `$PORT`
in it work. `build`, `start`, `output` and `port` reach a template as
build arguments, one argument each, never through a shell of the builder.
`go` and `rust` do not take `build`, `nextjs` does not take `start`
(`config_invalid` says so). Not implemented: the language version from
`.node-version`, `engines`, `go.mod`, `rust-toolchain.toml`,
`.python-version` (each template has one pinned version), and monorepo
workspaces whose lockfile is above the service root.

`images/builder/build.sh [registry]` builds (and pushes) the image;
`dev/e2e-builder.sh` runs it against a local `registry:3` (see Tests).

What a hostile build can and cannot do. Its steps run in BuildKit's
containers as root of a user namespace that maps to uid 1000 of the
instance, without a process sandbox (`--oci-worker-no-process-sandbox`,
which the contract requires): they see the instance's processes in
`/proc`, and they can signal those of the same uid (ending their own
build). They cannot read the other processes' files, environment or
memory: `dev/e2e-builder.sh` step 4 runs such a step and finds only its
own shell readable, so `spec.json`, the registry credentials and the
variables a service does not list stay out of reach. That was measured on
a host with `kernel.yama.ptrace_scope` 1; the refusal should come from
the kernel's capability check across user namespaces, which does not
depend on that setting, but a host with 0 was not tested.
What a build does receive by design is its own `build_env` variables, and
BuildKit pulls and pushes with the project's token on its behalf.

Readings of the contract, and what the control plane and the agent must
provide (none of it is in the contract's text):

1. **`static_base` must be pullable with the build's token.** The token
   allows the repositories under `repository_prefix` only, and "nothing
   is public". Either the token service also grants `pull` on the static
   base's repository to `oxa-build`, or that one repository is
   anonymous-pull. The builder uses whatever the registry accepts.
2. **Image size is checked after the push.** BuildKit pushes while it
   exports; the builder then reads the manifest and fails with
   `image_too_large`. The oversized image stays in the registry under
   `d-<deployment id>` until retention removes it (no deployment
   references it). Checking before the push would need a second copy of
   the image in the workspace.
3. **Tag.** Images are pushed as `<repository>:d-<deployment id>`, so
   `deployment_id` must be a valid tag (lowercase letters, digits,
   dashes; a UUID is).
4. **`build_env` of the spec is one map for all services.** A service
   whose `oxarium.toml` entry has `build_env = [...]` gets only those
   keys; a service without the key in the file (or without a file) gets
   the whole map. If the control plane cannot read the file before the
   build (git sources), it has to send every non-managed variable and
   rely on this filter; a service that lists nothing then sees them all.
   A per-service `build_env` list in the spec's `services[]` would close
   that.
5. **Git token.** Sent as HTTP Basic with user `x-access-token` (what
   GitHub App installation tokens expect) to the clone URL's host only.
   A clone URL with credentials in it works without `token`.
6. **Artefact upload.** `PUT` with `Content-Type: application/zstd` and
   no other header; a presigned URL that signs other headers will refuse
   it. The archive is also uploaded (best effort) when the build failed.
7. **Service states** in `status.json`: `pending`, `building`,
   `succeeded`, `failed` (the contract shows `succeeded` only). The
   services not reached after a failure stay `pending`.
8. **Start commands.** `nextjs` reports `node server.js` (standalone
   output, as the CLI's template), not the table's `next start -p $PORT`.
   The CLI's node template starts with `exec ${OXARIUM_START}`, which
   neither expands `$PORT` nor keeps quotes; the builder's templates use
   `eval "exec $OXARIUM_START"`.
9. **Plain HTTP** to a registry is a property of the image, not of the
   spec (see above). The dev stack's builder image must be built with
   `HTTP_REGISTRIES=<registry host:port>`; source and artefact URLs may
   be `http://` as the agent already allows.
10. **Language versions** are fixed per template (Node 24, Go 1.26, Rust
    1.100, Python 3.14, Bun 1.3); the files the contract lists are not
    read yet.
11. **From the agent:** `/run/oxarium/build` writable by uid 1000 (the
    builder keeps its credentials in `.secrets/` there, on the tmpfs, and
    removes them), `/workspace` executable, the root filesystem writable
    or not (nothing is written outside the two mounts), DNS and outbound
    access to the registry, the source host and the package registries
    and Docker Hub (base images of the templates). `dev/e2e-apps.sh`
    still runs the stand-in image; this image was not run under the
    agent's containerd profile yet, only under Docker with the same
    settings (uid 1000, no capability held, no seccomp, no AppArmor,
    `memory.max` without swap).

### Storage drivers

- `dir` (default): one directory per volume under `storage.dir`, owned by
  the workload's user; usage from a directory walk (no symlinks, one
  filesystem) every 60 s.
- `zfs`: one dataset per volume under `zfs_parent` (`quota`, `compression=zstd`,
  `atime=off`, `recordsize=16k`), destroyed only by
  `volume.delete`. The `zfs` CLI sits behind a trait; the unit tests mock it.
  It has not run against a real pool yet.
- Volumes are reported in `volumes[]` (`id`, `instance_id`, `used_bytes`,
  `quota_bytes`); `volume.delete` refuses a volume that is attached.
- `storage/disk.rs`: the start-up disk check and the 85 % usage warning (see
  "How a real server joins").

### System workloads (`network: host`, `identity`)

A container instance with `network: host` shares the node's network
namespace (no address; its own UTS namespace, hostname = container id);
its `host_ports` are opened in nftables on the
given interface (`overlay`, `advertise`, `loopback`) for `allow_from` only.
With `identity` (e.g. `db-router`) the agent generates a P-256 key, gets a
service certificate from `POST /agent/v1/instances/{id}/certificate`,
renews it at `renew_after` (same key) and mounts
`/run/oxarium/identity/{key,cert,ca}.pem` read-only; the workload gets
`OXARIUM_NODE_ID`, `OXARIUM_INSTANCE_ID`, `OXARIUM_OVERLAY_ADDRESS`,
`OXARIUM_ADVERTISE_ADDRESS`, `OXARIUM_CONTROL_PLANE_URL` and
`OXARIUM_IDENTITY_DIR`.

The system workload with identity `http-router` (uid 65532, binds 80 and
443) is started with `CAP_NET_BIND_SERVICE` in its ambient and inheritable
sets and nothing else there; no other workload, and no tenant container,
has an ambient capability. `RLIMIT_NOFILE` is 65536 for every container.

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
| `[storage] driver` | `OXARIUM_NODE_STORAGE_DRIVER` | `dir` (`dir` or `zfs`) |
| `[storage] zfs_parent` | `OXARIUM_NODE_STORAGE_ZFS_PARENT` | — (required for `zfs`, e.g. `tank/oxarium`) |
| `[storage] dir` (alias `storage_dir`) | `OXARIUM_NODE_STORAGE_DIR` | `/var/lib/oxarium-node/volumes` (`zfs`: mount root of the datasets) |
| `wake_port` | — | `8491` (`0` disables the wake API) |
| `wake_memory_reserve_bytes` | `OXARIUM_NODE_WAKE_MEMORY_RESERVE_BYTES` | 64 MiB (memory kept free when an instance wakes) |
| `insecure_registries` (dev only) | `OXARIUM_NODE_INSECURE_REGISTRIES` (comma list) | — (`host:port` pulled over plain HTTP) |
| `build_dir` | `OXARIUM_NODE_BUILD_DIR` | `/var/lib/oxarium-node/builds` (workspaces of `build` instances) |
| `max_builds` | `OXARIUM_NODE_MAX_BUILDS` | `2` (1 to 16; `build` instances running at the same time) |
| `backup_disk_rate_limit` | `OXARIUM_NODE_BACKUP_DISK_RATE_LIMIT` | 64 MiB (bytes/s a base backup reads; `0` = no limit; WAL archiving is never limited) |
| `backup_network_rate_limit` | `OXARIUM_NODE_BACKUP_NETWORK_RATE_LIMIT` | 32 MiB (bytes/s a base backup uploads; `0` = no limit) |
| `log_chunk_seconds` | `OXARIUM_NODE_LOG_CHUNK_SECONDS` | `60` (1 to 60; age at which a log chunk is closed) |
| `insecure_upload_hosts` (dev only) | `OXARIUM_NODE_INSECURE_UPLOAD_HOSTS` (comma list) | — (`host[:port]` log chunks may be uploaded to over plain HTTP) |
| `instance_hosts` (dev only) | `OXARIUM_NODE_INSTANCE_HOSTS` (comma list of `name=IPv4`) | — (extra `/etc/hosts` entries for instances) |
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

**Database storage must be local SSD or NVMe.** Tenant databases run with
small `shared_buffers` (32 MB on the free tier), so most reads miss Postgres'
cache and go to disk: about 50 µs each on local NVMe, 0.25–1 ms on network
block storage (cloud volumes, Ceph/RBD, iSCSI, NBD), more on spinning disks.
Put `storage.dir` (or the ZFS pool of `storage.zfs_parent`) on a local
solid-state disk, and keep that filesystem below 80 % full: SSDs and ZFS slow
down sharply near full. At start-up the agent names the disks behind the
volumes and warns when one is rotational, looks network-attached (NBD, RBD,
iSCSI, EBS/Persistent Disk models) or is a virtio/Xen disk whose backing it
cannot see; every 5 minutes it warns when the volumes' filesystem is over
85 % full.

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

## The whole platform on one server (`dist/selfhost/`)

`dist/selfhost/oxarium-install` installs a complete self-host Oxarium on one
server (design: `contract/self-host.md`): control-plane Postgres 18 (PGDG,
tuned for 1 GB), the backend as `oxarium-backend.service` with three systemd
socket units (`api`, `agent`, `auth`), containerd, runc, CNI and gVisor from
the pinned downloads above, and this agent joined as the one `system` node. The
dashboard and API are published through the HTTP router (platform service
`console`), so ports 80 and 443 belong to the edge. It prints the first-run
owner setup link.

```sh
sudo ./selfhost/oxarium-install install --domain example.com --from <release dir> \
  --tls-cert fullchain.pem --tls-key key.pem      # or: --tls self-signed
  # optional: --s3-endpoint https://<account>.r2.cloudflarestorage.com --s3-bucket oxarium
  #   --s3-region auto --s3-path-style --s3-access-key-id <id> --s3-secret-access-key-file <file>
  #   [--s3-prefix <segments/>]; --smtp-url-file <file> --mail-from "Oxarium <no-reply@…>";
  #   --public-port <port> when 443 is forwarded from another port; --sandbox runc
sudo oxarium-install upgrade --from <newer release>   # no refused connections
sudo oxarium-install rollback | status | uninstall [--purge]
```

Without object storage, databases run without backups, WAL archive or
restore (the platform says "storage not configured"); without SMTP, sign-in
codes and invitations are not mailed (the owner signs in with a password).
Under 2 GB of memory the installer sets 128/256 MB database and app tiers so a
database, the Workspace DB and an app fit next to the control plane.

`dist/selfhost/make-release.sh` assembles a release directory from built
binaries, the dashboard build and digest-pinned image references; CI publishes
it as `oxarium-<version>-linux-amd64.tar.gz` with `SHA256SUMS`
(`install --version <v>` downloads and checks it).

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
dev/e2e-postgres.sh   # managed Postgres: data plane, 5 nodes, 12 scenarios + measurements
dev/e2e-apps.sh       # app instances: its own project `oxarium-apps-e2e`, 3 nodes, a registry, 9 scenarios
```

**Managed Postgres (iteration 3).** `dev/compose.dataplane.yaml` (project
`oxarium-dataplane`, network `oxarium_default`) runs the dev registry
`oxarium-registry` (`127.0.0.1:5490`) and the S3 store `oxarium-s3`
(SeaweedFS, `127.0.0.1:9490`, dev credentials in `dev/dataplane/s3.json`).
`images/postgres/build.sh` builds the Postgres image and pushes it to the dev
registry (prints `oxarium/postgres:18.7-1@sha256:…`). `dev/compose.postgres.yaml`
adds the `db` (pool `db-free`) and `edge` (pool `edge`) nodes, attaches
every node to `oxarium_default`, lets nodes pull from the dev registry over
HTTP (`OXARIUM_NODE_INSECURE_REGISTRIES`) and gives instances an
`/etc/hosts` entry for `oxarium-s3` (`OXARIUM_NODE_INSTANCE_HOSTS`).
`dev/e2e-postgres.sh` starts the data plane if it is not running (and
removes it afterwards only then), uses a fresh bucket per run, and covers
create, isolation, extensions, sleep/wake (50 sleeping databases), PITR,
move, volumes, quota, the db-router system workload, system migrations,
agent restart and secret leaks. `SKIP_BUILD=1`, `SLEEPERS=n`, `KEEP=1` and
`KEEP_ON_FAIL=1` adjust it. The wake benchmark waits (up to 5 minutes) for
the disk to settle after the 50 initialisations. A `503 wake_timeout` is
retried like a router would (every database must wake); wake latency
against the 1.5 s target and timeouts are reported as warnings with the
host's I/O pressure, since the target is for production disks, not a shared
dev host.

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

**Integration against the real control plane.** `dev/integration.sh` runs
everything in a compose project of its own, `oxarium-int`
(`dev/compose.int.yaml` layered over `../backend/compose.yaml`): the real
backend with its own Postgres and fresh random secrets, the real
`oxarium-router` (built from `../router`), the `oxarium-postgres` image, an
OCI registry, an S3 store and six "server" containers (`node1`-`node3`
compute, `db` db-free, `dbp` db-paid, `edge`). No fake control plane. Host
ports: `127.0.0.1:8580` (API), `8590` (agents), `5580` (Postgres), `5590`
(registry; `5591` for the token-checking front of the compute scenarios). The development stack (compose project `oxarium`, ports
8480/8490/5480) is never touched.

```sh
dev/integration.sh                  # build, every scenario, tear down
SCENARIOS=fleet dev/integration.sh  # iteration 2 only
SCENARIOS=db dev/integration.sh     # iteration 3 only
KEEP=1 dev/integration.sh           # leave the stack; dev/int-stack.sh down removes it
REUSE=1 SCENARIOS=db SKIP="D3 D4 D5" dev/integration.sh   # rerun parts on a kept stack
SCENARIOS=apps dev/integration.sh   # iteration 4 only (compute; not part of the default)
REUSE=1 KEEP=1 SCENARIOS=apps ONLY="A3 A4" dev/integration.sh   # rerun some of them
```

- *Fleet (iteration 2):* first-run setup with TOTP, join tokens from the admin
  API (reused token and wrong CA pin rejected, the token not sent), mesh =
  desired-state peers, a digest-pinned system workload spread over two nodes
  and reached over WireGuard, `instance.restart` exactly once, certificate
  renewal, node failure (agent frozen: `suspect` → `down` → rescheduled; on
  return the stale instance is stopped), cordon/uncordon, drain
  (make-before-break) and removal (fenced, exit code 3, peers drop it).
- *Compute (iteration 4, `dev/int-apps.sh` and `dev/int-apps-scenarios.sh`,
  `SCENARIOS=apps`):* the control plane with compute on (`APPS_DOMAIN`, a
  wildcard certificate made at run time, `COMPUTE_SANDBOX=runc`), the real
  `oxarium-http-router` (built from `../http-router`) on `edge`, `node1` and
  `node2` as compute nodes, `node3` as the builder node running the real
  builder image, the `oxa` CLI built from `../cli`, and a second registry
  front (`regauth`, host port 5591) that checks the control plane's tokens.
  Three containers and the nodes have fixed addresses in `172.30.158.0/24`
  (`INT_NET_PREFIX`): the host and build instances have no Docker DNS.
  Scenarios: A1 deploy by the CLI (`oxa deploy --image`, images built from
  the template's Dockerfiles), A2 deploy by the on-platform build (source
  upload → `build` instance → registry → release), A3 timed wakes through
  the router (`WAKES`, default 20) and the requests right behind a wake,
  A4 rollback, A5 requests during a release, A6 preview environment, A7 logs
  (query, live tail, build output), A8 a token's production deploy held for
  approval, A9 isolation between two projects, A10 HTTPS with the wildcard
  certificate, A11 a build over its memory limit, A12 memory at rest, A13
  (`NEXTJS=1`) the nextjs template through the build path. Every scenario
  reports PASS, FAIL or NOT RUN with its reason; a failure does not stop the
  others. `dev/int-token-shim.js` is started only when A2 fails on the token
  endpoint's `POST` (see the file), and what ran behind it says so.
- *Databases (iteration 3, `dev/int-db.sh`):*
  - D1 the router runs on `edge` with its three listeners and loads routes;
  - D2 create a database, log in through the router with temporary
    `app` / `migration` / `readonly` logins, console, schema, extension;
  - D3 no public endpoint: Postgres reachable from the router's node only, a
    full TCP scan of the nodes from outside the overlay finds only the
    router's `control` listener, which demands a client certificate;
  - D4 sleep after idle, wake by a client connection and by a console query;
  - D5 PITR drill for a project database and the Workspace DB: free → paid
    (move to `db-paid`), base backup, rows before and after T, restore to T
    in place, exactly the rows before T, same ref and logins;
  - D6 `SLEEPERS` (50) sleeping databases on one node woken one by one
    through the router, p95 against the 1.5 s target (`WAKE_ENFORCE=0`
    reports without failing), with the host's CPU and I/O pressure;
  - D7 no secrets in logs or listings.

`dev/int-stack.sh up|join|info|down` starts the same stack on its own, for
the test suites of other repositories: `STACK=int ../cli/scripts/e2e.sh` and
`STACK=int ../dashboard/scripts/integration.sh` run their database scenarios
against it.

The scheduler does not overcommit CPU, so the stack sets
`DB_FREE_CPU_MILLIS=50` to let 50 free databases share one 4-core dev node
(the default 250 m allows 16).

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
- `dev/e2e-postgres.sh`: managed Postgres on the same dev fleet (see "Dev
  cluster"). The ZFS driver is covered by unit tests with a mocked `zfs`
  command only.
- `dev/integration.sh`: the same dev nodes against the real control plane
  (`../backend`), see "Dev cluster".
- `tests/apps.rs`: the app supervisor against the in-memory drivers
  (secrets and pull token, hosts in place, replacement, crash backoff and
  crash loop on a paused clock, OOM, one-offs, health checks, sleep and
  wake, memory pressure, cron minutes, overlap, timeout, `instance.run`;
  build instances: profile and files, queueing, the builder's status, the
  three limits, a secret in `status.json`).
- `tests/logs.rs`: the log pipeline with the real agent against the fake
  control plane, whose admin listener stands in for the bucket: chunk
  request, upload and confirmation, a refused chunk, a storage outage, the
  live tail inside one request, an agent restart without loss or repeats,
  nothing of the output in the agent's own log.
- `dev/e2e-apps.sh`: app instances on real containerd, in a compose
  project and network of its own (`oxarium-apps-e2e`; host ports
  127.0.0.1:18791 and 127.0.0.1:15790 only). Two compute nodes, an edge
  node whose system workload with identity `http-router` stands in for the
  HTTP router, and a registry that runs twice on one volume: open for
  pushes from the host, and with token authentication (RS256 tokens the
  script signs) for the nodes. Scenarios: 1 start with a token pull,
  `secret_env`, `hosts`; 2 isolation in both directions; 3 sleep, the wake
  API with the router's certificate (other certificates 403), coalescing
  and the timed wakes; 4 the memory-pressure rule; 5 one-offs, crash loop,
  OOM; 6 the static image; 7 cron and `instance.run`; 8 agent restart and
  `image.prune`; 9 logs (chunks, the 1 MiB/min limit, a storage outage, the
  live tail); 10 gVisor; 11 build instances with a stand-in builder image
  (`dev/apps/builder-standin`, a shell script that follows the
  spec.json/status.json contract and builds nothing); 12 agent memory and
  secrets.
- `cargo test -p oxarium-build`: the builder's unit tests (spec parsing
  and its errors without secrets, `oxarium.toml` strictness, precedence
  of file over spec, detection order, path resolution against links out
  of the checkout, tar entries that try to leave the root, git
  configuration, BuildKit arguments, redaction, status and artefact
  files).
- `dev/e2e-builder.sh`: the builder image with real containers, all
  named `oxarium-builder-test-*` on a network of their own (one host
  port, 127.0.0.1:55190, the registry). A `registry:3`, a file server for
  the source archives and the artefact upload, a git server (busybox
  httpd with basic authentication in front of `git http-backend`), and
  the image run as the agent runs it (uid 1000, no capability held, no
  seccomp, no AppArmor, memory limit without swap). Steps: 1 a static
  site (the registry's digest for the tag equals `status.json`, the
  artefact archive, the pushed image serves the files as uid 65532);
  2 a Node service that exists only in `oxarium.toml`, with migrations,
  a seed and a build variable (repository under the prefix, `image_bytes`
  equals the manifest, archive content, the image runs as uid 10001 with
  its start command intact, no secret in image history, configuration,
  root filesystem, logs, status or artefacts); 3 a build over a 160 MiB
  limit (`build_out_of_memory`, everything else keeps running); 4
  timeout, no framework, a link out of the archive, an archive that
  writes to `../`, a hostile build step looking for the spec through
  `/proc`, a wrong checksum; 5 a git commit over smart HTTP with a token
  (wrong token, a link out of the checkout used as a service root, a
  submodule on another host that is never fetched, no `.git` in the
  image); 6 BuildKit idle; 7 (`TEMPLATES="go python …"`) the framework
  templates, built and started.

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
| Open connections per instance | `netlink-sys` 0.9 (rust-netlink org), a ctnetlink dump parsed by hand (`network/conntrack.rs`) | the one view that covers runc and gVisor without entering the sandbox; no `conntrack` binary, no extra crate for a 150-line parser. |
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
   only on `oxarium0`/`oxarium-br0` (anti-spoofing). On `oxarium0` the node
   accepts only ICMP, the wake API (from the overlay range) and listed
   `host_ports`; everything else arriving over the overlay is dropped. A
   listed host port is also closed on every interface it is not listed for
   (`lo` excepted), so a workload bound to all addresses is not exposed on
   the public interface. The agent does not close the host's other ports
   on the advertise interface (SSH and the like are the operator's).
3. **Peer validation:** a peer's `allowed_ips` must lie inside the overlay or
   instance ranges, may not overlap other peers or cover this node's own
   addresses; such peers are dropped (others kept).
4. **Certificate renewal keeps the key** (rotation is allowed, not required).
5. **Instance kinds other than `container` and `postgres`** are reported
   `failed` `unsupported_kind`; malformed specs `failed` `invalid_spec: …`.
6. **Postgres (iteration 3):**
   - `sleep_after_s` is accepted from 10 s (the admin API's minimum is 60;
     the e2e test uses 10 s). `null` never sleeps.
   - `backup: null` sets `archive_command = '/bin/true'` (WAL recycled, no
     PITR, `backups: []`).
   - Over quota the agent terminates **all** tenant sessions (`app`,
     `migration`, `readonly`, project roles), not only `app`; the read-only
     state is a default a session can override, so the `dir` quota is soft
     (see SECURITY.md).
   - Extensions are created in schema `extensions`, which is on the
     database's `search_path` (`"$user", public, extensions`).
   - WAL-G reads a JSON config file in the volume's `secrets/` (0600, uid
     999) instead of environment variables, so no secret is in the
     container spec stored by containerd.
   - A restore from another database's prefix (`init.from_prefix`) decrypts
     with this spec's `backup.encryption_key`: source and target must share
     the key (the spec has no separate source key).
   - Operations of one database run in its supervisor task, in order with
     its convergence. Base backups are the exception: they run as their own
     task, so convergence and other operations go on meanwhile; a
     `postgres.backup` while one runs is answered when it ends.
   - At most four new clusters initialise at once per node; the others
     report `pending` ("waiting for an initialisation slot"). Wakes and
     restarts are not limited.

7. **App instances (iteration 4):**
   - `image_pull.token` is used as it is, as `Authorization: Bearer` for
     the registry of the image; `image_pull.registry` must be the image's
     registry (`host[:port]`), otherwise the spec is invalid. The agent
     does not talk to a token endpoint.
   - `sleep_after_s` is accepted from 10 s to 7 days; `stop_grace_s` 1–600
     (default 10); `health.start_timeout_s` 1–3600 (default 60);
     `schedule.timeout_s` 1–3600 (default 900).
   - The app fields need `network: bridge` and no `identity`: a system
     workload cannot carry them (invalid spec).
   - A generation change of the same instance id whose image, command,
     args, `env`, `secret_env`, resources, ports, sandbox or `restart`
     changed replaces the container in place, break-before-make, at the
     same address (the contract expects such changes under a new id).
   - Crash loop: the instance is reported `failed` (`crash_loop: …`) and
     still restarted every 60 s; it leaves `failed` after 60 s of running.
     Between single failures it reports `starting` with the reason.
   - A cron instance reports `running` between runs and `stopped` only when
     the desired state says so. `restart`, `sleep_after_s` and `health`
     have no effect on it. The first run is for the first due minute after
     the instance arrived; missed minutes are not made up.
   - Isolation is stricter than "different groups never reach each other":
     besides the group rule, no instance with `isolation` reaches any
     instance or node address directly, whatever the group (only its
     routers). All IPv6 on the instance bridge is dropped (instances have
     no IPv6 address).
   - The idle rule counts connections in the kernel's connection tracking
     table. A client that vanished without closing counts until the
     kernel's timeout (or the app's keep-alive) ends the entry; requests
     that open and close between two counts are not seen (a router that
     wakes the instance resets the idle clock through the wake API).
   - `secret_env` reaches the container through the OCI spec, which
     containerd stores (root only) like every container's environment.
   - The root filesystem of an app container is writable; the spec has no
     field to ask for a read-only one.
   - Builds: the workspace is a directory, not a volume of the storage
     driver; `disk_bytes` is enforced by measuring it every 5 s and ending
     the build, so a build can overshoot by what it writes in 5 s. A hard
     cap needs a filesystem quota (ZFS dataset, project quota).
   - Builds: "concurrent builds per node" is enforced by the agent's
     `max_builds` (default 2), not taken from the pool; the control plane
     should not list more than the pool allows anyway. The "available
     memory" check before a build starts is left to the control plane.
   - Builds: a workspace whose instance disappeared from the desired state
     while its container was already gone and the agent was down is not
     found again (nothing lists `build_dir` at start).
   - Builds: BuildKit rootless needs unprivileged user namespaces. Ubuntu
     23.10 and later restrict them by default
     (`kernel.apparmor_restrict_unprivileged_userns=1`); such a host needs
     that sysctl set to 0 (or an AppArmor profile for the builder), which
     the agent neither checks nor changes.
   - Logs: a line's `ts` is the time the agent read it (at most 1 s after
     it was written while the agent runs), not the time of the write: the
     shim's files carry no timestamps. Lines of the two streams read in the
     same second are ordered stdout first.
   - Logs: `bytes` of a chunk request is the size of the compressed object
     (what the `PUT` sends); the contract does not say which size is meant.
   - Logs: `dropped_lines` is exact for lines the agent read and
     estimated (bytes / 128) for output skipped unread during a flood.
   - Logs: chunks are not fsynced; a power loss can lose the last minute.
     Uploads require TLS 1.3 and a certificate from the web PKI.
   - `image.prune` and the agent's own image collection (every 10 minutes,
     images no desired instance uses) both exist; `bytes_freed` counts only
     what the operation itself removed.

## What the backend must match

- The agent listener must send the **fleet CA in its certificate chain**
  (leaf + CA); the pin is checked against a certificate in the presented chain.
- Node certificates: `CN=<node_id>`, SAN URI `urn:oxarium:node:<node_id>`,
  issued for the CSR's key, EKU clientAuth and serverAuth (the wake API
  serves it). `ca_pem` in the join answer must be the pinned CA.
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
- Service certificates (`POST /agent/v1/instances/{id}/certificate`, body
  `{csr_pem}`, answer `{certificate_pem, ca_pem, renew_after}`): issued for
  the CSR's key, SAN URI `urn:oxarium:service:<identity>:<instance id>`,
  no DNS name, EKU clientAuth and serverAuth, only for instances of the
  calling node whose spec has `identity`. The agent checks SAN and key
  before installing it.
- The db-router calls the wake API with `POST {}` and a client certificate
  with SAN `urn:oxarium:service:db-router:<id>`; it must verify the server
  certificate against the fleet CA and SAN `urn:oxarium:node:<node_id>`
  (the router in `../router` does).
- App instances (`kind: "container"`):
  - `image` by digest; `image_pull: { registry, token }` with `registry`
    equal to the image's registry (`host[:port]`) and a `token` the
    registry accepts as `Authorization: Bearer` for pulling that
    repository (≤ 16 KiB; characters of a JWT). It is used when the node
    pulls: on first start, after `image.prune` or a new node, so it must be
    valid then; a sleeping or running instance needs none.
  - `secret_env`: an object of strings; a name may not also be in `env`.
  - Unknown members of the spec are an `invalid_spec` (the instance fails
    alone).
  - `ports`: the first TCP port (or `health.port`) is where a wake sends
    the client; an instance with `sleep_after_s` needs a TCP port.
  - `health`: `{ http_path | null, port, interval_s, timeout_s,
    failure_threshold, start_timeout_s }`; `http_path: null` is a TCP
    check.
  - `isolation`: `group` 1–64 characters of `[A-Za-z0-9._:-]`,
    `ingress_from` ≤ 64 CIDRs, `egress_routers` ≤ 16 IPv4 addresses.
    Routers must listen on 80 (HTTP) and 5432 (databases) on those
    addresses; `ingress_from` must cover the addresses the HTTP router
    connects from (its node's overlay address).
  - `hosts`: ≤ 64 lower-case names → IPv4 addresses.
  - `schedule`: `{ cron, timeout_s }`, five fields, UTC.
  - To change `env`, `secret_env`, `image`, `resources`, `ports` or
    `sandbox`, list a new instance id and remove the old one after the
    routes moved (the agent replaces a same-id instance break-before-make).
  - `desired_state: "stopped"` stops the task and keeps the container.
- App reports: `state` is `pending`, `pulling`, `starting`, `running`,
  `sleeping`, `stopping`, `stopped` or `failed`; `message` starts with
  `image_pull_failed`, `crash_loop`, `start_timeout`, `unhealthy`,
  `sandbox_unavailable`, `invalid_spec` or describes the last exit. The
  `app` block is in every report of an app instance; `runs` only for cron
  instances. A finished run is listed until a report that contained it got
  a `2xx`; record runs by `(instance, scheduled_for, state)` and expect to
  see one more than once if an answer was lost. A manual run
  (`instance.run`) has the second it started as `scheduled_for`.
  Connection counts and usage numbers do not trigger a report of their
  own; they travel with the next periodic one.
- The HTTP router calls the wake API with `POST {}` and a client
  certificate with SAN `urn:oxarium:service:http-router:<id>`, for app
  instances only, and should call it for every request to an instance it
  believes asleep or has not used for a while: the call is what resets the
  instance's idle clock. `409 instance_not_wakeable` means the instance is
  stopped, failed or a cron instance: do not retry it.
- `instance.run { instance_id }` → `{ started }`; fails with
  `not_a_cron_instance`, `instance_not_found`, `instance_not_running`
  (desired state stopped) or `instance_not_ready` (image not pulled yet).
  `image.prune { keep: ["sha256:…"] }` → `{ bytes_freed }`.
  `instance.restart` works for app services (not for one-offs or cron
  instances: `instance_not_running`).
- Postgres operation params: `postgres.backup {instance_id}` → result
  `{backup}`; `postgres.system_migration {instance_id, name, sql}` →
  `{applied}`; `postgres.extension_drop {instance_id, name}` (fails with
  `extension_in_use` when objects depend on it); `volume.delete
  {volume_id}` (fails `volume_attached` while an instance uses it).
- The agent creates `_platform.migrations` (`id`, `name` unique,
  `checksum`, `applied_at`; `migration` may `SELECT, INSERT`) for tenant
  migrations, and records system migrations by `name` in
  `_platform.system_migrations` (superuser only).

## Measurements

Builder (`dev/e2e-builder.sh`, 2026-12-12, the shared 4-CPU dev host
under Docker; three runs, the disk's I/O pressure between 0 and 90 %):

| | |
| --- | --- |
| `oxarium-build` (static-pie, stripped, musl) | 2,347,920 bytes |
| `oxarium-builder:1` image (`docker image inspect`, unpacked) | 381.5 MiB, of which the BuildKit rootless base is all but 2.3 MiB |
| `oxarium-build` RSS while a build runs | 1.9 MB |
| BuildKit idle (rootlesskit ×2 + buildkitd), cgroup `memory.current` | 30 MiB (anon 27 MiB); RSS 21.6 + 20.2 + 48.1 MB with shared pages counted in each |
| static site, limit 384 MiB / 1 CPU: wall | 1.6 s on a quiet disk, 35.1 and 37.0 s on a busy one |
| …`memory.peak` (page cache included) / highest anon+shmem sampled | 40–125 MiB / 34 MiB |
| Node service (npm install, build script, prune), 384 MiB / 1 CPU: wall | 28.2, 55.9 and 79.5 s, base images pulled from Docker Hub each time |
| …`memory.peak` / highest anon+shmem sampled | 384 MiB (the limit: page cache fills it and is reclaimed) / 82 MiB |
| Node build that allocates without end, limit 160 MiB | `build_out_of_memory` (exit 7) after 14–56 s; registry, file server and the two running services untouched |

The six templates `go python bun node vite rust` in one instance (1 CPU,
2048 MiB, an empty BuildKit state, every toolchain image pulled): 380.7 s
in all; per service 10.7 s (bun), 131.7 s (go), 47.7 s (node, `npm ci`
of Hono), 56.7 s (python), 87.0 s (rust), 45.1 s (vite); highest
anon+shmem sampled 324 MiB. Compressed image sizes: go 6.3 MB, rust 4.1
MB, vite 0.24 MB, bun 42.9 MB, node 54.2 MB, python 57.2 MB.

`nextjs` alone (the CLI's template, 1 CPU, 2048 MiB): 146.9 s for the
service, 155.8 s for the instance; `memory.peak` 1823 MiB with page
cache, highest anon+shmem sampled 413 MiB (sampled every 0.3 s, so the
true peak can be higher); image 65.1 MB compressed. An earlier run, while
the workspace's tests compiled on the same disk (I/O pressure 60–90 %),
took 371.7 s for the service and 659.5 s for the instance; where the
other 288 s went was not recorded (the script keeps the builder's own
timing lines since). It was not tried at the 384 MiB of a `system` node.

The Node sample has no dependencies; a real `npm ci` or `next build`
needs more than this shows. `memory.peak` at the limit is page cache, not
a near miss: the anonymous memory of the sample stayed under 90 MiB.

Binary (static-pie, stripped, musl): 5,657,296 bytes (iteration 2:
5,115,120; the growth is the Postgres supervisor, the wake API server and
the storage drivers).

From `dev/e2e.sh` (section "idle footprint"), agent on node1 with one
instance, health check every 5 s, reports every 5 s, long-poll open:
RSS 5,548 kB (iteration 2: 5,064–5,084 kB), CPU over 60 s 0.18 %
(0.05–0.08 % on a quiet host; this run shared the host with other
builds).

From `dev/e2e-postgres.sh` (50 sleeping databases plus 2 running on one
node, nested containerd on a shared disk whose I/O pressure sat at
30–50 %):

| | |
| --- | --- |
| agent RSS, 52 databases | 7,052 kB (50 asleep) – 7,196 kB |
| agent CPU, 52 databases | 1.4 % |
| running instance (Postgres 18, idle) | 50–60 MB |
| create (first image pull) / cold start | 37 s / 14 s |
| wake, agent `duration_ms` | p50 183 ms, p95 6.4 s, no timeouts |
| restore to a point in time | 22 s |

The 16 slow wakes (1.3–8.1 s) were the first 16 of the round, while the
disk was still writing back the 50 clusters initialised just before; the
other 34 took 133–352 ms. On this host an `O_DSYNC` 8 kB write took up
to 1.5 s at the worst moments: wake latency here is the disk's, the agent
adds a few milliseconds.
