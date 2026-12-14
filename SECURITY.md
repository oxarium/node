# oxarium-node security

The agent runs as root on every server and drives containerd, so it is a
high-value target. This document lists what it defends against, how, and
which component versions it requires.

## Assets

- Workloads and their data on the node; the node's ability to run them.
- The node identity: P-256 private key (`node.key`), node certificate, the
  WireGuard private key (`wireguard.key`), all 0600 in a 0700 state dir.
- The fleet overlay (WireGuard mesh) and the isolation between instances,
  the host and other nodes.
- Tenant databases: their data, the role verifiers, the S3 credentials and
  the backup encryption key in the desired state, and the backups.
- Service identities of system workloads (the db-router's private key).

## Threat model

### 1. Compromised or malicious control plane (or a MITM pretending to be it)

What it can do by design: decide which containers run here (images, argv,
env, limits) — i.e. run arbitrary *containerised* code inside the sandbox
the agent builds. What it must **not** get: code execution on the host,
reading host files or node secrets, escaping the instance sandbox through
the spec, or breaking other tenants' isolation on the node.

Controls:
- **No remote command execution on the host:** operations are a closed set
  (`instance.restart`, `postgres.backup`, `postgres.system_migration`,
  `postgres.extension_drop`, `volume.delete`); unknown kinds are reported
  `unsupported_operation`. `system_migration` runs SQL as the database
  superuser *inside* the tenant's Postgres container (by design: the
  control plane owns the platform schema); WAL-G runs inside the container
  as uid 999 via a containerd exec with fixed argv.
  There is no shell anywhere: CNI plugins and `nft` are exec'd directly with a
  cleared environment, fixed arguments, timeouts and output caps.
- **Strict validation of every input** (`src/validate.rs`): UUID ids, image
  references by the distribution grammar (no `..`, no control characters,
  length limits), argv ≤ 256 entries / 4 KiB each, env names
  `[A-Za-z_][A-Za-z0-9_]*` with size caps, CPU/memory ranges, ports,
  health paths of visible ASCII starting with `/`, labels, CIDRs with
  host-bit checks, peer `allowed_ips` restricted to the fleet ranges and
  never covering this node, endpoints as `IP:port`. Unknown fields in a spec
  are rejected. One bad entry is isolated (`failed`), the rest still applies.
  Bodies are capped at 1 MiB, desired state at 1000 instances / operations,
  4096 peers.
- **Postgres specs** are validated like container specs: role names fixed,
  verifiers must parse as `SCRAM-SHA-256$<iter>:<salt>$<stored>:<server>`
  (a plaintext password is rejected), settings from an allowlist with typed
  ranges, extensions from the six shipped ones, S3 endpoint `http(s)://`
  host[:port] only, prefixes and names without quotes, control characters or
  `..`. Every value written into `postgresql.conf`, `pg_hba.conf` or SQL is
  rendered from parsed values and quoted (`quote_ident` / `quote_literal`
  rules), never interpolated raw.
- **The spec cannot widen the sandbox:** no privileged mode, host mounts,
  host namespaces, devices or capabilities are expressible. The OCI spec is
  built by the agent: default capability set without `NET_RAW`,
  `noNewPrivileges`, seccomp denylist (user namespaces via `clone`/`unshare`,
  `setns`, `mount` and the new mount API, `bpf`, `io_uring`, `kexec`, `keyctl`,
  `userfaultfd`, `perf_event_open`, module, swap and clock syscalls …), masked and read-only `/proc` paths, read-only `/sys` and
  cgroupfs, device cgroup deny-all, memory = swap limit, pids limit, rlimits.
  `sandbox: gvisor` adds a user-space kernel and is never silently
  downgraded.
- **Image handling:** content read from containerd is size-capped (4 MiB per
  manifest/config) and digest-verified; at most 4 index levels. Named
  `USER`s are resolved by mounting the image's layers **read-only** and
  reading `passwd`/`group` after checking every path component for symlinks,
  with a 1 MiB cap (the view is a read-only mount of the immutable image
  layers, so a hostile image cannot point the agent at host files).
- **Peers:** a control plane can add WireGuard peers, but their allowed IPs
  are limited to the fleet ranges, and the firewall only trusts fleet sources
  that arrive on `oxarium0` (cryptographically bound to a peer key).
- **Join:** the token is sent only after the server chain verified against
  the pinned CA; the returned certificate must be for the node's own key and
  the returned CA must equal the pin. TLS 1.3 only, no fallback.
- **Revocation** (`403 node_revoked`) fences: stops and removes managed
  instances, tears down the mesh and firewall table, shreds key material and
  cached state, exits with code 3 so the supervisor does not restart it.

Residual risk: a malicious control plane can run any container image (that
is its job) and can stop workloads; isolation of those containers from the
host relies on runc/gVisor and the kernel (see the CVE table). It can also
direct the node's WireGuard traffic to attacker-controlled peers inside the
fleet ranges.

### 2. Compromised workload (code running inside an instance)

Controls:
- Container sandbox as above (runc with reduced capabilities + seccomp, or
  gVisor), per-instance cgroup limits for CPU, memory (no swap) and PIDs, log
  files capped at 16 MiB.
- **Network:** instances can not open connections to the host (input on
  `oxarium-br0` only allows replies and ICMP), to any node's host services
  (overlay addresses), or to link-local/metadata endpoints
  (169.254.0.0/16). Traffic into other instances is accepted only from fleet
  ranges on the overlay or the bridge. `NET_RAW` is not granted, so instances
  cannot forge packets on the bridge.
- The agent's only listening port is the **wake API**, bound to the
  overlay address (`8491`), admitted by nftables only from the overlay range
  on `oxarium0`. TLS 1.3, client certificate mandatory and verified against
  the fleet CA; only SAN `urn:oxarium:service:db-router:<id>` may call it
  (other fleet certificates get `403`). 512 connections at most, 10 s
  handshake timeout, request bodies ignored, the only effect is starting a
  sleeping database that is already desired `running`. Instances cannot
  reach it (input from the bridge is dropped).
- **Postgres containers** run as uid 999 with no capabilities, a read-only
  root (tmpfs `/tmp` and `/run`), the agent's seccomp profile, no `gosu`.
  The superuser is reachable only over the Unix socket in a 0700 directory
  of the volume (peer auth); TCP logins are `scram-sha-256` from
  `ingress_from` and the node only, and nftables admits only TCP 5432 from
  those sources. Tenant roles are not superusers: no `COPY ... PROGRAM`,
  no server file access, no untrusted languages, `allow_alter_system = off`,
  only allowlisted extensions (the others' control files are removed from
  the image). The readonly role gets `pg_read_all_data` (contract).
- **Disk:** a database that fills its `dir` volume quota is switched to
  read-only and its tenant sessions are terminated (`over_quota`); ZFS
  enforces quotas in the kernel.
- Workload output (logs) is never parsed by the agent; exit codes and health
  responses are only counted.

Residual risk: the `dir` quota is soft — it is measured every 60 s and a
tenant can override `default_transaction_read_only` in its own session, so
a determined tenant can exceed it until the next check terminates its
sessions again; the `dir` driver therefore suits the free tier only, paid
tiers need ZFS. A tenant that gains superuser through a Postgres
vulnerability controls its own container only (uid 999, no capabilities)
and can read that database's WAL-G configuration (S3 keys of its own
prefix, its encryption key).

Residual risk: kernel/runc container escapes (mitigated by keeping runc,
containerd and the kernel patched; gVisor for untrusted code); per-project
isolation between instances of different projects arrives with
iteration 4 (today any fleet instance can reach any instance). gVisor
workloads did not run in the nested dev cluster: the runsc shim's stdio
breaks there (see README, "Known issue"). Verify gVisor on real hosts before
relying on it as the isolation for untrusted code.

### 3. Network attacker

Controls:
- Control-plane traffic: TLS 1.3 only, mTLS with node certificates from the
  fleet CA only (the system trust store is never used), 24 h certificates
  renewed at 2/3 of their lifetime; responses size-capped and time-limited
  (30 s, 75 s for long-poll).
- Join: CA pinning (SPKI SHA-256) before the token is sent; tokens are
  single-use and expire (server side).
- Overlay: WireGuard (Noise IK, ChaCha20-Poly1305); peers only from the
  authenticated desired state; persistent keepalive 25 s.
- Postgres traffic from routers to databases is plaintext inside the
  WireGuard overlay (and on the local bridge); backups go to S3 over the
  endpoint given in the spec and are encrypted client-side by WAL-G
  (libsodium, key from the spec) before upload.
- Instance subnet: dropped unless from the overlay/bridge (including spoofed
  fleet source addresses on public interfaces). Verified by `dev/e2e.sh`
  step 8 (probe on the docker network, routed via the node: timed out, drop
  counter increased).

Residual risk: the TLS provider is *ring*, which has no post-quantum key
exchange (rustls 0.23.48 marks `ring::default_provider` deprecated for that
reason); recorded traffic could be decrypted by a future quantum adversary.
Switching to the aws-lc-rs provider (X25519MLKEM768) costs a C/cmake build
dependency and binary size; revisit before GA.

## Controls on the agent itself

- `unsafe_code = forbid`; `clippy::unwrap_used` / `expect_used` denied; no
  panics on runtime paths (`panic = "abort"` in release would otherwise kill
  the agent, never the workloads).
- Secrets: node keys are generated locally and never leave the node (only
  public keys and CSRs are sent), written atomically with mode 0600 (`O_EXCL` temp file +
  fsync + rename), state dir forced to 0700, `Debug` impls redact them,
  never logged, zeroized in memory where the crates allow (`Zeroizing`,
  `x25519-dalek` zeroize), overwritten before unlinking when fencing.
- Tenant secrets from the desired state (SCRAM verifiers, S3 keys,
  encryption keys): kept in `desired.json` (0600), wrapped in a `Secret`
  type whose `Debug` prints `<redacted>` and that has no `Serialize`,
  written only into the volume's `secrets/` directory (0700, uid 999;
  WAL-G JSON configs 0600) and into SQL sent over the Unix socket (the
  statement text is never logged; a failed role statement is reported
  without the server's message, which may quote it). WAL-G output is redacted (every secret value replaced) before
  it reaches a log or an operation result. `tests` and `dev/e2e-postgres.sh`
  grep the agent logs, `status.json` and the reports for the secrets.
- Service identity keys (system workloads): P-256, generated on the node,
  0600 and owned by the workload's user in a 0700 directory under
  `/run/oxarium-node/identity/<id>`, mounted read-only into the container,
  removed with the instance.
- systemd unit (`dist/oxarium-node.service`): capability bounding set
  `CAP_NET_ADMIN CAP_SYS_ADMIN CAP_NET_RAW CAP_CHOWN CAP_FOWNER
  CAP_DAC_OVERRIDE` (the last three for files owned by workload users), `NoNewPrivileges`, syscall
  filter `@system-service @mount` minus `@clock @debug @module @raw-io
  @reboot @swap …`, address families `unix inet inet6 netlink packet`,
  `RestrictNamespaces=net`, `MemoryDenyWriteExecute`, `LockPersonality`,
  `RestrictSUIDSGID`, `ProtectClock`, `ProtectHostname`, memory/tasks caps.
  Mount-namespace options are intentionally absent (see README).
- Install script verifies the binary's SHA-256 before installing it and
  refuses non-https URLs.

## Dependency review

`cargo audit` (RustSec, 1641 advisories, 2026-12-11) and `cargo deny check`
(advisories, bans, licenses, sources; same policy as `backend/deny.toml`
except that `h2` is allowed for the local gRPC client) report no findings.

| Crate (locked) | Relevant advisories | Status |
| --- | --- | --- |
| tokio 1.54.1 | RUSTSEC-2026-0384, -0386 (fixed ≥ 1.53.3 / 1.54.1) | fixed |
| rustls 0.23.48 | RUSTSEC-2026-0285 (≥ 0.23.45), -0346…-0349 (≥ 0.23.46) | fixed |
| rustls-webpki 0.103.17 | RUSTSEC-2026-0382 (≥ 0.103.16) | fixed |
| ring 0.17.14 | RUSTSEC-2025-0009 (≥ 0.17.12) | fixed |
| h2 0.4.21 | RUSTSEC-2026-0258 (≥ 0.4.16) | fixed |
| hyper 1.13.1 (client + **server**, iteration 3), hyper-util 0.1.22, hyper-rustls 0.27.10, http 1.6.0 | server-side RUSTSEC-2021-0078, -0079 (≥ 0.14.10), RUSTSEC-2022-0022 (≥ 0.14.12) | fixed |
| tokio-rustls 0.26.6 (now a direct dependency: wake API server) | RUSTSEC-2020-0019 (≥ 0.13.1) | fixed |
| tonic 0.14.10, prost 0.14.6 | RUSTSEC-2024-0376 (tonic ≥ 0.12.3) | fixed |
| curve25519-dalek 5.1.0 (via x25519-dalek 3.0.0) | RUSTSEC-2026-0620 (≥ 5.1.0) | fixed |
| serde_json 1.0.157 | RUSTSEC-2026-0649, -0650 (≥ 1.0.157) | fixed |
| time 0.3.55 | RUSTSEC-2026-0009 (≥ 0.3.47) | fixed |
| bytes 1.12.2 | RUSTSEC-2026-0007 (≥ 1.11.1) | fixed |
| tracing-subscriber 0.3.23 | RUSTSEC-2025-0055 (≥ 0.3.20) | fixed |
| rcgen 0.14.12, x509-parser 0.18.1, nix 0.31.4, rtnetlink 0.24.0, genetlink 0.3.1, netlink-packet-* , toml 0.9.12, sha2 0.11.3, getrandom 0.4.4, zeroize 1.9.2, data-encoding 2.11.1 | none known | — |

## Host components (pinned in `dev/node/Dockerfile`, required on real servers)

| Component | Version | CVEs fixed by that version (selection) |
| --- | --- | --- |
| containerd | **2.3.8** (LTS, static) | CVE-2024-40635 (2.0.4), CVE-2025-47290 (2.1.1), CVE-2024-25621 / CVE-2025-64329 (2.0.7), CVE-2026-46680 (2.3.1), **CVE-2026-53488 (critical, image label → host command on pull)**, CVE-2026-53489 / -53492 / -50195 (checkpoint), CVE-2026-47262 (2.3.2), CVE-2026-95837 (2.3.4), CVE-2026-53495, CVE-2026-95838 (whiteout DoS) (2.3.5), CVE-2026-53493 (index amplification, 2.3.6), CVE-2026-95839 (malformed digest crash), GHSA-8647-2jxj-p2rc (content-length crash), GHSA-hc94-p972-ch66 (unbounded layer stream) (2.3.7) |
| runc | **1.6.0** | CVE-2024-21626 (fd leak, 1.1.12), CVE-2024-45310 (1.1.14), CVE-2025-31133 / -52565 / -52881 (mount races, 1.2.8 / 1.3.3), CVE-2026-41579 (1.3.6 / 1.4.3), CVE-2026-119101 (high; 1.6.0-rc.2), CVE-2026-135844 (moby/sys/user passwd DoS, 1.6.0) |
| CNI plugins | **1.10.0** (`bridge`, `static`, `loopback` only) | CVE-2025-67499 (portmap nftables, 1.9.0; portmap is not used) |
| gVisor (optional) | **release-20261207.3** | CVE-2025-2713, CVE-2024-10026, CVE-2024-10603, CVE-2026-95702 (20260831.0), CVE-2026-96812 (CUSE), the DirectFS + systrap escape chain (20261116.0 / 20261130.0) |
| WireGuard | kernel module (host kernel) | CVE-2024-26861, -26950, -26951, -42247, CVE-2026-31579, -52945, -99059: keep the host kernel patched |
| nftables / iproute2 / wireguard-tools | 1.1.3-1 / 6.15.0-1 / 1.0.20210914-3 (Debian 13) | no open CVEs in these builds |

Downloads in the image are verified with SHA-256 (containerd, runc, CNI) and
SHA-512 (gVisor). Note: the dev nodes share the host kernel; the WireGuard and
container-escape kernel CVEs are only fixed by patching the host.

## Postgres image and dev data plane (reviewed 2026-12-11)

| Component | Pinned | Status |
| --- | --- | --- |
| PostgreSQL (`postgres:18-trixie` digest, Debian `18.7-1.pgdg13+5`) | **18.7**, newest 18.x | no open advisory for 18.7. Fixed by 18.7 among others: CVE-2026-120151 (PL/pgSQL type confusion → code execution), CVE-2026-120145 (logical replication writes subscriber catalogs), CVE-2026-120153 (SQL injection in extension scripts), CVE-2026-116322 (pre-auth cancel request); earlier CVE-2026-2005 (pgcrypto overflow, 18.2), CVE-2025-12818 (libpq, 18.1). Next minor: 2027-02-11 — rebuild the image then. |
| WAL-G | **v3.0.10** (latest stable, SHA-256 pinned) | no WAL-G advisory. Built with Go 1.27.4: GO-2026-7037/-7038/-7039/-7049/-7051/-7052 (CVE-2026-97048, -97050, -97049, -97053, -97044, -97047) are fixed in Go 1.27.5 and x/net 0.64.0, not in any WAL-G release yet. They concern HTTP servers, multipart parsing, proxies and IDNA; WAL-G is an S3 client talking to the configured endpoint, so the exposure is a hostile S3 endpoint (chosen by the control plane). Update when a rebuilt WAL-G ships. GO-2026-7077 (`pkg/sftp` server side) is not reachable from WAL-G. |
| pgvector (`postgresql-18-pgvector`) | **1.0.0-1.pgdg13+1**, latest | none open. Earlier CVE-2026-3172 (parallel HNSW build overflow, 0.8.2), CVE-2026-18022 (0.8.6), CVE-2026-103484 (IVFFlat build OOB write, 0.8.7) are fixed. |
| Debian base packages | glibc **2.41-12+deb13u6**, openssl **3.5.10-1~deb13u1**, libzstd **1.5.7+dfsg-1+deb13u1**, shadow **1:4.17.4-2+deb13u1** (pinned in the Dockerfile; reviewed 2026-12-14 against OSV `Debian:13`) | the base digest predates DSA-6693-1 (glibc: regcomp, wide scanf, iconv CP949 / ISO-2022-CN-EXT / IBM1390, glob, gettext), DSA-6682-1 (openssl 3.5.10: CMS / PKCS#7 verify, PEM_X509_INFO, AES-GCM-SIV, QUIC, DANE), DSA-6657-1 (libzstd information disclosure) and DSA-6661-1 (newuidmap/newgidmap). Upgraded in place until upstream rebuilds `postgres:18-trixie`; drop the pins then. Open without a Debian 13 fix: sqlite3, libxml2, libxslt, krb5, gnutls28, gnupg2, util-linux, systemd, perl (Archive::Tar), p11-kit; the server links libxml2 (the `xml` type and `xpath()`: open DEBIAN-CVE-2026-6653, -74860, -86138, -86141 to -86144 are reachable from tenant SQL), krb5/GSSAPI, libldap and libsystemd. A tenant already runs its own SQL in its own instance container (database.md), so a libxml2 crash or corruption stays inside that tenant's database; take trixie's fix when Debian ships one. `xml2` (libxslt) is not on the extension allowlist; GSSAPI and LDAP are not used in `pg_hba`; no login, mount or systemd runs in the container. |
| jq (entrypoint helper) | **1.7.1-6+deb13u4** | CVE-2024-23337, CVE-2024-53427, CVE-2025-48060, the 2026 DSA-6416 set fixed; open: CVE-2025-9403 (assertion, rated unimportant). jq only parses WAL-G's own `backup-list` output. |
| `oxarium-registry` (dev) | **registry 3.1.4** (digest) | the contract names `registry:2`, but 2.8.3 is unmaintained (last image Feb 2025) and affected by CVE-2026-41888 (tag delete bypasses `delete.enabled`), CVE-2026-35172, CVE-2026-33540, CVE-2026-85747; dev uses 3.1.4, which fixes them. Loopback-only on the host. |
| `oxarium-s3` (dev) | **SeaweedFS 4.57** (digest), latest | many past GHSAs (S3 path traversal CVE-2026-54917, CVE-2026-55874, unauthenticated gRPC/IAM CVE-2026-72920, GHSA-mv76-wx4x-68pm, GHSA-g96f-g546-47xf) are fixed. GHSA-m3m8-mrgq-hf9h (`weed admin` without password) has no patched version: dev does not run `weed admin`. Built with Go 1.27.4 (same Go advisories as WAL-G, here on a server). Dev only, loopback-only on the host; production uses a managed S3. |
| containerd | **2.3.8**, latest 2.3.x | nothing published after 2.3.8 affects it; its release binary is built with Go 1.26.11 (GO-2026-7037…7052 fixed in Go 1.26.12): take the next patch release. |

Not covered: OS packages of the SeaweedFS and registry base images (not
scanned). The Postgres image's Debian packages come from trixie and
trixie-pgdg at build time; rebuild it for Debian security updates.

## Reporting

Report vulnerabilities privately to the maintainers (security contact to be
defined before the first release); do not open public issues.
