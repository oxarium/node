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

## Threat model

### 1. Compromised or malicious control plane (or a MITM pretending to be it)

What it can do by design: decide which containers run here (images, argv,
env, limits) — i.e. run arbitrary *containerised* code inside the sandbox
the agent builds. What it must **not** get: code execution on the host,
reading host files or node secrets, escaping the instance sandbox through
the spec, or breaking other tenants' isolation on the node.

Controls:
- **No remote command execution:** operations are a closed set
  (`instance.restart`); unknown kinds are reported `unsupported_operation`.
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
- The agent exposes **no listening port** at all (the iteration-3 wake API is
  not bound). Workloads cannot talk to the agent.
- Workload output (logs) is never parsed by the agent; exit codes and health
  responses are only counted.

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
- Secrets: generated locally, never leave the node (only public keys and a
  CSR are sent), written atomically with mode 0600 (`O_EXCL` temp file +
  fsync + rename), state dir forced to 0700, `Debug` impls redact them,
  never logged, zeroized in memory where the crates allow (`Zeroizing`,
  `x25519-dalek` zeroize), overwritten before unlinking when fencing.
- systemd unit (`dist/oxarium-node.service`): capability bounding set
  `CAP_NET_ADMIN CAP_SYS_ADMIN CAP_NET_RAW`, `NoNewPrivileges`, syscall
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
| hyper 1.13.1, hyper-util 0.1.22, hyper-rustls 0.27.10, http 1.6.0 | none open | — |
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

## Reporting

Report vulnerabilities privately to the maintainers (security contact to be
defined before the first release); do not open public issues.
