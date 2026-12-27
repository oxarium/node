#!/usr/bin/env bash
# as-the-agent.sh PROGRAM [ARGUMENT...]: runs a program with the rights that the agent has on a server, those of
# dist/oxarium-node.service. In CI cargo starts tests with it. Needs sudo and systemd.
set -euo pipefail
unit=$(cd "$(dirname "$0")" && pwd)/../dist/oxarium-node.service
rights='NoNewPrivileges|CapabilityBoundingSet|AmbientCapabilities|Restrict[A-Za-z]+|SystemCall[A-Za-z]+|LockPersonality'
rights+='|MemoryDenyWriteExecute|Protect[A-Za-z]+|DevicePolicy|MemoryMax|TasksMax|LimitNOFILE|UMask'
options=()
while IFS= read -r right; do options+=("--property=$right"); done < <(grep -E "^($rights)=" "$unit")
while IFS= read -r name; do options+=("--setenv=$name"); done < <(compgen -e OXA_TEST_)
exec sudo --preserve-env systemd-run --quiet --wait --pipe --collect --same-dir "${options[@]}" "$@"
