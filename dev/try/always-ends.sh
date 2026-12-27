#!/usr/bin/env bash
# always-ends.sh build | once | again ROUNDS
set -euo pipefail
here=$PWD
export OXA_TEST_CONTAINERD_SOCKET=$RUNNER_TEMP/gvisor-runtime/containerd.sock
export OXA_TEST_SHIM_DIR=$RUNNER_TEMP/gvisor-runtime/bin OXA_TEST_CNI_DIR=$RUNNER_TEMP/gvisor-runtime/cni
mkdir -p said

build() { # NAME FOLDER
  mkdir -p "lab/$1"
  (cd "$2" && cargo test --locked --target-dir "$here/target" --test gvisor --test containers --no-run \
    --message-format=json-render-diagnostics) >"lab/$1.json"
  for test in gvisor containers; do
    cp "$(jq -r "select(.executable != null and .target.name == \"$test\").executable" "lab/$1.json" | tail -n 1)" "lab/$1/$test"
  done
  (cd "$2" && cargo build --locked --target-dir "$here/target" --target "$TARGET" --bin oxarium-node)
  cp "target/$TARGET/debug/oxarium-node" "lab/$1/"
  sha256sum "lab/$1/"*
}

# What a round has left behind: containerd cleans up after a shim that is gone.
clear_away() {
  local pid
  for pid in $(pgrep -f -- '^[^ ]*/containerd-shim-[^ ]* -namespace oxarium-' || true); do
    echo "  left: $(tr '\0' ' ' <"/proc/$pid/cmdline" || true)"
    sudo kill -9 "$pid" || true
  done
  sleep 7
}

run() { # NAME PROGRAM TEST LOG
  local began=$SECONDS how=passed
  sudo -E env OXA_TEST_PROGRAM="$here/lab/$1/oxarium-node" timeout 900 "lab/$1/$2" --ignored --test-threads=1 --nocapture \
    --exact "$3" >"said/$4.log" 2>&1 || how=FAILED
  echo "$1 $3: $how after $((SECONDS - began)) s; refused to end: $(grep -c 'did not exit after SIGKILL' "said/$4.log" || true)"
  [ "$how" = passed ] || clear_away
  [ "$how" = passed ]
}

case $1 in
build)
  git worktree add -q before HEAD~2
  # With the new tests, and the old agent.
  git -C before checkout -q "$(git rev-parse HEAD)" -- tests/gvisor.rs
  git -C before status --short
  build after .
  build before before
  ;;
once)
  for name in before after; do
    for test in what_a_start_leaves_that_was_cut_off_can_be_ended what_has_a_shim_that_does_not_answer_ends_and_starts_again; do
      run "$name" gvisor "$test" "$name-$test" || true
      grep -E '^(cut|shim): |after [0-9.]+ms: ' "said/$name-$test.log" | cut -c1-300 | head -n 60 || true
    done
  done
  ;;
again)
  declare -A failed=([before]=0 [after]=0)
  for n in $(seq 1 "$2"); do
    for name in before after; do
      run "$name" containers a_health_command_tells_when_an_app_is_ready "again-$name-$n" || failed[$name]=$((failed[$name] + 1))
    done
  done
  echo "of $2 rounds each failed: before ${failed[before]}, after ${failed[after]}"
  [ "${failed[after]}" = 0 ]
  ;;
esac
