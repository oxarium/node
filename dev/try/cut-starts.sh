#!/usr/bin/env bash
# cut-starts.sh build | again ROUNDS
set -euo pipefail
here=$PWD
export OXA_TEST_CONTAINERD_SOCKET=$RUNNER_TEMP/gvisor-runtime/containerd.sock
export OXA_TEST_SHIM_DIR=$RUNNER_TEMP/gvisor-runtime/bin OXA_TEST_CNI_DIR=$RUNNER_TEMP/gvisor-runtime/cni
mkdir -p said

build() { # NAME FOLDER
  mkdir -p "lab/$1"
  (cd "$2" && cargo test --locked --target-dir "$here/target" --test gvisor --no-run \
    --message-format=json-render-diagnostics) >"lab/$1.json"
  cp "$(jq -r 'select(.executable != null and .target.name == "gvisor").executable' "lab/$1.json" | tail -n 1)" "lab/$1/gvisor"
  sha256sum "lab/$1/gvisor"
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

run() { # NAME TEST LOG
  local began=$SECONDS how=passed
  sudo -E timeout 900 "lab/$1/gvisor" --ignored --test-threads=1 --nocapture --exact "$2" >"said/$3.log" 2>&1 || how=FAILED
  echo "$1 $2: $how after $((SECONDS - began)) s; refused: $(grep -c 'OCI runtime create failed' "said/$3.log" || true)"
  grep -E '^cut: |panicked at|^(one|an) .*(process|kill|empty)|left: |right: ' "said/$3.log" | cut -c1-300 | head -n 12 || true
  [ "$how" = passed ] || clear_away
  [ "$how" = passed ]
}

case $1 in
build)
  git worktree add -q before HEAD~2
  # With the new tests, and the agent of the commit before.
  git -C before checkout -q "$(git rev-parse HEAD)" -- tests/gvisor.rs
  git -C before status --short
  build after .
  build before before
  ;;
again)
  uname -r
  declare -A failed
  tests="a_start_makes_a_cgroup_of_its_own_whatever_another_one_has_left what_a_start_leaves_that_was_cut_off_is_not_in_the_way"
  for n in $(seq 1 "$2"); do
    for test in $tests; do
      for name in before after; do
        run "$name" "$test" "$name-$test-$n" || failed[$name-$test]=$((${failed[$name-$test]:-0} + 1))
      done
    done
  done
  for test in $tests; do
    echo "of $2 rounds of $test failed: before ${failed[before-$test]:-0}, after ${failed[after-$test]:-0}"
  done
  echo "left in the end: $(ls -d /sys/fs/cgroup/oxarium/*/ 2>/dev/null | tr '\n' ' ')"
  for test in $tests; do [ "${failed[after-$test]:-0}" = 0 ] || exit 1; done
  ;;
esac
