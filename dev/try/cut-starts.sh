#!/usr/bin/env bash
# cut-starts.sh LAB ROUNDS: what a start leaves that was cut off, and whether the app starts again.
# LAB: look at what is there (1) or not (0). ROUNDS: of each test of the repository.
set -euo pipefail
export OXA_TEST_CONTAINERD_SOCKET=$RUNNER_TEMP/gvisor-runtime/containerd.sock
export OXA_TEST_SHIM_DIR=$RUNNER_TEMP/gvisor-runtime/bin OXA_TEST_CNI_DIR=$RUNNER_TEMP/gvisor-runtime/cni
mkdir -p said
gvisor=$(jq -r 'select(.executable != null and .target.name == "gvisor").executable' built.json | tail -n 1)
sha256sum "$gvisor"
uname -r

# What a round has left behind: containerd cleans up after a shim that is gone.
clear_away() {
  local pid
  for pid in $(pgrep -f -- '^[^ ]*/containerd-shim-[^ ]* -namespace oxarium-' || true); do
    echo "  left: $(tr '\0' ' ' <"/proc/$pid/cmdline" || true)"
    sudo kill -9 "$pid" || true
  done
  sleep 7
}

run() { # TEST LOG
  local began=$SECONDS how=passed
  sudo -E timeout 1500 "$gvisor" --ignored --test-threads=1 --nocapture --exact "$1" >"said/$2.log" 2>&1 || how=FAILED
  echo "$1: $how after $((SECONDS - began)) s"
  grep -E '^RESULT|^cut: |^shims: |panicked at|left: |right: ' "said/$2.log" | cut -c1-420 | head -n 60 || true
  [ "$how" = passed ] || clear_away
  [ "$how" = passed ]
}

[ "$1" = 0 ] || run what_is_there_after_a_start_that_was_cut_off lab || true
clear_away
declare -A failed
tests="the_shim_of_a_start_that_was_cut_off_is_not_in_the_way a_start_makes_a_cgroup_of_its_own_whatever_another_one_has_left
  what_a_start_leaves_that_was_cut_off_is_not_in_the_way"
for n in $(seq 1 "$2"); do
  for test in $tests; do
    run "$test" "$test-$n" || failed[$test]=$((${failed[$test]:-0} + 1))
  done
done
for test in $tests; do echo "RESULT of $2 rounds of $test failed: ${failed[$test]:-0}"; done
echo "left in the end: $(ls -d /sys/fs/cgroup/oxarium/*/ 2>/dev/null | tr '\n' ' ')"
