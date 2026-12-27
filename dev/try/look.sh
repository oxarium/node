#!/usr/bin/env bash
# look.sh ID [containerd]: what there is of a container beside what containerd says of it. With `containerd` also where
# containerd itself is.
id=$1
base=$RUNNER_TEMP/gvisor-runtime
state=$base/state/io.containerd.runtime.v2.task/oxarium-gvisor-test
for pid in $(pgrep -f -- "^[^ ]*/containerd-shim-[^ ]* .*-id $id"); do
  echo "-- shim $pid: $(tr '\0' ' ' <"/proc/$pid/cmdline")"
  echo "   $(sed -n 's/^State:\t/state /p' "/proc/$pid/status"), for $(ps -o etimes= -p "$pid" | tr -d ' ') s, cwd $(readlink "/proc/$pid/cwd")"
  for fd in "/proc/$pid/fd"/*; do echo "   fd ${fd##*/} $(readlink "$fd")"; done
  for task in "/proc/$pid/task"/*; do
    echo "   thread ${task##*/}: $(cat "$task/wchan" 2>&1) | $(head -n 5 "$task/stack" 2>&1 | sed 's/^\[<0>\] //' | tr '\n' ' ')"
  done
done
echo "-- processes"
ps -eo pid,ppid,stat,etimes,args | grep -- "$id" | grep -v 'grep\|look.sh' | cut -c1-260
echo "-- bundle"
ls -la "$state" "$state/$id" 2>&1
echo "-- mounts"
grep -- "$id" /proc/self/mountinfo | cut -c1-300
echo "-- sockets"
ls -la /run/containerd/s 2>&1 | tail -n +2
[ "${2:-}" = containerd ] || exit 0
pid=$(pgrep -o -f -- "^$base/bin/containerd --config")
kill -USR1 "$pid"
sleep 1
echo "-- containerd $pid: what it does with tasks and shims"
awk 'BEGIN { RS = ""; ORS = "\n\n" } /runtime\/v2|services\/tasks|core\/mount/' "/tmp/containerd.$pid.stacks.log" | cut -c1-220 | head -n 220
echo "-- what containerd has said of it"
grep -a -- "$id" "$base/containerd.log" | grep -av 'goroutine stack dump' | tail -n 25 | cut -c1-500
