#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 2 || ! $2 =~ ^[1-9][0-9]*$ ]]; then
  echo "usage: measure.sh http://AGENT_IP:8080 SECONDS" >&2
  exit 1
fi

url="${1%/}/metrics"
interval=$2

scrape() {
  if ! curl -fsS --max-time 10 "$url"; then
    echo "error: cannot read $url" >&2
    return 1
  fi
}

before=$(scrape) || exit 1
sleep "$interval"
after=$(scrape) || exit 1

printf '%s\n@after\n%s\n' "$before" "$after" | awk -v interval="$interval" '
  BEGIN {
    count = split("ringbuf_full queue_full program_skipped", reasons, " ")
    for (i = 1; i <= count; i++) known[reasons[i]] = 1
    sign = -1
  }
  $0 == "@after" { sign = 1; next }
  /^kubenpu_ioctl_total[{]/ && /[{,]container="ioctlstorm"/ { calls += sign * $NF }
  /^kubenpu_events_dropped_total[{]/ && match($0, /reason="[^"]*"/) {
    reason = substr($0, RSTART + 8, RLENGTH - 9)
    if (!(reason in known)) {
      known[reason] = 1
      reasons[++count] = reason
    }
    dropped[reason] += sign * $NF
  }
  $1 == "process_cpu_seconds_total" { cpu += sign * $2 }
  $1 == "process_resident_memory_bytes" && sign == 1 { memory = $2 }
  END {
    printf "calls counted: %.0f\n", calls
    for (i = 1; i <= count; i++) printf "dropped %s: %.0f\n", reasons[i], dropped[reasons[i]]
    printf "counted calls/s: %.0f\n", calls / interval
    printf "agent CPU: %.1f%% of one core\n", cpu / interval * 100
    printf "agent memory: %.1f MiB\n", memory / 1048576
  }
'
