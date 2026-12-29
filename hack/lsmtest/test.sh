#!/usr/bin/env bash
set -euo pipefail

read -ra kubectl <<< "${KUBECTL:-kubectl}"

dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
namespaces=(lsm-allowed lsm-denied)
pod=gpu-client
timeout=60

cleanup() {
  "${kubectl[@]}" delete namespace "${namespaces[@]}" --ignore-not-found
}
trap cleanup EXIT

phase() {
  "${kubectl[@]}" get pod "$pod" -n "$1" -o 'jsonpath={.status.phase}'
}

finished() {
  local namespace current
  for namespace in "${namespaces[@]}"; do
    current=$(phase "$namespace") || return 1
    [[ $current == Succeeded || $current == Failed ]] || return 1
  done
}

deadline=$((SECONDS + timeout))

until "${kubectl[@]}" apply -f "$dir/pods.yaml"; do
  if ((SECONDS >= deadline)); then
    echo "error: cannot apply pods.yaml" >&2
    exit 1
  fi
  sleep 1
done

status=0
deadline=$((SECONDS + timeout))
until finished; do
  if ((SECONDS >= deadline)); then
    echo "error: pods did not finish in ${timeout}s" >&2
    status=1
    break
  fi
  sleep 1
done

for namespace in "${namespaces[@]}"; do
  echo "== $namespace/$pod: $(phase "$namespace" || echo unknown)"
  "${kubectl[@]}" logs "$pod" -n "$namespace" || true
done

exit "$status"
