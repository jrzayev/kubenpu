#!/usr/bin/env bash
set -euo pipefail

read -ra kubectl <<< "${KUBECTL:-kubectl}"

dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
namespaces=(lsm-allowed lsm-denied)
pod=gpu-client
timeout=60
status=0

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

fail() {
  echo "error: $1" >&2
  status=1
}

check() {
  local name=$1/$pod want=$2 text=$3 problem=$4 current log

  current=$(phase "$1" || echo unknown)
  log=$("${kubectl[@]}" logs "$pod" -n "$1" || true)
  echo "== $name: $current"
  echo "$log"

  if [[ $current != Succeeded && $current != Failed ]]; then
    fail "$name did not finish in ${timeout}s"
  elif [[ $current != "$want" || $log != *"$text"* ]]; then
    fail "$name $problem"
  fi
}

deadline=$((SECONDS + timeout))

until "${kubectl[@]}" apply -f "$dir/pods.yaml"; do
  if ((SECONDS >= deadline)); then
    echo "error: cannot apply pods.yaml" >&2
    exit 1
  fi
  sleep 1
done

deadline=$((SECONDS + timeout))
until finished || ((SECONDS >= deadline)); do
  sleep 1
done

check lsm-allowed Succeeded '' 'must open the device, but it failed'
check lsm-denied Failed ': operation not permitted' 'must be blocked, but it was not'

exit "$status"
