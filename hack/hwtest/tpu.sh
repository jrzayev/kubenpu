#!/usr/bin/env bash
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

vendor=tpu
worker_program=tpu.py
device_files=('/dev/vfio/[0-9]*')
job_channel=37
rate_seconds=${HWTEST_RATE_SECONDS:-60}

tpu_devices() {
  local path

  for path in /sys/bus/pci/devices/*; do
    if [[ $(cat "$path/vendor") == 0x1ae0 && $(readlink "$path/driver") == */vfio-pci ]]; then
      basename "$path"
    fi
  done
}

overview() {
  local count

  versions vfio vfio_pci vfio_pci_core vfio_iommu_type1 iommufd
  count=$(tpu_devices | wc -l)
  expect_between 'TPU devices with the driver vfio-pci' "$count" 1 64
}

kernel_channels() {
  awk '
    NR == 1 { cpus = NF; next }
    match($0, /vfio-msix?\[[0-9]+\]\([0-9a-f:.]+\)/) {
      split(substr($0, RSTART, RLENGTH), part, /[][()]+/)
      for (i = 2; i <= cpus + 1; i++) sum[part[3] " " part[2]] += $i
    }
    END { for (channel in sum) printf "%s %.0f\n", channel, sum[channel] }' /proc/interrupts | sort
}

kubenpu_channels() {
  awk -v pod="pod=\"$1\"" '
    function label(name) {
      if (!match($0, "[{,]" name "=\"[^\"]*\"")) return "none"
      return substr($0, RSTART + length(name) + 3, RLENGTH - length(name) - 4)
    }
    index($0, "kubenpu_interrupts_total{") == 1 && index($0, pod) { sum[label("device") " " label("vector")] += $NF }
    END { for (channel in sum) printf "%s %.0f\n", channel, sum[channel] }' "$metrics" | sort
}

growth() {
  awk -v before="$1" '
    BEGIN { while ((getline line < before) > 0) { split(line, part, " "); old[part[1] " " part[2]] = part[3] } }
    { count = $3 - old[$1 " " $2]; if (count) printf "%s %s %.0f\n", $1, $2, count }' "$2"
}

channels_agree() {
  kernel_channels > "$state/kernel-after"
  scrape && kubenpu_channels "$1" > "$state/kubenpu-after"
  growth "$state/kernel-before" "$state/kernel-after" > "$state/kernel-growth"
  growth "$state/kubenpu-before" "$state/kubenpu-after" > "$state/kubenpu-growth"
  [[ -s $state/kernel-growth ]] && cmp -s "$state/kernel-growth" "$state/kubenpu-growth"
}

remember_channels() {
  sleep $((6 * slow))
  scrape
  kernel_channels > "$state/kernel-before"
  kubenpu_channels "$1" > "$state/kubenpu-before"
}

compare_channels() {
  local worker=$1 name=$2 jobs=$3 device channel wanted found check

  wait_until 30 channels_agree "$worker"
  while read -r device channel wanted found; do
    check=fail
    [[ $found != "$wanted" ]] || check=pass
    "$check" "$name, channel $channel of $device" "$found, $(calculate "$found / $jobs" 2) per job" "$wanted from /proc/interrupts"
  done < <(awk -v other="$state/kubenpu-growth" '
    BEGIN { while ((getline line < other) > 0) { split(line, part, " "); found[part[1] " " part[2]] = part[3] } }
    { key = $1 " " $2; printf "%s %.0f %.0f\n", key, $3, found[key]; delete found[key] }
    END { for (key in found) printf "%s 0 %.0f\n", key, found[key] }' "$state/kernel-growth" | sort -k1,1 -k2,2n)
}

run_jobs() {
  local worker=$1 count=$2 rate=$3 name answer
  name="$title, $count jobs at $rate per second"

  remember_channels "$worker"
  if ! answer=$(ask "$worker" $((count / rate + 60)) jobs "$count" "$rate"); then
    fail "$name" "$answer" 'the jobs end'
    return 1
  fi

  compare_channels "$worker" "$name" "$count"
  expect "$name, channel $job_channel and the number of jobs" \
    "$(awk -v channel="$job_channel" '$2 == channel { sum += $3 } END { print sum + 0 }' "$state/kubenpu-growth")" "$count"
  expect_between "$name, measured rate" "$(calculate "${answer% *} / ${answer#* }" 1)" "$(calculate "$rate * 0.95" 1)" \
    "$(calculate "$rate * 1.05" 1)" 'jobs per second'
}

tpu_values_known() {
  start_worker hwtest-a 180 && ask hwtest-a 60 jobs 50 50 > /dev/null || return 1
  between "$(wait_value 20 1 1000000000 kubenpu_interrupts_total 'pod="hwtest-a"')" 1 1000000000 &&
    between "$(value kubenpu_dma_mapped_bytes 'pod="hwtest-a"')" 1 1000000000000
}

check_values() {
  local device devices=()

  mapfile -t devices < <(tpu_devices)
  for device in "${devices[@]}"; do
    check_device_info "$device"
  done
  check_labels kubenpu_device_open hwtest-a "${devices[@]}"
  info "$title, DMA memory" "kubenpu $(value kubenpu_dma_mapped_bytes 'pod="hwtest-a"') bytes, VmLck of the process $(awk '$1 == "VmLck:" { printf "%.0f", $2 * 1024 }' "/proc/$(worker_pid hwtest-a)/status") bytes"
  run_jobs hwtest-a 500 100

  remember_channels hwtest-a
  if must_ask hwtest-a 60 copies 100; then
    compare_channels hwtest-a "$title, 100 copies without a job" 100
  fi
}

check_trace() {
  local pid seconds=$((20 * slow))

  pid=$(worker_pid hwtest-a)
  kubenpuctl trace --duration "${seconds}s" > "$state/trace.txt" 2>&1 &
  sleep $((8 * slow))
  must_ask hwtest-a 60 jobs 500 100
  wait
  expect 'kubenpuctl trace, 500 jobs, channel 37' \
    "$(awk -v pid="$pid" -v channel="$job_channel" '$1 == pid && NF == 5 && $4 == channel { sum += $5 } END { print sum + 0 }' "$state/trace.txt")" 500
  show 30 cat "$state/trace.txt"
}

check_restart() {
  must_ask hwtest-a 60 loop 50 || return
  if ! restart_agent; then
    fail "$title, agent restart" 'the agent is not ready' ready
    return
  fi
  sleep $((5 * slow))
  must_ask hwtest-a 60 stop
  remember_channels hwtest-a
  must_ask hwtest-a 60 jobs 100 50
  wait_until 30 channels_agree hwtest-a
}

host() {
  mode=host
  stop_workers
  need_image || return
  find_level tpu_values_known || return
  show_hooks 'vfio: '
  check_values
  check_trace

  if check_restart; then
    pass "$title, agent restart while a program works" 'interrupts are counted again' 'interrupts are counted again'
    run_jobs hwtest-a 500 100
  else
    fail "$title, agent restart while a program works" 'interrupts are missing' 'interrupts are counted again'
  fi

  check_kill kubenpu_device_open hwtest-a
  check_dropped
  stop_workers
  stop_agent
}

pods() {
  need_k3s || return
  find_level tpu_values_known || return
  show_hooks 'vfio: '
  check_values

  if check_restart; then
    pass "$title, agent restart while a pod works" 'interrupts are counted again without hostPID' 'interrupts are counted again'
  else
    info "$title, agent restart while a pod works" 'interrupts are missing without hostPID'
    save level-kubernetes "$(load level-kubernetes) hostPID=true"
    if start_agent "$(load level-kubernetes)" && check_restart; then
      pass "$title, agent restart while a pod works" 'interrupts are counted again with hostPID=true' 'interrupts are counted again'
    else
      fail "$title, agent restart while a pod works" 'interrupts are missing with hostPID=true' 'interrupts are counted again'
    fi
  fi
  run_jobs hwtest-a 500 100

  check_kill kubenpu_device_open hwtest-a
  stop_worker hwtest-a
  if start_worker hwtest-b 180; then
    must_ask hwtest-b 60 jobs 50 50
    wait_value 20 1 1000000000 kubenpu_interrupts_total 'pod="hwtest-b"' > /dev/null
    check_deleted kubenpu_device_open hwtest-b
  fi
  check_dropped
}

rates() {
  local rate start

  need_k3s || return
  need_agent || return
  start_worker jax 180 || return
  for rate in 50 150 300; do
    start=$(now_ms)
    run_jobs jax $((rate * rate_seconds)) "$rate"
    screenshot "$title, $rate jobs per second" "$start"
    sleep $((10 * slow))
  done
  check_dropped
}

steady() {
  local jobs

  need_k3s || return
  need_agent || return
  start_worker jax 180 || return
  remember_channels jax
  must_ask jax 30 loop 100 || return
  run_load
  if ! jobs=$(ask jax 60 stop) || ((jobs == 0)); then
    fail "$title, number of jobs" "$jobs" 'more than 0'
    return
  fi
  compare_channels jax "$title, $jobs jobs" "$jobs"
  check_forgotten kubenpu_interrupts_total
}

tests() {
  run_part overview 120 Versions
  run_part setup 900 Setup
  run_part check_tools 120 'kubenpuctl check and devices'
  run_part host 1200 'Host mode'
  run_part pods 1500 k3s
  run_part rates $((rate_seconds * 3 + 420)) 'Job rates'
  run_part steady $((load_seconds + 900)) 'Steady load'
}

main "$@"
