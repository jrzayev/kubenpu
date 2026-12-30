#!/usr/bin/env bash
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

vendor=amdgpu
worker_program=rocm.py
worker_image=docker.io/rocm/pytorch:rocm10.2.0_ubuntu24.04_py3.12_pytorch_release_2.15.0
device_files=(/dev/kfd)
memory=kubenpu_gpu_memory_allocated_bytes
kfd=/sys/class/kfd/kfd
mib=1048576
slack=$((64 * mib))

export PATH=$PATH:/opt/rocm/bin

gpus() {
  local path

  for path in /sys/bus/pci/drivers/amdgpu/*:*; do
    [[ ! -e $path ]] || basename "$path"
  done
}

find_devices() {
  local path

  device_files=(/dev/kfd)
  for path in /sys/class/drm/renderD*; do
    if [[ $(readlink -f "$path/device") == */amdgpu_xcp* || $(readlink -f "$path/device/driver") == */amdgpu ]]; then
      device_files+=("/dev/dri/$(basename "$path")")
    fi
  done
  [[ -e /dev/kfd ]] && ((${#device_files[@]} > 1))
}

overview() {
  local version

  if ! wait_until 300 find_devices; then
    fail 'AMD driver' 'there is no /dev/kfd or no render node of amdgpu' 'the driver is loaded'
  fi
  versions amdgpu
  version=$(cat /opt/rocm/.info/version /opt/rocm/core/.info/version 2> /dev/null | head -n 1)
  info 'ROCm' "${version:-unknown}"
  info 'AMD GPU' "$(rocminfo 2> /dev/null | awk -F': *' '/Marketing Name/ { print $2 }' | tail -n 1)"
  expect_between 'GPUs with the driver amdgpu' "$(gpus | wc -l)" 1 64
}

prepare() {
  setup
  need_k3s || return
  if ! pull_image "$worker_image"; then
    fail "$title, image $worker_image" "$(tail -n 1 "$state/pull.log")" 'the image is pulled'
    return
  fi
  pass "$title, image" "$worker_image" 'the image is pulled'
}

kfd_sum() {
  local file=$1 pid path sum=0 number
  shift

  for pid in "$@"; do
    for path in "$kfd/proc/$pid"/$file; do
      number=$(cat "$path" 2> /dev/null)
      sum=$((sum + ${number:-0}))
    done
  done
  echo "$sum"
}

kfd_memory() {
  kfd_sum 'vram_*' "$(worker_pid "$1")"
}

gpu_memory() {
  local bytes

  bytes=$(value "$memory" "pod=\"$1\"")
  echo "${bytes/none/0}"
}

compare_with_kfd() {
  local name=$1 wanted

  wanted=$(kfd_memory "$name")
  expect "$title, GPU memory of $name and $kfd/proc" \
    "$(wait_value 20 "$wanted" "$wanted" "$memory" "pod=\"$name\"")" "$wanted"
}

allocate() {
  local name=$1 size=$(($2 * mib)) before after bytes

  before=$(kfd_memory "$name")
  wait_value 20 "$before" "$before" "$memory" "pod=\"$name\"" > /dev/null
  scrape
  before=$(gpu_memory "$name")
  bytes=$(value kubenpu_alloc_bytes_total "pod=\"$name\"")
  must_ask "$name" 60 alloc "$2" || return

  after=$(wait_value 20 $((before + size)) $((before + size + slack)) "$memory" "pod=\"$name\"")
  expect_between "$title, GPU memory of $name after allocating $2 MiB" "$(difference "$after" "$before")" "$size" $((size + slack)) bytes
  expect_between "$title, kubenpu_alloc_bytes_total of $name for the same allocation" \
    "$(difference "$(value kubenpu_alloc_bytes_total "pod=\"$name\"")" "$bytes")" "$size" $((size + slack)) bytes
  compare_with_kfd "$name"
}

amd_values_known() {
  start_worker hwtest-a 180 && ask hwtest-a 60 alloc 1024 > /dev/null || return 1
  between "$(wait_value 20 $((1024 * mib)) $((8192 * mib)) "$memory" 'pod="hwtest-a"')" $((1024 * mib)) $((8192 * mib)) &&
    between "$(value kubenpu_alloc_bytes_total 'pod="hwtest-a"')" $((1024 * mib)) $((8192 * mib))
}

compute_units() {
  rocminfo 2> /dev/null | awk '
    /Device Type:/ { gpu = $NF == "GPU" }
    gpu && /Compute Unit:/ { sum += $NF }
    END { print sum + 0 }'
}

driver_busy() {
  (($(kfd_sum 'stats_*/cu_occupancy' "$(worker_pid "$1")") > 0))
}

check_units() {
  local name=$1 units total busy

  units=$(compute_units)
  total=$(value kubenpu_gpu_compute_units)
  if ((units == 0)); then
    skip "$title, kubenpu_gpu_compute_units" 'rocminfo does not show the GPU'
    units=100000
  elif [[ $total == none && $mode == kubernetes && $(load level-kubernetes) != *privileged* ]]; then
    skip "$title, kubenpu_gpu_compute_units" 'the driver hides them from a pod that cannot open the GPU, this needs securityContext.privileged=true'
  else
    expect "$title, kubenpu_gpu_compute_units and rocminfo" "$total" "$units"
  fi

  must_ask "$name" 60 compute 100
  busy=$(wait_value 30 1 "$units" kubenpu_gpu_compute_units_busy "pod=\"$name\"")
  if [[ $busy == none ]]; then
    skip "$title, busy compute units" 'the driver does not report them on this kernel'
  elif [[ $busy == 0 ]] && ! wait_until 10 driver_busy "$name"; then
    skip "$title, busy compute units" "the driver shows 0 in $kfd/proc too"
  else
    expect_between "$title, busy compute units of $name" "$busy" 1 "$units"
  fi
  info "$title, busy compute units in $kfd/proc" "$(kfd_sum 'stats_*/cu_occupancy' "$(worker_pid "$name")")"
  must_ask "$name" 60 stop
}

check_values() {
  local gpu both devices=()

  mapfile -t devices < <(gpus)
  for gpu in "${devices[@]}"; do
    check_device_info "$gpu"
  done
  check_labels "$memory" hwtest-a "${devices[@]}"
  info "$title, devices in kubenpu_ioctl_total" "$(labels kubenpu_ioctl_total 'pod="hwtest-a"')"

  allocate hwtest-a 4096
  if start_worker hwtest-b 180; then
    both=$(gpu_memory hwtest-a)
    allocate hwtest-b 2048
    expect "$title, GPU memory of hwtest-a while hwtest-b works" "$(gpu_memory hwtest-a)" "$both"
    check_kill "$memory" hwtest-b
  fi
  must_ask hwtest-a 60 free
  sleep $((6 * slow))
  compare_with_kfd hwtest-a
  check_units hwtest-a
}

check_trace() {
  local pid seconds=$((15 * slow))

  pid=$(worker_pid hwtest-a)
  kubenpuctl trace --duration "${seconds}s" > "$state/trace.txt" 2>&1 &
  sleep $((5 * slow))
  must_ask hwtest-a 60 alloc 1024
  wait
  expect_between 'kubenpuctl trace, GPU memory' \
    "$(awk -v pid="$pid" '$1 == pid && NF == 6 { sum += $5 } END { printf "%.0f\n", sum }' "$state/trace.txt")" $((1024 * mib)) $((8192 * mib)) bytes
  expect_between 'kubenpuctl trace, allocations' \
    "$(awk -v pid="$pid" '$1 == pid && NF == 7 && $6 == "alloc" { sum += $7 } END { print sum + 0 }' "$state/trace.txt")" 1 1000000
  show 25 cat "$state/trace.txt"
}

known_after_restart() {
  restart_agent && ask hwtest-a 60 alloc 512 > /dev/null || return 1
  sleep $((6 * slow))
  scrape
  [[ $(gpu_memory hwtest-a) == "$(kfd_memory hwtest-a)" ]]
}

check_restart() {
  if known_after_restart; then
    pass "$title, agent restart while a program works" 'its GPU memory is right after the next allocation' 'the GPU memory is right'
    return
  fi

  if [[ $mode == kubernetes ]]; then
    save level-kubernetes "$(load level-kubernetes) hostPID=true"
    if start_agent "$(load level-kubernetes)" && known_after_restart; then
      pass "$title, agent restart while a program works" 'its GPU memory is right with hostPID=true' 'the GPU memory is right'
      return
    fi
  fi
  fail "$title, agent restart while a program works" "$(gpu_memory hwtest-a)" "$(kfd_memory hwtest-a)"
}

host() {
  mode=host
  stop_workers
  need_image || return
  find_level amd_values_known || return
  show_hooks 'kfd: module'
  check_values
  check_trace
  check_restart
  check_kill "$memory" hwtest-a
  check_dropped
  stop_workers
  stop_agent
}

pods() {
  need_k3s || return
  need_image || return
  find_level amd_values_known || return
  show_hooks 'kfd: module'
  check_values
  check_restart
  if start_worker hwtest-b 180; then
    allocate hwtest-b 1024
    check_deleted "$memory" hwtest-b
  fi
  stop_worker hwtest-a
  check_dropped
}

steady() {
  need_k3s || return
  need_image || return
  need_agent || return
  start_worker pytorch-train 180 && start_worker pytorch-steps 180 || return
  must_ask pytorch-train 60 alloc 16384
  must_ask pytorch-train 60 compute 60
  must_ask pytorch-steps 60 loop 8192 40960 $((30 * slow))
  run_load
  must_ask pytorch-train 60 compute 0
  must_ask pytorch-steps 60 stop
  sleep $((6 * slow))
  compare_with_kfd pytorch-train
  compare_with_kfd pytorch-steps
  check_forgotten kubenpu_ioctl_total
  stop_workers
}

unload_driver() {
  modprobe -r amdgpu && [[ ! -e /dev/kfd ]]
}

driver_loaded_again() {
  [[ -e /dev/kfd && $(agent_log | grep -c 'module amdgpu traced') -gt $1 ]]
}

reload() {
  local services count level

  level=$(load level-host)
  mode=host
  stop_workers
  need_image || return
  if [[ -z $level ]] || ! start_agent "$level"; then
    skip "$title" 'the agent does not run in host mode'
    return
  fi

  mapfile -t services < <(systemctl list-units --plain --no-legend --state=active '*amd*' '*rocm*' 'gpuagent*' | awk '$1 ~ /[.]service$/ { print $1 }')
  ((${#services[@]} == 0)) || systemctl stop "${services[@]}" 2> /dev/null
  if [[ $(gpus | wc -l) == 0 || ! -e /sys/module/amdgpu/refcnt ]]; then
    skip "$title" 'amdgpu is not a loaded module'
    return
  fi
  if ! wait_until 20 grep -qx 0 /sys/module/amdgpu/refcnt; then
    skip "$title" "the driver is in use $(cat /sys/module/amdgpu/refcnt) times: $(fuser /dev/kfd /dev/dri/* 2> /dev/null | xargs -r ps -o comm= -p | sort -u | paste -sd' ')"
    return
  fi

  sleep $((10 * slow))
  check_dropped 'before the driver reload'
  count=$(agent_log | grep -c 'module amdgpu traced')
  save reboot needed
  if ! wait_until 30 unload_driver; then
    skip "$title" 'the driver cannot be unloaded'
    modprobe amdgpu
    return
  fi
  sleep $((5 * slow))
  modprobe amdgpu
  if wait_until 120 driver_loaded_again "$count"; then
    pass "$title" 'the agent traces the new driver' 'the agent traces the new driver'
  else
    fail "$title" 'the agent does not trace the new driver' 'the agent traces the new driver'
  fi
  show 6 agent_log
  if start_worker hwtest-a 180; then
    allocate hwtest-a 1024
  fi
  check_dropped_after_reload
  stop_workers
  stop_agent
}

tests() {
  run_part overview 400 Versions
  run_part prepare 2400 Setup
  run_part check_tools 120 'kubenpuctl check and devices'
  run_part host 1200 'Host mode'
  run_part pods 1500 k3s
  run_part steady $((load_seconds + 900)) 'Steady load'
  run_part reload 600 'Driver reload'
}

main "$@"
