#!/usr/bin/env bash
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

vendor=nvidia
worker_program=cuda.py
host_python=python3
runtime_class=$(load runtime null)
pod_environment=(NVIDIA_VISIBLE_DEVICES=all 'NVIDIA_DRIVER_CAPABILITIES=compute,utility')
device_files=('/dev/nvidia[0-9]*' /dev/nvidiactl /dev/nvidia-uvm)
memory=kubenpu_gpu_memory_allocated_bytes
mib=1048576
slack=$((64 * mib))

llm_image=docker.io/ollama/ollama:0.40.26
llm_model=qwen3:4b
llm_url=http://127.0.0.1:11434

nvdriver=$root/nvdriver
nvdriver_log=$out/nvdriver-$run.log
nvdriver_url=https://github.com/jrzayev/nvdriver
nvdriver_branch='trace-rm-alloc'
fix_url=https://github.com/nvdriver/nvdriver
fix_commit=6a8f079b0d1db0fcc7a6a455cb41b19a5d48767d
driver=$root/nvidia-driver
driver_url=https://us.download.nvidia.com/XFree86/Linux-x86_64
trace=/sys/kernel/tracing/instances/kubenpu-hwtest

if [[ $(load libraries) == copied ]]; then
  pod_environment+=(LD_LIBRARY_PATH=/test/nvidia-libraries)
fi

gpus() {
  local path

  for path in /sys/bus/pci/devices/*; do
    if [[ $(cat "$path/vendor") == 0x10de && $(cat "$path/class") == 0x03* ]]; then
      basename "$path"
    fi
  done
}

find_devices() {
  nvidia-smi
}

overview() {
  if wait_until 600 nvidia-smi; then
    info 'NVIDIA GPU' "$(nvidia-smi --query-gpu=name,driver_version,memory.total --format=csv,noheader | paste -sd';')"
  else
    fail 'NVIDIA driver' 'nvidia-smi does not work' 'nvidia-smi works'
    show 5 nvidia-smi
  fi

  prepare_redaction
  versions nvidia nvidia_uvm nvidia_modeset nvidia_drm
  info 'NVIDIA driver' "$(head -n 1 /proc/driver/nvidia/version)"
}

install_toolkit() {
  local site=https://nvidia.github.io/libnvidia-container

  curl -fsSL --max-time 60 "$site/gpgkey" | gpg --batch --yes --dearmor -o /usr/share/keyrings/nvidia-container-toolkit.gpg &&
    echo "deb [signed-by=/usr/share/keyrings/nvidia-container-toolkit.gpg] $site/stable/deb/\$(ARCH) /" > /etc/apt/sources.list.d/nvidia-container-toolkit.list &&
    install_packages nvidia-container-toolkit
}

copy_libraries() {
  mkdir -p "$root/nvidia-libraries"
  cp -a /usr/lib/x86_64-linux-gnu/lib{cuda,nvidia}*.so* "$root/nvidia-libraries/"
  save libraries copied
  pod_environment+=(LD_LIBRARY_PATH=/test/nvidia-libraries)
}

prepare() {
  if ! command -v nvidia-container-runtime > /dev/null && ! install_toolkit > "$state/toolkit.log" 2>&1; then
    info 'NVIDIA container toolkit' 'not installed'
    show 5 cat "$state/toolkit.log"
  fi

  setup
  need_k3s || return
  systemd-run --quiet --unit="$service-pull" k3s crictl pull "$llm_image" 2> /dev/null

  if command -v nvidia-container-runtime > /dev/null && wait_until 60 kubectl get runtimeclass nvidia; then
    runtime_class=nvidia
    if start_worker hwtest-a 120 first; then
      save runtime nvidia
      pass 'GPU in a pod' 'works with the runtime class nvidia' works
      return
    fi
    info 'GPU in a pod' 'does not work with the runtime class nvidia'
  fi

  runtime_class=null
  copy_libraries
  if start_worker hwtest-a; then
    pass 'GPU in a pod' 'works with the driver libraries of the host' works
  fi
}

smi_memory() {
  nvidia-smi --query-compute-apps=pid,used_memory --format=csv,noheader,nounits 2> /dev/null |
    awk -F', *' -v pids=" $* " 'index(pids, " " $1 " ") { sum += $2 } END { printf "%.0f\n", sum * 1048576 }'
}

worker_smi_memory() {
  if [[ $mode == host ]]; then
    smi_memory "$(worker_pid "$1")"
  else
    smi_memory "$(pod_pids "$1" | paste -sd' ')"
  fi
}

gpu_memory() {
  local bytes

  bytes=$(value "$memory" "pod=\"$1\"")
  echo "${bytes/none/0}"
}

compare_with_smi() {
  local kubenpu smi

  kubenpu=$(gpu_memory "$1")
  smi=$(worker_smi_memory "$1")
  info "$title, GPU memory of $1" "kubenpu $((kubenpu / mib)) MiB, nvidia-smi $((smi / mib)) MiB"
  expect_between "$title, nvidia-smi minus kubenpu for $1" "$(((smi - kubenpu) / mib))" -32 700 MiB
}

allocate() {
  local name=$1 size=$(($2 * mib)) before after smi

  sleep $((6 * slow))
  scrape
  before=$(gpu_memory "$name")
  smi=$(worker_smi_memory "$name")
  must_ask "$name" 60 alloc "$2" || return

  after=$(wait_value 20 $((before + size)) $((before + size + slack)) "$memory" "pod=\"$name\"")
  expect_between "$title, GPU memory of $name after allocating $2 MiB" "$(difference "$after" "$before")" "$size" $((size + slack)) bytes
  info "$title, nvidia-smi for the same allocation" "$((($(worker_smi_memory "$name") - smi) / mib)) MiB"
  compare_with_smi "$name"
}

release() {
  local name=$1 before=$2

  must_ask "$name" 60 free || return
  expect_between "$title, GPU memory of $name after the free" \
    "$(wait_value 20 0 $((before + slack)) "$memory" "pod=\"$name\"")" 0 $((before + slack)) bytes
}

gpu_values_known() {
  start_worker hwtest-a && ask hwtest-a 60 alloc 1024 > /dev/null || return 1
  between "$(wait_value 20 $((1024 * mib)) $((2048 * mib)) "$memory" 'pod="hwtest-a"')" $((1024 * mib)) $((2048 * mib))
}

check_values() {
  local gpu before both

  for gpu in $(gpus); do
    check_device_info "$gpu"
  done
  check_labels "$memory" hwtest-a ''
  info "$title, devices in kubenpu_ioctl_total" "$(labels kubenpu_ioctl_total 'pod="hwtest-a"')"

  must_ask hwtest-a 60 free
  sleep $((6 * slow))
  scrape
  before=$(gpu_memory hwtest-a)
  allocate hwtest-a 4096
  if start_worker hwtest-b; then
    both=$(gpu_memory hwtest-a)
    allocate hwtest-b 2048
    expect "$title, GPU memory of hwtest-a while hwtest-b works" "$(gpu_memory hwtest-a)" "$both"
    check_kill "$memory" hwtest-b
  fi
  release hwtest-a "$before"
}

check_trace() {
  local pid seconds=$((30 * slow))

  kubenpuctl trace --duration "${seconds}s" > "$state/trace.txt" 2>&1 &
  sleep $((5 * slow))
  if start_worker hwtest-c; then
    pid=$(worker_pid hwtest-c)
    must_ask hwtest-c 60 alloc 1024
    wait
    expect_between 'kubenpuctl trace, GPU memory of a new program' \
      "$(awk -v pid="$pid" '$1 == pid && NF == 4 { print $4 }' "$state/trace.txt")" $((1024 * mib)) $((2048 * mib)) bytes
    show 25 cat "$state/trace.txt"
  fi
  wait
  stop_worker hwtest-c
}

check_restart() {
  must_ask hwtest-a 60 alloc 1024
  if ! restart_agent; then
    fail "$title, agent restart" 'the agent is not ready' ready
    return
  fi

  if start_worker hwtest-b; then
    allocate hwtest-b 1024
  fi
  must_ask hwtest-a 60 alloc 512
  sleep $((6 * slow))
  scrape
  expect "$title, GPU memory of hwtest-a, which is older than the agent" "$(value "$memory" 'pod="hwtest-a"')" none
  info "$title, log of the agent" "$(agent_log | grep 'is unknown' | tail -n 1 | sed -E 's/^[0-9/]+ [0-9:]+ //')"
  check_kill "$memory" hwtest-b
}

gpu_services() {
  systemctl list-units --plain --no-legend --state=active 'nvidia-*' '*dcgm*' 'google-cloud-ops-agent*' | awk '{ print $1 }'
}

gpu_users() {
  fuser /dev/nvidia* 2> /dev/null | xargs -r ps -o comm= -p | sort -u | paste -sd' '
}

unload_driver() {
  modprobe -r nvidia_drm nvidia_modeset nvidia_uvm nvidia && [[ ! -d /sys/module/nvidia ]]
}

driver_loaded_again() {
  nvidia-smi && [[ $(agent_log | grep -c 'module nvidia traced') -gt $1 ]]
}

check_reload() {
  local services count

  count=$(agent_log | grep -c 'module nvidia traced')
  mapfile -t services < <(gpu_services)
  ((${#services[@]} == 0)) || systemctl stop "${services[@]}" 2> /dev/null
  stop_workers

  if ! wait_until 30 unload_driver; then
    skip "$title, driver reload" "the driver is in use: $(gpu_users)"
    modprobe -a nvidia nvidia_uvm
  else
    sleep $((5 * slow))
    modprobe -a nvidia nvidia_uvm nvidia_modeset nvidia_drm
    if wait_until 60 driver_loaded_again "$count"; then
      pass "$title, driver reload" 'the agent traces the new driver' 'the agent traces the new driver'
    else
      fail "$title, driver reload" 'the agent does not trace the new driver' 'the agent traces the new driver'
    fi
    show 6 agent_log
    if start_worker hwtest-a; then
      allocate hwtest-a 1024
    fi
    check_dropped_after_reload
  fi

  ((${#services[@]} == 0)) || systemctl start "${services[@]}" 2> /dev/null
}

host() {
  mode=host
  stop_workers
  find_level gpu_values_known || return
  show_hooks 'nvidia: module'
  check_values
  check_trace
  check_restart
  check_dropped 'before the driver reload'
  check_reload
  show_hooks 'nvidia: module'
  stop_workers
  stop_agent
}

pods() {
  need_k3s || return
  find_level gpu_values_known || return
  show_hooks 'nvidia: module'
  check_values
  check_restart
  stop_worker hwtest-b
  if start_worker hwtest-b; then
    allocate hwtest-b 1024
    check_deleted "$memory" hwtest-b
  fi
  stop_worker hwtest-a
  check_dropped
}

pull_finished() {
  ! systemctl is-active --quiet "$service-pull"
}

llm() {
  local answer

  need_k3s || return
  if ! wait_until 900 pull_finished || ! pull_image "$llm_image"; then
    skip "$title" "the image $llm_image cannot be pulled"
    return
  fi

  pod_command=()
  pod_environment+=(OLLAMA_HOST=127.0.0.1:11434 OLLAMA_MODELS=/test/work/models OLLAMA_KEEP_ALIVE=-1)
  stop_worker ollama
  start_pod "$namespace" ollama "$llm_image"
  if ! wait_until 180 curl -fsS --max-time 5 "$llm_url/api/version"; then
    fail "$title, ollama" 'does not start' starts
    show 20 worker_log ollama
    return
  fi

  if ! timeout $((900 * slow)) curl -fsS "$llm_url/api/pull" -d "{\"model\":\"$llm_model\",\"stream\":false}" > "$state/model.log" 2>&1; then
    fail "$title, model $llm_model" "$(tail -n 1 "$state/model.log")" 'the model is loaded'
    return
  fi

  answer=$(ask_llm 300)
  if [[ -z $answer ]]; then
    fail "$title, answer of $llm_model" none 'an answer'
    show 20 worker_log ollama
    return
  fi

  pass "$title, answer of $llm_model" "$answer tokens" 'an answer'
  save llm ready
  sleep $((6 * slow))
  scrape
  expect_between "$title, GPU memory of ollama" "$(($(gpu_memory ollama) / mib))" 2048 8192 MiB
  compare_with_smi ollama
}

ask_llm() {
  curl -fsS --max-time $(($1 * slow)) "$llm_url/api/generate" \
    -d "{\"model\":\"$llm_model\",\"prompt\":\"Explain how an operating system shares one GPU between programs.\",\"stream\":false,\"options\":{\"num_predict\":200}}" 2> /dev/null |
    sed -n 's/.*"eval_count": *\([0-9]*\).*/\1/p'
}

keep_asking() {
  while true; do
    [[ -z $(ask_llm 120) ]] || echo answered >> "$state/answers"
    sleep 2
  done
}

sample_memory() {
  local name pause next=$(($(date +%s) + 15 * slow))

  while true; do
    pause=$((next - $(date +%s)))
    ((pause <= 0)) || sleep "$pause"
    next=$((next + 30 * slow))
    scrape
    for name in ollama memory-steps; do
      printf '%s %s %s %s\n' "$(date '+%H:%M:%S')" "$name" "$(($(gpu_memory "$name") / mib))" "$(($(worker_smi_memory "$name") / mib))"
    done
  done > "$state/samples"
}

steady() {
  local helpers=()

  need_k3s || return
  need_agent || return
  rm -f "$state/answers" "$state/samples"
  start_worker memory-steps || return
  must_ask memory-steps 60 loop 1024 5120 $((30 * slow))

  if [[ $(load llm) == ready ]]; then
    keep_asking &
    helpers+=($!)
  fi
  sample_memory &
  helpers+=($!)
  run_load
  kill "${helpers[@]}"
  wait

  if [[ $(load llm) == ready ]]; then
    expect_between "$title, answers of $llm_model" "$(wc -l < "$state/answers")" 1 100000
  else
    skip "$title, $llm_model" 'the model did not start'
  fi
  say '      time, pod, kubenpu MiB, nvidia-smi MiB'
  show 60 cat "$state/samples"
  expect "$title, samples where nvidia-smi is 32 MiB lower or 700 MiB higher than kubenpu" \
    "$(awk '$2 == "memory-steps" || $4 > 0 { all++; if ($4 - $3 < -32 || $4 - $3 > 700) bad++ } END { print all ? bad + 0 : "no samples" }' "$state/samples")" 0

  must_ask memory-steps 60 stop
  check_forgotten kubenpu_ioctl_total
  stop_workers
}

log_nvdriver() {
  "$@" 2>&1 | redact >> "$nvdriver_log"
  return "${PIPESTATUS[0]}"
}

nvdriver_failed() {
  fail "$title" "$1" 'it works'
  show 15 cat "$nvdriver_log"
  show 5 dmesg
  dmesg | tail -n 150 | log_nvdriver cat
}

make_nvdriver() {
  log_nvdriver make -C "$nvdriver" -j"$(nproc)" modules
}

apply_fix() {
  git -C "$nvdriver" fetch --quiet --depth 6 "$fix_url" "$fix_commit" &&
    git -C "$nvdriver" diff "$fix_commit~5" "$fix_commit" -- kernel-open > "$state/fix.patch" &&
    git -C "$nvdriver" apply "$state/fix.patch"
}

nvdriver_build() {
  local headers start

  wait_for_cloud_init
  start=$(date +%s)
  headers=/lib/modules/$(uname -r)/build
  sysctl -q -w kernel.panic=10
  if ! install_packages build-essential git curl python3 python3-yaml binutils kmod zstd mokutil dwarves "linux-headers-$(uname -r)"; then
    nvdriver_failed 'packages are missing'
    return
  fi
  if [[ $(mokutil --sb-state 2> /dev/null) == *'SecureBoot enabled'* ]]; then
    nvdriver_failed 'Secure Boot is on, unsigned modules cannot be loaded'
    return
  fi

  export PATH=$HOME/.cargo/bin:$PATH
  if ! command -v rustup > /dev/null; then
    curl --proto '=https' --tlsv1.2 -sSf --max-time 60 https://sh.rustup.rs > "$state/rustup.sh"
    log_nvdriver sh "$state/rustup.sh" -y --profile minimal
  fi
  rm -rf "$nvdriver"
  if ! log_nvdriver git clone --quiet --depth 1 --branch "$nvdriver_branch" "$nvdriver_url" "$nvdriver"; then
    nvdriver_failed 'the repository cannot be cloned'
    return
  fi
  info 'nvdriver' "branch $nvdriver_branch, commit $(git -C "$nvdriver" rev-parse --short=12 HEAD)"
  (cd "$nvdriver" && log_nvdriver rustc --version && log_nvdriver rustup target list --installed)

  [[ -e $headers/vmlinux ]] || cp /sys/kernel/btf/vmlinux "$headers/vmlinux"
  if ! make_nvdriver; then
    info 'nvdriver, first build' "$(grep -m 1 -E 'error:|Error [0-9]' "$nvdriver_log")"
    if apply_fix; then
      info 'nvdriver' 'the change of pull request 3754 is applied'
    fi
    if ! make_nvdriver; then
      rm -f "$headers/vmlinux"
      if ! make_nvdriver; then
        nvdriver_failed 'it does not build'
        return
      fi
      info 'nvdriver' 'built without BTF, fentry cannot be measured'
    fi
  fi

  pass "$title" "built in $(($(date +%s) - start)) seconds" 'it builds'
  save nvdriver built
}

unpack_driver() {
  local file=NVIDIA-Linux-x86_64-$1.run firmware=/lib/firmware/nvidia/$1/gsp_ga10x.bin skip

  rm -rf "$driver"
  mkdir -p "$driver"
  cd "$driver" || return
  curl -fsSL --retry 3 --remote-name-all "$driver_url/$1/$file" "$driver_url/$1/$file.sha256sum" &&
    sha256sum --check "$file.sha256sum" &&
    skip=$(head -n 50 "$file" | sed -n 's/^skip=//p') &&
    tail -n "+$skip" "$file" | zstd -dc | tar -x --no-same-owner kernel-open/nvidia/nv-kernel.o_binary firmware/gsp_ga10x.bin &&
    { cmp -s firmware/gsp_ga10x.bin "$firmware" || install -D -m 0644 firmware/gsp_ga10x.bin "$firmware"; }
}

gpu_works() {
  nvidia-smi -L | grep '^GPU 0: '
}

start_gpu() {
  local gpu

  log_nvdriver nvidia-smi
  ! gpu_works > /dev/null 2>&1 || return 0

  info "$title, nvdriver alone cannot start the GPU" "$(dmesg | grep -oE 'ga10x: (VBIOS|boot failed).*' | tail -n 2 | paste -sd';')"
  for gpu in $(gpus); do
    info "$title, workaround of issue 3765 for $gpu" "$(python3 "$root/hwtest/programs/erot.py" "$gpu" 2>&1 | tail -n 1)"
  done
  wait_until 60 gpu_works && log_nvdriver nvidia-smi
}

nvdriver_install() {
  local services version

  if [[ $(load nvdriver) != built ]]; then
    skip "$title" 'nvdriver was not built'
    return
  fi

  version=$(modinfo -F version nvidia)
  if ! log_nvdriver unpack_driver "$version"; then
    nvdriver_failed "the files of the driver $version cannot be downloaded or unpacked"
    return
  fi
  info "$title" "the firmware comes from the official driver $version, nvdriver supports 580.178.04 and 580.196.07"

  export PATH=$HOME/.cargo/bin:$PATH GSP_RM_OBJECT=$driver/kernel-open/nvidia/nv-kernel.o_binary
  stop_workers
  stop_agent
  cd "$nvdriver" || return
  log_nvdriver python3 tools/install_preflight.py || info "$title" 'install_preflight.py reports problems, see the log'

  mapfile -t services < <(gpu_services)
  ((${#services[@]} == 0)) || systemctl stop "${services[@]}" 2> /dev/null
  save reboot needed
  if ! wait_until 30 unload_driver; then
    nvdriver_failed "the official driver is in use: $(gpu_users)"
    return
  fi

  if ! AUTO_TUNE=0 log_nvdriver ./install.sh; then
    info "$title" "install.sh failed: $(tail -n 1 "$nvdriver_log")"
    info "$title" 'second attempt without the bridges to the original modules'
    if ! AUTO_TUNE=0 BUILD_BRIDGES=0 log_nvdriver ./install.sh; then
      nvdriver_failed 'install.sh failed'
      return
    fi
  fi

  if [[ ! -d /sys/module/nvidia_rs ]]; then
    nvdriver_failed 'nvidia_rs is not loaded'
    return
  fi
  pass "$title" 'nvidia_rs is loaded' 'nvidia_rs is loaded'
  save nvdriver installed
  show 5 module_info nvidia_rs
  expect "$title, firmware files" "$(find /lib/firmware/nvidia/ad102/gsp -name '*-580.bin' -printf '%f\n' | sort | paste -sd' ')" \
    'booter_load-580.bin booter_unload-580.bin bootloader-580.bin scrubber-580.bin'
  if start_gpu; then
    info "$title, nvidia-smi" "$(nvidia-smi --query-gpu=name,driver_version,memory.total --format=csv,noheader | paste -sd';')"
  else
    nvdriver_failed 'nvidia-smi does not work'
  fi
}

need_nvdriver() {
  mode=host
  if [[ $(load nvdriver) != installed || ! -d /sys/module/nvidia_rs ]]; then
    skip "$title" 'nvdriver is not loaded'
    return 1
  fi
}

traced_memory() {
  awk '/ rm_alloc: / && /class_id=0x(40|3e) / && /status=0x0 / { sub(/.*size=/, ""); sum += $1 } END { printf "%.0f\n", sum }' "$trace/trace"
}

allocate_traced() {
  local name=$1

  : > "$trace/trace"
  allocate "$name" "$2"
  expect_between "$title, tracepoint nvidia_rs:rm_alloc for $2 MiB in $name" "$(traced_memory)" $(($2 * mib)) $(($2 * mib + slack)) bytes
}

nvdriver_memory() {
  local before

  need_nvdriver || return
  if ! start_agent all; then
    nvdriver_failed 'the agent does not start'
    return
  fi
  if ! mkdir -p "$trace" || ! echo 1 > "$trace/events/nvidia_rs/rm_alloc/enable"; then
    fail "$title, tracepoint nvidia_rs:rm_alloc" missing present
  fi

  if ! start_worker hwtest-a; then
    nvdriver_failed 'CUDA does not work'
    return
  fi
  sleep $((6 * slow))
  scrape
  before=$(gpu_memory hwtest-a)
  allocate_traced hwtest-a 4096
  show_hooks 'nvidia: module'
  check_labels "$memory" hwtest-a ''
  if start_worker hwtest-b; then
    allocate_traced hwtest-b 2048
    check_kill "$memory" hwtest-b
  fi
  release hwtest-a "$before"
  check_dropped

  echo 0 > "$trace/events/nvidia_rs/rm_alloc/enable"
  rmdir "$trace"
  dmesg | grep -i nvidia_rs | tail -n 50 | log_nvdriver cat
}

measure() {
  local code=0

  nvidiatest -driver nvidia_rs -cost "$1" -rounds 20 > "$state/cost.txt" 2>&1 || code=$?
  sed "s/^/$2/" "$state/cost.txt" > "$state/cost-named.txt"
  show 6 cat "$state/cost-named.txt"
  return "$code"
}

nvdriver_cost() {
  local level name

  need_nvdriver || return
  stop_workers
  stop_agent
  info "$title" 'time of one allocation ioctl with small counting programs'
  if measure none,kprobe,fentry,tracepoint ''; then
    pass "$title" 'every hook ran for every call' 'every hook ran for every call'
  else
    fail "$title" "$(grep -v median "$state/cost.txt" | paste -sd' ')" 'every hook ran for every call'
  fi

  for level in 'CAP_BPF CAP_PERFMON' all; do
    name='agent with kprobe:  '
    [[ $level != all ]] || name='agent with fentry:  '
    measure none 'without the agent:  '
    if start_agent "$level" && start_worker hwtest-a; then
      sleep $((8 * slow))
      show_hooks 'nvidia: module'
      measure none "$name"
    fi
    stop_workers
    stop_agent
  done
}

tests() {
  if [[ -d /sys/module/nvidia_rs ]] && ! grep -qx nvdriver_install "$state/finished" 2> /dev/null; then
    say 'nvdriver is still loaded, the official driver comes back with a reboot'
    reboot_machine
    return
  fi

  run_part overview 900 Versions
  if [[ $only != nvdriver ]]; then
    run_part prepare 1200 Setup
    run_part check_tools 120 'kubenpuctl check and devices'
    run_part host 1200 'Host mode'
    run_part pods 1200 k3s
    run_part llm 2100 'LLM in a pod'
    run_part steady $((load_seconds + 900)) 'Steady load'
  fi
  run_part nvdriver_build 1800 'nvdriver, build'
  run_part nvdriver_install 1200 'nvdriver, installation'
  run_part nvdriver_memory 600 'nvdriver, GPU memory'
  run_part nvdriver_cost 600 'nvdriver, cost of one ioctl'
}

main "$@"
