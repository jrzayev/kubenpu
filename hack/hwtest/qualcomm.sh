#!/usr/bin/env bash
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

vendor=qaic
worker_program=qualcomm.py
worker_python=/opt/qeff-env/bin/python3
worker_arguments=(0)
worker_image=${HWTEST_IMAGE:-ghcr.io/quic/cloud_ai_inference_ubuntu24:1.20.2.0}
device_files=('/dev/accel/accel*')
lsm_modes=(audit enforce)
kernel_log=(journalctl -o short-iso --no-hostname --no-pager _TRANSPORT=kernel)
firmware_files=(sbl.bin fw1.bin fw2.bin fw5.bin fw9.bin fw10.bin)
calls=kubenpu_ioctl_total
network=/opt/qti-aic/test-data/aic100/v2/14nsp/14nsp-quant-resnet50
programs=$root/hwtest/programs
k3s_programs=/var/lib/rancher/k3s/data/current/bin
socket=/run/k3s/containerd/containerd.sock
containerd_service=kubenpu-hwtest-containerd
bpftrace_service=kubenpu-hwtest-bpftrace

export CRI_CONFIG_FILE=$state/crictl.yaml

cards() {
  awk -F= '
    $1 == "PCI_ID" { card = ($2 ~ /^17CB:A(080|100|110)$/) }
    $1 == "PCI_SLOT_NAME" && card { print $2 }' /sys/bus/pci/devices/*/uevent
}

card_numbers() {
  awk '
    /^QID [0-9]+/ { number = $2 }
    match($0, /PCI Address:[0-9a-fA-F:.]+/) { print number, substr($0, RSTART + 12, RLENGTH - 12) }' "$state/qaic-util.log"
}

card_address() {
  card_numbers | awk -v number="$1" '$1 == number { print $2 }'
}

ready_cards() {
  local path count=0

  for path in /dev/accel/accel*; do
    [[ ! -c $path ]] || ! (exec 3<> "$path") 2> /dev/null || count=$((count + 1))
  done
  echo "$count"
}

all_cards_ready() {
  [[ -n $(cards) && $(ready_cards) == "$(cards | wc -l)" ]]
}

card_ready() {
  local path

  path=/dev/accel/$(basename "/sys/bus/pci/devices/$1/accel/"accel*)
  [[ -c $path ]] && (exec 3<> "$path") 2> /dev/null
}

card_step() {
  local name

  name=$(basename "/sys/bus/pci/devices/$1/"mhi*)
  driver_log | sed -nE "s/^.*\[ *([0-9]+)[.][0-9]+\] [^ ]+ $name(_QAIC_SAHARA|_QAIC_CONTROL)?: (.* cmd received.*|request for image .*|Error loading firmware.*|MHI did not .*|Device MHI is not .*|probe with driver .* failed.*)/\1 \3/p" | tail -n 1
}

card_settled() {
  local time step

  ! card_ready "$1" || return 0
  read -r time step < <(card_step "$1")
  case $step in
    HELLO* | READ_DATA*) (($(cut -d. -f1 /proc/uptime) - time > 120 * slow)) ;;
    '' | *' cmd received'* | 'request for image'*) return 1 ;;
  esac
}

all_cards_settled() {
  local address

  while IFS= read -r address; do
    card_settled "$address" || return 1
  done < <(cards)
}

check_cards() {
  local count address time step

  wait_until 420 all_cards_settled
  count=$(cards | wc -l)
  expect "$title, cards that can be opened" "$(ready_cards)" "$((count > 0 ? count : 1))"
  ! all_cards_ready || return 0
  while IFS= read -r address <&3; do
    ! card_ready "$address" || continue
    read -r time step < <(card_step "$address")
    info "$title, $address is not ready, last step" "${step:-unknown}${time:+, $(($(cut -d. -f1 /proc/uptime) - time)) seconds ago}"
  done 3< <(cards)
  return 1
}

driver_log() {
  dmesg -x | grep -iE 'qaic|mhi' | awk '
    { line[NR] = $0 }
    match($0, /Initialized qaic .* for [^ ]+/) { last[substr($0, RSTART, RLENGTH)] = NR }
    END {
      first = NR
      for (card in last) if (last[card] < first) first = last[card]
      for (i = first; i <= NR; i++) print line[i]
    }'
}

driver_errors() {
  driver_log | grep -E '^kern *:(emerg|alert|crit|err) *:'
}

card_logs() {
  tail -n "$1" /sys/kernel/debug/accel/*/bootlog
  echo
}

show_driver_errors() {
  local line

  info "$title, errors of the driver in dmesg" "$(driver_errors | wc -l)"
  while IFS= read -r line <&3; do
    info "$title, dmesg" "$line"
  done 3< <(driver_errors | tail -n 50)
}

start_containerd() {
  printf '%s: unix://%s\n' runtime-endpoint "$socket" image-endpoint "$socket" > "$CRI_CONFIG_FILE"
  ! k3s ctr version > /dev/null 2>&1 || return 0
  k3s ctr --version > "$state/containerd.log" 2>&1
  systemd-run --quiet --unit="$containerd_service" --property=Delegate=yes --property=KillMode=process \
    --setenv="PATH=$PATH:$k3s_programs" "$k3s_programs/containerd" --config /dev/null \
    --root /var/lib/rancher/k3s/agent/containerd --state /run/k3s/containerd --address "$socket"
  wait_until 60 k3s ctr version
}

stop_containerd() {
  systemctl stop "$containerd_service" 2> /dev/null
  systemctl reset-failed "$containerd_service" 2> /dev/null
}

container() {
  timeout $((120 * slow)) k3s ctr run --rm --privileged --net-host "$worker_image" "hwtest-$RANDOM$RANDOM" "$@"
}

util() {
  container /opt/qti-aic/tools/qaic-util -q > "$state/qaic-util.new" 2>&1
  mv "$state/qaic-util.new" "$state/qaic-util.log"
}

util_ready() {
  util
  [[ $(grep -c 'Status:Ready' "$state/qaic-util.log") == "$(cards | wc -l)" ]]
}

check_driver() {
  local bad count address

  bad=$(bad_results)
  expect "$title, module qaic" "$([[ -d /sys/module/qaic ]] && echo loaded || echo missing)" loaded
  wait_until 60 find_devices
  count=$(cards | wc -l)
  expect_between "$title, cards on the PCI bus" "$count" 2 64
  ((count > 0)) || return
  expect "$title, cards with the driver qaic" "$(find /sys/bus/pci/drivers/qaic/ -name '*:*' 2> /dev/null | wc -l)" "$count"
  expect "$title, device files in /dev/accel" "$(find_devices | wc -l)" "$count"
  [[ $(bad_results) == "$bad" ]] || return
  check_cards
  address=$(cards | sed -n 1p)
  info "$title, MSI vectors of $address" "$(find "/sys/bus/pci/devices/$address/msi_irqs" -type f 2> /dev/null | wc -l)"
  [[ $(bad_results) == "$bad" ]]
}

check_image() {
  local start=$SECONDS

  if ! start_containerd; then
    fail "$title, containerd" 'does not start' starts
    show 10 journalctl -u "$containerd_service" -o cat --no-pager
    return 1
  fi
  if ! pull_image "$worker_image"; then
    fail "$title, image $worker_image" "$(tail -n 1 "$state/pull.log")" 'the image is pulled'
    return 1
  fi
  pass "$title, image" "$worker_image in $((SECONDS - start)) seconds" 'the image is pulled'
}

check_util() {
  local found wanted

  wait_until 240 util_ready || show 40 cat "$state/qaic-util.log"
  expect "$title, cards that are ready in qaic-util" "$(grep -c 'Status:Ready' "$state/qaic-util.log")" "$(cards | wc -l)"
  found=$(card_numbers | cut -d' ' -f2 | sort | paste -sd' ')
  wanted=$(cards | sort | paste -sd' ')
  expect "$title, addresses in qaic-util" "$found" "$wanted"
  info "$title, card numbers in qaic-util" "$(card_numbers | tr ' ' '=' | paste -sd' ')"
  [[ $found == "$wanted" ]]
}

check_network() {
  local code=0

  container /opt/qti-aic/exec/qaic-runner -t "$network" -a 1 -n 100 -d 0 > "$state/qaic-runner.log" 2>&1 || code=$?
  expect "$title, exit code of qaic-runner with ResNet-50" "$code" 0
  show 8 cat "$state/qaic-runner.log"
}

check_answer() {
  local text code=0

  mode=host
  start_worker hwtest-gate 180 || return
  text=$(ask hwtest-gate 60 answer) || code=$?
  if ((code == 0)) && [[ $text == *inferences:*[[:alnum:]]* ]]; then
    pass "$title, answer of the model" "$text" 'a text'
    [[ $text == *Paris* ]] || info "$title, answer of the model" 'it is wrong, Paris is missing, the calls can be tested'
  else
    fail "$title, answer of the model" "$text" 'a text'
  fi
  stop_worker hwtest-gate
}

firmware_path() {
  local suffix directory

  for suffix in '' .zst .xz; do
    for directory in "$(cat /sys/module/firmware_class/parameters/path)" "/lib/firmware/updates/$(uname -r)" /lib/firmware/updates \
      "/lib/firmware/$(uname -r)" /lib/firmware; do
      if [[ -n $directory && -f $directory/qcom/aic100/$1$suffix ]]; then
        echo "$directory/qcom/aic100/$1$suffix"
        return
      fi
    done
  done
}

read_firmware() {
  local path

  path=$(firmware_path "$1")
  case $path in
    *.zst) zstd -dcq "$path" ;;
    *.xz) xz -dc "$path" ;;
    *) cat "$path" ;;
  esac
}

show_firmware() {
  local name path version

  for name in "${firmware_files[@]}"; do
    path=$(firmware_path "$name")
    info "firmware $name" "${path:-missing}${path:+, $(read_firmware "$name" | wc -c) bytes, sha256 $(read_firmware "$name" | sha256sum | cut -d' ' -f1)}"
  done
  version=$(read_firmware sbl.bin | grep -aoE 'QC_IMAGE_VERSION_STRING=[[:graph:]]+' | cut -d= -f2 | sort -u | paste -sd' ')
  info 'QC_IMAGE_VERSION_STRING of sbl.bin' "${version:-not found}"
  info 'signer of fw5.bin' "$(read_firmware fw5.bin | python3 "$programs/signer.py")"
}

gate() {
  local bad

  bad=$(bad_results)
  save gate failed
  stop_workers
  namespace=hwtest-allowed stop_workers
  versions qaic mhi
  info packages "$(dpkg-query -W -f '${Package} ${Version} ' linux-firmware-qualcomm-misc bpftrace 2>&1)"
  show_firmware
  info 'PCI devices of Qualcomm' "$(lspci -d 17cb: | wc -l)"
  if check_driver && prepare_redaction && check_image; then
    check_util
    check_network
    check_answer
  fi
  show_driver_errors

  if [[ $(bad_results) == "$bad" ]]; then
    save gate passed
    return
  fi
  show 2000 driver_log
  card_logs +1 > "$state/bootlog.log" 2>&1
  show 400 card_logs 50
  say 'The gate failed, the other parts do not run. Destroy the machine.'
}

start_bpftrace() {
  stop_bpftrace
  rm -f "$state/calls.log"
  systemd-run --quiet --unit="$bpftrace_service" --property=KillSignal=SIGINT "--property=StandardOutput=append:$state/calls.log" \
    "--property=StandardError=append:$state/calls.log" bpftrace -B none "$programs/qualcomm_calls.bt"
  if ! wait_until 60 grep -qx ready "$state/calls.log"; then
    fail "$title, bpftrace" 'does not start' starts
    show 5 cat "$state/calls.log"
    return 1
  fi
}

stop_bpftrace() {
  systemctl stop "$bpftrace_service" 2> /dev/null
  systemctl reset-failed "$bpftrace_service" 2> /dev/null
  return 0
}

traced() {
  local count

  count=$(sed -n "s/^@$1\[$2, $3\]: //p" "$state/calls.log")
  echo "${count:-0}"
}

start_on_card() {
  worker_arguments=("$2")
  start_worker "$1" 180
}

check_calls() {
  local name=$1 address pid kind wanted

  address=$(card_address "$2")
  pid=$(worker_pid "$name")
  for kind in submit alloc wait; do
    wanted=$(traced "$kind" "$address" "$pid")
    expect "$title, $kind calls of $name on $address, kubenpu and bpftrace" \
      "$(wait_value 20 "$wanted" "$wanted" "$calls" "pod=\"$name\"" "device=\"$address\"" "kind=\"$kind\"")" "$wanted"
  done
  wanted=$(traced bytes "$address" "$pid")
  expect "$title, allocated bytes of $name on $address, kubenpu and bpftrace" \
    "$(value kubenpu_alloc_bytes_total "pod=\"$name\"" "device=\"$address\"")" "$wanted"
  check_labels "$calls" "$name" "$address"
}

measure() {
  local name=$1 card=$2 count=$3

  start_bpftrace || return
  start_on_card "$name" "$card" || return
  must_ask "$name" 120 run "$count" || return
  stop_bpftrace
  check_calls "$name" "$card"
}

answer() {
  local text count pid address trace

  mode=host
  address=$(card_address 0)
  kubenpuctl trace --all --duration 10m > "$state/trace.log" 2>&1 &
  trace=$!
  systemd-run --quiet --unit="$bpftrace_service" --property=KillSignal=SIGINT "--property=StandardOutput=append:$state/ioctls.log" \
    "--property=StandardError=append:$state/ioctls.log" bpftrace -B none "$programs/qualcomm_ioctls.bt"
  wait_until 60 grep -q '^tracing' "$state/trace.log"
  wait_until 60 grep -q '^MICROSECONDS' "$state/ioctls.log"

  if start_on_card hwtest-answer 0; then
    text=$(ask hwtest-answer 60 answer)
    count=${text%% *}
    pid=$(worker_pid hwtest-answer)
  fi
  sleep 2
  kill "$trace"
  wait "$trace"
  stop_bpftrace
  [[ -n ${pid:-} ]] || return

  info "$title, answer" "$text"
  expect "$title, submit calls in kubenpuctl trace for $count inferences" \
    "$(awk -v pid="$pid" -v card="$address" '$1 == pid && $3 == card && $6 == "submit" { sum += $7 } END { print sum + 0 }' "$state/trace.log")" "$count"
  expect "$title, submit calls in the list of bpftrace for $count inferences" \
    "$(awk -v pid="$pid" '$2 == pid && $6 ~ /^0x[0-9a-f]*64(44|45)$/ { sum++ } END { print sum + 0 }' "$state/ioctls.log")" "$count"
  show 40 cat "$state/trace.log"
  info "$title, last calls of the answer, all are in logs-$run/ioctls.log" "$(head -n 2 "$state/ioctls.log" | tail -n 1)"
  show 6 awk 'NF == 8' "$state/ioctls.log"
  stop_worker hwtest-answer
}

check_self_destruct() {
  expect "$title, timer that deletes the machine" "$(systemctl is-active self-destruct.timer)" active
  info "$title, the machine deletes itself at" "$(systemctl show -P NextElapseUSecRealtime self-destruct.timer)"
}

prepare() {
  check_self_destruct
  stop_workers
  stop_containerd
  setup
  need_k3s || return
  if ! pull_image "$worker_image"; then
    fail "$title, image $worker_image" "$(tail -n 1 "$state/pull.log")" 'the image is pulled'
  fi
}

agent_levels() {
  if [[ $mode == host ]]; then
    printf '%s\n' 'CAP_BPF CAP_PERFMON' 'CAP_BPF CAP_PERFMON CAP_SYS_ADMIN' all
  else
    printf '%s\n' mountAccel=true 'mountAccel=true sysAdmin=true' \
      'mountAccel=true sysAdmin=true securityContext.privileged=true securityContext.allowPrivilegeEscalation=true'
  fi
}

calls_known() {
  start_on_card hwtest-level 0 && ask hwtest-level 60 run 10 > /dev/null || return 1
  [[ $(wait_value 20 10 10 "$calls" 'pod="hwtest-level"' 'kind="submit"') == 10 ]] &&
    between "$(value kubenpu_alloc_bytes_total 'pod="hwtest-level"')" 1 1000000000000
}

check_card_info() {
  local address

  while IFS= read -r address <&3; do
    check_device_info "$address"
  done 3< <(cards)
}

host() {
  mode=host
  stop_workers
  need_image || return
  find_level calls_known || return
  stop_worker hwtest-level
  check_card_info
  measure hwtest-a 0 100
  check_dropped
  stop_workers
  stop_agent
}

pods() {
  local asked=no used=no

  need_k3s || return
  need_image || return
  find_level calls_known || return
  stop_worker hwtest-level
  ! grep -q 'drm module BTF' <<< "$(kubenpuctl check 2>&1)" || asked=yes
  [[ $(load level-kubernetes) != *sysAdmin=true* ]] || used=yes
  expect "$title, sysAdmin=true is needed" "$used" "$asked"
  check_card_info
  measure hwtest-a 0 100
  save deleted-pod hwtest-a
  check_dropped
  stop_workers
}

two_pods() {
  need_k3s || return
  need_image || return
  need_agent || return
  start_bpftrace || return
  start_on_card hwtest-b 0 && start_on_card hwtest-c 1 || return
  must_ask hwtest-b 60 rate $((20 / slow + 1))
  must_ask hwtest-c 60 rate $((10 / slow + 1))
  sleep $((20 * slow))
  must_ask hwtest-b 60 rate 0
  must_ask hwtest-c 60 rate 0
  stop_bpftrace
  check_calls hwtest-b 0
  check_calls hwtest-c 1
  check_dropped
  stop_workers
}

steady() {
  local card count names=()

  need_k3s || return
  need_image || return
  need_agent || return
  start_bpftrace || return
  count=$(cards | wc -l)
  for ((card = 0; card < count; card++)); do
    start_on_card "smollm-$card" "$card" || return
    names+=("smollm-$card")
  done
  for ((card = 0; card < count; card++)); do
    must_ask "${names[card]}" 60 rate $((5 * (card + 1) / slow + 1))
  done
  run_load
  for ((card = 0; card < count; card++)); do
    info "$title, inferences of ${names[card]}" "$(ask "${names[card]}" 60 rate 0)"
  done
  stop_bpftrace
  for ((card = 0; card < count; card++)); do
    check_calls "${names[card]}" "$card"
  done
  check_forgotten "$calls"
  stop_workers
}

restart() {
  need_k3s || return
  need_image || return
  need_agent || return
  start_on_card hwtest-d 0 || return
  must_ask hwtest-d 60 run 20
  if ! restart_agent; then
    fail "$title, agent" 'is not ready' ready
    show 10 agent_log
    return
  fi
  start_bpftrace || return
  must_ask hwtest-d 120 connect
  must_ask hwtest-d 60 run 50
  stop_bpftrace
  check_calls hwtest-d 0
  check_dropped
  stop_workers
}

unload_driver() {
  modprobe -r qaic && [[ ! -d /sys/module/qaic ]]
}

reload() {
  need_k3s || return
  need_image || return
  need_agent || return
  stop_workers
  if [[ ! -e /sys/module/qaic/refcnt ]]; then
    skip "$title" 'qaic is not a loaded module'
    return
  fi
  if ! wait_until 20 grep -qx 0 /sys/module/qaic/refcnt; then
    skip "$title" "the driver is in use $(cat /sys/module/qaic/refcnt) times: $(fuser /dev/accel/* 2> /dev/null | xargs -r ps -o comm= -p | sort -u | paste -sd' ')"
    return
  fi

  if ! wait_until 30 unload_driver; then
    skip "$title" 'the driver cannot be unloaded'
    modprobe qaic
    return
  fi
  sleep $((5 * slow))
  modprobe qaic
  wait_until 60 find_devices
  check_cards
  show_driver_errors
  if ! all_cards_ready; then
    show 40 driver_log
    return
  fi
  check_util || return
  sleep $((10 * slow))
  check_card_info
  measure hwtest-e 0 50
  check_dropped
  stop_workers
}

after_reboot() {
  check_self_destruct
  wait_until 60 find_devices
  if ! check_cards; then
    show 40 driver_log
    return
  fi
  need_k3s 240 || return
  need_image 120 || return
  if ! wait_until 180 chart_agent_ready; then
    fail "$title, agent" 'is not ready' 'it starts again'
    show 10 agent_log
    return
  fi
  pass "$title, agent" 'it is ready' 'it starts again'
  check_util || return
  check_card_info
  measure hwtest-f 1 50
  check_dropped
  stop_workers
}

tests() {
  wait_for_cloud_init
  run_part gate 900 Gate
  ! stopped || return
  run_part check_tools 120 'kubenpuctl check and devices'
  run_part answer 400 'Calls of one answer'
  run_part prepare 900 Setup
  run_part host 900 'Host mode'
  run_part pods 900 k3s
  run_part two_pods 600 'Two pods on two cards'
  run_part steady $((load_seconds + 1200)) 'Steady load'
  run_part restart 600 'Agent restart'
  run_part reload 900 'Driver reload'
  save reboot needed
}

main "$@"
