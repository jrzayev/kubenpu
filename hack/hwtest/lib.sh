#!/usr/bin/env bash
set -uo pipefail

machine=$(basename "$0" .sh)
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
script=$root/hwtest/$machine.sh

while IFS='=' read -r name value; do
  [[ ! $name =~ ^HWTEST_[A-Z_]+$ ]] || export "$name=${!name:-$value}"
done < <(cat "$root/settings" 2> /dev/null)

run=${HWTEST_RUN:-manual}
slow=${HWTEST_SLOW:-1}
load_seconds=${HWTEST_LOAD_SECONDS:-600}
port=${HWTEST_METRICS_PORT:-30080}
commit=${HWTEST_COMMIT:-unknown}
only=${HWTEST_ONLY:-}
deadline=${HWTEST_DEADLINE:-$(($(date +%s) + 6000))}
export HWTEST_DEADLINE=$deadline

state=$root/state/$run
work=$root/work
out=$root/out
report=$out/report-$run.txt
logs=$out/logs-$run
metrics=$state/metrics.txt
url=http://127.0.0.1:$port
service=kubenpu-hwtest
agent_service=kubenpu-hwtest-agent
grub_file=/etc/default/grub.d/99-kubenpu-hwtest.cfg

export HOME=${HOME:-/root}
export PATH=$root/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export KUBECONFIG=/etc/rancher/k3s/k3s.yaml
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a

mode=host
title=
namespace=hwtest
vendor=
agent_image=docker.io/library/kubenpu-hwtest-agent
worker_image=docker.io/library/kubenpu-hwtest-worker:$machine
worker_program=
worker_python=python3
worker_arguments=()
host_python=
runtime_class=null
pod_command=()
pod_environment=()
device_files=()
lsm_modes=(enforce)
kernel_log=(journalctl -k -o short-iso --no-pager -n 2000)

save() {
  printf '%s\n' "$2" > "$state/value-$1"
}

load() {
  cat "$state/value-$1" 2> /dev/null || printf '%s\n' "${2:-}"
}

wait_until() {
  local end=$((SECONDS + $1 * slow))
  shift

  until "$@" > /dev/null 2>&1; do
    ((SECONDS < end)) || return 1
    sleep 1
  done
}

list_secrets() {
  local path token

  hostname
  hostname -f 2> /dev/null
  cat /etc/machine-id /var/lib/rancher/k3s/server/token 2> /dev/null
  cat /sys/class/dmi/id/{product_serial,product_uuid,board_serial,chassis_serial} 2> /dev/null
  cat /sys/block/*/serial /sys/block/*/device/serial 2> /dev/null
  cat /sys/bus/pci/devices/*/{unique_id,serial_number} 2> /dev/null
  awk '$1 == "unique_id" { print $2; printf "%x\n", $2 }' /sys/class/kfd/kfd/topology/nodes/*/properties 2> /dev/null
  timeout 20 nvidia-smi --query-gpu=uuid,serial --format=csv,noheader 2> /dev/null | tr ',' '\n'
  sed -n 's/.*: *//p' /sys/bus/mhi/devices/*/serial_number 2> /dev/null
  for path in project/project-id instance/id instance/network-interfaces/0/access-configs/0/external-ip; do
    curl -fsS --max-time 2 -H 'Metadata-Flavor: Google' "http://169.254.169.254/computeMetadata/v1/$path" 2> /dev/null
    echo
  done
  token=$(curl -fsS --max-time 2 -X PUT -H 'X-aws-ec2-metadata-token-ttl-seconds: 60' http://169.254.169.254/latest/api/token 2> /dev/null)
  if [[ -n $token ]]; then
    for path in dynamic/instance-identity/document meta-data/public-hostname meta-data/public-ipv4; do
      curl -fsS --max-time 2 -H "X-aws-ec2-metadata-token: $token" "http://169.254.169.254/latest/$path" 2> /dev/null |
        sed -nE 's/.*"(accountId|instanceId)" *: *"([^"]*)".*/\2/p; /^[^ {}"]+$/p'
      echo
    done
  fi
  ip -o address 2> /dev/null | awk '$2 != "lo" { sub(/\/.*/, "", $4); print $4 }'
}

secrets() {
  list_secrets | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' |
    grep -vixE '.{0,4}|0+|localhost|.*(unknown|not |n/a|default|none|o\.e\.m).*' | sort -u
}

prepare_redaction() {
  secrets | awk '{ print length, $0 }' | sort -rn | cut -d' ' -f2- |
    sed 's/[^[:alnum:]_ :-]/./g; s/.*/s\/&\/<hidden>\/gI/' > "$state/redact.new"

  cat >> "$state/redact.new" << 'PATTERNS'
s/\b1\.(1[0-9]|2[0-9])\.([0-9]{1,2})\.([0-9]{1,2})\b/1.\1.\2.\x01\3/g
s/\b(sha256 [0-9a-f]{16})([0-9a-f]{16})([0-9a-f]{16})([0-9a-f]{16})\b/\1\x01\2\x01\3\x01\4/g
s/GPU-[0-9a-f-]{8,}/<gpu>/gI
s/\b[0-9a-f]{8}([-_][0-9a-f]{4}){3}[-_][0-9a-f]{12}\b/<id>/gI
s/\b(ya29\.|dop_v1_|gh[a-z]_|github_pat_|AIza|eyJ|K10)[A-Za-z0-9._:-]{8,}/<token>/g
s/(ssh-[a-z0-9]+|ecdsa-[a-z0-9-]+) [A-Za-z0-9+\/=]{20,}/<key>/g
s/-----BEGIN .*/<key>/
s/\b((access|auth|api|bearer|secret)[-_ ]?(token|key)|token|password|secret|authorization|serial( number)?)(["']?[:=] *["']?)[^ ,"']+/\1\5<hidden>/gI
s/\b([0-9a-f]{2}:){5}[0-9a-f]{2}\b/<mac>/gI
s/\b(2[0-9a-f]{3}|f[cde][0-9a-f]{2})(:[0-9a-f]{0,4}){2,7}/<ip>/gI
s/\b((25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\b/<ip>/g
s/\b[A-Za-z0-9.-]+\.internal\b/<host>/g
s/\/home\/[^\/ :"']+/\/home\/<user>/g
s/\b[0-9a-f]{32,}\b/<id>/gI
s/\x01//g
PATTERNS

  mv "$state/redact.new" "$state/redact.sed"
}

redact() {
  sed -E -f "$state/redact.sed"
}

say() {
  printf '%s\n' "$*" | redact | tee -a "$report"
}

show() {
  local lines=$1
  shift

  "$@" 2>&1 | tail -n "$lines" | sed 's/^/      /' | redact | tee -a "$report"
}

result() {
  local text

  text=$(printf '%s' "$2" | tr '\n' ' ' | redact)
  printf '%s  %s\n' "$1" "$text" | tee -a "$report"
  printf '%s  %s\n' "$1" "$text" >> "$state/results"
}

pass() {
  result PASS "$1: measured ${2:-nothing}, expected $3"
}

fail() {
  result FAIL "$1: measured ${2:-nothing}, expected $3"
}

skip() {
  result SKIP "$1: $2"
}

info() {
  say "INFO  $1: $2"
}

expect() {
  if [[ $2 == "$3" ]]; then
    pass "$@"
  else
    fail "$@"
  fi
}

between() {
  awk -v value="$1" -v low="$2" -v high="$3" \
    'BEGIN { exit !(value ~ /^-?[0-9]+([.][0-9]+)?$/ && value + 0 >= low + 0 && value + 0 <= high + 0) }'
}

expect_between() {
  local check=fail

  ! between "$2" "$3" "$4" || check=pass
  "$check" "$1" "$2" "$3 to $4${5:+ $5}"
}

calculate() {
  awk "BEGIN { printf \"%.${2:-0}f\n\", $1 }"
}

now_ms() {
  date +%s%3N
}

screenshot() {
  local line="$1: node=$machine from=$2 to=${3:-$(now_ms)}"

  say "GRAFANA  $line"
  printf '%s\n' "$line" >> "$state/screenshots"
}

keep_log() {
  local file=$logs/$1
  shift

  mkdir -p "$logs"
  timeout $((60 * slow)) "$@" 2>&1 | redact > "$file.new"
  mv "$file.new" "$file"
}

keep_agent_log() {
  local name

  mkdir -p "$logs"
  if [[ -s $state/agent.log ]]; then
    echo "== host mode, $(date '+%H:%M:%S')"
    cat "$state/agent.log"
  fi 2>&1 | redact >> "$logs/agent.log"

  [[ -d /run/k3s/containerd ]] || return 0
  for name in $(timeout 20 k3s kubectl get pods -n kubenpu -o name 2> /dev/null); do
    echo "== k3s, $name, $(date '+%H:%M:%S')"
    timeout 20 k3s kubectl logs -n kubenpu "$name" --previous 2> /dev/null
    timeout 20 k3s kubectl logs -n kubenpu "$name"
  done 2>&1 | redact >> "$logs/agent.log"
}

kubernetes_state() {
  if ! timeout 20 k3s kubectl get --raw /readyz > /dev/null 2>&1; then
    echo 'the API server of k3s does not answer'
    return
  fi
  timeout 20 k3s kubectl get nodes,pods -A -o wide
  timeout 20 k3s kubectl get events -A --sort-by=.lastTimestamp | tail -n 200
  timeout 20 k3s kubectl describe nodes
  timeout 20 k3s kubectl describe pods -A
}

save_logs() {
  local file

  keep_log k3s.log journalctl -u k3s -o short-iso --no-pager -n 5000
  keep_log test.log journalctl -u "$service" -o short-iso --no-pager -n 5000
  keep_log workers.log journalctl -u 'hwtest-*' -o short-iso --no-pager -n 1000
  keep_log kernel.log "${kernel_log[@]}"
  for file in "$state"/*.log; do
    [[ ! -e $file || $file == */agent.log ]] || keep_log "$(basename "$file")" cat "$file"
  done
  keep_agent_log
  kubernetes_state 2>&1 | redact > "$logs/kubernetes-$1.log"
}

bad_results() {
  grep -cE '^(FAIL|SKIP)' "$state/results"
}

run_part() {
  local name=$1 seconds=$(($2 * slow)) left code=0 bad
  title=$3

  if grep -qx "$name" "$state/finished" 2> /dev/null; then
    return
  fi

  left=$((deadline - $(date +%s) - 60))
  bad=$(bad_results)
  say ''
  say "== $title, $(date '+%H:%M:%S')"

  if [[ $(load current) == "$name" ]]; then
    fail "$title" 'the machine or the script stopped during this part' 'the part ends'
  elif ((left < 60)); then
    skip "$title" 'no time is left before the machine is destroyed'
  else
    save current "$name"
    sync "$state"/* "$report" 2> /dev/null
    ((seconds < left)) || seconds=$left
    timeout --kill-after=20 "$seconds" "$script" part "$name" "$title" || code=$?
    case $code in
      0) ;;
      124 | 137) fail "$title" "stopped after $seconds seconds" 'the part ends' ;;
      *) fail "$title" "stopped with exit code $code" 'the part ends' ;;
    esac
  fi

  (($(bad_results) == bad)) || save_logs "$name"
  printf '%s\n' "$name" >> "$state/finished"
  save current ''
}

summary() {
  local status

  say ''
  say "== $1, $(date '+%H:%M:%S')"
  for status in PASS FAIL SKIP; do
    say "$status  $(grep -c "^$status" "$state/results")"
  done
  grep -E '^(FAIL|SKIP)' "$state/results" | tee -a "$report"
  if [[ -s $state/screenshots ]]; then
    say 'Time ranges for screenshots, Grafana from and to:'
    sed 's/^/      /' "$state/screenshots" | tee -a "$report"
  fi
  save_logs summary
}

check_report() {
  local secret found=0

  while IFS= read -r secret; do
    ! grep -rqiF -- "$secret" "$report" "$logs" || found=$((found + 1))
  done < <(secrets)

  expect 'names, addresses, serial numbers and keys of this machine in the report and the logs' "$found" 0
}

kubectl() {
  timeout $((60 * slow)) k3s kubectl "$@"
}

scrape() {
  local file=$metrics.$BASHPID

  curl -fsS --max-time $((5 * slow)) "$url/metrics" > "$file" 2> /dev/null && mv "$file" "$metrics"
}

value() {
  local name=$1
  shift

  awk -v name="$name" -v text="$*" '
    BEGIN { count = split(text, filters, " ") }
    index($0, name "{") == 1 || index($0, name " ") == 1 {
      for (i = 1; i <= count; i++) if (!index($0, filters[i])) next
      sum += $NF
      found = 1
    }
    END { if (found) printf "%.0f\n", sum; else print "none" }' "$metrics"
}

wait_value() {
  local end=$((SECONDS + $1 * slow)) low=$2 high=$3 current='no metrics'
  shift 3

  while true; do
    ! scrape || current=$(value "$@")
    if [[ $current == "$low" ]] || between "$current" "$low" "$high" || ((SECONDS >= end)); then
      echo "$current"
      return
    fi
    sleep 1
  done
}

difference() {
  local before=${2/none/0}

  if [[ $1 =~ ^[0-9]+$ ]]; then
    echo $(($1 - before))
  else
    echo "$1"
  fi
}

labels() {
  awk -v name="$1{" -v filter="$2" '
    index($0, name) == 1 && index($0, filter) {
      text = ""
      count = split("namespace pod container device vendor", keys, " ")
      for (i = 1; i <= count; i++)
        if (match($0, "[{,]" keys[i] "=\"[^\"]*\""))
          text = text (text == "" ? "" : ",") substr($0, RSTART + 1, RLENGTH - 1)
      print text
    }' "$metrics" | sort -u | paste -sd' '
}

dropped_events() {
  scrape
  awk '
    /^kubenpu_events_dropped_total[{]/ && $NF > 0 && match($0, /reason="[^"]*"/) {
      reason = substr($0, RSTART + 8, RLENGTH - 9)
      if (reason != "not_pod") text = text (text == "" ? "" : " ") reason "=" $NF
    }
    END { print text == "" ? 0 : text }' "$metrics"
}

check_dropped() {
  expect "$title, dropped events${1:+ $1}" "$(dropped_events)" 0
}

check_dropped_after_reload() {
  local check=fail dropped

  dropped=$(dropped_events)
  [[ ! $dropped =~ ^(0|program_skipped=([1-9]|10))$ ]] || check=pass
  "$check" "$title, dropped events after the driver reload" "$dropped" '0 or up to 10 program_skipped'
}

agent_log() {
  if [[ $mode == host ]]; then
    cat "$state/agent.log"
  else
    kubectl logs -n kubenpu daemonset/kubenpu --tail=-1
  fi 2> /dev/null
}

stop_agent() {
  systemctl stop "$agent_service" 2> /dev/null
  systemctl reset-failed "$agent_service" 2> /dev/null
  keep_agent_log
  rm -f "$state/agent.log"
  if [[ -d /run/k3s/containerd ]] && helm status kubenpu -n kubenpu > /dev/null 2>&1; then
    timeout $((120 * slow)) helm uninstall kubenpu -n kubenpu --wait --cascade foreground > /dev/null 2>&1
  fi
  return 0
}

host_agent_settled() {
  curl -fsS --max-time 5 "$url/readyz" || ! systemctl is-active --quiet "$agent_service"
}

start_host_agent() {
  local options=() variable

  stop_agent
  [[ $1 == all ]] || options+=("--property=CapabilityBoundingSet=$1")
  for variable in KUBENPU_MODE=host "KUBENPU_PORT=$port" KUBENPU_INTERVAL=1; do
    options+=("--setenv=$variable")
  done

  systemd-run --quiet --unit="$agent_service" --property="StandardOutput=append:$state/agent.log" \
    --property="StandardError=append:$state/agent.log" "${options[@]}" "$root/bin/agent"
  wait_until 60 host_agent_settled
  curl -fsS --max-time 5 "$url/readyz" > /dev/null 2>&1
}

agent_restarts() {
  kubectl get pods -n kubenpu -l app.kubernetes.io/name=kubenpu \
    -o 'jsonpath={.items[*].status.containerStatuses[*].restartCount}'
}

chart_agent_ready() {
  kubectl rollout status daemonset/kubenpu -n kubenpu --timeout=2s && curl -fsS --max-time 5 "$url/readyz"
}

chart_agent_settled() {
  chart_agent_ready || [[ $(agent_restarts) == *[1-9]* ]]
}

start_chart_agent() {
  local setting settings=() options=()

  stop_agent
  read -ra settings <<< "$1"
  [[ -d /dev/dri ]] || settings+=(mountDri=false)
  for setting in "${settings[@]}"; do
    options+=(--set "$setting")
  done

  if ! timeout $((120 * slow)) helm upgrade --install kubenpu "$root/chart" -n kubenpu --create-namespace \
    --set "image.repository=$agent_image" --set image.tag=hwtest \
    --set config.criSocketPath=/run/k3s/containerd/containerd.sock \
    --set service.type=NodePort --set "service.nodePort=$port" "${options[@]}" > "$state/helm.log" 2>&1; then
    show 5 cat "$state/helm.log"
    return 1
  fi

  wait_until 120 chart_agent_settled
  chart_agent_ready > /dev/null 2>&1
}

start_agent() {
  if [[ $mode == host ]]; then
    start_host_agent "$1"
  else
    start_chart_agent "$1"
  fi
}

restart_agent() {
  if [[ $mode == host ]]; then
    start_host_agent "$(load level-host all)"
  else
    keep_agent_log
    kubectl delete pod -n kubenpu -l app.kubernetes.io/name=kubenpu > /dev/null 2>&1
    wait_until 120 chart_agent_ready
  fi
}

agent_levels() {
  if [[ $mode == host ]]; then
    printf '%s\n' 'CAP_BPF CAP_PERFMON' 'CAP_BPF CAP_PERFMON CAP_SYS_ADMIN' all
  else
    printf '%s\n' '' sysAdmin=true \
      'sysAdmin=true securityContext.privileged=true securityContext.allowPrivilegeEscalation=true'
  fi
}

find_level() {
  local level text

  while IFS= read -r level <&3; do
    text=${level:-chart defaults with BPF and PERFMON}
    if ! start_agent "$level"; then
      info "$title, agent with $text" 'does not start'
      show 3 agent_log
    elif "$1"; then
      pass "$title, smallest privileges that work" "$text" 'one of the levels works'
      save "level-$mode" "$level"
      return 0
    else
      info "$title, agent with $text" 'runs, but values are missing or wrong'
      show 5 agent_log
    fi
  done 3< <(agent_levels)

  fail "$title, smallest privileges that work" none 'one of the levels works'
  return 1
}

need_k3s() {
  mode=kubernetes
  if [[ $(load k3s) != ready ]] || ! wait_until "${1:-60}" node_ready; then
    skip "$title" 'k3s is not ready'
    show_k3s
    return 1
  fi
}

show_k3s() {
  show 12 systemctl status k3s --no-pager --full --lines=0
  show 20 journalctl -u k3s -o cat -n 20 --no-pager
}

need_image() {
  if [[ $(load k3s) != ready ]]; then
    skip "$title" 'the programs come from an image, but k3s is not ready'
    return 1
  fi
  if ! wait_until "${1:-20}" k3s crictl inspecti -q "$worker_image"; then
    skip "$title" "the image $worker_image is missing"
    return 1
  fi
}

need_agent() {
  if ! chart_agent_ready > /dev/null 2>&1 && ! start_agent "$(load level-kubernetes)"; then
    skip "$title" 'the agent does not run in k3s'
    return 1
  fi
}

program_ready() {
  [[ -s $work/$1/ready ]]
}

program_settled() {
  program_ready "$1" && return
  if [[ $mode == host ]]; then
    ! systemctl is-active --quiet "$1"
  else
    [[ $(kubectl get pod "$1" -n "$namespace" -o 'jsonpath={.status.phase}') == Failed ]]
  fi
}

image_environment() {
  k3s crictl inspecti -o go-template \
    --template '{{range .info.imageSpec.config.Env}}{{.}}{{"\n"}}{{end}}' "$worker_image" 2> /dev/null
}

start_unit() {
  local name=$1 variable directory=$root options=() python=("$host_python")

  if [[ -z $host_python ]]; then
    if ! mountpoint -q "$root/rootfs"; then
      mkdir -p "$root/rootfs"
      k3s ctr images mount --rw "$worker_image" "$root/rootfs" > "$state/mount.log" 2>&1
    fi
    directory=/test
    python=(/usr/bin/env "$worker_python")
    options+=("--property=RootDirectory=$root/rootfs" --property=MountAPIVFS=yes "--property=BindPaths=$root:/test"
      "--property=BindReadOnlyPaths=$(readlink -f /etc/resolv.conf):/etc/resolv.conf /etc/hosts")
    while IFS= read -r variable; do
      [[ -z $variable ]] || options+=("--setenv=$variable")
    done < <(image_environment)
  fi

  systemd-run --quiet --unit="$name" --property=LimitMEMLOCK=infinity "${options[@]}" \
    "${python[@]}" -u "$directory/hwtest/programs/$worker_program" "$directory/work/$name" "${worker_arguments[@]}"
}

pod_manifest() {
  local entry

  cat << POD
apiVersion: v1
kind: Pod
metadata:
  name: $2
  namespace: $1
spec:
  runtimeClassName: $runtime_class
  automountServiceAccountToken: false
  hostNetwork: true
  dnsPolicy: Default
  restartPolicy: Never
  terminationGracePeriodSeconds: 5
  volumes:
    - name: hwtest
      hostPath:
        path: $root
  containers:
    - name: worker
      image: $3
      imagePullPolicy: IfNotPresent
      securityContext:
        privileged: true
      volumeMounts:
        - name: hwtest
          mountPath: /test
POD
  if ((${#pod_command[@]})); then
    echo '      command:'
    printf '        - "%s"\n' "${pod_command[@]}"
  fi
  if ((${#pod_environment[@]})); then
    echo '      env:'
    for entry in "${pod_environment[@]}"; do
      printf '        - name: "%s"\n          value: "%s"\n' "${entry%%=*}" "${entry#*=}"
    done
  fi
}

start_pod() {
  kubectl get namespace "$1" > /dev/null 2>&1 || kubectl create namespace "$1" > /dev/null
  wait_until 60 kubectl get serviceaccount default -n "$1"
  pod_manifest "$@" | kubectl apply -f - >> "$state/pod.log" 2>&1
}

worker_log() {
  if [[ $mode == host ]]; then
    journalctl -u "$1" -o cat -n 15 --no-pager
  else
    tail -n 2 "$state/pod.log"
    kubectl logs "$1" -n "$namespace" --tail=12
    kubectl get events -n "$namespace" --field-selector "involvedObject.name=$1" --sort-by=.lastTimestamp --no-headers \
      -o 'custom-columns=REASON:.reason,MESSAGE:.message' | tail -n 5
  fi
}

start_worker() {
  local name=$1 seconds=${2:-120} attempt=${3:-last} result

  stop_worker "$name"
  rm -rf "${work:?}/$name"
  mkdir -p "$work/$name"

  if [[ $mode == host ]]; then
    start_unit "$name"
  else
    pod_command=("$worker_python" -u "/test/hwtest/programs/$worker_program" "/test/work/$name" "${worker_arguments[@]}")
    start_pod "$namespace" "$name" "$worker_image" || seconds=0
  fi

  wait_until "$seconds" program_settled "$name"
  if program_ready "$name"; then
    info "$title, $name" "$(cat "$work/$name/ready")"
    return 0
  fi

  result="it ended or is not ready after $((seconds * slow)) seconds"
  if [[ $attempt == first ]]; then
    info "$title, start of $name" "$result"
  else
    fail "$title, start of $name" "$result" ready
  fi
  show 20 worker_log "$name"
  return 1
}

stop_worker() {
  if [[ $mode == host ]]; then
    systemctl stop "$1" 2> /dev/null
    systemctl reset-failed "$1" 2> /dev/null
  else
    kubectl delete pod "$1" -n "$namespace" --ignore-not-found --timeout=$((50 * slow))s > /dev/null 2>&1
  fi
  return 0
}

stop_workers() {
  systemctl stop 'hwtest-*' 2> /dev/null
  systemctl reset-failed 'hwtest-*' 2> /dev/null
  if [[ -d /run/k3s/containerd ]]; then
    kubectl delete pods --all -n "$namespace" --timeout=$((50 * slow))s > /dev/null 2>&1
  fi
  return 0
}

pod_pids() {
  local uid

  uid=$(kubectl get pod "$1" -n "$namespace" -o 'jsonpath={.metadata.uid}')
  [[ -z $uid ]] || grep -lE "pod${uid//-/[-_]}" /proc/[0-9]*/cgroup 2> /dev/null | cut -d/ -f3
}

worker_pid() {
  local pid

  if [[ $mode == host ]]; then
    systemctl show -P MainPID "$1"
    return
  fi

  for pid in $(pod_pids "$1"); do
    if [[ $(cat "/proc/$pid/comm" 2> /dev/null) == python* ]]; then
      echo "$pid"
      return
    fi
  done
}

ask() {
  local directory=$work/$1 end=$((SECONDS + $2 * slow)) id reply=
  shift 2

  id=$(date +%s%N)
  printf '%s %s\n' "$id" "$*" > "$directory/command.new"
  mv "$directory/command.new" "$directory/command"

  until [[ $reply == "$id "* ]]; do
    if ((SECONDS >= end)); then
      echo 'no answer'
      return 1
    fi
    sleep 0.1
    reply=$(cat "$directory/reply" 2> /dev/null)
  done

  reply=${reply#* }
  printf '%s\n' "${reply#ok }"
  [[ $reply == ok* ]]
}

must_ask() {
  local answer

  if ! answer=$(ask "$@"); then
    fail "$title, '${*:3}' in $1" "$answer" 'the command works'
    return 1
  fi
}

check_labels() {
  local metric=$1 name=$2 device wanted=()
  shift 2

  for device in "$@"; do
    if [[ $mode == host ]]; then
      wanted+=("namespace=\"_host\",pod=\"$name\",container=\"python3\",device=\"$device\",vendor=\"$vendor\"")
    else
      wanted+=("namespace=\"$namespace\",pod=\"$name\",container=\"worker\",device=\"$device\",vendor=\"$vendor\"")
    fi
  done

  scrape
  expect "$title, labels of $metric" "$(labels "$metric" "pod=\"$name\"")" "$(printf '%s\n' "${wanted[@]}" | sort | paste -sd' ')"
}

check_device_info() {
  local address=$1 path=/sys/bus/pci/devices/$1

  scrape
  expect "$title, kubenpu_device_info of $address" "$(value kubenpu_device_info "device=\"$address\"" "vendor=\"$vendor\"" \
    "driver=\"$(basename "$(readlink -f "$path/driver")")\"" \
    "pci_id=\"$(sed -n 's/^PCI_ID=//p' "$path/uevent")\"")" 1
}

check_kill() {
  local metric=$1 name=$2 pid

  pid=$(worker_pid "$name")
  if [[ -z $pid || $pid == 0 ]]; then
    fail "$title, kill -9 of $name" 'no process' 'a process'
    return
  fi

  kill -9 "$pid"
  expect "$title, $metric after kill -9 of $name" "$(wait_value 30 none none "$metric" "pod=\"$name\"")" none
}

check_deleted() {
  local metric=$1 name=$2

  stop_worker "$name"
  save deleted-pod "$name"
  expect "$title, $metric after $name is deleted" "$(wait_value 30 none none "$metric" "pod=\"$name\"")" none
}

check_forgotten() {
  local name

  name=$(load deleted-pod)
  [[ -z $name ]] || expect "$title, $1 of $name, which was deleted before the load" \
    "$(wait_value 480 none none "$1" "pod=\"$name\"")" none
}

pull_image() {
  local attempt

  for attempt in 1 2 3; do
    if k3s crictl inspecti -q "$1" > /dev/null 2>&1; then
      return 0
    fi
    timeout $((1200 * slow)) k3s crictl pull "$1" > "$state/pull.log" 2>&1 || sleep $((attempt * 5))
  done

  k3s crictl inspecti -q "$1" > /dev/null 2>&1
}

install_packages() {
  local attempt

  for attempt in 1 2 3; do
    if apt-get -o DPkg::Lock::Timeout=300 update -qq > "$state/apt.log" 2>&1 &&
      apt-get -o DPkg::Lock::Timeout=300 install -y -qq "$@" >> "$state/apt.log" 2>&1; then
      return 0
    fi
    sleep $((attempt * 5))
  done

  show 5 cat "$state/apt.log"
  return 1
}

node_address() {
  ip -4 route get 1.1.1.1 2> /dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p'
}

node_ready() {
  systemctl is-active --quiet k3s &&
    [[ $(kubectl get nodes -o 'jsonpath={.items[*].status.conditions[?(@.type=="Ready")].status}') == True ]]
}

start_k3s() {
  local address

  address=$(node_address)
  cat > /etc/systemd/system/k3s.service << K3S
[Unit]
Description=k3s for the kubenpu hardware test
Wants=network-online.target
After=network-online.target

[Service]
Type=notify
KillMode=process
Delegate=yes
LimitNOFILE=1048576
LimitNPROC=infinity
LimitCORE=infinity
LimitMEMLOCK=infinity
TasksMax=infinity
TimeoutStartSec=0
Restart=always
RestartSec=5
ExecStartPre=-/sbin/modprobe br_netfilter
ExecStartPre=-/sbin/modprobe overlay
ExecStart=$root/bin/k3s server --node-name=hwtest ${address:+--node-ip=$address }--flannel-backend=host-gw --disable=coredns,servicelb,traefik,local-storage,metrics-server --disable-helm-controller

[Install]
WantedBy=multi-user.target
K3S
  systemctl daemon-reload
  systemctl enable --quiet k3s
  systemctl start --no-block k3s
  wait_until 240 node_ready
}

import_images() {
  local image

  for image in "$root"/images/*.tar.gz; do
    [[ -e $image ]] || continue
    if ! gunzip -c "$image" | timeout $((300 * slow)) k3s ctr images import - > "$state/import.log" 2>&1; then
      fail "import of $(basename "$image")" "$(tail -n 1 "$state/import.log")" 'the image is imported'
    fi
  done
}

wait_for_cloud_init() {
  if command -v cloud-init > /dev/null; then
    timeout $((600 * slow)) cloud-init status --wait > /dev/null 2>&1
  fi
}

setup() {
  wait_for_cloud_init
  if ! start_k3s; then
    fail k3s 'not ready' ready
    show_k3s
    return
  fi

  pass k3s "$(k3s --version | awk 'NR == 1 { print $3 }') is ready" 'k3s is ready'
  save k3s ready
  prepare_redaction
  import_images
}

module_info() {
  local name

  for name in "$@"; do
    if [[ ! -d /sys/module/$name ]]; then
      echo "module $name: not loaded"
    elif [[ ! -e /sys/module/$name/refcnt ]]; then
      echo "module $name: built into the kernel"
    else
      echo "module $name: version $(cat "/sys/module/$name/version" 2> /dev/null || echo unknown), BTF $([[ -e /sys/kernel/btf/$name ]] && echo yes || echo no)"
    fi
  done
}

versions() {
  info commit "$commit"
  info system "$(sed -n 's/^PRETTY_NAME="\(.*\)"/\1/p' /etc/os-release), $(uname -m)"
  info kernel "$(uname -r)"
  info 'kernel BTF' "$([[ -e /sys/kernel/btf/vmlinux ]] && echo yes || echo no)"
  info 'active LSMs' "$(cat /sys/kernel/security/lsm 2> /dev/null)"
  info 'BPF LSM in the kernel' "$(grep -hs CONFIG_BPF_LSM "/boot/config-$(uname -r)" || echo unknown)"
  info lockdown "$(cat /sys/kernel/security/lockdown 2> /dev/null || echo unknown)"
  info cgroup "$(stat -fc %T /sys/fs/cgroup)"
  info 'CPUs and memory' "$(nproc) CPUs, $(awk '/^MemTotal/ { printf "%.0f GiB", $2 / 1048576 }' /proc/meminfo)"
  show 10 module_info "$@"
}

check_tools() {
  local command code

  for command in check devices; do
    code=0
    kubenpuctl "$command" > "$state/$command.txt" 2>&1 || code=$?
    expect "exit code of kubenpuctl $command" "$code" 0
    show 40 cat "$state/$command.txt"
  done
}

show_hooks() {
  info "$title, hooks" "$(agent_log | grep -E "$1" | sed -E 's/^[0-9/]+ [0-9:]+ //' | tail -n 4 | paste -sd';')"
}

agent_usage() {
  awk '$1 == "process_cpu_seconds_total" { cpu = $2 } $1 == "process_resident_memory_bytes" { memory = $2 }
    END { printf "%.2f %.1f\n", cpu, memory / 1048576 }' "$metrics"
}

run_load() {
  local start start_ms end cpu now memory highest=0

  scrape
  read -r cpu memory < <(agent_usage)
  start=$(date +%s)
  start_ms=$(now_ms)
  end=$((start + load_seconds))
  now=$cpu

  while (($(date +%s) < end)); do
    sleep 10
    scrape || continue
    read -r now memory < <(agent_usage)
    between "$memory" 0 "$highest" || highest=$memory
  done

  screenshot "$title" "$start_ms"
  expect_between "$title, agent CPU" "$(calculate "($now - $cpu) / $(($(date +%s) - start)) * 100" 2)" 0 10 'percent of one core'
  expect_between "$title, highest memory of the agent" "$highest" 1 256 MiB
  expect "$title, restarts of the agent" "$(agent_restarts)" 0
  check_dropped
}

bpf_lsm_active() {
  [[ ,$(cat /sys/kernel/security/lsm 2> /dev/null), == *,bpf,* ]]
}

enable_bpf_lsm() {
  local lsms

  lsms=$(cat /sys/kernel/security/lsm 2> /dev/null)
  if [[ -z $lsms ]] || ! grep -qs '^CONFIG_BPF_LSM=y' "/boot/config-$(uname -r)"; then
    info 'BPF LSM' 'the kernel does not have it'
    return 1
  fi
  if ! command -v update-grub > /dev/null; then
    info 'BPF LSM' 'the boot parameters cannot be changed without update-grub'
    return 1
  fi

  mkdir -p "$(dirname "$grub_file")"
  printf 'GRUB_CMDLINE_LINUX="%sGRUB_CMDLINE_LINUX lsm=%s,bpf"\n' '$' "$lsms" > "$grub_file"
  if update-grub > "$state/grub.log" 2>&1 && grep -q "lsm=$lsms,bpf" /boot/grub/grub.cfg; then
    return 0
  fi

  rm -f "$grub_file"
  update-grub > /dev/null 2>&1
  info 'BPF LSM' 'the boot parameters were not changed'
  return 1
}

set_status() {
  printf '%s\n' "$1" > "$out/status.new"
  mv "$out/status.new" "$out/status"
}

reboot_machine() {
  say ''
  say "== Reboot, $(date '+%H:%M:%S')"
  rm -f "$root/state/saved"
  set_status reboot

  if ! wait_until 300 test -e "$root/state/saved"; then
    set_status running
    skip reboot 'run.sh did not confirm that the report is saved'
    return
  fi

  save boot "$(cat /proc/sys/kernel/random/boot_id)"
  systemctl reboot
  sleep $((300 * slow))
  set_status running
  fail reboot 'the machine did not restart' 'it restarts'
}

open_results() {
  tr ' ' '\n' < "$work/$1/ready" 2> /dev/null | sed -n 's/.*=//p' | grep -vx ENOENT | sort -u | paste -sd,
}

find_devices() {
  compgen -G "${device_files[0]}"
}

lsm() {
  local settings lsm_mode wanted

  if ! bpf_lsm_active; then
    skip "$title" "bpf is not in the list of active LSMs: $(cat /sys/kernel/security/lsm 2> /dev/null)"
    return
  fi
  if ! wait_until 300 find_devices; then
    fail "$title, devices" 'the device files are missing' 'the driver is loaded'
    return
  fi
  need_k3s 240 || return
  need_image 120 || return
  stop_workers

  for lsm_mode in "${lsm_modes[@]}"; do
    settings="$(load level-kubernetes) config.lsm=$lsm_mode config.lsmAllowNamespaces=hwtest-allowed"
    if ! start_agent "$settings"; then
      fail "$title, agent with access control" 'does not start' starts
      show 10 agent_log
      return
    fi
    info "$title, settings of the chart" "$settings"
    show_hooks lsm:

    for namespace in hwtest-denied hwtest-allowed; do
      stop_worker open-device
      rm -rf "${work:?}/$namespace"
      mkdir -p "$work/$namespace"
      pod_command=(python3 -u /test/hwtest/programs/opendevice.py "/test/work/$namespace" "${device_files[@]}")
      start_pod "$namespace" open-device "$worker_image"
      if wait_until 120 program_ready "$namespace"; then
        info "$title, $namespace" "$(cat "$work/$namespace/ready")"
      else
        show 20 worker_log open-device
      fi
    done

    [[ $lsm_mode == enforce ]] && wanted=EPERM || wanted=opened
    expect "$title, $lsm_mode, open of the devices in the denied namespace" "$(open_results hwtest-denied)" "$wanted"
    expect "$title, $lsm_mode, open of the devices in the allowed namespace" "$(open_results hwtest-allowed)" opened
    expect_between "$title, $lsm_mode, kubenpu_access_denied_total of the denied namespace" \
      "$(wait_value 30 1 1000000 kubenpu_access_denied_total 'namespace="hwtest-denied"' 'pod="open-device"' "mode=\"$lsm_mode\"")" 1 1000000
    expect "$title, $lsm_mode, kubenpu_access_denied_total of the allowed namespace" \
      "$(value kubenpu_access_denied_total 'namespace="hwtest-allowed"')" none
    show_hooks 'lsm: (denied|would deny)'
    stop_worker open-device
  done

  if start_worker worker 180; then
    pass "$title, program in the allowed namespace" works works
  fi
  check_dropped
}

install_service() {
  local seconds=$((deadline - $(date +%s) + 120))

  cat > "/etc/systemd/system/$service.service" << SERVICE
[Unit]
Description=kubenpu hardware test
Wants=network-online.target
After=network-online.target

[Service]
Environment=HOME=/root
ExecStart=$script
RuntimeMaxSec=$((seconds > 120 ? seconds : 120))

[Install]
WantedBy=multi-user.target
SERVICE
  systemctl daemon-reload
  systemctl enable --quiet "$service"
}

stopped() {
  [[ -n $only || $(load gate passed) != passed ]]
}

run_all() {
  mkdir -p "$root/state" "$work" "$out"
  exec 9> "$root/state/lock"
  if ! flock -n 9; then
    echo 'the test is already running' >&2
    exit 1
  fi

  if [[ $(load stage) == finished ]]; then
    rm -rf "$state"
  fi
  mkdir -p "$state"
  touch "$state/results"
  prepare_redaction
  set_status running
  install_service

  systemctl stop apt-daily.timer apt-daily-upgrade.timer 2> /dev/null
  if [[ $(load stage) != lsm ]]; then
    say "kubenpu hardware test, $machine${only:+, only $only}, run $run, $(date '+%Y-%m-%d %H:%M:%S %Z')"
    tests 9>&-
    if ! stopped && ! bpf_lsm_active && enable_bpf_lsm; then
      save reboot needed
    fi
    if ! stopped && [[ $(load reboot) == needed ]]; then
      summary 'Summary before the reboot'
      save stage lsm
      reboot_machine
    fi
    save stage lsm
  elif [[ $(load boot) != "$(cat /proc/sys/kernel/random/boot_id)" ]]; then
    say "The machine is back, $(date '+%H:%M:%S')"
  fi

  if ! stopped; then
    ! declare -F after_reboot > /dev/null || run_part after_reboot 1200 'After the reboot' 9>&-
    run_part lsm 1800 'BPF LSM' 9>&-
  fi
  summary Summary
  check_report
  systemctl disable --quiet "$service"
  save stage finished
  set_status finished
}

main() {
  if ((EUID != 0)); then
    echo 'run this script as root' >&2
    exit 1
  fi

  case ${1:-} in
    '') run_all ;;
    start)
      mkdir -p "$out"
      set_status running
      install_service
      systemctl start "$service"
      ;;
    part)
      title=$3
      "$2"
      exit 0
      ;;
    *)
      echo "usage: $(basename "$0") [start]" >&2
      exit 1
      ;;
  esac
}
