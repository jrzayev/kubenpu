#!/usr/bin/env bash
set -uo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
key=$HOME/.ssh/id_rsa
units=${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user
cache=${XDG_CACHE_HOME:-$HOME/.cache}/kubenpu-hwtest
remote=/opt/kubenpu-hwtest
service=kubenpu-hwtest

k3s_url=https://github.com/k3s-io/k3s/releases/download/v1.37.4%2Bk3s1/k3s
k3s_sum=ad6b0a993104a25431e33689048daa021c446e0dbe084da22ab3efe4cea65107
helm_url=https://get.helm.sh/helm-v4.3.3-linux-amd64.tar.gz
helm_sum=6cdf79e68da335e67f615c89c9ff090ff4733dbfef5ee8fd5f93ffbdd7460656

listen=127.0.0.1
minutes=120
patience=15
output=$HOME/kubenpu-hwtest
only=
firmware=
firmware_path=usr/lib/firmware/qcom/aic100
firmware_files=(sbl.bin fw1.bin fw2.bin fw5.bin fw9.bin fw10.bin)
image=
machine=${1:-}
variables=()
service_environment=()
project=
zone=
region=
target=
tunnel=
problem=
exists=no
connected=no
timer=no
interrupts=0
apply_failed='terraform apply failed'
unreadable='the list of machines or the Terraform state cannot be read'

case $machine in
  tpu) directory=tpu port=18081 ;;
  l4) directory=nvidia-l4 port=18082 ;;
  amd)
    directory=amd-mi300x port=18083
    variables=(-var size=gpu-mi325x1-256gb -var region=tor1)
    ;;
  qualcomm) directory=qualcomm-ai100 port=18084 ;;
  *) directory='' port='' ;;
esac
unit=kubenpu-hwtest-$machine
project_directory=$repo/hack/terraform/$directory

variable_names() {
  [[ -z $directory ]] || sed -n 's/^variable "\(.*\)".*/\1/p' "$project_directory/variables.tf"
}

usage() {
  cat << USAGE
usage: hack/hwtest/run.sh tpu|l4|amd|qualcomm [options]

  --listen ADDRESS    address of the metrics tunnel, default 127.0.0.1, only this computer can read it.
                      Prometheus on another machine needs an address of this computer in your network
  --port PORT         port of the metrics tunnel, default 18081 for tpu, 18082 for l4, 18083 for amd,
                      18084 for qualcomm
  --minutes MINUTES   the timer destroys the machine after this time, default 120
  --patience MINUTES  stop waiting when the machine does not answer for this time, default 15
  --output DIRECTORY  directory for the reports, default ~/kubenpu-hwtest
  --only nvdriver     l4: run only the nvdriver parts, without k3s, the LLM and the BPF LSM
  --firmware FILE     qualcomm: use the firmware of the cards from this tar.gz, it needs $firmware_path/
                      with ${firmware_files[*]}, the machine restarts once before the test
  --sdk-image IMAGE   qualcomm: image with the Qualcomm SDK, default ghcr.io/quic/cloud_ai_inference_ubuntu24:1.20.2.0
USAGE

  if [[ -n $directory ]]; then
    echo
    echo "Terraform variables, the defaults are in hack/terraform/$directory/variables.tf:"
    variable_names | tr _ - | sed 's/^/  --/'
    [[ $machine != amd ]] || echo 'run.sh uses --size gpu-mi325x1-256gb and --region tor1 instead of these defaults.'
  fi
}

say() {
  printf '\n== %s\n' "$*"
}

die() {
  printf '\nERROR: %s\n' "$*" >&2
  exit 1
}

read_options() {
  local name environment options=()

  while (($#)); do
    if [[ $1 == --*=* ]]; then
      set -- "${1%%=*}" "${1#*=}" "${@:2}"
    fi
    if [[ $1 == --help ]]; then
      usage
      exit 0
    fi
    name=${1#--}
    name=${name//-/_}
    if [[ $1 != --* ]] || (($# < 2)); then
      usage >&2
      exit 1
    fi

    case $1 in
      --listen) listen=$2 ;;
      --port) port=$2 ;;
      --minutes) minutes=$2 ;;
      --patience) patience=$2 ;;
      --output) output=$2 ;;
      --only) only=$2 ;;
      --firmware | --sdk-image)
        [[ -n $2 ]] || die "$1 needs a value"
        [[ $1 != --firmware ]] || firmware=$2
        [[ $1 != --sdk-image ]] || image=$2
        ;;
      *)
        if ! variable_names | grep -x -- "$name" > /dev/null; then
          usage >&2
          exit 1
        fi
        options+=(-var "$name=$2")
        ;;
    esac
    shift 2
  done

  while IFS= read -r name; do
    environment=TF_VAR_$name
    [[ -z ${!environment:-} ]] || variables+=(-var "$name=${!environment}")
  done < <(variable_names)
  variables+=("${options[@]}")
  [[ -z $firmware ]] || variables+=(-var reload_driver=false)

  for name in PATH GOOGLE_APPLICATION_CREDENTIALS CLOUDSDK_CONFIG AWS_PROFILE AWS_CONFIG_FILE AWS_SHARED_CREDENTIALS_FILE \
    TF_CLI_CONFIG_FILE TF_DATA_DIR TF_WORKSPACE \
    HTTPS_PROXY HTTP_PROXY NO_PROXY https_proxy http_proxy no_proxy; do
    [[ -z ${!name:-} ]] || service_environment+=("$name=${!name}")
  done

  [[ $port$minutes$patience =~ ^[0-9]+$ ]] || die '--port, --minutes and --patience are numbers'
  ((minutes >= 30)) || die '--minutes must be 30 or more'
  [[ -z $only || $machine-$only == l4-nvdriver ]] || die '--only works only as: run.sh l4 --only nvdriver'
  [[ $machine == qualcomm || -z $firmware$image ]] || die '--firmware and --sdk-image work only with qualcomm'
  [[ -z $image || $image =~ ^[a-z0-9]([a-z0-9./_-]|:[0-9]+/)*:[A-Za-z0-9_.-]+$ ]] || die "$image is not the name of an image with a tag"
}

tf() {
  terraform -chdir="$project_directory" "$@"
}

terraform_value() {
  local value

  value=$(tf console "${variables[@]}" <<< "var.$1" 2> /dev/null) || return 1
  [[ $value == \"*\" ]] || return 1
  value=${value#\"}
  printf '%s\n' "${value%\"}"
}

gcloud_names() {
  local code=0

  gcloud "$@" --project "$project" --format='value(name)' 2> "$results/list.log" || code=1
  cat "$results/list.log" >&2
  ((code == 0)) && ! grep -qiE 'not (succeed|respond)|unreachable|incomplete' "$results/list.log"
}

aws_list() {
  aws ec2 "$1" --region "$region" --filters "${@:4}" --query "$2" --output text | tr '\t' '\n' | sed "/^\(None\)\{0,1\}$/d; s/^/$3 /"
}

cloud_list() {
  local token url answer name=kubenpu-qualcomm-ai100

  case $machine in
    tpu)
      gcloud_names compute tpus tpu-vm list --zone "$zone" | sed -n 's|^\(.*/\)\{0,1\}kubenpu-tpu$|TPU VM kubenpu-tpu|p'
      ;;
    l4)
      gcloud_names compute instances list --filter='name=gpu' | sed 's/^/instance /' &&
        gcloud_names compute disks list --filter='name=gpu' | sed 's/^/disk /'
      ;;
    amd)
      token=$(tr -d '[:space:]' < "$HOME/.config/digitalocean/token") || return 1
      for url in 'droplets?type=gpus&' 'droplets?' 'firewalls?' 'account/keys?'; do
        answer=$(curl -fsS --max-time 30 --config - <<< "header = \"Authorization: Bearer $token\"
url = \"https://api.digitalocean.com/v2/${url}per_page=200\"") || return 1
        answer=${answer//[[:space:]]/}
        [[ $answer == '{'*'"meta":'*'}' ]] || return 1
        [[ $answer != *'"name":"kubenpu-amd-mi300x"'* ]] || echo "kubenpu-amd-mi300x in ${url%%\?*}"
      done
      ;;
    qualcomm)
      aws_list describe-instances 'Reservations[].Instances[].State.Name' "instance $name" "Name=tag:Name,Values=$name" \
        Name=instance-state-name,Values=pending,running,shutting-down,stopping,stopped &&
        aws_list describe-key-pairs 'KeyPairs[].KeyName' 'key pair' "Name=key-name,Values=$name" &&
        aws_list describe-security-groups 'SecurityGroups[].GroupName' 'security group' "Name=group-name,Values=$name"
      ;;
  esac
}

leftovers() {
  local resources

  if ! resources=$(tf state list 2> "$results/state.log"); then
    grep -q 'No state file was found' "$results/state.log" || return 1
  fi
  sed -n '/^data[.]/d; s/^./terraform state: &/p' <<< "$resources"
  cloud_list
}

check_key() {
  [[ -r $key && -r $key.pub ]] || die "$key or $key.pub is missing"
  if ! ssh-keygen -y -P '' -f "$key" > /dev/null 2>&1 &&
    ! ssh-add -L 2> /dev/null | grep -F "$(cut -d' ' -f2 "$key.pub")" > /dev/null; then
    die "$key has a passphrase, add it to the SSH agent first: ssh-add $key"
  fi
}

check_laptop() {
  local command commands=(docker git ssh ssh-keygen terraform systemctl systemd-run curl tar gzip sha256sum flock ip ss)

  case $machine in
    tpu | l4) commands+=(gcloud) ;;
    qualcomm) commands+=(aws) ;;
  esac
  for command in "${commands[@]}"; do
    command -v "$command" > /dev/null || die "$command is missing"
  done

  docker info > /dev/null 2>&1 || die 'docker does not work for this user'
  systemctl --user show-environment > /dev/null 2>&1 || die 'systemd does not run timers for this user, log in as a normal user'
  check_key
  ip -o address | awk '{ sub(/\/.*/, "", $4); print $4 }' | grep -xF -- "$listen" > /dev/null ||
    die "$listen is not an address of this computer, use --listen"
  [[ -z $(ss -Hltn "sport = :$port") ]] || die "port $port is in use, use --port"

  git -C "$repo" cat-file -e HEAD:hack/hwtest/lib.sh 2> /dev/null || die 'hack/hwtest is not in the current commit'
  git -C "$repo" diff --quiet HEAD || die 'there are changes that are not committed, the test uses the current commit'
  [[ -z $(git -C "$repo" ls-files --others --exclude-standard hack/hwtest) ]] || die 'hack/hwtest has a new file that is not committed, the test uses the current commit'
  if [[ $(loginctl show-user "$(id -un)" -P Linger 2> /dev/null) != yes ]]; then
    echo "The timer stops when you log out. To keep it running: loginctl enable-linger"
  fi
}

unpack_firmware() {
  local name pattern list members=() directory=$results/firmware/$firmware_path

  [[ -f $firmware && -r $firmware ]] || die "the firmware $firmware is not a file that can be read"
  list=$(LC_ALL=C tar --numeric-owner -tvPzf "$firmware" 2> "$results/firmware.log") || die "$firmware is not a complete tar.gz, see $results/firmware.log"
  for name in "${firmware_files[@]}"; do
    pattern="^[-h]([^ ]+ +){5}([./]*$firmware_path/$name)( link to (.+))?\$"
    [[ $(grep -E "$pattern" <<< "$list" | tail -n 1) =~ $pattern ]] || die "the file $firmware_path/$name is missing in $firmware"
    members+=("${BASH_REMATCH[2]}" "${BASH_REMATCH[4]:-${BASH_REMATCH[2]}}")
  done
  mapfile -t members < <(printf '%s\n' "${members[@]}" | sort -u)

  mkdir -p "$results/firmware"
  tar -xzf "$firmware" -C "$results/firmware" --no-same-owner -- "${members[@]}" 2> "$results/firmware.log" ||
    die "$firmware cannot be unpacked, see $results/firmware.log"
  for name in "${firmware_files[@]}"; do
    [[ -s $directory/$name && -f $directory/$name && ! -L $directory/$name ]] || die "$firmware_path/$name in $firmware is empty or not a file"
  done
  (cd "$directory" && sha256sum "${firmware_files[@]}") > "$results/firmware.sha256" || die 'the firmware cannot be read'
  echo "The firmware is complete: ${firmware_files[*]}"
}

cloud_values() {
  tf init -input=false -no-color > "$results/init.log" 2>&1 || die "terraform init failed, see $results/init.log"
  case $machine in
    tpu | l4)
      project=$(terraform_value project) || die 'use --project'
      zone=$(terraform_value zone) || die 'use --zone'
      ;;
    qualcomm) region=$(terraform_value region) || die 'use --region' ;;
  esac
}

check_cloud() {
  local found

  found=$(cloud_list) || die 'the list of machines cannot be read, check your cloud login'
  [[ -z $found ]] || die "this exists already, but Terraform does not know it: $(paste -sd, <<< "$found")"

  if ! systemd-run --user --quiet --wait --pipe --collect "${service_environment[@]/#/--setenv=}" \
    "$terraform" -chdir="$project_directory" plan -input=false -lock=false -no-color "${variables[@]}" > "$results/plan.log" 2>&1; then
    grep -A 5 'Error:' "$results/plan.log"
    die "terraform plan failed in a systemd service, see $results/plan.log"
  fi
}

download() {
  local url=$1 file=$cache/$2 sum=$3

  mkdir -p "$cache"
  if ! sha256sum --check --status <<< "$sum  $file" 2> /dev/null; then
    curl -fsSL --retry 3 -o "$file.new" "$url" && sha256sum --check --status <<< "$sum  $file.new" && mv "$file.new" "$file"
  fi
}

save_image() {
  docker save "$1" | gzip -1 > "$bundle/images/$2.tar.gz"
}

copy_from_image() {
  local container

  "${docker_build[@]}" "${@:4}" -t "kubenpu-hwtest-$1:hwtest" -f "$source/hack/hwtest/Dockerfile" --target "$1" "$source" &&
    container=$(docker create --platform linux/amd64 "kubenpu-hwtest-$1:hwtest" none) &&
    mkdir -p "$3" && docker cp "$container:$2/." "$3" && docker rm "$container" > /dev/null
}

build_cluster() {
  "${docker_build[@]}" -t kubenpu-hwtest-agent:hwtest "$source" && save_image kubenpu-hwtest-agent:hwtest agent || return 1
  if [[ $machine == tpu || $machine == l4 ]]; then
    "${docker_build[@]}" -t "kubenpu-hwtest-worker:$machine" -f "$source/hack/hwtest/Dockerfile" --target "$machine" "$source" &&
      save_image "kubenpu-hwtest-worker:$machine" worker || return 1
  fi

  download "$k3s_url" k3s "$k3s_sum" && download "$helm_url" helm.tar.gz "$helm_sum" &&
    cp "$cache/k3s" "$bundle/bin/k3s" &&
    tar -xzf "$cache/helm.tar.gz" -C "$bundle/bin" --strip-components=1 linux-amd64/helm &&
    cp -R "$source/deploy/helm" "$bundle/chart"
}

build() {
  local source=$results/source docker_build=(docker build --platform linux/amd64)

  bundle=$results/bundle
  mkdir -p "$source" "$bundle/bin" "$bundle/images"
  git -C "$repo" archive HEAD | tar -x -C "$source" || return 1

  copy_from_image binaries /out "$bundle/bin" || return 1
  [[ $machine != qualcomm ]] || copy_from_image model /model "$bundle/model" ${image:+--build-arg "QUALCOMM_IMAGE=$image"} || return 1
  [[ -n $only ]] || build_cluster || return 1
  chmod 755 "$bundle"/bin/* && cp -R "$source/hack/hwtest" "$bundle/hwtest" &&
    tar -cf "$results/bundle.tar" -C "$bundle" . || return 1
  rm -rf "$source" "$bundle"
}

quoted() {
  local text=${1//\\/\\\\}

  text=${text//\"/\\\"}
  text=${text//%/%%}
  printf '"%s"' "$text"
}

command_line() {
  local argument

  for argument in "$@"; do
    printf ' %s' "$(quoted "${argument//\$/\$\$}")"
  done
}

timer_time() {
  local text

  text=$(TZ=UTC systemctl --user show -P NextElapseUSecRealtime "$unit.timer" 2> /dev/null)
  [[ -n $text ]] && date -d "$text" +%s
}

timer_works() {
  local time

  systemctl --user is-active --quiet "$unit.timer" &&
    [[ $(systemctl --user show -P LoadState "$unit.service") == loaded ]] &&
    time=$(timer_time) && ((time > $(date +%s)))
}

start_timer() {
  local time variable

  if [[ $exists == yes ]] && timer_works; then
    deadline=$(timer_time)
    timer=yes
    echo "The timer of the last run is still active, it destroys the machine at $(date -d "@$deadline" '+%H:%M')."
    return
  fi

  remove_timer
  deadline=$(($(date +%s) + minutes * 60))
  mkdir -p "$units"
  {
    printf '[Unit]\nDescription=Destroy the kubenpu test machine %s\nStartLimitIntervalSec=0\n\n[Service]\nType=oneshot\n' "$machine"
    for variable in "${service_environment[@]}"; do
      printf 'Environment=%s\n' "$(quoted "$variable")"
    done
    printf 'ExecStart=%s\n' "$(command_line "$terraform" -chdir="$project_directory" destroy -auto-approve -input=false -no-color -lock-timeout=10m "${variables[@]}" | cut -c2-)"
    printf 'Restart=on-failure\nRestartSec=60\nTimeoutStartSec=30min\n'
  } > "$units/$unit.service"
  {
    printf '[Unit]\nDescription=Destroy the kubenpu test machine %s\n\n' "$machine"
    printf '[Timer]\nOnCalendar=%s UTC\nAccuracySec=1s\nPersistent=true\n\n' "$(date -u -d "@$deadline" '+%Y-%m-%d %H:%M:%S')"
    printf '[Install]\nWantedBy=timers.target\n'
  } > "$units/$unit.timer"

  systemctl --user daemon-reload && systemctl --user enable --now "$unit.timer" 2> /dev/null
  time=$(timer_time) || time=0
  if ! timer_works || ((time != deadline)); then
    remove_timer
    die 'the timer is not active, terraform apply is not started'
  fi

  timer=yes
  echo "The timer is active, it destroys the machine at $(date -d "@$deadline" '+%H:%M')."
}

remove_timer() {
  systemctl --user disable --now "$unit.timer" 2> /dev/null
  systemctl --user stop "$unit.service" 2> /dev/null
  systemctl --user reset-failed "$unit.service" 2> /dev/null
  rm -f "$units/$unit.timer" "$units/$unit.service"
  systemctl --user daemon-reload
  timer=no
}

on_machine() {
  local command=$1

  [[ $target == root@* ]] || command="sudo -n bash -c $(printf '%q' "$command")"
  ssh "${ssh_options[@]}" "$target" "$command"
}

keep_trying() {
  local end=$((SECONDS + $1 * 60))
  shift

  until "$@"; do
    ((SECONDS < end && interrupts == 0)) || return 1
    sleep 5
  done
}

find_target() {
  local address user

  if [[ $machine != tpu ]]; then
    target=$(tf output -raw ssh 2> /dev/null)
    target=${target#ssh }
    [[ $target == *@* ]]
    return
  fi

  user=$(gcloud compute tpus tpu-vm ssh kubenpu-tpu --project "$project" --zone "$zone" --ssh-key-file "$key" \
    --strict-host-key-checking=no --quiet --command='id -un' 2>> "$results/ssh.log" < /dev/null | tail -n 1)
  address=$(gcloud compute tpus tpu-vm describe kubenpu-tpu --project "$project" --zone "$zone" \
    --format='value(networkEndpoints[0].accessConfig.externalIp)' 2>> "$results/ssh.log")
  target=$user@$address
  [[ -n $user && -n $address ]]
}

connect() {
  ssh_options=(-i "$key" -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=5
    -o ServerAliveCountMax=3 -o ControlMaster=no -o ControlPath=none -o StrictHostKeyChecking=accept-new
    -o "UserKnownHostsFile=$results/known_hosts" -o LogLevel=ERROR)

  keep_trying 10 find_target && keep_trying 10 on_machine true 2>> "$results/ssh.log" < /dev/null
}

keep_tunnel() {
  trap '' INT
  trap 'kill "$connection" 2> /dev/null; exit' TERM

  while true; do
    ssh "${ssh_options[@]}" -N -o ExitOnForwardFailure=yes -L "$listen:$port:127.0.0.1:30080" "$target" &
    connection=$!
    wait "$connection"
    sleep 3
  done
}

send_part() {
  local size sent sum=$1

  size=$(stat -c %s "$results/bundle.tar")
  sent=$(on_machine "mkdir -p $remote && cd $remote && touch bundle-$sum && stat -c %s bundle-$sum" < /dev/null) || return 1
  if ((sent < size)); then
    tail -c "+$((sent + 1))" "$results/bundle.tar" | on_machine "cat >> $remote/bundle-$sum" || return 1
  fi
  on_machine "cd $remote && sha256sum --check --status <<< '$sum  bundle-$sum' || { rm bundle-$sum; exit 1; }" < /dev/null
}

unpack() {
  on_machine "cd $remote && rm -rf bin hwtest chart images model && tar --no-same-owner -xf bundle-$1 && cat > settings" < "$results/settings" &&
    on_machine "rm -f $remote/bundle-*" < /dev/null
}

send() {
  local sum

  sum=$(sha256sum "$results/bundle.tar" | cut -d' ' -f1)
  cat > "$results/settings" << SETTINGS
HWTEST_RUN=$run
HWTEST_COMMIT=$commit
HWTEST_DEADLINE=$((deadline - 600))
HWTEST_ONLY=$only
HWTEST_IMAGE=$image
SETTINGS
  keep_trying 20 send_part "$sum" 2>> "$results/ssh.log" && keep_trying 5 unpack "$sum" 2>> "$results/ssh.log"
}

cloud_init_ended() {
  on_machine 'timeout 60 cloud-init status --wait > /dev/null 2>&1; (($? != 124))' < /dev/null
}

send_firmware() {
  local directory=/lib/firmware/updates/qcom/aic100

  tar -C "$results/firmware/$firmware_path" --hard-dereference --owner=0 --group=0 --mode=644 -cf - "${firmware_files[@]}" |
    on_machine "rm -rf $directory && mkdir -p $directory && tar --no-same-owner -xf - -C $directory" &&
    on_machine "cd $directory && sha256sum --check --strict --quiet" < "$results/firmware.sha256" >&2
}

read_boot() {
  boot=$(on_machine 'cat /proc/sys/kernel/random/boot_id' < /dev/null)
}

restart_once() {
  on_machine "[[ \$(cat /proc/sys/kernel/random/boot_id) != $boot ]] || { systemctl disable $service; systemctl reboot; exit 1; }" < /dev/null
}

install_firmware() {
  local boot

  [[ -n $firmware ]] || return 0
  say 'Installing the firmware'
  problem="the setup of the machine does not end, see $results/ssh.log"
  keep_trying 15 cloud_init_ended || return
  problem="the firmware cannot be copied to the machine, see $results/ssh.log"
  keep_trying 5 send_firmware && keep_trying 5 read_boot || return
  echo 'The firmware is on the machine, the checksums are correct. The machine restarts once before the test.'
  problem="the machine does not come back after the restart for the firmware, see $results/ssh.log"
  keep_trying "$patience" restart_once || return
  problem='the timer that deletes the machine is not active after the restart for the firmware'
  on_machine 'systemctl is-active --quiet self-destruct.timer' < /dev/null || return
  problem=
  echo 'The machine is back.'
}

start_test() {
  on_machine "$remote/hwtest/$machine.sh start" < /dev/null
}

test_runs() {
  [[ $(on_machine "systemctl is-active $service" 2>> "$results/ssh.log" < /dev/null) == active ]]
}

fetch() {
  local code have

  have=$(stat -c %s "$report" 2> /dev/null || echo 0)
  on_machine "cd $remote/out && cat status && { systemctl is-active $service || true; } &&
    { stat -c %s report-$run.txt 2> /dev/null || echo 0; } && { tail -c +$((have + 1)) report-$run.txt 2> /dev/null || true; }" \
    > "$results/answer" 2>> "$results/ssh.log" < /dev/null
  code=$?
  { read -r status; read -r activity; read -r size; } < "$results/answer"
  tail -n +4 "$results/answer" | tee -a "$report"
  have=$(stat -c %s "$report" 2> /dev/null || echo 0)
  [[ $have == "$size" ]] && complete=yes || complete=no
  return "$code"
}

follow() {
  local answered=$SECONDS told=$SECONDS restarts=0 rebooted=0

  while ((interrupts == 0)); do
    if fetch; then
      answered=$SECONDS
      told=$SECONDS
      ! grep '^== ' "$results/answer" > /dev/null || fetch_files
      case $status in
        finished)
          [[ $complete == no ]] || return 0
          ;;
        reboot)
          ((rebooted > 0)) || fetch_files
          if [[ $complete == yes ]] && ((rebooted == 0)) && on_machine "touch $remote/state/saved" 2>> "$results/ssh.log" < /dev/null; then
            echo "The report is saved in $report, the machine restarts now."
            rebooted=$SECONDS
          elif ((rebooted > 0 && SECONDS - rebooted > 900)); then
            problem='the test did not continue after the reboot'
            return 1
          fi
          ;;
        running)
          rebooted=0
          if [[ $activity != active && $activity != activating && $complete == yes ]]; then
            if ((restarts == 2)); then
              problem='the test stops again and again'
              return 1
            fi
            restarts=$((restarts + 1))
            echo 'The test stopped, it is started again.'
            start_test 2>> "$results/ssh.log"
          fi
          ;;
      esac
    elif ((SECONDS - answered > patience * 60)); then
      problem="the machine does not answer since $(((SECONDS - answered) / 60)) minutes"
      return 1
    elif ((SECONDS - told > 60)); then
      told=$SECONDS
      echo "No connection since $(((SECONDS - answered) / 60)) minutes, trying again."
    fi
    sleep 10
  done

  problem='stopped with Ctrl+C'
  return 1
}

fetch_files() {
  mkdir -p "$results/machine"
  on_machine "tar -C $remote/out -cf - ." 2>> "$results/ssh.log" < /dev/null | tar -x -C "$results/machine" 2>> "$results/ssh.log"
}

end_of_timer() {
  date -d "@$deadline" '+%H:%M'
}

interrupt() {
  interrupts=$((interrupts + 1))
  [[ $timer == yes ]] && ((interrupts == 1)) || exit 130
  printf '\nCtrl+C: the report is copied now. Press Ctrl+C again to leave at once.\n'
}

leave() {
  local code=$?

  [[ -z $tunnel ]] || kill "$tunnel" 2> /dev/null
  [[ -z ${results:-} ]] || rm -rf "$results/source" "$results/bundle" "$results/bundle.tar" "$results/answer" "$results/firmware"
  if [[ $timer == yes ]]; then
    printf '\nATTENTION: the machine can still exist and cost money.\n'
    if timer_works; then
      printf 'The timer %s is active, it destroys the machine at %s.\n' "$unit.timer" "$(end_of_timer)"
    else
      printf 'The timer %s is not waiting any more, see: journalctl --user -u %s\n' "$unit.timer" "$unit"
    fi
    printf 'To destroy it now:\n %s\n' "$(command_line terraform -chdir="$project_directory" destroy "${variables[@]}")"
  fi
  exit "$code"
}

nothing_left() {
  local attempt empty=0

  for ((attempt = 1; attempt <= $1 || empty > 0; attempt++)); do
    ((attempt == 1)) || sleep 10
    if ! found=$(leftovers); then
      found=$unreadable
      empty=0
    elif [[ -n $found ]]; then
      empty=0
    elif ((++empty == $2)); then
      return 0
    fi
  done

  return 1
}

destroy_machine() {
  local attempt

  for attempt in 1 2 3 4 5 6; do
    say "terraform destroy, attempt $attempt of 6"
    ! tf destroy -auto-approve -input=false -lock-timeout=10m "${variables[@]}" || return 0
    ((attempt == 6)) || {
      echo 'terraform destroy failed, it starts again in one minute, the timer stays active.'
      sleep 60
    }
  done

  return 1
}

destroy() {
  local found answer= checks=3

  trap 'exit 130' INT
  [[ $problem != "$apply_failed" ]] || checks=7
  if nothing_left 1 "$checks"; then
    remove_timer
    say 'The machine does not exist, nothing is left, the timer is stopped'
    return 0
  fi

  printf '\nRun terraform destroy now? Only "yes" is accepted: '
  read -r answer
  if [[ $answer != yes ]]; then
    echo 'The machine keeps running. Start run.sh again to continue with it.'
    return 1
  fi

  destroy_machine || say 'PROBLEM: terraform destroy failed, checking what is left'
  if ! nothing_left 12 3; then
    say "PROBLEM: not everything is destroyed, the timer stays active: $(paste -sd, <<< "$found")"
    if [[ $found != "$unreadable" && $found != *'terraform state: '* ]]; then
      echo 'Terraform does not know it, the timer cannot destroy it. Delete it yourself in the cloud console now.'
    fi
    return 1
  fi

  remove_timer
  say 'Everything is destroyed, nothing is left, the timer is stopped'
}

report_lines() {
  grep "^$1  " "$report" | grep -vxE "$1  [0-9]+"
}

finish() {
  local passed code=0

  if [[ $connected == yes ]]; then
    fetch
    fetch_files
  fi

  if [[ -n $problem ]]; then
    say "PROBLEM: $problem"
    code=1
  fi
  if [[ -s $report ]]; then
    say "Report: $report"
    passed=$(sed -n '/^== Summary, /,$ s/^PASS  \([0-9]*\)$/\1/p' "$report" | tail -n 1)
    echo "PASS  ${passed:-$(report_lines PASS | wc -l)}"
    ! report_lines FAIL | sort -u || code=1
  fi

  destroy || code=1
  exit "$code"
}

test_machine() {
  say 'Connecting to the machine'
  if ! connect; then
    problem="the machine cannot be reached with SSH, see $results/ssh.log"
    return
  fi
  connected=yes
  keep_tunnel 8>&- 2>> "$results/ssh.log" &
  tunnel=$!
  echo "Metrics: http://$listen:$port/metrics"

  if test_runs; then
    say 'The test is running already, following it'
    run=$(on_machine "sed -n s/^HWTEST_RUN=//p $remote/settings" < /dev/null)
    report=$results/report-$run.txt
  else
    [[ -e $results/bundle.tar ]] || build_or_stop
    say 'Copying the files to the machine'
    if ! send || ! install_firmware 2>> "$results/ssh.log" || ! keep_trying 5 start_test 2>> "$results/ssh.log"; then
      problem=${problem:-the test cannot be started, see $results/ssh.log}
      return
    fi
    say 'The test is running'
  fi
  follow
}

build_or_stop() {
  say 'Building'
  build > "$results/build.log" 2>&1 && return
  tail -n 15 "$results/build.log"
  die "the build failed, see $results/build.log"
}

main() {
  if [[ -z $directory ]]; then
    usage >&2
    exit 1
  fi
  umask 077
  read_options "${@:2}"
  export CLOUDSDK_CORE_DISABLE_PROMPTS=1
  trap leave EXIT
  trap interrupt INT
  trap 'exit 143' TERM HUP

  exec 8> "${XDG_RUNTIME_DIR:-/tmp}/$unit.lock"
  flock -n 8 || die "run.sh $machine is running already"

  say 'Checking this computer'
  check_laptop
  terraform=$(command -v terraform)
  commit=$(git -C "$repo" rev-parse --short=12 HEAD)
  run=$(date +%Y%m%d-%H%M%S)
  results=$output/$machine-$run
  report=$results/report-$run.txt
  mkdir -p "$results"
  [[ -z $firmware ]] || unpack_firmware

  say 'Checking Terraform and the cloud'
  cloud_values
  ! tf state list 2> /dev/null | grep -v '^data[.]' > /dev/null || exists=yes
  if [[ $exists == no ]]; then
    check_cloud
    build_or_stop
  else
    echo 'The machine exists already, the test continues with it.'
  fi

  say 'Starting the timer'
  start_timer

  if [[ $exists == no ]]; then
    say 'terraform apply'
    if ! tf apply "${variables[@]}"; then
      problem=$apply_failed
      finish
    fi
  fi

  test_machine
  finish
}

main "$@"
