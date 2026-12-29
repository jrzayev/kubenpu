#!/usr/bin/env bash
set -euo pipefail

kubernetes_schemas=https://raw.githubusercontent.com/yannh/kubernetes-json-schema/d1c4696e4196b30341bd6831f1eaead0585ce936
crd_schemas=https://raw.githubusercontent.com/datreeio/CRDs-catalog/b2fda0af6c83ddb67f0f3190d0170c5daac622e6

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

chart=$work/deploy/helm

export GOBIN=$work/bin GOTOOLCHAIN=auto
go install github.com/yannh/kubeconform/cmd/kubeconform@v0.8.0
go install sigs.k8s.io/kustomize/kustomize/v5@v5.8.1
go install github.com/grafana/tanka/cmd/tk@v0.40.2

mkdir -p "$work/deploy"
cp -R "$repo/deploy/." "$work/deploy"
cp "$repo/VERSION" "$work"

render() {
  local name=$1 options=$2 components=$3
  local overlay=$work/deploy/kustomize/overlay
  local environment=$work/deploy/tanka/environments/check

  mkdir -p "$overlay" "$environment"
  echo "$options" > "$environment/options.json"

  helm template kubenpu "$chart" -n kubenpu --kube-version "$version" -f "$environment/options.json" > "$manifests/$name-helm.yaml"

  cat > "$overlay/kustomization.yaml" << KUSTOMIZATION
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
  - ../base
components: [$components]
KUSTOMIZATION
  "$GOBIN/kustomize" build "$overlay" > "$manifests/$name-kustomize.yaml"

  cp "$work/deploy/tanka/environments/default/spec.json" "$environment"
  cat > "$environment/main.jsonnet" << 'JSONNET'
local kubenpu = import '../default/main.jsonnet';
kubenpu { _config:: std.mergePatch(kubenpu._config, import 'options.json') }
JSONNET
  "$GOBIN/tk" show "$environment" --dangerous-allow-redirect > "$manifests/$name-tanka.yaml"
}

fail() {
  echo "error: $1" >&2
  exit 1
}

check_version() {
  local version=$1 lsm=$2 annotation=$3 profile=$4 file
  local manifests=$work/manifests/$version

  mkdir -p "$manifests"

  render default '{}' ''
  render node-port '{"service": {"type": "NodePort", "nodePort": 30080}}' '../components/node-port'
  render lsm '{
    "config": {"lsm": "audit", "lsmAllowNamespaces": "default"}, "appArmorAnnotation": '"$annotation"'
  }' "../components/$lsm"
  render sys-admin '{"sysAdmin": true}' '../components/sys-admin'
  render host-pid '{"hostPID": true}' '../components/host-pid'
  render no-dri '{"mountDri": false}' '../components/no-dri'
  render accel '{"mountAccel": true}' '../components/accel'
  render sched-ext '{"config": {"schedExt": 1}}' '../components/sched-ext'
  render servicemonitor '{"serviceMonitor": {"enabled": true}}' '../components/servicemonitor'
  render all '{
    "config": {"lsm": "audit", "lsmAllowNamespaces": "default", "schedExt": 1},
    "service": {"type": "NodePort", "nodePort": 30080},
    "serviceMonitor": {"enabled": true},
    "securityContext": {"capabilities": {"add": ["BPF", "PERFMON", "SYS_ADMIN"]}},
    "sysAdmin": true, "hostPID": true, "mountDri": false, "mountAccel": true, "appArmorAnnotation": '"$annotation"'
  }' "../components/node-port, ../components/$lsm, ../components/sys-admin, ../components/host-pid,
    ../components/no-dri, ../components/accel, ../components/sched-ext, ../components/servicemonitor"

  "$GOBIN/kubeconform" -strict -summary -kubernetes-version "$version" \
    -schema-location "$kubernetes_schemas/{{.NormalizedKubernetesVersion}}-standalone{{.StrictSuffix}}/{{.ResourceKind}}{{.KindSuffix}}.json" \
    -schema-location "$crd_schemas/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json" \
    "$manifests"

  for file in "$manifests"/{node-port,all}-*.yaml; do
    ! grep -q 'clusterIP: None' "$file" || fail "$(basename "$file"): a NodePort service cannot be headless"
  done

  for file in "$manifests"/{sys-admin,all}-*.yaml; do
    [[ $(grep -c SYS_ADMIN "$file") == 1 ]] || fail "$(basename "$file"): SYS_ADMIN must be there once"
  done

  for file in "$manifests"/{lsm,all}-*.yaml; do
    [[ $(grep -i apparmor "$file" | xargs) == "$profile" ]] ||
      fail "$(basename "$file"): Kubernetes $version needs only '$profile' for the LSM mode"
  done
}

helm lint "$chart"

check_version 1.29.15 lsm-before-1.30 true 'container.apparmor.security.beta.kubernetes.io/agent: unconfined'
check_version 1.36.4 lsm false 'appArmorProfile:'

for option in config.lsm=wrong config.queueSize=wrong hostPID=wrong service.nodePort=30080; do
  ! helm template kubenpu "$chart" --set "$option" > /dev/null 2>&1 || fail "the chart accepts $option"
done
