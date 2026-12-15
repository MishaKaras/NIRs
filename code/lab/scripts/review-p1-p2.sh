#!/usr/bin/env bash
# Повторная техническая проверка П1–П2 на уже подготовленной ВМ.
# Создаёт только синтетическую нагрузку nir-p2; исходники системы не исполняются.
set -euo pipefail
test "$(id -u)" -eq 0
lab_dir=$(cd -- "$(dirname -- "$0")/.." && pwd)
code_dir=$(cd -- "$lab_dir/.." && pwd)
cd "$code_dir"
. "$lab_dir/versions.env"
test "$(systemctl is-active k3s || true)" = inactive
test -z "$(docker ps -aq)"
out="$code_dir/.local/p1-p2-review-$(date -u +%Y%m%dT%H%M%SZ)-$$"
umask 077
mkdir -p "$out"
exec > >(tee "$out/check.log") 2>&1
created_ns=0
cleanup() {
  original_status=$?
  trap - EXIT
  if [ "$created_ns" -eq 1 ] && systemctl is-active --quiet k3s; then
    k3s kubectl delete namespace nir-p2 --wait=true --timeout=120s || true
  fi
  bash "$lab_dir/scripts/runtime-mode.sh" docker || original_status=1
  if docker container inspect nir-p2 >/dev/null 2>&1; then docker rm -f nir-p2 || original_status=1; fi
  printf 'Завершение проверки П1–П2: код %s; подтверждения %s\n' "$original_status" "$out"
  chown -R vagrant:vagrant "$out"
  exit "$original_status"
}
trap cleanup EXIT
bash "$lab_dir/scripts/check-base.sh"
cmp "$lab_dir/configs/docker-daemon.json" /etc/docker/daemon.json
cmp "$lab_dir/configs/k3s-config.yaml" /etc/rancher/k3s/config.yaml
cmp "$lab_dir/configs/k3s-audit-policy.yaml" /etc/rancher/k3s/audit-policy.yaml
test "$(dpkg-query -W -f='${Version}' docker-ce)" = "$DOCKER_PACKAGE_VERSION"
test "$(dpkg-query -W -f='${Version}' containerd.io)" = "$DOCKER_CONTAINERD_PACKAGE_VERSION"
test "$(sha256sum /usr/local/bin/k3s | cut -d' ' -f1)" = "$K3S_BINARY_SHA256"
if test -d .local/p2; then tar -czf "$out/previous-p2.tar.gz" -C .local p2; fi
bash "$lab_dir/scripts/probe-docker.sh"
bash "$lab_dir/scripts/probe-registry.sh"
bash "$lab_dir/scripts/probe-overlay-edge.sh"
bash "$lab_dir/scripts/probe-audit.sh"
docker rm -f nir-p2
bash "$lab_dir/scripts/runtime-mode.sh" k3s
if k3s kubectl get namespace nir-p2 >/dev/null 2>&1; then
  echo 'Пространство nir-p2 уже существует; оно не изменялось.' >&2; exit 1
fi
created_ns=1
bash "$lab_dir/scripts/setup-k3s-fixture.sh"
(cd lab/probes; GOTOOLCHAIN=local go build -o ../../.local/p2-api-probe .)
bash "$lab_dir/scripts/probe-k3s.sh"
echo 'Все повторные технические пробы П1–П2 пройдены.'
