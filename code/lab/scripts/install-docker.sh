#!/usr/bin/env bash
set -euo pipefail
test "$(id -u)" -eq 0
lab_dir=$(cd -- "$(dirname -- "$0")/.." && pwd)
. "$lab_dir/versions.env"
if systemctl is-active --quiet k3s; then
  echo 'Сначала остановить k3s и его нагрузки.' >&2; exit 1
fi
install -d /etc/docker
install -m 0644 "$lab_dir/configs/docker-daemon.json" /etc/docker/daemon.json
bash "$lab_dir/scripts/setup-docker-repository.sh"
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
  "docker-ce=$DOCKER_PACKAGE_VERSION" "docker-ce-cli=$DOCKER_PACKAGE_VERSION" \
  "containerd.io=$DOCKER_CONTAINERD_PACKAGE_VERSION"
apt-mark hold docker-ce docker-ce-cli containerd.io
systemctl enable --now docker
systemctl restart docker
docker info --format '{{.Driver}} {{.LoggingDriver}} {{.CgroupVersion}}'
test "$(docker info --format '{{.Driver}}')" = overlay2
test "$(docker info --format '{{.LoggingDriver}}')" = json-file
docker version --format '{{.Server.Version}} API {{.Server.APIVersion}}'
