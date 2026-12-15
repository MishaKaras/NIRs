#!/usr/bin/env bash
# Установка без запуска: Docker и k3s испытываются раздельно.
set -euo pipefail
test "$(id -u)" -eq 0
if systemctl is-active --quiet k3s; then
  echo 'Перед переустановкой остановить k3s и нагрузки.' >&2; exit 1
fi
lab_dir=$(cd -- "$(dirname -- "$0")/.." && pwd)
. "$lab_dir/versions.env"
download_dir=/var/cache/nir-lab
install -d -m 0700 "$download_dir"
url_version=${K3S_VERSION/+/%2B}
curl -fL --retry 3 "https://github.com/k3s-io/k3s/releases/download/$url_version/k3s" -o "$download_dir/k3s"
printf '%s  %s\n' "$K3S_BINARY_SHA256" "$download_dir/k3s" | sha256sum -c -
curl -fL --retry 3 "https://raw.githubusercontent.com/k3s-io/k3s/$url_version/install.sh" -o "$download_dir/install-k3s.sh"
printf '%s  %s\n' "$K3S_INSTALL_SHA256" "$download_dir/install-k3s.sh" | sha256sum -c -
install -m 0755 "$download_dir/k3s" /usr/local/bin/k3s
install -d -m 0755 /etc/rancher/k3s
install -m 0600 "$lab_dir/configs/k3s-config.yaml" /etc/rancher/k3s/config.yaml
install -m 0600 "$lab_dir/configs/k3s-audit-policy.yaml" /etc/rancher/k3s/audit-policy.yaml
INSTALL_K3S_SKIP_DOWNLOAD=true INSTALL_K3S_SKIP_ENABLE=true \
  INSTALL_K3S_SKIP_START=true sh "$download_dir/install-k3s.sh"
k3s --version
