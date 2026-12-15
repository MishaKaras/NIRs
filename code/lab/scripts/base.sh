#!/usr/bin/env bash
# Базовая среда П1. Runtime и настройки аудита добавляются в П2.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
cloud-init status --wait
test "$(uname -m)" = x86_64
. /etc/os-release
test "$ID" = ubuntu && test "$VERSION_ID" = 24.04

apt-get update
apt-get install -y --no-install-recommends \
  ca-certificates curl git jq make gcc file acl attr auditd rsync \
  cloud-guest-utils util-linux time sysstat unzip openssh-server
systemctl enable --now ssh
printf '%s\n' 'PermitRootLogin no' 'PasswordAuthentication no' \
  'KbdInteractiveAuthentication no' > /etc/ssh/sshd_config.d/00-nir-lab.conf
/usr/sbin/sshd -t
systemctl reload ssh

go_version=1.27.5
go_sha256=174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91
go_dir="/opt/go${go_version}"
if ! test -x "$go_dir/bin/go"; then
  download_dir=$(mktemp -d)
  trap 'rm -f "$download_dir/go.tar.gz"; rmdir "$download_dir"' EXIT
  curl --fail --location --retry 3 --connect-timeout 20 \
    "https://go.dev/dl/go${go_version}.linux-amd64.tar.gz" \
    --output "$download_dir/go.tar.gz"
  printf '%s  %s\n' "$go_sha256" "$download_dir/go.tar.gz" | sha256sum --check -
  install -d "$go_dir"
  tar -xzf "$download_dir/go.tar.gz" -C "$go_dir" --strip-components=1
fi
ln -sfn "$go_dir/bin/go" /usr/local/bin/go
ln -sfn "$go_dir/bin/gofmt" /usr/local/bin/gofmt

install -d -m 0755 -o vagrant -g vagrant /home/vagrant/nirs/code
install -d -m 0700 -o vagrant -g vagrant /home/vagrant/nirs/code/.local
install -d -m 0700 -o vagrant -g vagrant /home/vagrant/nir-sessions
/usr/local/bin/go version
git --version
test "$(stat -fc %T /sys/fs/cgroup)" = cgroup2fs
echo 'Базовая подготовка П1 завершена; runtime ещё не установлен.'
