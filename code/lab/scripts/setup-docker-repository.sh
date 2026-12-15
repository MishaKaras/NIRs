#!/usr/bin/env bash
# Подключение официального репозитория; версия выбирается до установки.
set -euo pipefail
test "$(id -u)" -eq 0
install -d -m 0755 /etc/apt/keyrings
curl -fsSL --retry 3 https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
chmod 0644 /etc/apt/keyrings/docker.asc
cat > /etc/apt/sources.list.d/docker.sources <<'EOF'
Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: noble
Components: stable
Architectures: amd64
Signed-By: /etc/apt/keyrings/docker.asc
EOF
apt-get update -qq
apt-cache madison docker-ce | head -n 10 || true
apt-cache madison containerd.io | head -n 6 || true
