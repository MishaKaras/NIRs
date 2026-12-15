#!/usr/bin/env bash
# Проверка отказа до обращения к источникам. Запуск из code/ без sudo.
set -euo pipefail
umask 077
mkdir -p .local
work=$(mktemp -d "$PWD/.local/p10-validation-XXXXXXXX")
echo "$work"
for key in containerd_socket kubeconfig; do
  jq --arg key "$key" '.access[$key]="/tmp/unused" | .access.docker_socket="/tmp/unused-docker" | .storage="/tmp/unused-storage"' configs/descriptor.docker.json > "$work/$key.json"
done
sed 's/value: true/value: 123/' configs/rules.yaml > "$work/wrong-type.yaml"
reject() {
  local rc=0
  bin/nirctl "$@" >"$work/out" 2>"$work/err" || rc=$?
  if [[ $rc != 2 ]]; then
    echo "Ожидался отказ проверки, получен код $rc для $*" >&2
    exit 1
  fi
  cat "$work/err"
}
bin/nirctl validate >/dev/null
for cmd in validate plan collect; do
  for key in containerd_socket kubeconfig; do
    reject "$cmd" --descriptor "$work/$key.json"
  done
  reject "$cmd" --rules "$work/wrong-type.yaml"
done
reject collect --validate-only --descriptor "$work/containerd_socket.json"
reject collect --validate-only --descriptor "$work/kubeconfig.json"
reject collect --validate-only --rules "$work/wrong-type.yaml"
