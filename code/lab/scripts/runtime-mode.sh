#!/usr/bin/env bash
# Переключение лабораторной конфигурации; не часть сборщика.
set -euo pipefail
test "$(id -u)" -eq 0
mode=${1:?Указать docker, k3s или none}
case "$mode" in docker|k3s|none) ;; *) echo 'Неизвестная конфигурация' >&2; exit 1 ;; esac
if [ "$mode" != docker ]; then
  if systemctl is-active --quiet docker && [ -n "$(docker ps -q)" ]; then
    echo 'Сначала явно остановить тестовые контейнеры Docker.' >&2; exit 1
  fi
  systemctl disable --now docker.socket docker.service containerd.service
fi
if [ "$mode" != k3s ] && systemctl cat k3s >/dev/null 2>&1; then
  systemctl disable --now k3s
  # Остановка службы сама по себе оставляет runtime и нагрузки работающими.
  /usr/local/bin/k3s-killall.sh
fi
case "$mode" in
  docker)
    systemctl enable --now containerd.service docker.socket docker.service
    docker info --format '{{.Driver}} {{.LoggingDriver}}'
    ;;
  k3s)
    systemctl enable --now k3s
    for attempt in $(seq 1 90); do
      if k3s kubectl get --raw=/readyz >/dev/null 2>&1; then break; fi
      sleep 2
    done
    k3s kubectl wait --for=condition=Ready node --all --timeout=180s
    ;;
  none) echo 'Обе конфигурации остановлены.' ;;
esac
