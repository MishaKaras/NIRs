#!/usr/bin/env bash
# Подготовка синтетических событий, не поведение сборщика.
set -euo pipefail
test "$(id -u)" -eq 0
lab_dir=$(cd -- "$(dirname -- "$0")/.." && pwd)
out=/home/vagrant/nirs/code/.local/p2/k3s
umask 077
mkdir -p "$out"
k3s kubectl -n kube-system rollout status deployment/coredns --timeout=180s
k3s kubectl -n kube-system get configmap coredns -o json > "$out/coredns-before.json"
configure_dns() {
if ! jq -e '.data.Corefile | test("(?m)^\\s*log\\s*$")' "$out/coredns-before.json" >/dev/null; then
  jq '.data.Corefile |= sub("errors"; "errors\n    log")' "$out/coredns-before.json" | k3s kubectl apply -f -
  k3s kubectl -n kube-system rollout restart deployment/coredns
  k3s kubectl -n kube-system rollout status deployment/coredns --timeout=180s
fi
}
configure_dns
k3s kubectl create namespace nir-p2 --dry-run=client -o yaml | k3s kubectl apply -f -
k3s kubectl -n nir-p2 create configmap fixture-script \
  --from-file=entrypoint.sh="$lab_dir/fixtures/entrypoint.sh" --dry-run=client -o yaml | k3s kubectl apply -f -
k3s kubectl -n nir-p2 create secret generic fixture-secret \
  --from-literal=example=nir-lab-placeholder --dry-run=client -o yaml | k3s kubectl apply --server-side -f -
k3s kubectl -n nir-p2 create serviceaccount reader --dry-run=client -o yaml | k3s kubectl apply -f -
k3s kubectl -n nir-p2 create role reader --verb=get,list --resource=pods,events.events.k8s.io --dry-run=client -o yaml | k3s kubectl apply -f -
k3s kubectl -n nir-p2 create rolebinding reader --role=reader \
  --serviceaccount=nir-p2:reader --dry-run=client -o yaml | k3s kubectl apply -f -
k3s kubectl apply -f "$lab_dir/fixtures/k3s-pod.yaml"
k3s kubectl -n nir-p2 wait --for=condition=Ready pod/fixture --timeout=180s
# При запуске k3s конфигурация может смениться уже после rollout.
# Уникальное имя исключает принятие старой записи за результат проверки.
dns_ready=false
for attempt in {1..3}; do
  k3s kubectl -n kube-system get configmap coredns -o json > "$out/coredns-before.json"
  configure_dns
  query="nir-$(date +%s%N).nir-p2.svc.cluster.local"
  # Для несуществующего сервиса ожидается NXDOMAIN.
  timeout 12s k3s kubectl -n nir-p2 exec fixture -c first -- nslookup "$query." > "$out/dns-check.txt" 2>&1 || true
  for poll in {1..5}; do
    if k3s kubectl --request-timeout=5s -n kube-system logs deployment/coredns --tail=500 | grep -F "$query." >/dev/null &&
       k3s kubectl --request-timeout=5s -n kube-system get configmap coredns -o json | jq -e '.data.Corefile | test("(?m)^\\s*log\\s*$")' >/dev/null; then
      dns_ready=true
      break 2
    fi
    sleep 2
  done
done
if ! "$dns_ready"; then
  echo 'Не удалось подтвердить журналирование контрольного запроса CoreDNS' >&2
  exit 1
fi
# Одно известное действие для будущего событийного правила pods/exec.
k3s kubectl -n nir-p2 exec fixture -c first -- /bin/true
k3s kubectl -n nir-p2 get pod fixture -o json > "$out/pod.json"
k3s kubectl get --raw /apis/events.k8s.io/v1/namespaces/nir-p2/events > "$out/events.json"
k3s kubectl -n kube-system get pod -l k8s-app=kube-dns -o json > "$out/coredns-pods.json"
k3s crictl info > "$out/cri-info.json"
k3s --version > "$out/k3s-version.txt"
k3s ctr version > "$out/containerd-version.txt"
echo 'Нагрузка k3s готова. Проверена запись контрольного запроса CoreDNS.'
