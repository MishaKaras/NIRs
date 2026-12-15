#!/usr/bin/env bash
set -euo pipefail
test "$(id -u)" -eq 0
lab_dir=$(cd -- "$(dirname -- "$0")/.." && pwd)
out=/home/vagrant/nirs/code/.local/p2/k3s
binary=/home/vagrant/nirs/code/.local/p2-api-probe
umask 077
k3s kubectl -n nir-p2 get pod fixture -o json > "$out/pod.json"
first=$(jq -r '.status.containerStatuses[]|select(.name=="first")|.containerID|sub("^containerd://";"")' "$out/pod.json")
second=$(jq -r '.status.containerStatuses[]|select(.name=="second")|.containerID|sub("^containerd://";"")' "$out/pod.json")
"$binary" "$first" "$out/first"
"$binary" "$second" "$out/second"
test "$first" != "$second"
test "$(jq -r .pod_uid "$out/first/identity.json")" = "$(jq -r .pod_uid "$out/second/identity.json")"
test "$(jq -r .pid "$out/first/identity.json")" != "$(jq -r .pid "$out/second/identity.json")"
for name in first second; do
  pid=$(jq -r .pid "$out/$name/identity.json")
  upper=$(jq -r .upperdir "$out/$name/identity.json")
  log_path=$(jq -r .log_path "$out/$name/identity.json")
  test -s "$log_path"
  cp "$log_path" "$out/$name/ctr.log"
  find "$(dirname "$log_path")" -maxdepth 1 -type f -name '*.log*' -printf '%f\n' > "$out/$name/log-files.txt"
  while IFS= read -r file; do
    cp -- "$(dirname "$log_path")/$file" "$out/$name/$file"
  done < "$out/$name/log-files.txt"
  cat "/proc/$pid/cgroup" > "$out/$name/cgroup.txt"
  cat "/proc/$pid/stat" > "$out/$name/proc-stat.txt"
  cat "/proc/$pid/net/tcp" > "$out/$name/net-tcp.txt"
  bash "$lab_dir/scripts/probe-upper.sh" "$pid" "$upper" "$out/$name/upper"
done
dns_id=$(k3s crictl ps -o json | jq -er '.containers[]|select(.metadata.name=="coredns")|.id')
k3s crictl inspect "$dns_id" > "$out/coredns-cri.json"
dns_log=$(jq -er .status.logPath "$out/coredns-cri.json")
cp "$dns_log" "$out/coredns.log"
grep -q 'kubernetes.default.svc.cluster.local' "$out/coredns.log"
grep -q ' stdout ' "$out/coredns.log"
cp /var/lib/rancher/k3s/server/logs/audit.log "$out/k8s-audit.jsonl"
jq -se 'all(.[]; .level=="Metadata" and .requestObject==null and .responseObject==null)' "$out/k8s-audit.jsonl" >/dev/null
jq -se 'any(.[]; .objectRef.resource=="pods" and .objectRef.subresource=="exec")' "$out/k8s-audit.jsonl" >/dev/null
echo 'k3s: distinct containers in one pod, CRI logs, upper archives, CoreDNS CRI log, Metadata audit OK'
