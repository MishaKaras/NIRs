#!/usr/bin/env bash
# От root, из code/. Требуется режим k3s после setup-k3s-fixture.sh.
set -euo pipefail
umask 077
mkdir -p .local
run=$(mktemp -d "$PWD/.local/p7-XXXXXXXX")
echo "Результаты $run"
admin=/etc/rancher/k3s/k3s.yaml
socket=/run/k3s/containerd/containerd.sock
k3s kubectl -n nir-p2 exec fixture -c first -- nslookup kubernetes.default.svc.cluster.local > "$run/dns-query.txt"
uid=$(k3s kubectl -n nir-p2 get pod fixture -o jsonpath='{.metadata.uid}')
mapfile -t ids < <(k3s crictl ps -o json | jq -r --arg uid "$uid" '.containers[]|select(.labels["io.kubernetes.pod.uid"]==$uid)|.id' | sort)
test "${#ids[@]}" = 2
for id in "${ids[@]}"; do
  pid=$(k3s crictl inspect "$id" | jq -er '.info.pid')
  setfattr -n user.nir.label -v laboratory "/proc/$pid/root/upper-new"
  setfacl -m u:3456:r-- "/proc/$pid/root/upper-new"
done
descriptor(){
  jq -n --arg store "$run/sessions" --arg kube "$1" --arg cri "$socket" \
    '{format_version:"1",scope:{namespace:"nir-p2",primary:{pod:"fixture"}},storage:$store,kube_audit_level:"Metadata",access:{kubeconfig:$kube,containerd_socket:$cri}}'
}
descriptor "$admin" > "$run/descriptor.json"
bin/nirctl collect --descriptor "$run/descriptor.json" > "$run/receipt.json"
jq -e '.Verified==17 and .Skipped==0 and .Failed==0' "$run/receipt.json" >/dev/null
session=$(jq -er .session "$run/receipt.json")
manifest="$session/manifest.jsonl"
root=$(jq -er .root_file "$run/receipt.json")
bin/nirctl verify --session "$session" --root-file "$root" > "$run/verify.json"
jq -e '.manifest_ok and .custody_ok and (.artifacts|length==17)' "$run/verify.json" >/dev/null
jq -se '[.[].payload.artifact|select(.!=null)|.type_id]|unique|length==13' "$manifest" >/dev/null
artifact(){
  local raw
  raw=$(jq -r --arg type "$1" --arg id "${2:-}" 'select(.payload.artifact.type_id==$type and ($id=="" or .payload.artifact.object.id==$id))|.payload.artifact.raw_ref' "$manifest")
  test -n "$raw"
  echo "$session/$raw"
}
for id in "${ids[@]}"; do
  jq -e --arg id "$id" --arg uid "$uid" '.status.id==$id and .status.labels["io.kubernetes.pod.uid"]==$uid' "$(artifact ctr.inspect "$id")" >/dev/null
  jq -se --arg id "$id" --arg uid "$uid" '
    [.[].payload.artifact|select(.object.id==$id)] |
    length==4 and all(.[]; .provenance.context.container_id.value==$id and
      .provenance.context.pod_uid.value==$uid and .provenance.context.namespace.value=="nir-p2")
  ' "$manifest" >/dev/null
  path=$(k3s crictl inspect "$id" | jq -er '.status.logPath')
  dir=$(dirname "$path")
  rotation=$(find "$dir" -maxdepth 1 -type f -name '0.log.*' | sort | head -1)
  test -n "$rotation"
  tar -xOf "$(artifact ctr.logs "$id")" "$(basename "$rotation")" | cmp - "$rotation"
  upper=$(artifact ctr.upper "$id")
  unzip -p "$upper" capture.json | jq -e '.exit_code==0 and (.upperdir|contains("io.containerd.snapshotter.v1.overlayfs"))' >/dev/null
  tree="$run/tree-$id"
  mkdir "$tree"
  unzip -p "$upper" upper.tar | tar --xattrs --xattrs-include='*' --acls --numeric-owner --same-owner -xpf - -C "$tree"
  grep -qx 'nir new' "$tree/upper-new"
  grep -qx 'nir modified' "$tree/etc/alpine-release"
  test "$(stat -c %u:%g:%a "$tree/upper-new")" = 1234:2345:640
  test "$tree/upper-new" -ef "$tree/upper-hard"
  test "$(readlink "$tree/upper-link")" = /upper-new
  test "$(stat -c %t:%T "$tree/etc/issue")" = 0:0
  test "$(getfattr --only-values -n trusted.overlay.opaque "$tree/etc/apk" 2>/dev/null)" = y
  test "$(getfattr --only-values -n user.nir.label "$tree/upper-new" 2>/dev/null)" = laboratory
  getfacl -n "$tree/upper-new" 2>/dev/null | grep -q '^user:3456:r--'
done
test "$(jq -er .namespace "$(artifact ctr.net "${ids[0]}")")" = "$(jq -er .namespace "$(artifact ctr.net "${ids[1]}")")"
jq -e --arg uid "$uid" '.metadata.uid==$uid and (.spec.containers|length==2)' "$(artifact pod.spec)" >/dev/null
unzip -p "$(artifact k8s.events)" events/1.json | jq -e '.kind=="EventList"' >/dev/null
unzip -p "$(artifact k8s.objects)" secrets/1.json | jq -e '
 .kind=="PartialObjectMetadataList" and any(.items[]; .metadata.name=="fixture-secret")
 and all(.items[]; (has("data") or has("stringData") or has("type"))|not)
' >/dev/null
tar -xOf "$(artifact k8s.audit)" audit.log | jq -se '
 any(.[]; .level=="Metadata" and .objectRef.namespace=="nir-p2" and .objectRef.subresource=="exec")
 and all(.[]; (has("requestObject") or has("responseObject"))|not)
' >/dev/null
unzip -p "$(artifact net.dns)" '*.tar' | tar -xOf - > "$run/dns.log"
grep -q 'IN kubernetes.default.svc.cluster.local.' "$run/dns.log"
tar -tf "$(artifact host.audit)" | grep -x audit.log.1 >/dev/null
local_image=$(artifact img.meta)
registry=$(artifact img.registry)
jq -e '.config_comparison.result=="match"' "$registry" >/dev/null
for kind in index manifest config; do
  jq -r --arg kind "$kind" '.[$kind]' "$local_image" | base64 -d > "$run/$kind.json"
  jq -r --arg kind "$kind" '.documents[$kind]' "$registry" | base64 -d | cmp - "$run/$kind.json"
  test "sha256:$(sha256sum "$run/$kind.json" | cut -d' ' -f1)" = "$(jq -r --arg kind "$kind" '.digests[$kind]' "$local_image")"
done

# Короткоживущий токен лабораторной роли передаётся только через stdin.
reader="$run/reader.kubeconfig"
trap 'rm -f -- "$reader"' EXIT
k3s kubectl -n nir-p2 create token reader --duration=10m |
  jq -Rn --slurpfile cfg <(k3s kubectl config view --raw -o json) '
  input as $token | $cfg[0] | .users=[{name:"reader",user:{token:$token}}] | .contexts[].context.user="reader"
  ' > "$reader"
jq --arg kube "$reader" '.access.kubeconfig=$kube|.incident_types=["control_plane"]' "$run/descriptor.json" > "$run/restricted.json"
rc=0
bin/nirctl collect --descriptor "$run/restricted.json" > "$run/restricted-receipt.json" || rc=$?
test "$rc" = 0
restricted=$(jq -er .session "$run/restricted-receipt.json")
jq -se 'any(.[].payload.task; .type_id=="k8s.objects" and .status=="SKIPPED" and (.reason|startswith("RBAC")))' "$restricted/manifest.jsonl" >/dev/null
jq -e '.Verified==6 and .Skipped==1 and .Failed==0' "$run/restricted-receipt.json" >/dev/null

# Недоступный адрес оформляется отдельным временным kubeconfig. API стенда продолжает работать.
jq '.clusters[].cluster.server="https://127.0.0.1:1" | .users[].user={}' "$reader" > "$run/offline.kubeconfig"
jq --arg kube "$run/offline.kubeconfig" '.access.kubeconfig=$kube|.incident_types=["control_plane"]' "$run/descriptor.json" > "$run/offline.json"
bin/nirctl collect --descriptor "$run/offline.json" > "$run/offline-receipt.json"
offline=$(jq -er .session "$run/offline-receipt.json")
jq -se '[.[].payload.task|select(.status=="SKIPPED" and (.missing_capabilities|index("k8s_api")))]|length==3' "$offline/manifest.jsonl" >/dev/null
jq -e '.Verified==4 and .Skipped==3 and .Failed==0' "$run/offline-receipt.json" >/dev/null
for mode in restricted offline; do
  result="$run/$mode-receipt.json"
  bin/nirctl verify --session "$(jq -er .session "$result")" --root-file "$(jq -er .root_file "$result")" > "$run/verify-$mode.json"
done
echo 'Проверены 13 типов, два контейнера, ограниченный RBAC и недоступный API'
