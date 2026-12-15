#!/usr/bin/env bash
# Полный профиль на отдельной нагрузке. Только из каталога code/ на ВМ.
set -euo pipefail
umask 077
. lab/versions.env
mkdir -p .local
run=$(mktemp -d "$PWD/.local/p6-XXXXXXXX")
echo "Результаты $run"
cid=$(docker run -d --log-driver json-file --log-opt max-size=16k --log-opt max-file=3 \
  --mount "type=bind,source=$PWD/lab/fixtures/entrypoint.sh,target=/fixture.sh,readonly" "$BASE_IMAGE" sh /fixture.sh)
trap 'if [[ -n "$cid" ]]; then docker rm -f "$cid" >/dev/null; fi' EXIT
for i in {1..60}; do
  if docker logs --tail 5 "$cid" 2>&1 | grep -q nir-ready; then break; fi
  sleep 0.2
done
pid=$(docker inspect --format '{{.State.Pid}}' "$cid")
test "$pid" -gt 1
setfattr -n user.nir.label -v laboratory "/proc/$pid/root/upper-new"
setfacl -m u:3456:r-- "/proc/$pid/root/upper-new"
jq -n --arg id "$cid" --arg store "$run/sessions" '{format_version:"1",scope:{container:$id},storage:$store,access:{docker_socket:"/var/run/docker.sock"}}' > "$run/descriptor.json"
rc=0
bin/nirctl collect --descriptor "$run/descriptor.json" > "$run/receipt.json" || rc=$?
session=$(jq -er .session "$run/receipt.json")
manifest="$session/manifest.jsonl"
jq -c '.payload.task | select(.status=="FAILED" or .status=="SKIPPED") | [.type_id,.reason]' "$manifest"
test "$rc" = 0
jq -e '.Verified==8 and .Failed==0 and .Skipped==0' "$run/receipt.json" >/dev/null
artifact(){
  local raw
  raw=$(jq -r --arg type "$1" 'select(.payload.artifact.type_id==$type)|.payload.artifact.raw_ref' "$manifest")
  test -n "$raw"
  echo "$session/$raw"
}
head -1 "$manifest" | jq -e '(.excluded_types|map(.type_id)|sort)==(["pod.spec","k8s.audit","k8s.events","k8s.objects","net.dns"]|sort)' >/dev/null
jq -e --arg ns "$(readlink /proc/$pid/ns/net)" --argjson pid "$pid" '.namespace==$ns and .pid==$pid and (.tables|length==5)' "$(artifact ctr.net)" >/dev/null
jq -r .tables.tcp "$(artifact ctr.net)" | base64 -d | cmp - "/proc/$pid/net/tcp"
audit=$(artifact host.audit)
tar -tf "$audit" > "$run/audit-files"
grep -qx audit.log "$run/audit-files"
grep -qx audit.log.1 "$run/audit-files"
tar -xOf "$audit" audit.log.1 | cmp - /var/log/audit/audit.log.1
upper=$(artifact ctr.upper)
unzip -p "$upper" capture.json | jq -e '.exit_code==0 and (.mountinfo|contains("upperdir="))' >/dev/null
mkdir "$run/restored"
unzip -p "$upper" upper.tar | tar --xattrs --xattrs-include='*' --acls --numeric-owner --same-owner -xpf - -C "$run/restored"
tree="$run/restored"
cmp "$tree/upper-new" "/proc/$pid/root/upper-new"
grep -qx 'nir modified' "$tree/etc/alpine-release"
test "$(stat -c %u:%g:%a "$tree/upper-new")" = 1234:2345:640
test "$tree/upper-new" -ef "$tree/upper-hard"
test "$(readlink "$tree/upper-link")" = /upper-new
test -c "$tree/etc/issue"
test "$(stat -c %t:%T "$tree/etc/issue")" = 0:0
test "$(getfattr --only-values -n trusted.overlay.opaque "$tree/etc/apk" 2>/dev/null)" = y
test "$(getfattr --only-values -n user.nir.label "$tree/upper-new" 2>/dev/null)" = laboratory
getfacl -n "$tree/upper-new" 2>/dev/null | grep -q '^user:3456:r--'
local_meta=$(artifact img.meta)
registry=$(artifact img.registry)
jq -e '.index and .manifest and (.missing|has("manifest")|not)' "$local_meta" >/dev/null
for kind in index manifest; do
  jq -r --arg kind "$kind" '.[$kind]' "$local_meta" | base64 -d > "$run/local-$kind"
  jq -r --arg kind "$kind" '.documents[$kind]' "$registry" | base64 -d | cmp - "$run/local-$kind"
  test "sha256:$(sha256sum "$run/local-$kind" | cut -d' ' -f1)" = "$(jq -r --arg kind "$kind" '.digests[$kind]' "$local_meta")"
done
test "$(jq -r .config.digest "$run/local-manifest")" = "$(docker inspect --format '{{.Image}}' "$cid")"
jq -e '.platform=="linux/amd64" and .config_comparison.result=="match" and (.documents|length==3)' "$registry" >/dev/null
jq -r .config "$local_meta" | base64 -d > "$run/local-config"
jq -r .documents.config "$registry" | base64 -d | cmp - "$run/local-config"
test "sha256:$(sha256sum "$run/local-config" | cut -d' ' -f1)" = "$(docker inspect --format '{{.Image}}' "$cid")"
jq -r .history "$local_meta" | base64 -d | jq -e 'length>0' >/dev/null
docker rm -f "$cid" >/dev/null
cid=
bin/nirctl verify --session "$session" --root-file "$(jq -r .root_file "$run/receipt.json")" > "$run/verify.json"
jq -e '.manifest_ok and .custody_ok and (.artifacts|length==8)' "$run/verify.json" >/dev/null
echo 'Восемь типов Docker проверены после удаления нагрузки'
