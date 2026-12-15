#!/usr/bin/env bash
# Запуск от root из каталога code/ после сборки bin/nirctl.
set -euo pipefail
umask 077
. lab/versions.env
mkdir -p .local
run=$(mktemp -d "$PWD/.local/p5-XXXXXXXX")
cid=
trap 'if [[ -n "$cid" ]]; then docker rm -f "$cid" >/dev/null; fi' EXIT
descriptor(){
  jq -n --arg id "$cid" --arg store "$run/sessions" '{format_version:"1",incident_types:["network"],scope:{container:$id},storage:$store,access:{docker_socket:"/var/run/docker.sock"}}' > "$run/descriptor.json"
}
cid=$(docker run -d --log-driver json-file --log-opt max-size=4k --log-opt max-file=3 "$BASE_IMAGE" sh -c 'i=0; while [ "$i" -lt 2000 ]; do echo "nir-p5-$i"; i=$((i+1)); done; echo ready; sleep 300')
descriptor
for attempt in {1..50}; do
  if docker logs --tail 1 "$cid" | grep -qx ready; then break; fi
  sleep 0.2
done
log=$(docker inspect --format '{{.LogPath}}' "$cid")
test -s "$log.2"
bin/nirctl collect --descriptor "$run/descriptor.json" > "$run/receipt.json"
session=$(jq -er .session "$run/receipt.json")
root=$(jq -er .root_file "$run/receipt.json")
jq -e '.Verified==4 and .Failed==0' "$run/receipt.json" >/dev/null
jq -se '
  [.[].payload.artifact | select(. != null)] as $items |
  ($items | length == 4) and
  all($items[]; .provenance.consistency.collection_duration_us >= 0) and
  any($items[]; .type_id == "ctr.logs" and
    .provenance.consistency.consistency_status == "no_change_detected")
' "$session/manifest.jsonl" >/dev/null
jq -se 'any(.[]; .identity_verified == true and .stat and .cgroup)' "$session"/artifacts/host/*.raw >/dev/null
for raw in "$session"/artifacts/container/*.raw; do
  if tar -tf "$raw" >/dev/null 2>&1; then
    for part in "$log" "$log.1" "$log.2"; do tar -xOf "$raw" "$(basename "$part")" | cmp - "$part"; done
    logs_ok=1
  elif jq -e .tables "$raw" >/dev/null; then
    continue
  else
    jq -e --arg id "$cid" '.Id==$id' "$raw" >/dev/null
    inspect_ok=1
  fi
done
test "${logs_ok:-0}${inspect_ok:-0}" = 11
docker rm -f "$cid" >/dev/null
cid=
bin/nirctl verify --session "$session" --root-file "$root" > "$run/verify.json"
jq -e '.manifest_ok and .custody_ok and (.artifacts|length==4)' "$run/verify.json" >/dev/null

cid=$(docker run -d --log-driver none "$BASE_IMAGE" sleep 300)
descriptor
rc=0
bin/nirctl collect --descriptor "$run/descriptor.json" > "$run/partial.json" || rc=$?
test "$rc" = 1
jq -e '.Verified==3 and .Failed==1' "$run/partial.json" >/dev/null
partial=$(jq -er .session "$run/partial.json")
jq -se 'any(.[].payload.artifact; .type_id == "ctr.logs" and
  .provenance.consistency.consistency_status == "incomplete")' "$partial/manifest.jsonl" >/dev/null
echo "Проверены четыре источника, ротации, чтение после удаления нагрузки и отказ журнала. Результаты: $run"
