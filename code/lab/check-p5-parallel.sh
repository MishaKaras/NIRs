#!/usr/bin/env bash
# Запуск из code/ на выделенном узле Docker после сборки.
set -euo pipefail
umask 077
. lab/versions.env
if [[ -n $(docker ps -aq) ]]; then
  echo "Для проверки области узла нужен пустой стенд Docker" >&2
  exit 1
fi
mkdir -p .local
run=$(mktemp -d "$PWD/.local/p5-parallel-XXXXXXXX")
ids=()
cleanup() {
  if (( ${#ids[@]} )); then docker rm -f "${ids[@]}" >/dev/null; fi
}
trap cleanup EXIT
for i in 1 2 3 4; do
  id=$(docker run -d --log-driver json-file "$BASE_IMAGE" sh -c 'echo ready; sleep 300')
  ids+=("$id")
done
jq -n --arg node "$(hostname)" --arg target "${ids[3]}" --arg store "$run/sessions" \
  '{format_version:"1",incident_types:["network"],scope:{node:$node,primary:{container:$target}},storage:$store,access:{docker_socket:"/var/run/docker.sock"}}' > "$run/descriptor.json"
for workers in 1 2 3 4; do
  args=(--workers "$workers")
  if [[ $workers == 2 ]]; then args=(); fi
  receipt="$run/$workers.json"
  bin/nirctl collect --descriptor "$run/descriptor.json" "${args[@]}" > "$receipt"
  jq -e --argjson n "$workers" '.workers==$n and .Verified==13 and .Failed==0' "$receipt" >/dev/null
  session=$(jq -er .session "$receipt")
  root=$(jq -er .root_file "$receipt")
  bin/nirctl verify --session "$session" --root-file "$root" > "$run/verify-$workers.json"
  jq -e '.manifest_ok and .custody_ok and (.artifacts|length==13)' "$run/verify-$workers.json" >/dev/null
  python3 - "$session/manifest.jsonl" "$workers" "${ids[3]}" <<'PY'
import json, sys
active = set()
rank = peak = 0
first = set()
with open(sys.argv[1]) as stream:
    header = json.loads(next(stream))
    assert header["workers"] == int(sys.argv[2])
    for line in stream:
        task = json.loads(line)["payload"].get("task")
        if not task:
            continue
        if task["status"] == "COLLECTING":
            current = task["priority"]["rank"]
            assert current >= rank and (current == rank or not active)
            rank = current
            if rank in (5, 6) and rank not in first:
                assert task["object"]["id"] == sys.argv[3]
                first.add(rank)
            active.add(task["id"])
            peak = max(peak, len(active))
        elif task["status"] == "VERIFIED":
            active.remove(task["id"])
assert not active and first == {5, 6} and peak == int(sys.argv[2])
print("Предел и пик активных задач", peak)
PY
done
id=$(docker run -d --log-driver none "$BASE_IMAGE" sleep 300)
ids+=("$id")
rc=0
bin/nirctl collect --workers 4 --descriptor "$run/descriptor.json" > "$run/partial.json" || rc=$?
test "$rc" = 1
jq -e '.Verified==15 and .Failed==1' "$run/partial.json" >/dev/null
session=$(jq -er .session "$run/partial.json")
root=$(jq -er .root_file "$run/partial.json")
rc=0
bin/nirctl verify --session "$session" --root-file "$root" > "$run/verify-partial.json" || rc=$?
test "$rc" = 1
jq -e '.manifest_ok and .custody_ok and (.incomplete_artifacts|length==1) and (.pending|length==0)' "$run/verify-partial.json" >/dev/null
for invalid in 0 5; do
  rc=0
  bin/nirctl collect --validate-only --workers "$invalid" --descriptor "$run/descriptor.json" 2>/dev/null || rc=$?
  test "$rc" = 2
done
echo "Результаты $run"
