#!/usr/bin/env bash
# Квитанция полного сбора П7. Изменяем только копию внутри нового каталога.
set -euo pipefail
umask 077
receipt=${1:?нужна квитанция П7}
session=$(jq -er .session "$receipt")
root=$(jq -er .root_file "$receipt")
run=$(mktemp -d "$PWD/.local/p10-integrity-XXXXXXXX")
echo "$run"
copy=$run/session
bin/nirctl verify --session "$session" --root-file "$root" > "$run/before.json"
cp -a -- "$session" "$copy"
id=$(jq -er -s 'map(.payload.artifact|select(.type_id=="k8s.audit"))|select(length==1)|.[0].id' "$copy/manifest.jsonl")
[[ "$id" =~ ^[a-f0-9-]{36}$ ]]
raw="$copy/artifacts/orchestrator/$id.raw"
test -f "$raw" && test ! -L "$raw" || exit 1
printf 'x' >> "$raw"
bin/nirctl report --session "$copy" --root-file "$root" --new-root "$run/final.json" > "$run/issued.json"
report=$copy/$(jq -er .json.path "$run/issued.json")
jq -e --arg id "$id" '
  .coverage.numerator==16 and .coverage.denominator==17 and
  any(.artifacts[]; .id==$id and .integrity.status=="corrupted") and
  all(.timeline[]; .source_artifact_id!=$id) and
  all(.findings[]; (.source_artifacts|index($id))==null and .rule_id!="kubernetes-exec")
' "$report" >/dev/null
rc=0
bin/nirctl verify --session "$copy" --root-file "$run/final.json" > "$run/after.json" || rc=$?
test "$rc" = 1
jq -e --arg id "$id" '.manifest_ok and .custody_ok and .artifacts[$id].status=="corrupted" and
  (.derived_files|length==3) and all(.derived_files[]; .status=="verified")' "$run/after.json" >/dev/null
bin/nirctl verify --session "$session" --root-file "$root" > "$run/original.json"
echo 'Повреждённый аудит исключён, оригинал проверен'
