#!/usr/bin/env bash
# Запуск из code/ от root. Передать квитанции П7, П6 и П7 с ограниченным RBAC.
set -euo pipefail
umask 077
test "$#" -eq 3
work=$(mktemp -d "$PWD/.local/p9-XXXXXXXX")
echo "$work"
i=0
for receipt in "$@"; do
  i=$((i+1))
  run=$work/$i
  mkdir "$run"
  s=$run/session
  cp -a "$(jq -er .session "$receipt")" "$s"
  root=$(jq -er .root_file "$receipt")
  next=$run/root.json
  args=(--session "$s" --root-file "$root" --new-root "$next")
  bin/nirctl report "${args[@]}" > "$run/receipt.json"
  bin/nirctl verify --session "$s" --root-file "$next" > "$run/verify.json"
  bin/nirctl verify --prefix --session "$s" --root-file "$root" > "$run/prefix.json"
  json=$s/$(jq -er .json.path "$run/receipt.json")
  html=$s/$(jq -er .html.path "$run/receipt.json")
  test "$(basename "$html")" = report.html
  test "$(basename "$json")" = report.json
  python3 -m jsonschema -i "$json" docs/report.schema.json
  grep -q 'Временная шкала UTC' "$html"
  grep -q '</body></html>' "$html"
  if grep -Eiq '<(script|iframe|link|img)[ >]|ZgotmplZ' "$html"; then exit 1; fi
  jq -e --argjson i "$i" '
    . as $r | INDEX(.artifacts[]; .id) as $a | INDEX(.timeline[]; .id) as $e |
    (.coverage.denominator==(.tasks|length)) and
    (.coverage.numerator==([17,8,6][$i-1])) and
    (.coverage.denominator==([17,8,7][$i-1])) and
    (.attribution.denominator==([.timeline[]|select(.level=="container" or .level=="host")]|length)) and
    (.attribution.numerator==([.timeline[]|select((.level=="container" or .level=="host") and .attribution.status=="unique")]|length)) and
    (.analysis_root==.verified_root and .verified_root.seq>.collection_root.seq) and
    (.evaluations|length==2) and
    (if $i==1 then any(.findings[];.rule_id=="kubernetes-exec") else true end) and
    all(.findings[]; . as $f | ($a[$f.source_artifacts[0]].sha256|length==64) and
       all(.event_ids[]; $e[.].source_artifact_id==$f.source_artifacts[0])) and
    all(.timeline[]; (.time|endswith("Z")) and .time_quality!=null)
  ' "$json" >/dev/null
  jq -c '{coverage,attribution,evaluations}' "$json"
  du -h "$json" "$html"
done

# Повреждаем только отдельную копию, оригинал и три отчёта остаются проверяемыми.
bad=$work/bad
cp -a "$(jq -er .session "$1")" "$bad"
printf 'x' >> "$bad/manifest.jsonl"
for cmd in analyze report; do
  if bin/nirctl "$cmd" --session "$bad" --root-file "$(jq -er .root_file "$1")" --new-root "$work/bad-root.json"; then exit 1; fi
  test ! -e "$work/bad-root.json"
done
test -z "$(find "$bad/derived" -type f -print -quit)"
echo 'Проверка П9 прошла'
