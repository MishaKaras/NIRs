#!/usr/bin/env bash
# Из code/ от root. Аргументы — квитанции сбора П6 и П7.
set -euo pipefail
umask 077
test "$#" -gt 0
work=$(mktemp -d "$PWD/.local/p8-XXXXXXXX")
echo "$work"
i=0
for receipt in "$@"; do
  i=$((i+1))
  run=$work/$i
  mkdir "$run"
  s=$run/session
  cp -a "$(jq -er .session "$receipt")" "$s"
  root=$(jq -er .root_file "$receipt")
  hashes(){ (cd "$s" && find artifacts -type f -print0 | sort -z | xargs -0 sha256sum); }
  hashes > "$run/before"
  for pass in 1 2; do
    next="$run/root-$pass.json"
    bin/nirctl analyze --session "$s" --root-file "$root" --new-root "$next" > "$run/result-$pass.json"
    bin/nirctl verify --session "$s" --root-file "$next" > "$run/verify-$pass.json"
    root=$next
    file=$s/$(jq -er .analysis.path "$run/result-$pass.json")
    if [[ $pass == 1 ]]; then
      first=$file
      jq -e '
        any(.events[]; .action=="execve") and
        any(.events[]; .action=="log" and .attribution.status=="unique") and
        any(.events[]; .action=="process.snapshot" and .attribution.status=="unique") and
        all(.events[]|select(.action=="execve" or .action=="dns.query" or .action=="pods/exec"); .attribution.status=="unresolved") and
        (if any(.graph.relations[]; .kind=="container_pod") then
           any(.events[]; .action=="dns.query") and any(.events[]; .action=="pods/exec") and
           ([.events[]|select(.action=="log")|.attribution.container_id]|unique|length)==2
         else true end)
      ' "$file" >/dev/null
      jq '{n:(.events|length),actions:(.events|group_by(.action)|map([.[0].action,length])|sort_by(.[1])|reverse|.[:12]),limits:.limitations[2:],links:(.graph.relations|group_by(.kind)|map([.[0].kind,length]))}' "$file"
    else
      cmp "$first" "$file"
    fi
  done
  hashes | cmp "$run/before" -
  bin/nirctl verify --session "$s" --prefix --root-file "$(jq -er .root_file "$receipt")" > "$run/prefix.json"
done
