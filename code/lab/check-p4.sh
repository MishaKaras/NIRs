#!/usr/bin/env bash
# Запуск из code/. Результаты только в новом подкаталоге .local/.
set -euo pipefail
umask 077
mkdir -p .local bin
run=".local/p4-$(date -u +%Y%m%dT%H%M%SZ)-$$"
go test -count=1 -json ./... > "${run}-tests.json"
go vet ./...
go mod verify
CGO_ENABLED=0 go build -trimpath -o bin/nirctl ./cmd/nirctl
go run ./lab/p4-smoke "$run" > "${run}-receipt.json"
receipt="${run}-receipt.json"
session=$(jq -er .session "$receipt")
artifact=$(jq -er .artifact "$receipt")
expected=$(jq -er .sha256 "$receipt")
actual=$(sha256sum "$artifact")
test "${actual%% *}" = "$expected"
./bin/nirctl verify --session "$session" --root-file "$run/analysis-root.json" > "${run}-verify.json"
if ./bin/nirctl verify --session "$session" --root-file "$run/collection-root.json" > "${run}-stale.json" 2> "${run}-stale.stderr"; then
  echo 'Ошибка: старый корень подтвердил новый хвост' >&2
  exit 1
fi
./bin/nirctl verify --session "$session" --root-file "$run/collection-root.json" --prefix > "${run}-prefix.json"
jq -e '.manifest_ok and .custody_ok and .scope == "full"' "${run}-verify.json" > /dev/null
jq -e '.manifest_ok and .scope == "prefix" and .unanchored_tail' "${run}-prefix.json" > /dev/null
printf 'П4: синтетический цикл хранения и CLI проверены; sha256sum=%s\nПодтверждения: %s\n' "$expected" "$receipt"
