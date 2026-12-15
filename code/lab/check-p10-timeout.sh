#!/usr/bin/env bash
# Из code/ на выделенной ВМ, после основной приёмки в режиме Docker.
set -euo pipefail
umask 077
mkdir -p bin .local
work=$(mktemp -d "$PWD/.local/p10-timeout-XXXXXXXX")
echo "$work"
go test -c -o bin/timeout.test ./internal/dockercollect
run_test() (
  cd internal/dockercollect
  sudo ../../bin/timeout.test -test.run '^TestSlowDockerBody$' -test.count=3 -test.v
)
run_test | tee "$work/idle.log"
# Повтор исходной нагрузки без очистки основного кеша Go.
GOCACHE="$work/cache" go test -race -count=1 ./... >"$work/race.log" 2>&1 &
build=$!
sleep 4
kill -0 "$build"
rc=0
run_test | tee "$work/loaded.log" || rc=$?
if ! kill -0 "$build" 2>/dev/null; then
  echo 'Сборка завершилась до конца проверки под нагрузкой' >&2
  rc=1
fi
wait "$build"
exit "$rc"
