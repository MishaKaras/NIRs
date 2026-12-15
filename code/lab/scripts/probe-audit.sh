#!/usr/bin/env bash
set -euo pipefail
test "$(id -u)" -eq 0
out=/home/vagrant/nirs/code/.local/p2/audit
umask 077
mkdir -p "$out"
auditctl -s > "$out/status-before.txt"
/usr/bin/true nir-p2-audit-marker
sleep 1
timeout 30 ausearch --input /var/log/audit/audit.log -k nir_exec \
  -x /usr/bin/true -ts recent --raw > "$out/selected-events.log"
grep -q 'type=EXECVE' "$out/selected-events.log"
grep -q 'type=SYSCALL' "$out/selected-events.log"
grep -q 'type=CWD' "$out/selected-events.log"
grep -q 'type=PATH' "$out/selected-events.log"
auditctl --signal rotate
for attempt in $(seq 1 10); do
  if test -s /var/log/audit/audit.log.1; then break; fi
  sleep 1
done
test -s /var/log/audit/audit.log.1
cp /var/log/audit/audit.log /var/log/audit/audit.log.1 "$out/"
auditctl -s > "$out/status-after.txt"
grep -q '^lost 0$' "$out/status-after.txt"
echo 'auditd: selected composite exec event, raw source, rotation, lost=0 OK'
