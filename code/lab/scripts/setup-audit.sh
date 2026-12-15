#!/usr/bin/env bash
# Только подготовка стенда ДО сценария. Сборщик правила не меняет.
set -euo pipefail
test "$(id -u)" -eq 0
cat > /etc/audit/rules.d/70-nir-lab.rules <<'EOF'
-a always,exit -F arch=b64 -S execve,execveat -F success=1 -k nir_exec
EOF
chmod 0600 /etc/audit/rules.d/70-nir-lab.rules
augenrules --load
auditctl -s
auditctl -l
