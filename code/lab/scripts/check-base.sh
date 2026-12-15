#!/usr/bin/env bash
# Проверка среды П1, а не реализация компонента системы.
set -euo pipefail
export GOTOOLCHAIN=local
. /etc/os-release
test "$ID" = ubuntu && test "$VERSION_ID" = 24.04
test "$(uname -m)" = x86_64
test "$(nproc)" -eq 4
awk '/MemTotal:/ { if ($2 < 7500000 || $2 > 8500000) exit 1 }' /proc/meminfo
root_source=$(findmnt -n -o SOURCE /)
root_disk=$(lsblk -n -o PKNAME "$root_source")
test "$(lsblk -b -d -n -o SIZE "/dev/$root_disk")" -eq 85899345920
test "$(stat -fc %T /sys/fs/cgroup)" = cgroup2fs
test "$(stat -c %a /home/vagrant/nir-sessions)" = 700
test "$(findmnt -n -o FSTYPE -T /home/vagrant/nirs/code)" != vboxsf
systemctl is-active --quiet ssh

smoke_dir=$(mktemp -d)
trap 'rm -f "$smoke_dir/main.go" "$smoke_dir/smoke"; rmdir "$smoke_dir"' EXIT
cat > "$smoke_dir/main.go" <<'GO'
package main
import "fmt"
func main() { fmt.Println("nir-linux-go-ok") }
GO
CGO_ENABLED=0 go build -o "$smoke_dir/smoke" "$smoke_dir/main.go"
test "$("$smoke_dir/smoke")" = nir-linux-go-ok
file "$smoke_dir/smoke"
go version
uname -r
free -h
lsblk -o NAME,SIZE,FSTYPE,MOUNTPOINTS
df -h /
echo 'Проверка базовой среды П1 пройдена.'
