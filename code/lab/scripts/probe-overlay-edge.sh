#!/usr/bin/env bash
# Проверка metacopy и диагностики изменения файла в отдельном дереве.
set -euo pipefail
test "$(id -u)" -eq 0
umask 077
out=/home/vagrant/nirs/code/.local/p2/overlay-edge
mkdir -p "$out"
root=$(mktemp -d /var/tmp/nir-overlay-XXXXXX)
cleanup() {
  if mountpoint -q "$root/merged"; then umount "$root/merged"; fi
  case "$root" in /var/tmp/nir-overlay-*) rm -rf -- "$root" ;; esac
}
trap cleanup EXIT
mkdir "$root/lower" "$root/upper" "$root/work" "$root/merged"
printf 'lower bytes must remain in lower\n' > "$root/lower/item"
mount -t overlay overlay -o "lowerdir=$root/lower,upperdir=$root/upper,workdir=$root/work,metacopy=on" "$root/merged"
chmod 0600 "$root/merged/item"
getfattr -d -m 'trusted.overlay.*' "$root/upper/item" > "$out/metacopy.txt" 2>&1
grep -q trusted.overlay.metacopy "$out/metacopy.txt"
stat -c 'size=%s blocks=%b' "$root/upper/item" > "$out/metacopy-stat.txt"
if cmp -s "$root/upper/item" "$root/lower/item"; then
  echo 'Ожидалась metadata-only копия без исходных байтов' >&2; exit 1
fi
test "$(stat -c %s "$root/merged/item")" -gt 0
tar --format=pax --xattrs --xattrs-include='*' --acls --numeric-owner -cpf "$out/metacopy-upper.tar" -C "$root/upper" .
mkdir -p "$out/metacopy-restored"
tar --xattrs --xattrs-include='*' --acls --numeric-owner -xpf "$out/metacopy-upper.tar" -C "$out/metacopy-restored"
getfattr -n trusted.overlay.metacopy "$out/metacopy-restored/item" > "$out/metacopy-after.txt" 2>&1
if cmp -s "$out/metacopy-restored/item" "$root/lower/item"; then
  echo 'Архив upper неожиданно содержит исходные байты lower' >&2; exit 1
fi
umount "$root/merged"
dd if=/dev/zero of="$root/changing" bs=1M count=4 status=none
cat > "$root/change.sh" <<EOF
#!/bin/sh
printf x >> '$root/changing'
EOF
chmod 0700 "$root/change.sh"
set +e
tar --checkpoint=1 --checkpoint-action="exec=$root/change.sh" \
  -cf "$out/changing.tar" -C "$root" changing 2> "$out/changing.stderr"
status=$?
set -e
printf '%s\n' "$status" > "$out/changing-exit-code.txt"
test "$status" -eq 1
grep -q 'file changed as we read it' "$out/changing.stderr"
echo 'metacopy detected; upper alone lacks lower bytes; changing-file diagnostic OK'
