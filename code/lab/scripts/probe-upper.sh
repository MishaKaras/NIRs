#!/usr/bin/env bash
# Проверка подтверждённого upperdir; только на синтетической нагрузке.
set -euo pipefail
pid=$1
upper=$2
output=$3
test "$(id -u)" -eq 0
test "$pid" -gt 1
test -d "$upper" && test -r "/proc/$pid/mountinfo"
umask 077
mkdir -p "$output"
grep -F "upperdir=$upper" "/proc/$pid/mountinfo" > "$output/mountinfo.txt"
setfattr -n user.nir.label -v laboratory "/proc/$pid/root/upper-new"
setfacl -m u:3456:r-- "/proc/$pid/root/upper-new"
getfattr -d -m - "$upper/upper-new" > "$output/xattrs-before.txt" 2>&1
getfacl -n "$upper/upper-new" > "$output/acl-before.txt" 2>&1
stat -c '%u:%g %a %h %F' "$upper/upper-new" > "$output/stat-before.txt"
getfattr -d -m 'trusted.overlay.*' "$upper/etc/apk" > "$output/opaque-before.txt" 2>&1
test -c "$upper/etc/issue"
test "$(stat -c '%t:%T' "$upper/etc/issue")" = 0:0
grep -q 'trusted.overlay.opaque="y"' "$output/opaque-before.txt"
date -u --iso-8601=ns > "$output/archive-start.txt"
tar --format=pax --xattrs --xattrs-include='*' --acls --numeric-owner \
  -cpf "$output/upper.tar" -C "$upper" . 2> "$output/tar.stderr"
date -u --iso-8601=ns > "$output/archive-end.txt"
sha256sum "$output/upper.tar" > "$output/upper.sha256"
mkdir -p "$output/restored"
tar --xattrs --xattrs-include='*' --acls --numeric-owner --same-owner \
  -xpf "$output/upper.tar" -C "$output/restored"
restored="$output/restored"
cmp "$upper/upper-new" "$restored/upper-new"
test "$(stat -c '%u:%g %a' "$restored/upper-new")" = '1234:2345 640'
test "$(stat -c %i "$restored/upper-new")" = "$(stat -c %i "$restored/upper-hard")"
test "$(readlink "$restored/upper-link")" = /upper-new
test -c "$restored/etc/issue"
test "$(stat -c '%t:%T' "$restored/etc/issue")" = 0:0
test "$(getfattr --only-values -n trusted.overlay.opaque "$restored/etc/apk" 2>/dev/null)" = y
test "$(getfattr --only-values -n user.nir.label "$restored/upper-new" 2>/dev/null)" = laboratory
getfacl -n "$restored/upper-new" > "$output/acl-after.txt" 2>&1
grep -q '^user:3456:r--' "$output/acl-after.txt"
printf '%s\n' 'upper: bytes, uid/gid, mode, links, xattr, ACL, whiteout, opaque OK'
