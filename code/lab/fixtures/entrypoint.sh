#!/bin/sh
# Только лабораторная нагрузка. Это не действия сборщика.
set -eu
printf 'nir modified\n' > /etc/alpine-release
rm /etc/issue
rm -rf /etc/apk
mkdir /etc/apk
printf 'nir new\n' > /upper-new
chown 1234:2345 /upper-new
chmod 0640 /upper-new
ln /upper-new /upper-hard
ln -s /upper-new /upper-link
i=0
while [ "$i" -lt 2500 ]; do
  printf 'nir log %04d abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz\n' "$i"
  i=$((i+1))
done
echo 'nir-ready'
if [ -n "${KUBERNETES_SERVICE_HOST:-}" ]; then
  nslookup kubernetes.default.svc.cluster.local || true
fi
while :; do echo 'nir-tick'; sleep 5; done
