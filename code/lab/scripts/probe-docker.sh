#!/usr/bin/env bash
set -euo pipefail
test "$(id -u)" -eq 0
lab_dir=$(cd -- "$(dirname -- "$0")/.." && pwd)
. "$lab_dir/versions.env"
out=/home/vagrant/nirs/code/.local/p2/docker
umask 077
mkdir -p "$out"
test "$(docker info --format '{{.Driver}}')" = overlay2
docker pull "$BASE_IMAGE"
image=$BASE_IMAGE
printf '%s\n' "$image" > "$out/image-reference.txt"
if docker container inspect nir-p2 >/dev/null 2>&1; then
  echo 'Контейнер nir-p2 уже существует; сначала завершить предыдущую пробу.' >&2; exit 1
fi
cid=$(docker run -d --name nir-p2 --log-opt max-size=16k --log-opt max-file=3 \
  --mount "type=bind,source=$lab_dir/fixtures/entrypoint.sh,target=/fixture.sh,readonly" \
  "$image" sh /fixture.sh)
printf '%s\n' "$cid" > "$out/container-id.txt"
for attempt in $(seq 1 60); do
  if docker logs "$cid" 2>&1 | grep -q nir-ready; then break; fi
  sleep 1
done
curl --fail --silent --unix-socket /var/run/docker.sock \
  "http://localhost/containers/$cid/json" > "$out/inspect.json"
pid=$(jq -r .State.Pid "$out/inspect.json")
upper=$(jq -r .GraphDriver.Data.UpperDir "$out/inspect.json")
log_path=$(jq -r .LogPath "$out/inspect.json")
test "$pid" -gt 1 && test -n "$upper" && test "$upper" != null
cat "/proc/$pid/stat" > "$out/proc-stat.txt"
cat "/proc/$pid/cgroup" > "$out/proc-cgroup.txt"
cat "/proc/$pid/net/tcp" > "$out/net-tcp.txt"
readlink "/proc/$pid/ns/net" > "$out/net-namespace.txt"
test -s "$log_path" && test -s "$log_path.1"
cp -- "$log_path" "$log_path.1" "$log_path.2" "$out/"
bash "$lab_dir/scripts/probe-upper.sh" "$pid" "$upper" "$out/upper"
curl --fail --silent --unix-socket /var/run/docker.sock \
  "http://localhost/images/$image/json" > "$out/image-inspect.json"
curl --fail --silent --unix-socket /var/run/docker.sock \
  "http://localhost/images/$image/history" > "$out/image-history.json"
docker image save "$image" -o "$out/image.tar"
tar -tf "$out/image.tar" > "$out/image-members.txt"
config_digest=$(jq -er .Id "$out/image-inspect.json")
docker_root=$(docker info --format '{{.DockerRootDir}}')
config_file="$docker_root/image/overlay2/imagedb/content/sha256/${config_digest#sha256:}"
test -r "$config_file"
test "sha256:$(sha256sum "$config_file" | cut -d' ' -f1)" = "$config_digest"
cp -- "$config_file" "$out/local-config-store.json"
docker info --format '{{json .}}' > "$out/docker-info.json"
docker version --format '{{json .}}' > "$out/docker-version.json"
printf 'Docker API, PID/cgroup/net, json-file rotations, upper, image metadata OK\n'
