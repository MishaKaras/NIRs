#!/usr/bin/env bash
# Один вариант доступа: Docker Hub, анонимный bearer token только в памяти.
set -euo pipefail
test "$(id -u)" -eq 0
lab_dir=$(cd -- "$(dirname -- "$0")/.." && pwd)
. "$lab_dir/versions.env"
out=/home/vagrant/nirs/code/.local/p2/registry
umask 077
mkdir -p "$out"
token=$(curl -fsSL 'https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/alpine:pull' | jq -er .token)
accept='application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json'
fetch_config_digest() {
  local ref=$1 prefix=$2
  curl -fsSL -H "Authorization: Bearer $token" -H "Accept: $accept" \
    "https://registry-1.docker.io/v2/library/alpine/manifests/$ref" > "$out/$prefix-index.json"
  local platform_digest
  platform_digest=$(jq -er '.manifests[] | select(.platform.os=="linux" and .platform.architecture=="amd64") | .digest' "$out/$prefix-index.json")
  curl -fsSL -H "Authorization: Bearer $token" -H "Accept: $accept" \
    "https://registry-1.docker.io/v2/library/alpine/manifests/$platform_digest" > "$out/$prefix-manifest.json"
  sha256sum "$out/$prefix-manifest.json" > "$out/$prefix-manifest.sha256"
  test "sha256:$(sha256sum "$out/$prefix-manifest.json" | cut -d' ' -f1)" = "$platform_digest"
  jq -er .config.digest "$out/$prefix-manifest.json"
}
local_config=$(docker image inspect "$BASE_IMAGE" --format '{{.Id}}')
index_ref=$(docker image inspect "$BASE_IMAGE" --format '{{index .RepoDigests 0}}')
index_ref=${index_ref##*@}
remote_config=$(fetch_config_digest "$index_ref" matching)
other_config=$(fetch_config_digest "$REGISTRY_NEGATIVE_INDEX" different)
config_member="blobs/sha256/${local_config#sha256:}"
tar -xOf /home/vagrant/nirs/code/.local/p2/docker/image.tar "$config_member" > "$out/local-config.json"
test "sha256:$(sha256sum "$out/local-config.json" | cut -d' ' -f1)" = "$local_config"
curl -fsSL -H "Authorization: Bearer $token" \
  "https://registry-1.docker.io/v2/library/alpine/blobs/$remote_config" > "$out/remote-config.json"
cmp "$out/local-config.json" "$out/remote-config.json"
compare_config() {
  local left=$1 right=$2
  if [ -z "$left" ] || [ -z "$right" ]; then echo 'impossible: missing local or remote config';
  elif [ "$left" = "$right" ]; then echo match;
  else echo different; fi
}
test "$(compare_config "$local_config" "$remote_config")" = match
test "$(compare_config "$local_config" "$other_config")" = different
test "$(compare_config '' "$remote_config")" = 'impossible: missing local or remote config'
jq -n --arg local "$local_config" --arg remote "$remote_config" --arg other "$other_config" \
  '{object_type:"image config",platform:"linux/amd64",local_digest:$local,remote_digest:$remote,negative_control:$other,results:["match","different","impossible: missing local config"]}' > "$out/comparison.json"
date -u --iso-8601=ns > "$out/retrieved-at.txt"
echo 'Registry: config bytes/digests, platform, match/different/impossible OK'
