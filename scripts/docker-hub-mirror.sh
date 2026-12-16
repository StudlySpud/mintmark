#!/usr/bin/env bash
# Points the CI runner's Docker daemon at Google's Docker Hub mirror, then restarts it.
#
#   sudo scripts/docker-hub-mirror.sh
#
# Docker Hub limits anonymous pulls per IP address, and GitHub's runners share addresses, so a
# pull can be refused with "429 Too Many Requests" before any of the job's own work runs. With
# mirror.gcr.io as the daemon's registry mirror, `docker run` and `docker compose` pull Docker Hub
# images from it; the daemon falls back to Docker Hub if the mirror fails. Every image here is
# pinned by digest, so the mirror cannot serve different bytes. BuildKit has its own setting
# (buildkitd-config-inline in the workflows). For CI runners only, never a deploy host.
set -euo pipefail

conf=/etc/docker/daemon.json
cur='{}'
[ -s "$conf" ] && cur=$(cat "$conf")
jq '."registry-mirrors" = ["https://mirror.gcr.io"]' <<<"$cur" >"$conf.new"
mv "$conf.new" "$conf"
systemctl restart docker
for _ in $(seq 1 30); do
	docker info >/dev/null 2>&1 && break
	sleep 1
done
docker info --format '{{.RegistryConfig.Mirrors}}' | grep -q mirror.gcr.io ||
	{ echo "docker-hub-mirror: the daemon did not take the mirror" >&2; exit 1; }
