#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")"

docker_command=(docker)
if ! docker info >/dev/null 2>&1; then
    docker_command=(sudo docker)
    "${docker_command[@]}" info >/dev/null
fi

while read -r upstream local_tag; do
    if ! "${docker_command[@]}" image inspect "$local_tag" >/dev/null 2>&1; then
        "${docker_command[@]}" pull "$upstream"
        "${docker_command[@]}" tag "$upstream" "$local_tag"
    fi
done <<'IMAGES'
python:3.12.11-slim hk2026/python:3.12.11-slim
ghcr.io/coollabsio/minio:RELEASE.2025-04-22T22-12-26Z hk2026/minio:2025-04-22
timescale/timescaledb:2.18.2-pg16 hk2026/timescaledb:2.18.2-pg16
prom/prometheus:v3.5.0 hk2026/prometheus:v3.5.0
gcr.io/cadvisor/cadvisor:v0.49.1 hk2026/cadvisor:v0.49.1
prom/node-exporter:v1.8.2 hk2026/node-exporter:v1.8.2
quay.io/prometheuscommunity/postgres-exporter:v0.15.0 hk2026/postgres-exporter:v0.15.0
prom/blackbox-exporter:v0.25.0 hk2026/blackbox-exporter:v0.25.0
grafana/grafana:12.1.0 hk2026/grafana:12.1.0
IMAGES

"${docker_command[@]}" compose build --pull=false
"${docker_command[@]}" compose up -d --pull never --wait hot
"${docker_command[@]}" compose exec -T hot sh -ec '
    ready=false
    for attempt in $(seq 1 30); do
        if pg_isready -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" >/dev/null; then
            ready=true
            break
        fi
        sleep 1
    done
    [ "$ready" = true ]
    export PGPASSWORD="$POSTGRES_PASSWORD"
    psql -X -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 -f /docker-entrypoint-initdb.d/003_defer_custody_references.sql
'
"${docker_command[@]}" compose up -d --pull never
"${docker_command[@]}" compose ps -a

api_address=$("${docker_command[@]}" compose port api 8080)
health_url="http://127.0.0.1:${api_address##*:}/health"
for ((attempt = 0; attempt < 60; attempt++)); do
    if response=$(curl -fsS --max-time 2 "$health_url" 2>/dev/null) &&
        python3 -c 'import json, sys; sys.exit(json.load(sys.stdin).get("status") != "healthy")' <<<"$response"; then
        printf 'API healthy at %s\n%s\n' "$health_url" "$response"
        exit 0
    fi
    sleep 5
done

printf 'API did not become healthy within the startup window.\n' >&2
"${docker_command[@]}" compose logs --tail=60 api hot storage-init >&2
exit 1
