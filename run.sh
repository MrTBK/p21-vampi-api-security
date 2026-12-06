#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

cleanup() {
  docker compose -f lab/docker-compose.yml down
}
trap cleanup EXIT

docker compose -f lab/docker-compose.yml up -d

for _ in $(seq 1 20); do
  if curl -sf http://127.0.0.1:5000/ >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

python3 lab/demo_live.py --pause
