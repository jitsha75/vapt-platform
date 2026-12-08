#!/usr/bin/env bash
# Show whether the platform is running, plus the last lines of each log.
set -uo pipefail
cd "$(dirname "$0")/.."
docker compose ps
echo
for s in web worker-code worker-runtime; do
  echo "=== $s (last 15 lines) ==="
  docker compose logs --tail 15 "$s" 2>/dev/null
  echo
done
