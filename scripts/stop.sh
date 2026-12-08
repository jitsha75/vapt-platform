#!/usr/bin/env bash
# Stop the VAPT platform. Your users, projects, findings and reports are kept
# in Docker volumes and come back on the next ./scripts/start.sh.
# Usage: ./scripts/stop.sh           stop and keep all data
#        ./scripts/stop.sh --wipe    stop and DELETE all data (asks first)
set -euo pipefail
cd "$(dirname "$0")/.."

if ! docker info >/dev/null 2>&1; then
  echo "Docker is not running, so the platform is already stopped."
  exit 0
fi

if [[ "${1:-}" == "--wipe" ]]; then
  read -r -p "This deletes ALL users, scans, findings and reports. Type WIPE to confirm: " ans
  [[ "$ans" == "WIPE" ]] || { echo "Cancelled."; exit 1; }
  docker compose down -v
  echo "Stopped and all data deleted."
else
  docker compose down
  echo "Stopped. Data is kept; run ./scripts/start.sh to start again."
fi
