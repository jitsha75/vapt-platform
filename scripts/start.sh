#!/usr/bin/env bash
# Start the VAPT platform on this machine and open it in the browser.
# Usage: ./scripts/start.sh            start (builds the image the first time)
#        ./scripts/start.sh --rebuild  rebuild the image first, e.g. after git pull
set -euo pipefail
cd "$(dirname "$0")/.."

URL="http://localhost:8080"

# 1. Docker must be running. On a Mac, start Docker Desktop if it isn't.
if ! docker info >/dev/null 2>&1; then
  if [[ "$(uname)" == "Darwin" ]]; then
    echo "Starting Docker Desktop..."
    open -a Docker
    for _ in $(seq 1 60); do docker info >/dev/null 2>&1 && break; sleep 2; done
  fi
  docker info >/dev/null 2>&1 || { echo "Docker is not running. Start Docker and try again."; exit 1; }
fi

# 2. Create .env with real secrets on first run.
if [[ ! -f .env ]]; then
  cp .env.example .env
  echo "Created .env"
fi
set_secret() {  # replace a placeholder value with a random one
  local key="$1" len="$2"
  if grep -Eq "^${key}=change-me" .env; then
    local val; val="$(openssl rand -hex "$len")"
    if [[ "$(uname)" == "Darwin" ]]; then sed -i '' "s/^${key}=.*/${key}=${val}/" .env
    else sed -i "s/^${key}=.*/${key}=${val}/" .env; fi
    echo "Generated ${key}"
  fi
}
set_secret VAPT_SECRET_KEY 32
set_secret POSTGRES_PASSWORD 16

# 3. Start the containers.
if [[ "${1:-}" == "--rebuild" ]]; then
  docker compose up -d --build
else
  docker compose up -d
fi

# 4. Wait until the web app answers.
echo -n "Waiting for the web app"
for _ in $(seq 1 60); do
  if curl -fsS -o /dev/null "$URL/login"; then echo " ready."; break; fi
  echo -n "."; sleep 2
done
curl -fsS -o /dev/null "$URL/login" || { echo; echo "The web app did not start. Run ./scripts/status.sh to see the logs."; exit 1; }

echo "VAPT platform is running at $URL"
echo "If you have no login yet: docker compose exec web vapt create-admin --email you@yourdomain --name \"Your Name\""
[[ "$(uname)" == "Darwin" ]] && open "$URL"
exit 0
