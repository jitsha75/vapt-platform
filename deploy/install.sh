#!/usr/bin/env bash
# One-time setup of a hosted, invite-only VAPT Platform on a fresh Ubuntu
# 22.04 or 24.04 server.  Run as root:
#
#   curl -fsSL -o install.sh <raw URL of this file>   # or copy it over with scp
#   bash install.sh vapt.dpdpindia.in you@dpdpindia.in [branch]
#
# Before running it, create a DNS A record for the domain pointing at this
# server's public IP, so HTTPS certificates can be issued.
set -euo pipefail

DOMAIN="${1:?usage: install.sh DOMAIN ADMIN_EMAIL [BRANCH]}"
ADMIN_EMAIL="${2:?usage: install.sh DOMAIN ADMIN_EMAIL [BRANCH]}"
BRANCH="${3:-main}"
REPO="git@github.com:jitsha75/vapt-platform.git"
DIR=/opt/vapt-platform
KEY=/root/.ssh/vapt_deploy

[ "$(id -u)" = 0 ] || { echo "Run as root."; exit 1; }

echo "==> Updating the system and enabling automatic security updates"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -yq ca-certificates curl git ufw unattended-upgrades dnsutils
dpkg-reconfigure -f noninteractive unattended-upgrades

echo "==> Firewall: SSH, HTTP and HTTPS only"
ufw allow OpenSSH >/dev/null
ufw allow 80/tcp >/dev/null
ufw allow 443/tcp >/dev/null
ufw --force enable >/dev/null

if ! command -v docker >/dev/null; then
  echo "==> Installing Docker"
  curl -fsSL https://get.docker.com | sh
fi
docker compose version

if [ ! -d "$DIR/.git" ]; then
  echo "==> Read-only deploy key for the private repository"
  mkdir -p /root/.ssh && chmod 700 /root/.ssh
  [ -f "$KEY" ] || ssh-keygen -t ed25519 -N "" -C "vapt-deploy@$DOMAIN" -f "$KEY" >/dev/null
  ssh-keyscan github.com >> /root/.ssh/known_hosts 2>/dev/null
  echo
  echo "Add this key at https://github.com/jitsha75/vapt-platform/settings/keys/new"
  echo "(title: $DOMAIN, leave 'Allow write access' unticked):"
  echo
  cat "$KEY.pub"
  echo
  read -r -p "Press Enter once the key is added... "
  GIT_SSH_COMMAND="ssh -i $KEY -o IdentitiesOnly=yes" git clone --branch "$BRANCH" "$REPO" "$DIR"
  git -C "$DIR" config core.sshCommand "ssh -i $KEY -o IdentitiesOnly=yes"
fi
cd "$DIR"

if [ ! -f .env ]; then
  echo "==> Writing .env with fresh secrets"
  umask 077
  cat > .env <<ENV
VAPT_SECRET_KEY=$(openssl rand -base64 48 | tr -d '\n/+=')
POSTGRES_PASSWORD=$(openssl rand -hex 24)
VAPT_DOMAIN=$DOMAIN
VAPT_BASE_URL=https://$DOMAIN
VAPT_ALLOW_LOCAL_TARGETS=false
VAPT_SECURE_COOKIES=true
ENV
fi

PUBLIC_IP=$(curl -fsS https://api.ipify.org || true)
RESOLVED=$(dig +short "$DOMAIN" A | tail -1)
if [ -n "$PUBLIC_IP" ] && [ "$RESOLVED" != "$PUBLIC_IP" ]; then
  echo "WARNING: $DOMAIN resolves to '${RESOLVED:-nothing}', not this server ($PUBLIC_IP)."
  echo "         HTTPS will start working a few minutes after the A record is correct."
fi

echo "==> Building and starting (first build takes 5 to 10 minutes)"
COMPOSE="docker compose -f docker-compose.yml -f deploy/docker-compose.hosted.yml"
$COMPOSE up -d --build

echo "==> Creating the admin account"
PASS="$(openssl rand -base64 18 | tr -d '\n/+=')Aa7"
$COMPOSE exec -T web vapt create-admin --email "$ADMIN_EMAIL" --password "$PASS" >/dev/null

echo "==> Nightly database backup (kept 14 days) in /var/backups/vapt"
mkdir -p /var/backups/vapt && chmod 700 /var/backups/vapt
cat > /etc/cron.daily/vapt-backup <<CRON
#!/bin/sh
cd $DIR && docker compose exec -T db pg_dump -U vapt vapt | gzip > /var/backups/vapt/vapt-\$(date +%F).sql.gz
find /var/backups/vapt -name 'vapt-*.sql.gz' -mtime +14 -delete
CRON
chmod 755 /etc/cron.daily/vapt-backup

cat <<DONE

Done.  Open https://$DOMAIN and sign in:
  email:    $ADMIN_EMAIL
  password: $PASS
This password is shown only once. Change it under your account after signing in.

To update later:  cd $DIR && git pull && $COMPOSE up -d --build
DONE
