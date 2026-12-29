#!/usr/bin/env bash
# Builds and starts the lab on port 1337. Safe to run again after an update: it keeps .env and all progress.
set -euo pipefail
cd "$(dirname "$0")"

if ! command -v docker >/dev/null || ! docker compose version >/dev/null 2>&1; then
  echo "Docker with Compose is not installed. On Ubuntu run:"
  echo "  sudo apt update && sudo apt install -y docker.io docker-compose-v2"
  exit 1
fi
if ! docker info >/dev/null 2>&1; then
  echo "Cannot talk to Docker. Run this again with sudo:  sudo ./install.sh"
  exit 1
fi

rand() { od -An -N "$1" -tx1 /dev/urandom | tr -d ' \n'; }

# The faculty password: from the command line (FACULTY_PASSWORD='...' before "bash install.sh"), or typed in on the first run.
pw="${FACULTY_PASSWORD:-}"
if [ -z "$pw" ] && [ ! -f .env ] && [ -t 0 ]; then
  read -r -p "Choose the faculty password (8 or more characters, or press Enter for a random one): " pw
fi
if [ -n "$pw" ]; then
  case "$pw" in *[[:space:]\'\"\$\#\\\`]*) echo "The password cannot contain spaces, quotes, \$, # or backslashes."; exit 1;; esac
  if [ "${#pw}" -lt 8 ]; then echo "The faculty password needs at least 8 characters."; exit 1; fi
fi

umask 077
if [ ! -f .env ]; then
  cat > .env <<CONF
CLASS_CODE=lab-$(rand 3)
FACULTY_PASSWORD=${pw:-$(rand 8)}
SECRET_KEY=$(rand 32)
SITE_NAME=Port 1337
STREAMS=CSE (AIML),CSBS
TZ=Asia/Kolkata
HTTPS=0
CONF
  echo "Created .env with a new class code."
elif [ -n "$pw" ]; then
  { grep -v '^FACULTY_PASSWORD=' .env; echo "FACULTY_PASSWORD=$pw"; } > .env.new && mv .env.new .env
  echo "Changed the faculty password in .env."
fi
umask 022

docker compose up -d --build

echo -n "Waiting for the lab to start"
for _ in $(seq 1 40); do
  if [ "$(docker inspect -f '{{.State.Health.Status}}' port1337 2>/dev/null)" = healthy ]; then ok=1; break; fi
  echo -n .; sleep 2
done
echo
if [ -z "${ok:-}" ]; then
  echo "The lab did not start. The last messages were:"; docker compose logs --tail 20; exit 1
fi
ip=$(hostname -I 2>/dev/null | awk '{print $1}')
get() { grep "^$1=" .env | cut -d= -f2-; }
echo
echo "The lab is running."
echo "  Students:          http://${ip:-SERVER_IP}:1337"
echo "  Class code:        $(get CLASS_CODE)"
echo "  Faculty:           http://${ip:-SERVER_IP}:1337/faculty"
echo "  Faculty password:  $(get FACULTY_PASSWORD)"
echo
echo "From outside, use your public IP address instead of ${ip:-this one}."
