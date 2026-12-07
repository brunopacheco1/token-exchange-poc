#!/usr/bin/env bash
# Start the stack, run tests T1-T20, print the result.
# Usage: ./run-tests.sh          (keeps the stack running afterwards)
#        ./run-tests.sh --down   (stops and removes it afterwards)
set -euo pipefail
cd "$(dirname "$0")"

[ -f .env ] || cp .env.example .env

# Docker, or Podman through its Docker-compatible socket.
if command -v docker >/dev/null 2>&1; then
  COMPOSE=(docker compose)
elif command -v podman >/dev/null 2>&1; then
  COMPOSE=(podman compose)
else
  echo "Need docker or podman" >&2; exit 1
fi

"${COMPOSE[@]}" up -d --build
status=0
"${COMPOSE[@]}" --profile tests run --rm tests || status=$?

if [ "${1:-}" = "--down" ]; then
  "${COMPOSE[@]}" --profile tests down -v
fi
exit $status
