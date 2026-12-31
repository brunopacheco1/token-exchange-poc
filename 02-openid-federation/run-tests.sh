#!/usr/bin/env bash
# Run the resolver's unit tests, start the stack, run T1-T26, print the result.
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
# --use-aliases: the tests answer as https://member-d on the dataspace network.
run() { "${COMPOSE[@]}" --profile tests run --rm --no-deps "$@"; }
tests() { run --use-aliases tests "$@"; }

"${COMPOSE[@]}" --profile tests build
run unit
"${COMPOSE[@]}" up -d
status=0
tests || status=$?

# T21: the Authority goes down and comes back. Always start it again.
trap '"${COMPOSE[@]}" start authority' EXIT
tests python tests.py outage-before || status=$?
"${COMPOSE[@]}" stop authority
tests python tests.py outage-during || status=$?
"${COMPOSE[@]}" start authority
trap - EXIT
tests python tests.py outage-after || status=$?

if [ "${1:-}" = "--down" ]; then
  "${COMPOSE[@]}" --profile tests down -v
fi
[ $status -eq 0 ] && echo "ALL TESTS PASSED" || echo "SOME TESTS FAILED"
exit $status
