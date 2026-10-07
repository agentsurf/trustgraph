# Shared by the lab scripts. Source it; do not run it.
set -euo pipefail

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOG_DIR="${LAB_LOG_DIR:-$LAB_DIR/logs}"

# Settings come from .env, falling back to .env.example.
ENV_FILE="${LAB_ENV_FILE:-$LAB_DIR/.env}"
[ -f "$ENV_FILE" ] || ENV_FILE="$LAB_DIR/.env.example"
set -a
# shellcheck disable=SC1090
. "$ENV_FILE"
set +a

PROJECT="${COMPOSE_PROJECT_NAME:-trustgraph-lab}"

compose() { docker compose --project-name "$PROJECT" --file "$LAB_DIR/compose.yaml" --env-file "$ENV_FILE" "$@"; }

say() { printf '%s\n' "$*"; }
fail() { printf 'FAIL  %s\n' "$*" >&2; }

# Everything the lab created carries the compose project label.
leftovers() {
  local label="label=com.docker.compose.project=$PROJECT"
  {
    docker ps --all --quiet --filter "$label"
    docker volume ls --quiet --filter "$label"
    docker network ls --quiet --filter "$label"
  } | sed '/^$/d'
}
