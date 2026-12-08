#!/bin/sh
set -eu

: "${DATABASE_URL:?DATABASE_URL must be set to the runtime app role}"

if [ "${RUN_MIGRATIONS:-}" = "true" ]; then
    if [ -z "${MIGRATION_DATABASE_URL:-}" ]; then
        echo "RUN_MIGRATIONS=true requires MIGRATION_DATABASE_URL to be set and non-empty" >&2
        exit 1
    fi
    alembic upgrade head
fi

if [ "${SECUREVISION_DEMO_MODE:-false}" = "true" ]; then
    python -m backend.demo_seed
fi
exec uvicorn backend.main:app --host 0.0.0.0 --port "${PORT:-8000}" --log-level "${LOG_LEVEL:-info}"
