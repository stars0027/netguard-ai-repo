#!/bin/sh
# Render mounts a persistent disk at /data owned by root. Fix ownership, then drop to the unprivileged "node" user.
if [ "$(id -u)" = "0" ]; then
  mkdir -p "${DATA_DIR:-/data}"
  chown -R node:node "${DATA_DIR:-/data}" 2>/dev/null || true
  if command -v su-exec >/dev/null 2>&1; then exec su-exec node "$@"; fi
fi
exec "$@"
