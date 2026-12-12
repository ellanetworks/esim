#!/usr/bin/env bash
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
ui="$(cd "$here/.." && pwd)"
build="$here/.build"
port="${ELLA_E2E_PORT:-5040}"

mkdir -p "$build"
rm -f "$build"/esim.db*

(cd "$ui" && npm run build)
(cd "$ui/.." && go build -o "$build/esim" ./cmd/esim)

cat > "$build/esim.yaml" <<YAML
logging:
  level: info
db:
  path: $build/esim.db
api:
  address: 127.0.0.1
  port: $port
YAML

exec "$build/esim" --config "$build/esim.yaml"
