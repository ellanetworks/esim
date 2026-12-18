#!/usr/bin/env bash
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
ui="$(cd "$here/.." && pwd)"
build="$here/.build/eim"
port="${ELLA_E2E_PORT:-5070}"
esipa_port="${ELLA_E2E_ESIPA_PORT:-5071}"
ci="$ui/../internal/pki/testdata/variant_o"

rm -rf "$build"
mkdir -p "$build"

(cd "$ui" && npm run build:eim)
(cd "$ui/.." && go build -o "$build/eim" ./cmd/eim)
"$build/eim" keys generate -out "$build/signing.key"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 \
  -subj "/CN=eim.e2e.example" -addext "subjectAltName=DNS:eim.e2e.example" \
  -keyout "$build/esipa.key" -out "$build/esipa.pem" 2>/dev/null

cat > "$build/eim.yaml" <<YAML
logging:
  level: info
db:
  path: $build/eim.db
encryption:
  key:
    file:
      path: $build/encryption.key
api:
  address: 127.0.0.1
  port: $port
eim:
  id: eim.e2e.example
esipa:
  address: 127.0.0.1
  port: $esipa_port
  tls:
    cert: $build/esipa.pem
    key: $build/esipa.key
signing:
  file:
    path: $build/signing.key
trust:
  ci_certificates:
    - $ci/CERT_CI_SIG_NIST.pem
YAML

exec "$build/eim" start -config "$build/eim.yaml"
