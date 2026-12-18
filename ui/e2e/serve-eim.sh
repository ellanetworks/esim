#!/usr/bin/env bash
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
ui="$(cd "$here/.." && pwd)"
port="${ELLA_E2E_PORT:-5070}"
esipa_port="${ELLA_E2E_ESIPA_PORT:-$((port + 1))}"
build="${ELLA_E2E_BUILD_DIR:-$here/.build/e2e-$port}"
ci="$ui/../internal/pki/testdata/variant_o"

mkdir -p "$here/.build" "$(dirname "$build")"
exec 9>"$build.lock"
if ! flock -n 9; then
  echo "another e2e run is using $build" >&2
  exit 1
fi

rm -rf "$build"
mkdir -p "$build"

(
  flock 8
  cd "$ui"
  npm run build:eim
  go build -o "$build/server" ../cmd/eim
  go build -o "$build/smdpp" ../cmd/smdpp
) 8>"$here/.build/ui.lock"
"$build/smdpp" lab-certs -fqdn smdp.e2e.example -ci-cert "$ci/CERT_CI_SIG_NIST.pem" \
  -ci-key "$ci/SK_CI_SIG_NIST.pem" -out "$build/certs" >/dev/null
"$build/server" keys generate -out "$build/signing.key"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 \
  -subj "/CN=eim.e2e.example" -addext "subjectAltName=DNS:eim.e2e.example,IP:127.0.0.1" \
  -keyout "$build/esipa.key" -out "$build/esipa.pem" 2>/dev/null

cat > "$build/server.yaml" <<YAML
logging:
  level: info
db:
  path: $build/server.db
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
  crl_files:
    - $build/certs/ci.crl
YAML

exec "$build/server" start -config "$build/server.yaml"
