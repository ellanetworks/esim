#!/usr/bin/env bash
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
ui="$(cd "$here/.." && pwd)"
port="${ELLA_E2E_PORT:-5040}"
es9_port="${ELLA_E2E_ES9_PORT:-$((port + 3))}"
build="${ELLA_E2E_BUILD_DIR:-$here/.build/e2e-$port}"
fqdn="smdp.e2e.example"
ci="$ui/../internal/pki/testdata/variant_o"

mkdir -p "$here/.build" "$(dirname "$build")"
exec 9>"$build.lock"
if ! flock -n 9; then
  echo "another e2e run is using $build" >&2
  exit 1
fi

rm -rf "$build"
mkdir -p "$build/certs"
(
  flock 8
  cd "$ui"
  npm run build
  go build -o "$build/server" ../cmd/smdpp
) 8>"$here/.build/ui.lock"
"$build/server" lab-certs -fqdn "$fqdn" -ci-cert "$ci/CERT_CI_SIG_NIST.pem" \
  -ci-key "$ci/SK_CI_SIG_NIST.pem" -out "$build/certs"

cat > "$build/server.yaml" <<YAML
logging:
  level: info
db:
  path: $build/server.db
api:
  address: 127.0.0.1
  port: $port
smdp:
  address: $fqdn:$es9_port
  ci_certificates:
    - $ci/CERT_CI_SIG_NIST.pem
  crl_files:
    - $build/certs/ci.crl
signing:
  dpauth:
    file:
      path: $build/certs/dpauth.key
    certificate: $build/certs/dpauth.pem
  dppb:
    file:
      path: $build/certs/dppb.key
    certificate: $build/certs/dppb.pem
es9plus:
  address: 127.0.0.1
  port: $es9_port
  tls:
    cert: $build/certs/dptls.pem
    key: $build/certs/dptls.key
YAML

exec "$build/server" --config "$build/server.yaml"
