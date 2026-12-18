#!/usr/bin/env bash
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
ui="$(cd "$here/.." && pwd)"
build="$here/.build"
port="${ELLA_E2E_PORT:-5040}"
es9_port="${ELLA_E2E_ES9_PORT:-5043}"
fqdn="smdp.e2e.example"
ci="$ui/../internal/pki/testdata/variant_o"

mkdir -p "$build"
rm -rf "$build"/smdpp.db* "$build/encryption.key" "$build/certs"

mkdir -p "$build/certs"
(cd "$ui" && npm run build)
(cd "$ui/.." && go build -o "$build/smdpp" ./cmd/smdpp)
"$build/smdpp" lab-certs -fqdn "$fqdn" -ci-cert "$ci/CERT_CI_SIG_NIST.pem" \
  -ci-key "$ci/SK_CI_SIG_NIST.pem" -out "$build/certs"

cat > "$build/smdpp.yaml" <<YAML
logging:
  level: info
db:
  path: $build/smdpp.db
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

exec "$build/smdpp" --config "$build/smdpp.yaml"
