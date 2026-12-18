#!/bin/bash
set -euo pipefail

if [ $# -lt 1 ]; then
	echo "usage: $0 <seconds> [loadtest flags...]" >&2
	echo "environment: CERTS (SGP.26 'Valid Test Cases/Variant O' directory, required), ESIM_VM (esim-perf), LOAD_VM (esim-load), SOURCE_NET (10.80.0.0/16), IOPS and WBPS (the SM-DP+'s write IOPS and bytes per second limits, none if empty)" >&2
	exit 2
fi

secs=$1
shift

: "${CERTS:?set CERTS to the SGP.26 Valid Test Cases/Variant O directory}"
esim_vm=${ESIM_VM:-esim-perf}
load_vm=${LOAD_VM:-esim-load}
source_net=${SOURCE_NET:-10.80.0.0/16}
fqdn=smdp.example.com
limit=$((secs + 120))
out=$(mktemp -d)

ip_of() { multipass info "$1" --format json | python3 -c 'import json,sys; print(json.load(sys.stdin)["info"][sys.argv[1]]["ipv4"][0])' "$1"; }
on() {
	local vm=$1 t=$2
	shift 2
	timeout "$t" multipass exec "$vm" -- "$@"
}
put() { timeout 120 multipass transfer - "$1:$2" <"$3"; }

esim_ip=$(ip_of "$esim_vm")
load_ip=$(ip_of "$load_vm")

cd "$(dirname "$0")/../.."
go build -o "$out/esim" ./cmd/smdpp
go test -c -o "$out/loadtest.test" ./internal/loadtest

on "$load_vm" 30 sudo bash -c 'systemctl stop load 2>/dev/null; systemctl reset-failed load 2>/dev/null; rm -f /home/ubuntu/run.log; install -d -o ubuntu -g ubuntu /home/ubuntu/certs' || true
on "$esim_vm" 30 sudo bash -c 'systemctl stop esim 2>/dev/null; systemctl reset-failed esim 2>/dev/null; rm -rf /home/ubuntu/data; install -d -o ubuntu -g ubuntu /home/ubuntu/data /home/ubuntu/data/certs' || true

put "$esim_vm" /home/ubuntu/esim.new "$out/esim"
put "$esim_vm" /home/ubuntu/data/certs/CERT_CI_SIG_NIST.pem "$CERTS/CI/CERT_CI_SIG_NIST.pem"
put "$esim_vm" /home/ubuntu/data/certs/SK_CI_SIG_NIST.pem "$CERTS/CI/SK_CI_SIG_NIST.pem"
put "$load_vm" /home/ubuntu/loadtest.test "$out/loadtest.test"
put "$load_vm" /home/ubuntu/certs/CERT_CI_SIG_NIST.pem "$CERTS/CI/CERT_CI_SIG_NIST.pem"
put "$load_vm" /home/ubuntu/certs/CERT_EUM_SIG_NIST.der "$CERTS/EUM/CERT_EUM_SIG_NIST.der"
put "$load_vm" /home/ubuntu/certs/SK_EUM_SIG_NIST.pem "$CERTS/EUM/SK_EUM_SIG_NIST.pem"

cat >"$out/esim.yaml" <<EOF
logging:
  level: info
db:
  path: /home/ubuntu/data/esim.db
api:
  address: 0.0.0.0
  port: 5040
smdp:
  address: $fqdn
  ci_certificates:
    - /home/ubuntu/data/certs/CERT_CI_SIG_NIST.pem
  crl_files:
    - /home/ubuntu/data/certs/ci.crl
signing:
  dpauth:
    file:
      path: /home/ubuntu/data/certs/dpauth.key
    certificate: /home/ubuntu/data/certs/dpauth.pem
  dppb:
    file:
      path: /home/ubuntu/data/certs/dppb.key
    certificate: /home/ubuntu/data/certs/dppb.pem
es9plus:
  address: 0.0.0.0
  port: 443
  tls:
    cert: /home/ubuntu/data/certs/dptls.pem
    key: /home/ubuntu/data/certs/dptls.key
EOF
put "$esim_vm" /home/ubuntu/data/esim.yaml "$out/esim.yaml"

on "$esim_vm" 60 sudo bash -c "chmod +x /home/ubuntu/esim.new && mv /home/ubuntu/esim.new /home/ubuntu/esim &&
	/home/ubuntu/esim lab-certs -fqdn $fqdn -ci-cert /home/ubuntu/data/certs/CERT_CI_SIG_NIST.pem \
		-ci-key /home/ubuntu/data/certs/SK_CI_SIG_NIST.pem -out /home/ubuntu/data/certs >/dev/null &&
	ip route replace $source_net via $load_ip &&
	systemd-run --unit=esim -p LimitNOFILE=1048576 -p IOAccounting=yes $([ -n "${IOPS:-}" ] && echo "-p 'IOWriteIOPSMax=/home/ubuntu/data $IOPS'") $([ -n "${WBPS:-}" ] && echo "-p 'IOWriteBandwidthMax=/home/ubuntu/data $WBPS'") /home/ubuntu/esim -config /home/ubuntu/data/esim.yaml >/dev/null"
on "$load_vm" 30 sudo bash -c "chmod +x /home/ubuntu/loadtest.test && ip route replace local $source_net dev lo"

for _ in $(seq 30); do
	on "$esim_vm" 10 curl -fs -o /dev/null localhost:5040/api/v1/status && break
	sleep 1
done

on "$esim_vm" 10 stat -c 'database, empty: %s bytes' /home/ubuntu/data/esim.db

on "$load_vm" 30 sudo systemd-run --unit=load -p LimitNOFILE=1048576 -p RuntimeMaxSec="$limit" --working-directory=/home/ubuntu \
	bash -c "./loadtest.test -test.run TestLoad -test.v -test.timeout ${limit}s -load -esim $esim_ip -fqdn $fqdn \
	-certs /home/ubuntu/certs -source-net $source_net $(printf '%q ' "$@") > run.log 2>&1" >/dev/null

start=$(date +%s)
while on "$load_vm" 15 systemctl is-active --quiet load; do
	if (($(date +%s) - start > limit)); then
		echo "run.sh: killed after ${limit}s" >&2
		break
	fi

	sleep 5
done

on "$load_vm" 30 cat /home/ubuntu/run.log | grep -E 'load_linux_test|^(--- |PASS|FAIL|panic)' || true

echo "--- SM-DP+"
on "$esim_vm" 15 stat -c '%n: %s bytes' /home/ubuntu/data/esim.db /home/ubuntu/data/esim.db-wal
on "$esim_vm" 15 cat /sys/fs/cgroup/system.slice/esim.service/io.stat
on "$esim_vm" 15 curl -s -m5 localhost:5040/api/v1/metrics | python3 -c '
import sys
m = {}
for line in sys.stdin:
    if line.startswith("#"):
        continue
    name, _, value = line.rpartition(" ")
    m[name] = float(value)
g = lambda k: m.get(k, 0)
print("CPU: %.0f s, resident: %.0f MiB, profiles installed: %d, downloaded: %d" % (g("process_cpu_seconds_total"),
    g("process_resident_memory_bytes") / 2**20, g("ellaesim_profiles{state=\"installed\"}"), g("ellaesim_profiles{state=\"downloaded\"}")))
for k in sorted(m):
    if k.startswith("ellaesim_es9plus_requests_total") and m[k] and "success" not in k:
        print("%s %d" % (k, m[k]))
'

echo "--- logs in $out"
