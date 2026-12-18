#!/usr/bin/env bash
set -euo pipefail

IMAGE="${IMAGE:-ella-eim:latest}"

CLUSTER=eim-smoke
NODE="${CLUSTER}-control-plane"
NS=ella
RELEASE=ella-eim
EIM_ID=eim.example.com

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK="$(mktemp -d)"
WATCH_PID=""

k() { kubectl -n "${NS}" "$@"; }

step() { echo "::group::$*"; }
endstep() { echo "::endgroup::"; }

fail() {
  echo "::error::$*" >&2
  exit 1
}

cleanup() {
  status=$?
  [ -n "${WATCH_PID}" ] && kill "${WATCH_PID}" 2>/dev/null || true
  if [ "${status}" -ne 0 ]; then
    echo "== Diagnostics"
    k get all,pvc,secret -o wide || true
    k describe statefulset ella-eim || true
    for pod in $(k get pods -o name 2>/dev/null); do
      k describe "${pod}" || true
      echo "== Logs of ${pod}"
      k logs "${pod}" --all-containers --tail=100 || true
      echo "== Previous logs of ${pod}"
      k logs "${pod}" --previous --tail=100 || true
    done
    echo "== Events"
    k get events --sort-by=.lastTimestamp || true
  fi
  if [ -z "${KEEP:-}" ]; then
    kind delete cluster --name "${CLUSTER}" >/dev/null 2>&1 || true
  fi
  rm -rf "${WORK}"
  exit "${status}"
}
trap cleanup EXIT

EIM_ADDR=""
API_PORT=5050
ESIPA_PORT=443

ADMIN_EMAIL=admin@example.com
ADMIN_PASSWORD="smoke test password"
TOKEN=""
LOGINS=0

api() {
  local auth=()
  [ -z "${TOKEN}" ] || auth=(-H "Authorization: Bearer ${TOKEN}")
  curl -fsS --max-time 10 "${auth[@]}" "http://${EIM_ADDR}:${API_PORT}/api/v1$1" "${@:2}"
}

log_in() {
  local credentials jwt
  credentials="$(jq -n --arg email "${ADMIN_EMAIL}" --arg password "${ADMIN_PASSWORD}" '{email: $email, password: $password}')"
  TOKEN=""
  api /init -X POST -H 'Content-Type: application/json' -d "${credentials}" >/dev/null 2>&1 || true
  jwt="$(api /auth/login -X POST -H 'Content-Type: application/json' -d "${credentials}" | jq -er .result.token)" \
    || fail "cannot log in as ${ADMIN_EMAIL}"
  TOKEN="${jwt}"
  LOGINS=$((LOGINS + 1))
  TOKEN="$(api /users/me/api-tokens -X POST -H 'Content-Type: application/json' -d "{\"name\": \"smoke test ${LOGINS}\"}" \
    | jq -er .result.token)" || fail "cannot create an API token"
}

node_port() { k get service "$1" -o jsonpath="{.spec.ports[?(@.name==\"$2\")].nodePort}"; }

wait_ready() {
  k rollout status statefulset/ella-eim --timeout=180s
  local deadline=$((SECONDS + 120)) uid deleting ready
  while [ "${SECONDS}" -lt "${deadline}" ]; do
    IFS='|' read -r uid deleting ready < <(k get pod ella-eim-0 \
      -o jsonpath='{.metadata.uid}|{.metadata.deletionTimestamp}|{.status.conditions[?(@.type=="Ready")].status}{"\n"}' 2>/dev/null || echo '||')
    if [ -n "${uid}" ] && [ "${uid}" != "${1:-}" ] && [ -z "${deleting}" ] && [ "${ready}" = True ]; then
      return 0
    fi
    sleep 1
  done
  fail "ella-eim-0 did not become ready"
}

wait_api() {
  for _ in $(seq 30); do
    api /status >/dev/null 2>&1 && return 0
    sleep 1
  done
  fail "the API does not answer at ${EIM_ADDR}:${API_PORT}"
}

signing_key_hash() { k get secret ella-eim-signing -o jsonpath='{.data.key}' | sha256sum | cut -d' ' -f1; }

mint_certificates() {
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "${WORK}/ci.key" -out "${WORK}/ci.pem" -days 1 -subj "/CN=Smoke Test CI" \
    -addext "basicConstraints=critical,CA:true" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "certificatePolicies=critical,2.23.146.1.2.1.0" 2>/dev/null
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "${WORK}/esipa.key" -out "${WORK}/esipa.pem" -days 1 -subj "/CN=${EIM_ID}" \
    -addext "subjectAltName=DNS:${EIM_ID}" 2>/dev/null
  k create secret generic ella-eim-ci --from-file=ci.pem="${WORK}/ci.pem"
  k create secret tls ella-eim-esipa --cert="${WORK}/esipa.pem" --key="${WORK}/esipa.key"
}

deploy() {
  docker tag "$1" "ella-eim:ci-$2"
  kind load docker-image "ella-eim:ci-$2" --name "${CLUSTER}"
  local old="" values=(
    --set image.repository=ella-eim --set "image.tag=ci-$2" --set image.pullPolicy=Never
    --set service.type=NodePort --set esipa.service.type=NodePort
    --set "eim.id=${EIM_ID}" --set esipa.tls.secretName=ella-eim-esipa --set trust.ci.secretName=ella-eim-ci
    --set-string "podAnnotations.ellanetworks\.com/smoke=$2"
  )
  if [ "$2" != install ]; then
    old="$(k get pod ella-eim-0 -o jsonpath='{.metadata.uid}')"
  fi
  helm upgrade --install "${RELEASE}" "${ROOT}/charts/ella-eim" --namespace "${NS}" "${values[@]}"
  wait_ready "${old}"

  EIM_ADDR="$(kubectl get node "${NODE}" -o jsonpath='{.status.addresses[?(@.type=="InternalIP")].address}')"
  API_PORT="$(node_port ella-eim http)"
  ESIPA_PORT="$(node_port ella-eim-esipa https-esipa)"
  wait_api
}

version="$(cat "${ROOT}/version/VERSION")"

step "Create the cluster"
kind create cluster --name "${CLUSTER}" --wait 120s
endstep

step "Create the namespace"
kubectl create namespace "${NS}"
kubectl label namespace "${NS}" pod-security.kubernetes.io/enforce=restricted pod-security.kubernetes.io/enforce-version=latest
endstep

step "Create the CI and ESipa TLS Secrets"
mint_certificates
endstep

step "Deploy ${IMAGE}"
deploy "${IMAGE}" install
log_in
endstep

step "Check the pod"
sleep 30
restarts="$(k get pod ella-eim-0 -o jsonpath='{.status.containerStatuses[0].restartCount}')"
[ "${restarts}" = 0 ] || fail "Ella eIM restarted ${restarts} times"
k get pod ella-eim-0 -o wide
endstep

step "Run the chart tests"
helm test "${RELEASE}" --namespace "${NS}" --logs --timeout 5m
endstep

step "Check the API through the Service"
running="$(api /status | jq -r .result.version)"
[ "${running}" = "${version}" ] || fail "Ella eIM reports version ${running}, want ${version}"
echo "version ${running} at ${EIM_ADDR}:${API_PORT}"
endstep

step "Check ESipa through the Service"
code="$(curl -sS --max-time 10 --cacert "${WORK}/esipa.pem" --resolve "${EIM_ID}:${ESIPA_PORT}:${EIM_ADDR}" \
  -o /dev/null -w '%{http_code}' -X POST "https://${EIM_ID}:${ESIPA_PORT}/gsma/rsp2/asn1")" || fail "ESipa does not answer over TLS"
[ "${code}" != 000 ] || fail "ESipa does not answer over TLS"
echo "ESipa answered ${code} at ${EIM_ADDR}:${ESIPA_PORT}"
endstep

step "Check encryption at rest and the signing key"
k get secret ella-eim-encryption >/dev/null || fail "the chart did not create the ella-eim-encryption Secret"
k get secret ella-eim-signing >/dev/null || fail "the chart did not create the ella-eim-signing Secret"
api /status | jq -e '.result.encryption_key == "file" and .result.encryption_locked == false' >/dev/null ||
  fail "the encryption keys are locked: $(api /status)"
signing="$(signing_key_hash)"
endstep

step "Restart the pod"
uid="$(k get pod ella-eim-0 -o jsonpath='{.metadata.uid}')"
k logs -f ella-eim-0 >"${WORK}/stopped.log" 2>&1 &
kubectl -n "${NS}" get pod ella-eim-0 -w -o jsonpath='{.metadata.uid} {.status.containerStatuses[0].state.terminated.exitCode}{"\n"}' \
  >"${WORK}/watch.txt" 2>&1 &
WATCH_PID=$!
k delete pod ella-eim-0 --wait=false
wait_ready "${uid}"
wait_api
kill "${WATCH_PID}"
WATCH_PID=""

grep -q '"msg":"eim stopped"' "${WORK}/stopped.log" || fail "Ella eIM did not log its shutdown"
codes="$(awk -v uid="${uid}" '$1 == uid && NF == 2 { print $2 }' "${WORK}/watch.txt" | sort -u)"
[ "${codes}" = 0 ] || fail "Ella eIM exited with code '${codes}', want 0"
tail -n 3 "${WORK}/stopped.log"

api /users/me | jq -e --arg email "${ADMIN_EMAIL}" '.result.email == $email' >/dev/null \
  || fail "the API token does not work after the restart"
api /status | jq -e '.result.encryption_locked == false' >/dev/null || fail "the encryption keys are locked after the restart"
echo "the database survived the restart"
endstep

step "Upgrade the release"
deploy "${IMAGE}" upgrade
[ "$(signing_key_hash)" = "${signing}" ] || fail "the upgrade changed the eIM signing key"
api /users/me >/dev/null || fail "the API token does not work after the upgrade"
echo "the signing key survived the upgrade"
endstep

echo "Kubernetes smoke test passed"
