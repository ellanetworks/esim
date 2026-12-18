#!/usr/bin/env bash
set -euo pipefail

IMAGE="${IMAGE:-ella-smdpp:latest}"
PREVIOUS_IMAGE="${PREVIOUS_IMAGE:-}"

CLUSTER=esim-smoke
NODE="${CLUSTER}-control-plane"
NS=ella
RELEASE=ella-smdpp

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
    k get all,pvc -o wide || true
    k describe statefulset ella-smdpp || true
    for pod in $(k get pods -o name 2>/dev/null); do
      k describe "${pod}" || true
      echo "== Logs of ${pod}"
      k logs "${pod}" --tail=100 || true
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

ESIM_ADDR=""
API_PORT=5040

ADMIN_EMAIL=admin@example.com
ADMIN_PASSWORD="smoke test password"
TOKEN=""
LOGINS=0

api() {
  local auth=()
  [ -z "${TOKEN}" ] || auth=(-H "Authorization: Bearer ${TOKEN}")
  curl -fsS --max-time 10 "${auth[@]}" "http://${ESIM_ADDR}:${API_PORT}/api/v1$1" "${@:2}"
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
  k rollout status statefulset/ella-smdpp --timeout=180s
  local deadline=$((SECONDS + 120)) uid deleting ready
  while [ "${SECONDS}" -lt "${deadline}" ]; do
    IFS='|' read -r uid deleting ready < <(k get pod ella-smdpp-0 \
      -o jsonpath='{.metadata.uid}|{.metadata.deletionTimestamp}|{.status.conditions[?(@.type=="Ready")].status}{"\n"}' 2>/dev/null || echo '||')
    if [ -n "${uid}" ] && [ "${uid}" != "${1:-}" ] && [ -z "${deleting}" ] && [ "${ready}" = True ]; then
      return 0
    fi
    sleep 1
  done
  fail "ella-smdpp-0 did not become ready"
}

wait_api() {
  for _ in $(seq 30); do
    api /status >/dev/null 2>&1 && return 0
    sleep 1
  done
  fail "the API does not answer at ${ESIM_ADDR}:${API_PORT}"
}

deploy() {
  docker tag "$1" "ella-smdpp:ci-$2"
  kind load docker-image "ella-smdpp:ci-$2" --name "${CLUSTER}"
  local old="" values=(--set image.repository=ella-smdpp --set "image.tag=ci-$2" --set image.pullPolicy=Never --set service.type=NodePort)
  if [ "$2" != install ]; then
    old="$(k get pod ella-smdpp-0 -o jsonpath='{.metadata.uid}')"
  fi
  helm upgrade --install "${RELEASE}" "${ROOT}/charts/ella-smdpp" --namespace "${NS}" "${values[@]}"
  wait_ready "${old}"

  ESIM_ADDR="$(kubectl get node "${NODE}" -o jsonpath='{.status.addresses[?(@.type=="InternalIP")].address}')"
  API_PORT="$(node_port ella-smdpp http)"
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

if [ -n "${PREVIOUS_IMAGE}" ]; then
  step "Deploy the previous release, ${PREVIOUS_IMAGE}"
  docker image inspect "${PREVIOUS_IMAGE}" >/dev/null 2>&1 || docker pull "${PREVIOUS_IMAGE}"
  deploy "${PREVIOUS_IMAGE}" install
  log_in
  api /status
  echo
  endstep

  step "Upgrade to ${IMAGE}"
  deploy "${IMAGE}" upgrade
  api /status | jq -e '.result.initialized' >/dev/null || fail "the first admin is gone after the upgrade"
  log_in
  endstep
else
  step "Deploy ${IMAGE}"
  deploy "${IMAGE}" install
  log_in
  endstep
fi

step "Check the pod"
sleep 30
restarts="$(k get pod ella-smdpp-0 -o jsonpath='{.status.containerStatuses[0].restartCount}')"
[ "${restarts}" = 0 ] || fail "Ella eSIM restarted ${restarts} times"
k get pod ella-smdpp-0 -o wide
endstep

step "Run the chart tests"
helm test "${RELEASE}" --namespace "${NS}" --logs --timeout 5m
endstep

step "Check the API through the Service"
running="$(api /status | jq -r .result.version)"
[ "${running}" = "${version}" ] || fail "Ella eSIM reports version ${running}, want ${version}"
echo "version ${running} at ${ESIM_ADDR}:${API_PORT}"
endstep

step "Check encryption at rest"
k get secret ella-smdpp-encryption >/dev/null || fail "the chart did not create the ella-smdpp-encryption Secret"
api /status | jq -e '.result.encryption_key == "file" and .result.encryption_locked == false' >/dev/null ||
  fail "the encryption keys are locked: $(api /status)"
endstep

step "Restart the pod"
uid="$(k get pod ella-smdpp-0 -o jsonpath='{.metadata.uid}')"
k logs -f ella-smdpp-0 >"${WORK}/stopped.log" 2>&1 &
kubectl -n "${NS}" get pod ella-smdpp-0 -w -o jsonpath='{.metadata.uid} {.status.containerStatuses[0].state.terminated.exitCode}{"\n"}' \
  >"${WORK}/watch.txt" 2>&1 &
WATCH_PID=$!
k delete pod ella-smdpp-0 --wait=false
wait_ready "${uid}"
wait_api
kill "${WATCH_PID}"
WATCH_PID=""

grep -Eq '"msg":"(esim|smdpp) stopped"' "${WORK}/stopped.log" || fail "Ella eSIM did not log its shutdown"
codes="$(awk -v uid="${uid}" '$1 == uid && NF == 2 { print $2 }' "${WORK}/watch.txt" | sort -u)"
[ "${codes}" = 0 ] || fail "Ella eSIM exited with code '${codes}', want 0"
tail -n 3 "${WORK}/stopped.log"

api /users/me | jq -e --arg email "${ADMIN_EMAIL}" '.result.email == $email' >/dev/null \
  || fail "the API token does not work after the restart"
api /status | jq -e '.result.encryption_locked == false' >/dev/null || fail "the encryption keys are locked after the restart"
echo "the database survived the restart"
endstep

echo "Kubernetes smoke test passed"
