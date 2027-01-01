#!/usr/bin/env bash
# Builds, deploys and checks the service. Puts the old version back if the new one doesn't come up.
#   deploy/up.sh            drill setup: AI off, made-up repo
#   OWNERS=me ANTHROPIC_API_KEY=... deploy/up.sh real
set -euo pipefail
cd "$(dirname "$0")/.."
mode=${1:-drill}
name=${CLUSTER:-triage}
kube="kubectl --context kind-$name"
wait_for=${WAIT:-150s}

if [ -z "${SKIP_CLUSTER:-}" ]; then
  terraform -chdir=deploy/terraform init -input=false >/dev/null
  terraform -chdir=deploy/terraform apply -auto-approve -input=false -var "name=$name" | tail -3
fi

# The tag is the image's own fingerprint, so what runs is always exactly what was built.
image=${IMAGE:-}
if [ -z "$image" ]; then
  id=$(docker build -q --target service .)
  image="alert-triage:${id:7:12}"
  docker tag "$id" "$image"
fi
kind load docker-image "$image" --name "$name" >/dev/null 2>&1 || { echo "couldn't load $image into the cluster"; exit 1; }

$kube apply -f deploy/k8s/namespace.yaml >/dev/null
if ! $kube -n triage get secret triage >/dev/null 2>&1; then
  password=$(openssl rand -hex 24)
  # passed through a pipe, so nothing shows up in the process list
  $kube apply -f - >/dev/null <<SECRET
apiVersion: v1
kind: Secret
metadata: {name: triage, namespace: triage}
stringData:
  POSTGRES_PASSWORD: "$password"
  DATABASE_URL: "postgresql://triage:$password@postgres.triage.svc.cluster.local:5432/triage"
  API_TOKEN: "$(openssl rand -hex 24)"
  WEBHOOK_SECRET: "$(openssl rand -hex 24)"
  ANTHROPIC_API_KEY: "${ANTHROPIC_API_KEY:-}"
SECRET
fi

build=$(mktemp -d deploy/.build.XXXX)
trap 'rm -rf "$build"' EXIT
{
  echo "apiVersion: kustomize.config.k8s.io/v1beta1"
  echo "kind: Kustomization"
  echo "namespace: triage"
  if [ "$mode" = real ]; then
    echo "resources: [../k8s]"
    echo "configMapGenerator: [{name: triage, behavior: merge, literals: [\"ALLOWED_OWNERS=${OWNERS:?set OWNERS to the GitHub accounts to allow}\"]}]"
  else
    echo "resources: [../drill]"
  fi
  echo "images: [{name: alert-triage, newName: ${image%:*}, newTag: \"${image#*:}\"}]"
} > "$build/kustomization.yaml"

$kube apply -k deploy/monitoring >/dev/null
$kube apply -k "$build" >/dev/null
$kube -n triage rollout status statefulset/postgres --timeout="$wait_for" >/dev/null

for app in web worker; do
  if ! $kube -n triage rollout status "deployment/$app" --timeout="$wait_for" >/dev/null 2>&1; then
    echo "$app didn't come up. Putting the previous version back."
    $kube -n triage get pods -l "app=$app" --no-headers | head -5
    for old in web worker; do $kube -n triage rollout undo "deployment/$old" >/dev/null 2>&1 || true; done
    $kube -n triage rollout status deployment/web --timeout=120s >/dev/null
    exit 1
  fi
done
for _ in $(seq 1 20); do
  if curl -fsS -m 3 http://127.0.0.1:8088/readyz >/dev/null 2>&1; then echo "running $image at http://127.0.0.1:8088"; exit 0; fi
  sleep 1
done
echo "the pods are up, but the address isn't answering"
exit 1
