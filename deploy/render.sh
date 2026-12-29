#!/bin/sh
# Writes deploy/kubernetes/xacml-rust-server.yaml from the Helm chart.
#   sh deploy/render.sh [--check]    with --check, only compares
set -eu
cd "$(dirname "$0")/kubernetes"
new=$(mktemp)
trap 'rm "$new"' EXIT
{
  echo "# Rendered from deploy/helm/xacml-rust-server by deploy/render.sh. Set your image before you apply it."
  helm template xacml-rust-server ../helm/xacml-rust-server --values values.yaml
} > "$new"
if [ "${1:-}" = --check ]; then
  diff xacml-rust-server.yaml "$new" || { echo "Run deploy/render.sh" >&2; exit 1; }
else
  cat "$new" > xacml-rust-server.yaml
fi
