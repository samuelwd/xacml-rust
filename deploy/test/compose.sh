#!/bin/sh
# Starts the Compose example as its first lines describe, asks for decisions, and removes the
# example.
set -eu
cd "$(dirname "$0")/../.."
compose() { docker compose --project-name "xacml-example-test-$$" --file deploy/compose/compose.yaml "$@"; }
policy=deploy/compose/policies/team.xml
work=$(mktemp -d)
cp "$policy" "$work/"
finish() {
  code=$?
  if [ "$code" != 0 ]; then compose logs --tail 20 || true; fi
  cp "$work/team.xml" "$policy"
  compose down --volumes > "$work/said" 2>&1 || cat "$work/said"
  rm -r "$work"
  exit "$code"
}
trap finish EXIT
status() { curl --silent --output /dev/null --write-out '%{http_code}' "http://127.0.0.1:8000/report?user=$1"; }
is() { [ "$2" = "$3" ] || { echo "FAILED: $1: $2, not $3" >&2; exit 1; }; echo "ok: $1"; }
# arenas <container>: prints glibc's arena setting of the server process. The image has no shell to
# ask.
arenas() {
  docker run --rm --network none --cap-add SYS_PTRACE --pid "container:$1" \
    "$(sed -n 's/.*image: &python //p' deploy/compose/compose.yaml)" \
    python -c 'print(open("/proc/1/environ").read().replace("\0", "\n"))' | grep MALLOC || true
}

compose up --build --detach --wait
is "the server's arenas of glibc" "$(arenas "$(compose ps --quiet pdp)")" ""
is "alice gets the report" "$(status alice)" 200
is "bob doesn't" "$(status bob)" 403
sed 's/>payments</>sales</' "$work/team.xml" > "$policy"
tries=0
until [ "$(status bob)" = 200 ] || [ "$tries" = 20 ]; do tries=$((tries + 1)); sleep 1; done
is "bob gets it after a change of the policy" "$(status bob)" 200
is "alice doesn't" "$(status alice)" 403
compose stop pdp > "$work/said" 2>&1 || { cat "$work/said"; exit 1; }
is "nobody gets it without the server" "$(status bob)" 403
compose --env-file deploy/sizes/1g.env up --detach --wait
is "bob gets it from a server with 1 GiB" "$(status bob)" 200
is "its arenas" "$(arenas "$(compose ps --quiet pdp)")" MALLOC_ARENA_MAX=2
is "its limits" "$(docker inspect "$(compose ps --quiet pdp)" --format '{{.HostConfig.Memory}} {{.HostConfig.NanoCpus}}')" \
  "1073741824 1000000000"
