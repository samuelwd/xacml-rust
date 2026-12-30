#!/bin/sh
# Tests an image: its files, its user, and decisions with the options of docs/deployment.md.
#   sh deploy/test/image.sh <image> [fips]
# Add `fips` to test an image that was built from Dockerfile.fips. The list of files isn't
# checked then.
# Needs Docker, curl, and openssl.
set -eu
cd "$(dirname "$0")/../.."
image=$1
fips=${2:-}
work=$(mktemp -d)
name=xacml-image-test-$$
finish() {
  code=$?
  if [ "$code" != 0 ]; then docker logs "$name" 2>&1 | tail -20 || true; fi
  docker rm --force "$name" > /dev/null 2>&1 || true
  rm -r "$work"
  exit "$code"
}
trap finish EXIT
fail() { echo "FAILED: $*" >&2; exit 1; }
is() { [ "$2" = "$3" ] || fail "$1: '$2', not '$3'"; echo "ok: $1"; }

mkdir "$work/policies" "$work/server" "$work/client"
cp crates/xacml-rust/tests/data/team.xml "$work/policies/"
chmod -R a+rX "$work"
sh deploy/compose/keys.sh "$work/server" "$work/client" localhost

if [ -z "$fips" ]; then
# Docker adds empty files and folders for its mounts, which this list leaves out.
docker create --name "$name" "$image" > /dev/null
docker export "$name" | tar -tf - | grep -v '/$' \
  | grep -vxE '\.dockerenv|dev/console|etc/(hostname|hosts|mtab|resolv\.conf)' | LC_ALL=C sort > "$work/files"
docker rm "$name" > /dev/null
cat > "$work/expected" <<FILES
LICENSE
NOTICE
etc/os-release
etc/ssl/certs/ca-certificates.crt
etc/xacml-rust-server.conf
licenses/ca-certificates
licenses/glibc
var/lib/dpkg/status.d/ca-certificates
var/lib/dpkg/status.d/libc6
xacml-rust-server
FILES
diff "$work/expected" "$work/files" || fail "the image has other files"
echo "ok: files"
fi
is "user" "$(docker inspect --format '{{.Config.User}}' "$image")" 65532:65532
echo "size: $(docker inspect --format '{{.Size}} bytes, {{.Architecture}}' "$image")"

start() {
  docker run --detach --name "$name" --read-only --cap-drop ALL --security-opt no-new-privileges --memory 2g --cpus 2 \
    -p 127.0.0.1::8080 -v "$work/policies:/policies:ro" "$@" "$image" > /dev/null
  tries=0
  until [ "$(docker inspect --format '{{.State.Health.Status}}' "$name")" = healthy ]; do
    tries=$((tries + 1))
    [ "$tries" -lt 60 ] || fail "not healthy after 60 seconds"
    sleep 1
  done
  port=$(docker port "$name" 8080/tcp | sed 's/.*://')
}
stop() {
  docker stop --time 10 "$name" > /dev/null
  is "exit code after SIGTERM" "$(docker inspect --format '{{.State.ExitCode}}' "$name")" 0
  docker rm "$name" > /dev/null
}
# ask <URL> <team> [option of curl...]: the status and the decision
ask() {
  url=$1 team=$2
  shift 2
  curl --silent --output "$work/answer" --write-out '%{http_code} ' "$url/pdp" "$@" \
    -H 'Content-Type: application/xacml+json' --data "{\"Request\": {
      \"AccessSubject\": [{\"Attribute\": [{\"AttributeId\": \"urn:example:team\", \"Value\": \"$team\"}]}],
      \"Action\": [{\"Attribute\": [{\"AttributeId\": \"urn:oasis:names:tc:xacml:1.0:action:action-id\",
        \"Value\": \"read\"}]}]}}"
  sed -n 's/.*"Decision": *"\([A-Za-z]*\)".*/\1/p' "$work/answer"
}
# arenas <container>: prints glibc's arena setting of the server process. The image has no shell to ask.
arenas() {
  docker run --rm --network none --cap-add SYS_PTRACE --pid "container:$1" \
    "$(sed -n 's/.*image: &python //p' deploy/compose/compose.yaml)" \
    python -c 'print(open("/proc/1/environ").read().replace("\0", "\n"))' | grep MALLOC || true
}

start -e XACML_SERVER_INSECURE_LISTEN=true
is "the server's arenas of glibc" "$(arenas "$name")" ""
docker logs "$name" 2>&1 | grep -q "uses AWS-LC's FIPS module" && says=fips || says=
is "FIPS mode in the log" "$says" "$fips"
is "decision without TLS" "$(ask "http://127.0.0.1:$port" payments)" "200 Permit"
is "decision for another team" "$(ask "http://127.0.0.1:$port" sales)" "200 Deny"
stop

start -v "$work/server:/keys:ro" -e XACML_SERVER_TLS_CERT=/keys/tls.crt -e XACML_SERVER_TLS_KEY=/keys/tls.key \
  -e XACML_SERVER_TOKENS=/keys/tokens
token=$(cat "$work/client/token")
is "decision with a token" "$(ask "https://localhost:$port" payments --cacert "$work/client/ca.crt" \
  -H "Authorization: Bearer $token")" "200 Permit"
is "no decision without a token" "$(ask "https://localhost:$port" payments --cacert "$work/client/ca.crt")" "401 "
stop

for size in deploy/sizes/*.env; do
  start -e XACML_SERVER_INSECURE_LISTEN=true --env-file "$size"
  is "its arenas" "$(arenas "$name")" "$(grep MALLOC "$size" || true)"
  is "decision with $size" "$(ask "http://127.0.0.1:$port" payments)" "200 Permit"
  stop
done

if docker run --rm --read-only --cap-drop ALL -v "$work/policies:/policies:ro" "$image" > "$work/log" 2>&1; then
  fail "it starts without TLS and without --insecure-listen"
fi
grep -q insecure-listen "$work/log" || fail "another error: $(cat "$work/log")"
echo "ok: refuses to start without TLS"
