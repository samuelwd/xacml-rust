#!/bin/sh
# Creates a CA, a server certificate, and a token for the examples and tests. Use your own in production.
#   sh keys.sh <folder of the server> <folder of the client> <host name>...
set -eu
server=$1 client=$2
shift 2
if [ -e "$server/tokens" ]; then exit 0; fi
names=
for name in "$@"; do names="$names,DNS:$name"; done
work=$(mktemp -d)
trap 'rm -r "$work"' EXIT
cd "$work"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 365 -subj "/CN=Example CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" \
  -keyout ca.key -out ca.crt 2>/dev/null
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 365 -subj "/CN=$1" \
  -CA ca.crt -CAkey ca.key -addext "basicConstraints=critical,CA:FALSE" -addext "keyUsage=critical,digitalSignature" \
  -addext "extendedKeyUsage=serverAuth" -addext "subjectAltName=${names#,}" \
  -keyout tls.key -out tls.crt 2>/dev/null
token=$(openssl rand -hex 32)
echo "$token" > token
echo "app $token" > tokens
# The server and the client run as other users than this script.
chmod 444 ca.crt tls.crt token tls.key tokens
cp ca.crt token "$client/"
cp tls.crt tls.key "$server/"
# Copied last, because the file tokens shows that all files are there.
cp tokens "$server/"
