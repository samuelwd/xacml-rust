#!/bin/bash
# Starts real receivers in containers, runs a command with their addresses in
# environment variables, and removes the containers again:
#
#     bash tests/live/run.sh cargo test --features cef,decision,ecs,elasticsearch,leef,ocsf,otlp,splunk,syslog-tls --test live -- --ignored
#
# The containers can only be reached from this machine. Needs Docker, curl, and openssl.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
name=audit-log-live-$$
folder=$(mktemp -d)
containers=()
finish() {
  code=$?
  for one in "${containers[@]}"; do
    [ $code = 0 ] || { echo "== $one"; docker logs --tail 20 "$one"; } 2>&1 | cut -c1-300
    docker rm -f "$one" > /dev/null
  done
  rm -rf "$folder"
}
trap finish EXIT

# start <name> <port> <memory> <docker run arguments>...: starts a container, prints nothing, and
# sets `port` to the port on this machine.
start() {
  local one=$name-$1 inside=$2 memory=$3
  shift 3
  containers+=("$one")
  docker run -d --name "$one" --memory "$memory" -p "127.0.0.1::$inside" -v "$folder:/live" "$@" > /dev/null
  port=$(docker port "$one" "$inside/tcp" | sed 's/.*://')
}

# ready <what> <command>...: waits until the command succeeds.
ready() {
  local what=$1
  shift
  for _ in $(seq 180); do if "$@" > /dev/null 2>&1; then return; fi; sleep 1; done
  echo "$what doesn't answer" >&2
  return 1
}

docker build -q -t audit-log-live-rsyslog --build-arg PACKAGES="rsyslog rsyslog-openssl" - \
  < "$here/syslog.Dockerfile" > /dev/null
docker build -q -t audit-log-live-syslog-ng --build-arg PACKAGES=syslog-ng-core - \
  < "$here/syslog.Dockerfile" > /dev/null
docker build -q -t audit-log-live-ocsf-schema - < "$here/ocsf-schema.Dockerfile" > /dev/null
docker build -q -t audit-log-live-ocsf-server \
  "https://github.com/ocsf/ocsf-server.git#b573f347f5cf2595a3f9ccc529e389458fe6407d" > /dev/null
docker run --rm audit-log-live-ocsf-schema cat /schema.json > "$folder/schema.json"

openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=audit-log test CA" \
  -keyout "$folder/ca.key" -out "$folder/ca.pem" 2> /dev/null
openssl req -newkey rsa:2048 -nodes -subj "/CN=localhost" \
  -keyout "$folder/server.key" -out "$folder/server.csr" 2> /dev/null
openssl x509 -req -days 2 -in "$folder/server.csr" -CA "$folder/ca.pem" -CAkey "$folder/ca.key" -CAcreateserial \
  -extfile <(printf 'subjectAltName=DNS:localhost') -out "$folder/server.pem" 2> /dev/null
cp "$here/rsyslog.conf" "$here/syslog-ng.conf" "$here/collector.yaml" "$folder"
# The receivers run as other users, and must be able to read these files. The keys are only used for
# this run.
chmod 777 "$folder"
chmod 644 "$folder"/*

# Without the setting for the disk, Elasticsearch takes no records on a machine whose disk is nearly
# full.
start elasticsearch 9200 2g -e discovery.type=single-node -e xpack.security.enabled=false \
  -e cluster.routing.allocation.disk.threshold_enabled=false \
  -e "ES_JAVA_OPTS=-Xms512m -Xmx512m" docker.elastic.co/elasticsearch/elasticsearch:9.6.0
export AUDIT_LOG_ELASTICSEARCH=http://127.0.0.1:$port
start collector 4318 512m --user "$(id -u)" otel/opentelemetry-collector-contrib:0.167.0 --config /live/collector.yaml
export AUDIT_LOG_COLLECTOR=http://127.0.0.1:$port
start ocsf 8080 2g -e SCHEMA_FILE=/live/schema.json audit-log-live-ocsf-server
export AUDIT_LOG_OCSF=http://127.0.0.1:$port
start rsyslog 6514 256m audit-log-live-rsyslog rsyslogd -n -f /live/rsyslog.conf -i /tmp/rsyslog.pid
export AUDIT_LOG_RSYSLOG=localhost:$port
start syslog-ng 6514 256m audit-log-live-syslog-ng syslog-ng -F --no-caps -f /live/syslog-ng.conf \
  --persist-file /tmp/persist --pidfile /tmp/pid --control /tmp/control
export AUDIT_LOG_SYSLOG_NG=localhost:$port
export AUDIT_LOG_FOLDER=$folder

ready Elasticsearch curl -fsS "$AUDIT_LOG_ELASTICSEARCH/_cluster/health?wait_for_status=yellow"
# Elasticsearch installs its own templates after it starts. Without them, an address is indexed as
# text.
ready "Elasticsearch's template for logs" curl -fsS "$AUDIT_LOG_ELASTICSEARCH/_index_template/logs"
ready "the OCSF server" curl -fsS "$AUDIT_LOG_OCSF/api/version"
ready "the Collector" curl -sS "$AUDIT_LOG_COLLECTOR/"
for address in "$AUDIT_LOG_RSYSLOG" "$AUDIT_LOG_SYSLOG_NG"; do
  ready syslog bash -c "openssl s_client -connect $address -CAfile $folder/ca.pem -verify_return_error < /dev/null"
done
"$@"
