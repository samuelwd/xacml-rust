#!/bin/bash
# Tests the chart and the manifests on a new kind cluster, which it deletes at the end.
#   bash deploy/test/kubernetes.sh <image> [<restarts under load, 2 by default>]
# Needs Docker, openssl, and kind, kubectl, helm, and kubeconform from tools.sh on the PATH.
set -euo pipefail
cd "$(dirname "$0")/../.."
image=$1
restarts=${2:-2}
chart=deploy/helm/xacml-rust-server
cluster=xacml-test-$$
python=python:3.14-slim-trixie
node=kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5
work=$(mktemp -d)
export KUBECONFIG=$work/kubeconfig
finish() {
  code=$?
  if [ "$code" != 0 ] && [ -s "$KUBECONFIG" ]; then
    kubectl get pods,events -A 2>&1 | tail -40 || true
    kubectl logs -n pdp -l app.kubernetes.io/name=xacml-rust-server --tail 20 --prefix 2>&1 || true
    kubectl logs -n pdp siem --tail 20 2>&1 || true
    cat "$work/decisions" 2> /dev/null || true
  fi
  kind delete cluster --name "$cluster" > "$work/said" 2>&1 || cat "$work/said"
  rm -r "$work"
  exit "$code"
}
trap finish EXIT
fail() { echo "FAILED: $*" >&2; exit 1; }
# quietly <command>...: shows the command's output only if the command fails
quietly() { "$@" > "$work/said" 2>&1 || { cat "$work/said"; fail "$*"; }; }
is() { [ "$2" = "$3" ] || fail "$1: '$2', not '$3'"; echo "ok: $1"; }
# until_is <what> <expected> <command>...: waits for up to 2 minutes
until_is() {
  local what=$1 expected=$2 now= end=$((SECONDS + 120))
  shift 2
  until now=$("$@"); [ "$now" = "$expected" ]; do
    [ $SECONDS -lt $end ] || fail "$what: '$now', not '$expected', after 2 minutes"
    sleep 2
  done
  echo "ok: $what"
}

echo "== Files"
helm lint --strict --quiet "$chart" --values deploy/kubernetes/values.yaml
sh deploy/render.sh --check
everything=(--set autoscaling.enabled=true --set metrics.enabled=true --set tls.clientCASecret=ca
  --set policies.referencesConfigMap=references
  --set 'networkPolicy.metrics[0].namespaceSelector.matchLabels.name=monitoring' --set settings.budget=20000000)
helm template test "$chart" --values deploy/kubernetes/values.yaml "${everything[@]}" > "$work/everything.yaml"
kubeconform -strict -summary -kubernetes-version 1.37.0 deploy/kubernetes/{xacml-rust-server,sidecar}.yaml "$work/everything.yaml"
grep -q 'value: "20000000"' "$work/everything.yaml" || fail "a large number"
refuses() {
  local message=$1
  shift
  if helm template test "$chart" "$@" > /dev/null 2> "$work/error"; then fail "no error: $message"; fi
  grep -q -- "$message" "$work/error" || fail "another error than '$message': $(cat "$work/error")"
}
some=(--set image.repository=server --set policies.configMap=policies)
refuses "image.repository is required" --set policies.configMap=policies --set insecure=true
refuses "policies.volume is required" --set image.repository=server --set insecure=true
refuses "policies.configMap: with policies.volume" --set image.repository=server --set insecure=true \
  --set policies.referencesConfigMap=references --set policies.volume.emptyDir.medium=Memory
refuses "tls.secret is required" "${some[@]}"
refuses "need tls.secret" "${some[@]}" --set insecure=true --set tokens.secret=tokens
refuses "settings can't have listen" "${some[@]}" --set insecure=true --set settings.listen=0.0.0.0:80
without_tls=("${some[@]}" --set insecure=true)
refuses "settings can't have bugdet" "${without_tls[@]}" --set settings.bugdet=5
refuses "settings can't have socket-mode" "${without_tls[@]}" --set settings.socket-mode=660
refuses "settings.budget must be a whole number" "${without_tls[@]}" --set settings.budget=1.5
refuses "settings.combine is empty" "${without_tls[@]}" --set settings.combine=
refuses "minReplicas is more" "${without_tls[@]}" --set autoscaling.enabled=true --set autoscaling.minReplicas=7
refuses "podDisruptionBudget can't have both" "${without_tls[@]}" --set podDisruptionBudget.minAvailable=1
refuses "settings can't have audit-config" "${without_tls[@]}" --set settings.audit-config=/a
refuses "audit.volume need audit.config" "${without_tls[@]}" --set audit.secret=siem
siem='{"type":"http","url":"https://siem.pdp.svc/","spool":"/audit/data/siem","token":"/audit/secrets/token"}'
siem=(--set-json "audit.config={\"destinations\":[$siem]}")
egress=(--set-json 'networkPolicy.egress=[{"ports":[{"port":443}]}]')
refuses "1 of audit.config is another machine" "${without_tls[@]}" "${siem[@]}" --set audit.secret=siem
# one <members>: the values for one destination
one() { echo "audit.config={\"destinations\":[{$1}]}"; }
refuses "is another machine" "${without_tls[@]}" --set-json "$(one '"type":"http","url":"HTTPS://siem.pdp.svc/"')"
for secret in '"token":"hunter2"' '"header_files":{"x-key":"hunter2"}' '"cert_key":"hunter2"'; do
  refuses "must be names of files" "${without_tls[@]}" "${egress[@]}" \
    --set-json "$(one "\"type\":\"http\",\"url\":\"https://siem.pdp.svc/\",$secret")"
  if grep -q hunter2 "$work/error"; then fail "a secret in an error"; fi
done
refuses "must be names of files" "${without_tls[@]}" --set-json 'audit.config={"destinations":[],"hash_key":"hunter2"}'
refuses "has an @" "${without_tls[@]}" "${egress[@]}" --set-json "$(one '"type":"http","url":"https://a:hunter2@siem.pdp.svc/"')"
if grep -q hunter2 "$work/error"; then fail "a password in an error"; fi
refuses "/audit/secrets/token in audit.config needs" "${without_tls[@]}" "${siem[@]}" "${egress[@]}"
refuses "settings can't have audit-log with" "${without_tls[@]}" "${siem[@]}" "${egress[@]}" --set settings.audit-log=json
refuses "can't be a persistentVolumeClaim" "${without_tls[@]}" "${siem[@]}" "${egress[@]}" --set audit.secret=siem \
  --set audit.volume.persistentVolumeClaim.claimName=audit
refuses "writes to /audit/data/../a" "${without_tls[@]}" \
  --set-json 'audit.config={"destinations":[{"type":"file","path":"/audit/data/../a"}]}'
refuses "which need audit.volume" "${without_tls[@]}" --set-json 'audit.config={"destinations":[{"type":"file","path":"/audit/data/a"}]}'
helm template test "$chart" "${without_tls[@]}" "${siem[@]}" "${egress[@]}" --set audit.secret=siem > "$work/audited.yaml"
kubeconform -strict -summary -kubernetes-version 1.37.0 "$work/audited.yaml"
# 256 MiB for the spool, 4 MiB for other files, and an eighth more
grep -q 'sizeLimit: 306708480$' "$work/audited.yaml" || fail "the size of the volume"
refuses "polices" "${some[@]}" --set insecure=true --set polices.configMap=policies
echo "ok: values that the chart refuses"

echo "== Cluster"
quietly kind create cluster --name "$cluster" --image "$node" --config deploy/test/kind.yaml --wait 120s
docker tag "$image" registry.example.com/xacml-rust-server:0.3.0
docker image inspect "$python" > /dev/null 2>&1 || docker pull --quiet "$python"
# Docker's containerd image store has only one platform of an image, but saves the list of all platforms
# unless the command names one. containerd in the nodes then misses the others. Older versions of Docker
# don't have the option.
platform=()
if docker save --help | grep -q -- --platform; then
  platform=(--platform "linux/$(docker version --format '{{.Server.Arch}}')")
fi
docker save "${platform[@]}" --output "$work/images.tar" registry.example.com/xacml-rust-server:0.3.0 "$python"
quietly kind load image-archive --name "$cluster" "$work/images.tar"
rm "$work/images.tar"
docker rmi registry.example.com/xacml-rust-server:0.3.0 > /dev/null

mkdir "$work/server" "$work/client" "$work/policies"
names=(xacml-rust-server xacml-rust-server.pdp xacml-rust-server.pdp.svc)
sh deploy/compose/keys.sh "$work/server" "$work/client" "${names[@]}"
policy() { sed "s/>read</>$1</" crates/xacml-rust/tests/data/team.xml > "$work/policies/team.xml"; }
put() { kubectl create "$@" --dry-run=client --output yaml | kubectl apply --filename - > /dev/null; }
policy read
for space in pdp plain other; do
  kubectl create namespace "$space"
  kubectl label namespace "$space" pod-security.kubernetes.io/enforce=restricted > /dev/null
  put configmap -n "$space" xacml-policies --from-file "$work/policies"
  put secret tls -n "$space" xacml-tls --cert "$work/server/tls.crt" --key "$work/server/tls.key"
  put secret generic -n "$space" xacml-tokens --from-file "$work/server/tokens"
  put configmap -n "$space" client --from-file deploy/test/client.py
  put secret generic -n "$space" client --from-file "$work/client"
  kubectl apply -n "$space" --filename deploy/test/pods.yaml > /dev/null
done
for space in pdp plain other; do
  kubectl wait -n "$space" --for condition=Ready pod/client --timeout 120s > /dev/null
done
in_client() { local space=$1; shift; kubectl exec -n "$space" client -- "$@"; }
url=https://xacml-rust-server.pdp:8080
ask() { in_client pdp python /script/client.py ask "$url" "$@"; }
# all <team> <action>: prints the distinct answers of all pods of the server
all() {
  local ip
  for ip in $(kubectl get pods -n pdp -l app.kubernetes.io/name=xacml-rust-server \
    --field-selector status.phase=Running --output jsonpath='{.items[*].status.podIP}'); do
    in_client pdp env AT="$ip" python /script/client.py ask "$url" "$@"
  done | sort -u
}

echo "== Chart"
upgrade() {
  helm upgrade --install xacml-rust-server "$chart" -n pdp --values deploy/kubernetes/values.yaml \
    --set settings.watch-interval=1 --wait --timeout 3m "$@" > /dev/null
}
upgrade
is "ready pods" "$(kubectl get deployment -n pdp xacml-rust-server --output jsonpath='{.status.readyReplicas}')" 2
# A Service reaches a pod only some time after the pod is ready.
until_is "a permit" "200 Permit" ask payments read
is "a deny" "$(ask sales read)" "200 Deny"
is "no decision without a token" "$(in_client pdp env TOKEN=none python /script/client.py ask "$url" payments read)" "401 -"
is "nothing from another namespace" "$(in_client other python /script/client.py ask "$url" payments read)" TimeoutError
is "no token of a service account" "$(kubectl get pods -n pdp -l app.kubernetes.io/name=xacml-rust-server \
  --output jsonpath='{.items[*].spec.volumes[*].projected}')" ""
# arenas: prints glibc's arena settings of the server processes
arenas() {
  local on
  for on in $(kind get nodes --name "$cluster"); do
    docker exec "$on" sh -c 'for p in /proc/[0-9]*; do
      if [ "$(readlink "$p/exe")" = /xacml-rust-server ]; then tr "\0" "\n" < "$p/environ"; fi; done' | grep MALLOC || true
  done | sort -u
}
is "the server's arenas of glibc" "$(arenas)" ""

echo "== Changes of mounted files"
policy write
put configmap -n pdp xacml-policies --from-file "$work/policies"
until_is "the new policy in every pod" "200 Permit" all payments write
is "the old one in none" "$(all payments read)" "200 Deny"
echo "<Policy" > "$work/policies/team.xml"
put configmap -n pdp xacml-policies --from-file "$work/policies"
failed() { kubectl logs -n pdp -l app.kubernetes.io/name=xacml-rust-server --tail -1 --prefix \
  | grep ERROR | cut -d' ' -f1 | sort -u | wc -l; }
until_is "a bad policy is an error in every pod" 2 failed
is "every pod keeps the policy before it" "$(all payments write)" "200 Permit"
mkdir "$work/other-server" "$work/other-client"
sh deploy/compose/keys.sh "$work/other-server" "$work/other-client" "${names[@]}"
put secret generic -n pdp xacml-tokens --from-file "$work/other-server/tokens"
until_is "a removed token is refused, even with a bad policy" "401 -" all payments write
put secret generic -n pdp xacml-tokens --from-file "$work/server/tokens"
policy read
put configmap -n pdp xacml-policies --from-file "$work/policies"
until_is "a good policy after a bad one" "200 Permit" all payments read

echo "== Rolling update"
in_client pdp python /script/client.py load "$url" /tmp/stop > "$work/load" &
load=$!
sleep 3
upgrade --set settings.queue=200
for _ in $(seq "$restarts"); do
  kubectl rollout restart -n pdp deployment/xacml-rust-server > /dev/null
  kubectl rollout status -n pdp deployment/xacml-rust-server --timeout 3m > /dev/null
  # Gives the old pods time to end before the next restart.
  sleep 12
done
in_client pdp touch /tmp/stop
wait "$load"
cat "$work/load"
if grep -v ': 200 Permit$' "$work/load"; then fail "requests failed during the update"; fi
echo "ok: an upgrade and $restarts restarts without a failed request"

echo "== Metrics"
# metrics <namespace>: prints whether the client in the namespace can read the metrics of the newest pod
metrics() {
  local ip
  ip=$(kubectl get pods -n pdp -l app.kubernetes.io/name=xacml-rust-server \
    --sort-by .metadata.creationTimestamp --output jsonpath='{.items[-1:].status.podIP}')
  in_client "$1" python -c "import urllib.request as r
try: print('xacml_decisions_total' in r.urlopen('http://$ip:8181/metrics', timeout=5).read().decode())
except OSError as error: print('unreachable')"
}
upgrade --set metrics.enabled=true \
  --set 'networkPolicy.metrics[0].namespaceSelector.matchLabels.kubernetes\.io/metadata\.name=other'
until_is "metrics for the namespace that may read them" True metrics other
is "no metrics for the clients" "$(metrics pdp)" unreachable

echo "== Audit log"
mkdir "$work/siem-server" "$work/siem-client"
sh deploy/compose/keys.sh "$work/siem-server" "$work/siem-client" siem.pdp.svc
put secret generic -n pdp siem-server --from-file "$work/siem-server" --from-file "$work/siem-client/token"
put secret generic -n pdp siem --from-file "$work/siem-client"
put configmap -n pdp siem --from-file deploy/test/siem.py
siem() {
  kubectl apply -n pdp --filename deploy/test/siem.yaml > /dev/null
  kubectl wait -n pdp --for condition=Ready pod/siem --timeout 120s > /dev/null
}
siem
cat > "$work/audit.yaml" <<YAML
audit:
  secret: siem
  config:
    destinations:
      - name: spooled
        type: http
        url: https://siem.pdp.svc:8443/spooled
        lines: true
        ca: /audit/secrets/ca.crt
        token: /audit/secrets/token
        on_full: stop
        spool: /audit/data/spooled
        spool_bytes: 16777216
      - name: direct
        type: http
        url: https://siem.pdp.svc:8443/direct
        lines: true
        ca: /audit/secrets/ca.crt
        token: /audit/secrets/token
        on_full: stop
        queue_records: 5
        batch_records: 1
networkPolicy:
  egress:
    - to: [{ podSelector: { matchLabels: { app: siem } } }]
      ports: [{ port: 8443 }]
    - to: [{ namespaceSelector: { matchLabels: { kubernetes.io/metadata.name: kube-system } } }]
      ports: [{ port: 53, protocol: UDP }, { port: 53, protocol: TCP }]
YAML
upgrade --values "$work/audit.yaml"
# A pod that is stopping still answers for a while, and the old pods have no audit log.
pods() { kubectl get pods -n pdp -l app.kubernetes.io/name=xacml-rust-server --output name | wc -l; }
until_is "the pods before it are gone" 2 pods
decisions() { kubectl exec -n pdp siem -- sort -u "/tmp/$1" 2> "$work/decisions" || true; }
count() { decisions "$1" | wc -l; }
until_is "a permit" "200 Permit" ask payments read
until_is "its record at the receiver" 1 count spooled
until_is "and at the other destination" 1 count direct
decisions spooled > "$work/before"
kubectl delete pod -n pdp siem --now > /dev/null
echo "200 Permit" > "$work/asked"
for ip in $(kubectl get pods -n pdp -l app.kubernetes.io/name=xacml-rust-server --output jsonpath='{.items[*].status.podIP}'); do
  for _ in $(seq 60); do
    answer=$(in_client pdp env AT="$ip" python /script/client.py ask "$url" payments read)
    echo "$answer" >> "$work/asked"
    [ "$answer" != "503 -" ] || break
  done
  is "no decision once a queue of the audit log is full" "$answer" "503 -"
done
ready() { kubectl get deployment -n pdp xacml-rust-server --output jsonpath='{.status.readyReplicas}'; }
until_is "no pod is ready while the receiver is down" "" ready
# This is longer than the liveness probe needs to restart a container.
sleep 80
siem
until_is "both are ready when it's back" 2 ready
restarts() { kubectl get pods -n pdp -l app.kubernetes.io/name=xacml-rust-server \
  --output jsonpath='{.items[*].status.containerStatuses[*].restartCount}'; }
is "none was restarted" "$(restarts)" "0 0"
arrived() { decisions spooled | sort -u - "$work/before" | wc -l; }
until_is "every decision has its record at the receiver" "$(grep -c '^200' "$work/asked")" arrived

echo "== A spool on a volume that is mounted again"
# Kubernetes applies fsGroup to a volume of the type "local", but not to hostPath, the default type.
kubectl apply -n pdp --filename - > /dev/null <<YAML
apiVersion: v1
kind: PersistentVolumeClaim
metadata: { name: audit, annotations: { volumeType: local } }
spec: { accessModes: [ReadWriteOnce], resources: { requests: { storage: 32Mi } } }
YAML
server=deployment/xacml-rust-server
scale() {
  kubectl scale -n pdp "$server" --replicas "$1" > /dev/null
  until_is "pods: $1" "$1" pods
  kubectl rollout status -n pdp "$server" --timeout 2m > /dev/null
}
# Leaves out the destination that has no spool. With "stop", it would prevent every decision while
# the receiver is down.
sed '/- name: direct/,/batch_records/d' "$work/audit.yaml" > "$work/spooled.yaml"
upgrade --values "$work/spooled.yaml"
scale 0
kubectl patch -n pdp "$server" --patch '{"spec": {"template": {"spec": {"volumes":
  [{"name": "audit-data", "emptyDir": null, "persistentVolumeClaim": {"claimName": "audit"}}]}}}}' > /dev/null
kubectl delete pod -n pdp siem --now > /dev/null
scale 1
is "the volume's type" "$(kubectl get pv --output jsonpath='{.items[*].spec.local.path}' | wc -w)" 1
for _ in 1 2 3; do until_is "a permit without the receiver" "200 Permit" ask payments read; done
scale 0
scale 1
siem
until_is "a new pod sends the records of the one before it" 3 count spooled
upgrade

echo "== Policies for references, without TLS"
cat > "$work/all.xml" <<XML
<PolicySet xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" PolicySetId="urn:example:all" Version="1.0"
    PolicyCombiningAlgId="urn:oasis:names:tc:xacml:3.0:policy-combining-algorithm:deny-unless-permit">
  <Target/>
  <PolicyIdReference>urn:example:team-policy</PolicyIdReference>
</PolicySet>
XML
mkdir "$work/roots" "$work/references"
cp "$work/all.xml" "$work/roots/"
cp "$work/policies/team.xml" "$work/references/shared.xml"
# As in docs/deployment.md. With "apply", the key of a deleted file would stay in the ConfigMap.
update() {
  kubectl create configmap "$1" --from-file "$work/$1/" --dry-run=client -o yaml | kubectl replace -n other -f - > /dev/null
}
roots() { update roots; }
references() { update references; }
kubectl create configmap -n other roots --from-file "$work/roots/" > /dev/null
kubectl create configmap -n other references --from-file "$work/references/" > /dev/null
cat > "$work/values.yaml" <<YAML
image: { repository: registry.example.com/xacml-rust-server }
insecure: true
replicas: 1
settings: { budget: 20000000, audit-log: json, combine: deny-overrides, watch-interval: 1 }
policies: { configMap: roots, referencesConfigMap: references }
metrics: { enabled: true }
networkPolicy: { metrics: [{ podSelector: {} }] }
YAML
helm install pdp "$chart" -n other --values "$work/values.yaml" --wait --timeout 3m > /dev/null
pdp() { in_client other python /script/client.py ask http://pdp-xacml-rust-server:8080 "$@"; }
until_is "a permit of a policy in references" "200 Permit" pdp payments read
is "a deny" "$(pdp sales read)" "200 Deny"
effects() { kubectl logs -n other deployment/pdp-xacml-rust-server | grep '"type":"access.request.decide"' \
  | grep -o '"effect":"[a-z]*"' | cut -d'"' -f4 | xargs; }
until_is "both in the audit log" "permit deny" effects
# has_failed: prints 1 if the last load of the policies failed, and 0 otherwise
has_failed() {
  local ip
  ip=$(kubectl get pods -n other -l app.kubernetes.io/instance=pdp --output jsonpath='{.items[0].status.podIP}')
  in_client other python -c "import urllib.request as r
text = r.urlopen('http://$ip:8181/metrics', timeout=5).read().decode()
print(*[line[-1] for line in text.splitlines() if line.startswith('xacml_last_load_failed{part=\"policies\"}')])"
}
deny() {
  sed "s/urn:example:team-policy/urn:example:$1/; s/Effect=\"Permit\"/Effect=\"Deny\"/" crates/xacml-rust/tests/data/team.xml
}
# The second ConfigMap is mounted inside the folder of the first, which Kubernetes replaces at each
# change.
for round in 1 2 3; do
  deny stop > "$work/roots/stop.xml"
  roots
  until_is "$round: a new root policy that denies" "200 Deny" pdp payments read
  rm "$work/roots/stop.xml"
  roots
  until_is "$round: its file is deleted" "200 Permit" pdp payments read
  deny no-access > "$work/references/no-access.xml"
  references
  sed 's|</PolicySet>|<PolicyIdReference>urn:example:no-access</PolicyIdReference></PolicySet>|
    s/deny-unless-permit/deny-overrides/' "$work/all.xml" > "$work/roots/all.xml"
  roots
  until_is "$round: a new reference that denies" "200 Deny" pdp payments read
  cp "$work/all.xml" "$work/roots/all.xml"
  roots
  until_is "$round: nothing refers to it" "200 Permit" pdp payments read
  policy write
  cp "$work/policies/team.xml" "$work/references/shared.xml"
  references
  until_is "$round: a changed reference" "200 Permit" pdp payments write
  is "$round: not the one before" "$(pdp payments read)" "200 Deny"
  rm "$work/references/"*.xml
  references
  until_is "$round: a deleted reference is a failed load" 1 has_failed
  is "$round: the policies before it stay" "$(pdp payments write)" "200 Permit"
  policy read
  cp "$work/policies/team.xml" "$work/references/shared.xml"
  references
  until_is "$round: the reference is back" "200 Permit" pdp payments read
  is "$round: no failed load" "$(has_failed)" 0
done
for values in "$chart"/sizes/*.yaml; do
  size=$(basename "$values" .yaml)
  helm upgrade pdp "$chart" -n other --values "$work/values.yaml" --values "$values" --wait --timeout 3m > /dev/null
  is "$size: the limit" "$(kubectl get deployment -n other pdp-xacml-rust-server \
    --output jsonpath='{.spec.template.spec.containers[0].resources.limits.memory}')" "${size%g}Gi"
  until_is "$size: its arenas" "$(sed -n 's/^mallocArenaMax: /MALLOC_ARENA_MAX=/p' "$values")" arenas
  until_is "$size: a permit" "200 Permit" pdp payments read
done
kubectl apply -n plain --validate=strict --dry-run=server --filename "$work/everything.yaml" > /dev/null
echo "ok: the API server accepts every object of the chart"

echo "== Plain manifests"
kubectl apply -n plain --validate=strict --filename deploy/kubernetes/xacml-rust-server.yaml
kubectl rollout status -n plain deployment/xacml-rust-server --timeout 3m > /dev/null
until_is "a permit" "200 Permit" in_client plain python /script/client.py ask https://xacml-rust-server:8080 payments read

echo "== Sidecar"
# sidecar <patch> <url>: prints the decision that the application gets
sidecar() {
  sed "s|registry.example.com/app:1.0|$python|; s|# Your application.*|command: [sleep, infinity]|" \
    deploy/kubernetes/sidecar.yaml > "$work/sidecar.yaml"
  kubectl patch --local --filename "$work/sidecar.yaml" --patch "$1" --output yaml \
    | kubectl apply -n other --validate=strict --filename - > /dev/null
  kubectl wait -n other --for condition=Ready pod/app-with-pdp --timeout 120s > /dev/null
  kubectl exec -i -n other app-with-pdp -c app -- python - ask "$2" payments read < deploy/test/client.py
  kubectl delete pod -n other app-with-pdp > /dev/null
}
is "a permit over the loopback address" "$(sidecar '{}' http://127.0.0.1:8080)" "200 Permit"
is "a permit over a Unix socket" "$(sidecar "$(cat deploy/kubernetes/sidecar-socket.yaml)" unix:/run/xacml/pdp.sock)" \
  "200 Permit"
echo "All passed"
