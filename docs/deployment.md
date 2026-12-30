# Deployment

Docker, Docker Compose, and Kubernetes setups for [`xacml-rust-server`](server.md). There is no published image: [build it](#image) first.

- [Image](#image)
- [Docker Compose](#docker-compose)
- [Helm chart](#helm-chart)
- [Sizes](#sizes)
- [Policies in Kubernetes](#policies-in-kubernetes)
- [Audit log in Kubernetes](#audit-log-in-kubernetes)
- [Updates and shutdown](#updates-and-shutdown)
- [Manifests without Helm](#manifests-without-helm)
- [Sidecar](#sidecar)
- [Tests](#tests)

## Image

Requires Docker 23.0 or later.

```sh
git clone https://github.com/samuelwd/xacml-rust.git
cd xacml-rust
docker build -f crates/xacml-rust-server/Dockerfile -t xacml-rust-server .
mkdir -p policies
cp crates/xacml-rust/tests/data/team.xml policies/
docker run --read-only --cap-drop ALL --memory 2g --cpus 2 -p 127.0.0.1:8080:8080 \
  -v "$PWD/policies:/policies:ro" -e XACML_SERVER_INSECURE_LISTEN=true xacml-rust-server
```

Then [request a decision](server.md#request-a-decision).

- **Platforms:** x86_64 and arm64. `docker build --platform linux/arm64` on an x86_64 machine cross-compiles, and doesn't need emulation.
- **Contents:** about 14 MB: the program, which is static and includes glibc, its settings file, the CA certificates of Debian, and licenses. There's no shell, no policy, and no secret.
- **User:** 65532, who must be able to read `/policies` and the files with keys and tokens. The server writes no files, except for a [Unix socket](server.md#unix-socket), and files and spools of the [audit log](audit-log.md#destinations).
- **Address:** The server listens on port 8080 of all addresses of the container, so it needs [TLS](server.md#tls) or `--insecure-listen`. In this example, only the same machine can reach the published port. If browsers run on that machine, set [`--allowed-host`](server.md#host-names).
- **Health check:** `HEALTHCHECK` runs `/xacml-rust-server --health-check live`, which asks the [admin listener](server.md#admin-listener) on `127.0.0.1:8181` in the container if the server runs. `ready` instead of `live` also fails while a receiver of the [audit log](audit-log.md#when-records-cant-be-written) with `stop` is down. Some orchestrators replace a container then, which doesn't help. The health check doesn't see options that you add to the `docker run` command.
- **Settings:** `/etc/xacml-rust-server.conf`, which `XACML_SERVER_CONFIG` names, has `policies = /policies`, `listen = 0.0.0.0:8080`, and `admin-listen = 127.0.0.1:8181`. Mount your own [settings file](server.md#settings) in its place, or change single settings with variables.
- **Reload:** Send `SIGHUP` with `docker kill --signal HUP <container>`, or set `--watch-interval`.
- **Memory and CPUs:** 2 GiB is for 2 CPUs. Without `--cpus`, the server has a thread for each CPU, at most 4, and needs 3 GiB. See [Sizes](#sizes) and [Memory](server.md#memory).

Vulnerability scanners and SBOM tools find the crates in the program, and glibc in `/var/lib/dpkg/status.d`. The CI job makes an SBOM in SPDX format for each platform. To make one yourself, run `sh deploy/test/sbom.sh xacml-rust-server sbom.spdx.json`.

For fixes in glibc or a crate, or newer CA certificates, run `git pull` and build the image again.

For FIPS mode, build [`Dockerfile.fips`](fips.md#image).

## Docker Compose

[`deploy/compose`](../deploy/compose/compose.yaml) has the server and a Python application that requests a decision before it shows a report:

```sh
docker compose -f deploy/compose/compose.yaml up --build --detach --wait
curl 'http://127.0.0.1:8000/report?user=alice'    # the report
curl 'http://127.0.0.1:8000/report?user=bob'      # forbidden
docker compose -f deploy/compose/compose.yaml down --volumes
```

- The application uses TLS and a [token](server.md#bearer-tokens). A third container makes both at the first start. In production, mount your own files.
- Only the application can reach the server, over a network without access to others.
- The server reloads `deploy/compose/policies` within a few seconds after a change.
- For a container with 1 or 4 GiB of memory, add `--env-file deploy/sizes/1g.env` or `4g.env` before `up`. See [Sizes](#sizes).

## Helm chart

The chart is in [`deploy/helm/xacml-rust-server`](../deploy/helm/xacml-rust-server/values.yaml). It needs Kubernetes 1.29 or later.

1. Push the image to a registry that your cluster can pull from:

   ```sh
   docker tag xacml-rust-server registry.example.com/xacml-rust-server:0.3.0
   docker push registry.example.com/xacml-rust-server:0.3.0
   ```

2. Create a ConfigMap with the policies, and Secrets with the certificate and the [tokens](server.md#bearer-tokens). The certificate must have the host name of the URL in step 3, such as `xacml-rust-server.default.svc`. The key in the Secret must be `tokens`.

   ```sh
   kubectl create configmap xacml-policies --from-file policies/
   kubectl create secret tls xacml-tls --cert server.pem --key server-key.pem
   kubectl create secret generic xacml-tokens --from-file tokens=tokens.txt
   ```

3. Install the chart:

   ```sh
   helm install xacml-rust-server deploy/helm/xacml-rust-server \
     --set image.repository=registry.example.com/xacml-rust-server \
     --set policies.configMap=xacml-policies \
     --set tls.secret=xacml-tls \
     --set tokens.secret=xacml-tokens
   ```

Clients in the namespace `default` then request decisions from `https://xacml-rust-server.default.svc:8080/pdp`.

| Value | Meaning | Default |
|---|---|---|
| `image.repository` | Required | None |
| `image.tag`, `image.digest` | Version of the image. A digest replaces the tag. | `appVersion` of the chart |
| `image.pullPolicy`, `imagePullSecrets` | As in a [pod](https://kubernetes.io/docs/concepts/containers/images/) | `IfNotPresent`, none |
| `policies.configMap` | Name of a [ConfigMap](#policies-in-kubernetes) with the policies | None |
| `policies.referencesConfigMap` | Name of a second ConfigMap, with the policies for [references](#policies-in-kubernetes). Requires `policies.configMap`. | None |
| `policies.volume` | Another volume source with the policies, and those for references in its folder `references`. This or `policies.configMap` is required. | None |
| `tls.secret` | Name of a Secret with `tls.crt` and `tls.key` | None |
| `tls.clientCASecret` | Name of a Secret with `ca.crt`, for [client certificates](server.md#client-certificates) | None |
| `tokens.secret` | Name of a Secret with the file of `--tokens` in the key `tokens` | None |
| `insecure` | Starts without TLS | `false` |
| `settings` | Other [settings](server.md#settings) by their option names, such as `combine: deny-overrides` or `audit-log: json`. Separate the values of an option that can be repeated with `:`, and those of `audit-attribute` with `,`. | `watch-interval: 10`, `shutdown-delay: 5`, `shutdown-timeout: 5` |
| `replicas` | Number of pods, spread over the nodes | `2` |
| `autoscaling.enabled` | HorizontalPodAutoscaler for the CPU, instead of `replicas` | `false` |
| `autoscaling.minReplicas`, `autoscaling.maxReplicas` | Its numbers of pods | `2`, `6` |
| `autoscaling.targetCPUUtilizationPercentage` | CPU use at which it adds pods, in percent of the CPU request | `70` |
| `podDisruptionBudget.maxUnavailable` | Pods that a drain of nodes can stop at once. To set `minAvailable`, set this to `null`. | `1` |
| `service.type`, `service.port`, `service.annotations` | The Service | `ClusterIP`, `8080`, none |
| `audit.config` | [Destinations of the audit log](#audit-log-in-kubernetes), and the other members of its file | None |
| `audit.secret` | Name of a Secret with tokens, keys, and CA certificates for them | None |
| `audit.volume` | Volume source for spools, files, and refused records | An `emptyDir` for spools and refused records |
| `metrics.enabled` | Opens the [admin listener](server.md#admin-listener) on port 8181 of the pods | `false` |
| `networkPolicy.enabled` | Creates a NetworkPolicy. The cluster needs a network plugin that enforces it. | `true` |
| `networkPolicy.clients` | Who can request decisions, as a [`from` list](https://kubernetes.io/docs/concepts/services-networking/network-policies/) | All pods in the namespace |
| `networkPolicy.metrics` | Who can reach port 8181 | Nobody |
| `networkPolicy.egress` | What the pods can connect to, as [`egress` rules](https://kubernetes.io/docs/concepts/services-networking/network-policies/) | Nothing |
| `resources` | Requests and limits of the container. The server has a decision thread for each CPU in the limit, at most 4. For more, set `threads` in `settings`. | Requests of 250m and 256Mi, limits of 2 and 2Gi |
| `mallocArenaMax` | `MALLOC_ARENA_MAX`, which [limits the memory that glibc keeps](server.md#memory) | Not set |
| `podLabels`, `podAnnotations`, `nodeSelector`, `tolerations`, `affinity`, `priorityClassName` | As in a pod | None |

Pass secrets by the name of a Secret. Unknown values and settings are errors.

- The pods run under the [Pod Security Standard](https://kubernetes.io/docs/concepts/security/pod-security-standards/) `restricted`, without a service account token.
- The NetworkPolicy has no effect if your network plugin doesn't enforce network policies.
- The probes run `/xacml-rust-server --health-check` with `ready` for the readiness probe and `live` for the others, so a receiver that is down never restarts a pod. They ask from inside the container, so the admin listener stays on the loopback address of the pod.
- With `metrics.enabled`, anyone who can reach port 8181 can also reload the policies. Name your monitoring in `networkPolicy.metrics`.
- With `audit-log` in `settings`, the [audit log](audit-log.md) goes to the standard output of the pods, and the log to standard error. Let the log collector of your cluster forward it, or set [`audit.config`](#audit-log-in-kubernetes).
- If clients connect through a proxy or a service mesh, they share its address. Raise `connections-per-address` in `settings`.

## Sizes

Settings for containers with 1, 2, and 4 GiB of memory. 2 GiB is the default of the chart and of the Compose example, with the server's default settings.

| Memory | CPUs | Settings | Decisions at once | Connections | Largest request | Highest memory use |
|---|---|---|---|---|---|---|
| 1 GiB | 1 | `threads=1`, `MALLOC_ARENA_MAX=2` | 1 | 256 | 1 MiB | 515 MiB |
| 2 GiB | 2 | Defaults | 2 | 256 | 1 MiB | 1,396 MiB |
| 4 GiB | 4 | `threads=4`, `connections=512`, `queue=512`, `request-limits=document_bytes=2097152` | 4 | 512 | 2 MiB | 2,404 MiB |

"Highest memory use" is for the attack in [Memory](server.md#memory) with an audit log, at these limits.

Each size has a file for Helm, and one for Docker and Compose:

```sh
helm install xacml-rust-server deploy/helm/xacml-rust-server \
  --values deploy/helm/xacml-rust-server/sizes/4g.yaml --values my-values.yaml
docker compose --env-file deploy/sizes/4g.env -f deploy/compose/compose.yaml up --build --detach --wait
docker run --env-file deploy/sizes/4g.env --memory 4g --cpus 4 ...
```

`my-values.yaml` has the image, policies, and Secrets from step 3 of [Helm chart](#helm-chart).

- **1 GiB:** for a sidecar, a test environment, or few clients. Keep `MALLOC_ARENA_MAX`: without it, the attack exceeded 1 GiB and the kernel stopped the server. It takes the same requests as 2 GiB, but evaluates one at a time: a request that takes [`budget`](server.md#settings) steps holds up all others until it ends.
- **2 GiB:** for most uses. For more requests, add pods: with several, an update or a lost node doesn't stop decisions. One client with slow requests can use both threads. With 3 or more, it gets at most all but one while others wait.
- **4 GiB:** for more than 256 connections, or requests of more than 1 MiB.
- **If clients get status 503:** `xacml_http_responses_total{code="503"}` counts them. If the CPU is at its limit, add pods or CPUs, and set `threads` to the number of CPUs. If it isn't, one client has [its share of the queue](server.md#limits): raise `queue`. If connections are closed, raise `connections-per-address` for clients behind a proxy, and `connections`.
- **For other settings,** add up the [memory that they need](server.md#memory), multiply by 1.5 without `MALLOC_ARENA_MAX=2`, and add the memory for the policies. Measure your own policies: a large set can need more.

## Policies in Kubernetes

Each key of the ConfigMap in `policies.configMap` is the name of a file with a root policy. Put the policies for [references](server.md#policies) in a second ConfigMap, because a key can't contain `/`:

```sh
kubectl create configmap xacml-policies --from-file policies/
kubectl create configmap xacml-references --from-file policies/references/
```

```yaml
policies:
  configMap: xacml-policies
  referencesConfigMap: xacml-references    # mounted at /policies/references
```

`--from-file` skips subfolders without a message.

> **Warning:** Don't mount policies with `items`. Kubernetes leaves out every key that `items` doesn't list. A new `Deny` policy is then never loaded, the server logs nothing, and `xacml_last_load_failed` stays 0. If a listed key is missing from the ConfigMap, Kubernetes stops updating the volume.

A ConfigMap has at most 1 MiB. Use another volume for more, such as a `persistentVolumeClaim`.

To change the policies, check them and change the ConfigMaps, the one for references first:

```sh
xacml-rust check --policies policies
kubectl create configmap xacml-references --from-file policies/references/ --dry-run=client -o yaml | kubectl replace -f -
kubectl create configmap xacml-policies --from-file policies/ --dry-run=client -o yaml | kubectl replace -f -
```

> **Warning:** Don't use `kubectl apply` here. It keeps the keys of deleted files if the ConfigMap was made with `kubectl create`, so a deleted `Permit` policy stays in use.

- Kubernetes changes the files in the pods [after up to a minute or more](https://kubernetes.io/docs/concepts/configuration/configmap/#mounted-configmaps-are-updated-automatically). The server reloads them after two checks, `watch-interval` seconds apart. Until then, some pods can use the old policies and some the new ones.
- Kubernetes replaces all files of a ConfigMap at once, but not both ConfigMaps. A policy that refers to one that isn't there yet is a load error, and the server loads the policies again when it arrives.
- To delete a policy in `references`, first delete the references to it.
- If a policy is invalid, the pods keep the [policies in use](server.md#reload) and stay ready. Set an alert on `xacml_last_load_failed`, or on `ERROR` in the logs. New pods don't start with an invalid policy.
- Tokens and certificates in Secrets are reloaded in the same way, even if a policy is invalid.

> **Warning:** A file that is mounted with `subPath` never changes in the container. The chart mounts whole folders.

## Audit log in Kubernetes

`audit.config` has the members of the [file of `--audit-config`](audit-log.md#destinations). This example sends each record to a SIEM in the namespace `siem`:

```yaml
audit:
  secret: pdp-siem    # with the keys ca.crt and token
  config:
    destinations:
      - type: splunk
        url: https://splunk.siem.svc:8088
        ca: /audit/secrets/ca.crt
        token: /audit/secrets/token
        spool: /audit/data/splunk
        on_full: stop
networkPolicy:
  egress:
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: siem
      ports:
        - port: 8088
    - to:    # DNS
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: kube-system
      ports:
        - port: 53
          protocol: UDP
        - port: 53
          protocol: TCP
```

- `audit.config` is stored in a ConfigMap. Never write a credential in it: put it in the Secret, and name its file.
- Spools, files, and refused records must be below `/audit/data`. By default, it's an `emptyDir` with a size limit for all `spool_bytes` and `refused_bytes`, [4 MiB more for each spool](audit-log.md#when-records-cant-be-written), and an eighth on top. It survives a restart of the container, but not the deletion of the pod: if a receiver is down while pods are replaced, records in their spools are lost.
- `file` destinations need `audit.volume`. Each pod needs a volume of its own, so use `ephemeral` with a `volumeClaimTemplate`. Kubernetes deletes it with the pod, so collect the files before that.
- If you write your own manifests with `fsGroup`, set `fsGroupChangePolicy: OnRootMismatch`, as the chart does. Otherwise, Kubernetes lets the group write the files each time it mounts the volume, and the server refuses to start with a spool or file that others can write.
- With `on_full: stop`, a pod isn't ready while its spool is full. If all pods share a receiver that is down for that long, no client gets a decision.
- A change of `audit.config` replaces the pods. For some seconds after the upgrade, pods from before it still answer, without an audit log or with the old settings. If every decision needs a record, don't send requests until these pods are gone. The server reads changed files of the Secret without a restart.

## Updates and shutdown

A rolling update starts a new pod before it stops an old one, and the PodDisruptionBudget allows one pod less when nodes are drained.

- After `SIGTERM`, the server still accepts connections for `shutdown-delay`, while Kubernetes removes the pod from the Service. It closes each connection after its next response. Raise the delay if your load balancer needs longer.
- Then it finishes open requests for up to `shutdown-timeout`. The [audit log](audit-log.md) gets the same time again, but at least 5 seconds. The chart sets `terminationGracePeriodSeconds` to 5 seconds more than all of this together.
- A connection without a request during `shutdown-delay` is closed at its end. If a client sends a request at that moment, it gets no response, and must repeat the request on a new connection.

## Manifests without Helm

[`deploy/kubernetes/xacml-rust-server.yaml`](../deploy/kubernetes/xacml-rust-server.yaml) is rendered from the chart, with the ConfigMap and Secrets above. Set your image in it, and apply it:

```sh
kubectl apply -f deploy/kubernetes/xacml-rust-server.yaml
```

For other values, change `deploy/kubernetes/values.yaml` and run `sh deploy/render.sh`.

## Sidecar

In the pod of an application, the server listens on the loopback address, which only this pod can reach. It needs no TLS and no tokens there. [`deploy/kubernetes/sidecar.yaml`](../deploy/kubernetes/sidecar.yaml) has a complete pod:

```yaml
initContainers:
  - name: pdp
    image: registry.example.com/xacml-rust-server:0.3.0
    restartPolicy: Always
    env:
      - name: XACML_SERVER_LISTEN
        value: 127.0.0.1:8080
      - name: XACML_SERVER_WATCH_INTERVAL
        value: "10"
```

- The example has limits of 1 CPU and 2 GiB.
- An init container with `restartPolicy: Always` starts before the application, and stops after it.
- The application requests decisions from `http://127.0.0.1:8080/pdp`.
- For a [Unix socket](server.md#unix-socket), apply the patch [`sidecar-socket.yaml`](../deploy/kubernetes/sidecar-socket.yaml). `fsGroup` and `--socket-mode 660` let the application connect as another user.
- A service mesh can redirect connections to the loopback address. Exclude the port, or use a Unix socket.

## Tests

| Script | Tests | Needs |
|---|---|---|
| `sh deploy/test/image.sh xacml-rust-server` | Files and user of the image, decisions with and without TLS and with each [size](#sizes), 401 without a token, exit code | Docker, curl, OpenSSL |
| `sh deploy/test/sbom.sh xacml-rust-server <file>` | Writes the SBOM of the image, and checks that it lists the crates and glibc | Docker |
| `sh deploy/test/compose.sh` | The Compose example, a change of its policy, and the settings for 1 GiB | Docker Compose, curl |
| `bash deploy/test/kubernetes.sh xacml-rust-server` | The chart, the manifests, and the sidecar on a new [kind](https://kind.sigs.k8s.io) cluster: decisions, changes of both ConfigMaps and the Secrets, an invalid policy, a deleted reference, each [size](#sizes), three rolling updates under load, access to the metrics, the audit log with a receiver that goes down and comes back, and a spool on a volume that is mounted again, in namespaces that enforce `restricted` | Docker, OpenSSL, and the tools that `sh deploy/test/tools.sh <folder>` downloads |

CI runs them, the first two on x86_64 and arm64.
