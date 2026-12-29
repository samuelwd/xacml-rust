# HTTP server

`xacml-rust-server` evaluates XACML/XML and XACML/JSON requests over HTTP. It implements the PDP and the entry point of the [REST Profile of XACML 3.0 Version 1.1](https://docs.oasis-open.org/xacml/xacml-rest/v1.1/os/xacml-rest-v1.1-os.html). With `--authzen`, it also implements the [OpenID AuthZEN Authorization API 1.0](authzen.md).

- [Run the server](#run-the-server)
- [Request a decision](#request-a-decision)
- [HTTP interface](#http-interface)
- [Policies](#policies)
- [Settings](#settings)
- [Authentication](#authentication)
- [Unix socket](#unix-socket)
- [Admin listener](#admin-listener)
- [Limits](#limits)
- [Audit log](#audit-log)
- [Logs](#logs)
- [Shutdown](#shutdown)

## Run the server

### Program

Requires Rust 1.100 or later, Linux or another Unix system, and a C compiler.

```sh
git clone https://github.com/samuelwd/xacml-rust.git
cd xacml-rust
cargo build --release --locked -p xacml-rust-server
mkdir -p policies
cp crates/xacml-rust/tests/data/team.xml policies/
target/release/xacml-rust-server --policies policies
```

```text
2026-12-24T21:02:03.204518Z  INFO policies loaded roots=1 references=0
2026-12-24T21:02:03.204881Z  INFO listening for decisions address=http://127.0.0.1:8080/pdp
```

### Container

See [Deployment](deployment.md) for the image, Docker Compose, the Helm chart, and a sidecar.

## Request a decision

These examples use `team.xml` as above, and this `request.xml`:

```xml
<Request xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" ReturnPolicyIdList="false" CombinedDecision="false">
  <Attributes Category="urn:oasis:names:tc:xacml:1.0:subject-category:access-subject">
    <Attribute AttributeId="urn:example:team" IncludeInResult="false">
      <AttributeValue DataType="http://www.w3.org/2001/XMLSchema#string">payments</AttributeValue>
    </Attribute>
  </Attributes>
  <Attributes Category="urn:oasis:names:tc:xacml:3.0:attribute-category:action">
    <Attribute AttributeId="urn:oasis:names:tc:xacml:1.0:action:action-id" IncludeInResult="false">
      <AttributeValue DataType="http://www.w3.org/2001/XMLSchema#string">read</AttributeValue>
    </Attribute>
  </Attributes>
</Request>
```

### curl

```sh
curl --fail-with-body http://127.0.0.1:8080/pdp \
  -H 'Content-Type: application/xacml+xml' --data-binary @request.xml
```

```xml
<?xml version="1.0" encoding="UTF-8"?>
<Response xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17">
  <Result>
    <Decision>Permit</Decision>
    <Status><StatusCode Value="urn:oasis:names:tc:xacml:1.0:status:ok"/></Status>
  </Result>
</Response>
```

### Python

This example uses JSON and the standard library:

```python
import json
import urllib.request

PDP = "http://127.0.0.1:8080/pdp"


def is_permitted(team, action):
    body = {"Request": {
        "AccessSubject": [{"Attribute": [
            {"AttributeId": "urn:example:team", "Value": team}]}],
        "Action": [{"Attribute": [
            {"AttributeId": "urn:oasis:names:tc:xacml:1.0:action:action-id", "Value": action}]}],
    }}
    request = urllib.request.Request(
        PDP, json.dumps(body).encode(), {"Content-Type": "application/xacml+json"})
    try:
        with urllib.request.urlopen(request, timeout=2) as answer:
            results = json.load(answer)["Response"]
    except (OSError, ValueError, KeyError):
        return False
    return (len(results) == 1 and results[0]["Decision"] == "Permit"
            and not results[0].get("Obligations"))


print(is_permitted("payments", "read"))
```

> **Warning:** Status 200 means that the body has a decision, not that access is permitted. Grant access only for one `Permit` without obligations, or with obligations that you enforce. Deny access for every other response, and if there's no response.

## HTTP interface

| Path | Method | Response |
|---|---|---|
| `/` | `GET` | [Entry point](https://docs.oasis-open.org/xacml/xacml-rest/v1.1/os/xacml-rest-v1.1-os.html): a home document with a link to `/pdp`, as `application/home+xml` or `application/home+json` |
| `/pdp` | `POST` | The XACML response |
| `/access/v1/evaluation`, `/access/v1/evaluations` | `POST` | With `--authzen`, the [AuthZEN](authzen.md) decision |
| `/.well-known/authzen-configuration` | `GET` | With `--authzen-identifier`, the [AuthZEN](authzen.md#paths) metadata |
| `/health/live` | `GET` | 200 while the process runs |
| `/health/ready` | `GET` | 200, or 503 from `SIGTERM` on and while a [destination of the audit log](audit-log.md#when-records-cant-be-written) with `stop` can't accept records. A failed [reload](#reload) doesn't change it. |

The server speaks HTTP/1.1, and keeps connections open for further requests. It closes a connection after a response with status 401, 403, 404, 405, 408, 413, 421, 431, or 501, after the AuthZEN metadata, and after each health check, so that only [authenticated](#authentication) requests keep it open. Status 400 closes it too, unless the body is an invalid XACML request.

Each XACML response has a `Decision-Id` header with a random ID. It's in the [audit log](audit-log.md), and in the log at `--log-level debug`, together with the trace ID of a `traceparent` header and the value of `X-Request-Id`, if the request has them.

### Media types

| Format | Media type | Defined by |
|---|---|---|
| XML | `application/xacml+xml` | [Core specification](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html) |
| JSON | `application/xacml+json` | [JSON Profile 1.1](https://docs.oasis-open.org/xacml/xacml-json-http/v1.1/os/xacml-json-http-v1.1-os.html) |

`Content-Type` is the format of the request, and is required.

- `version=3.0` and `charset=utf-8` are optional parameters. Other values are rejected.
- `Accept` selects the format of the response. Without it, the response has the format of the request.
- `Content-Encoding` isn't supported.
- Requests are read as UTF-8. An XML declaration with another `encoding` is a syntax error.

### Host names

A web page can point its own host name at a loopback address (DNS rebinding), and could then read decisions and metrics from a server on the user's machine. So:

- Every request must have exactly one `Host` header.
- A listener on a loopback address accepts only an IP address, `localhost`, or a name in `--allowed-host` as the host, with any port. Set `--allowed-host` if a proxy on the same machine passes on the `Host` header of its clients.
- A listener on another address accepts any host, unless `--allowed-host` is set. Then the same rule applies to both listeners. Set it if a browser can reach the address, such as a container port that is published on `127.0.0.1`.
- A [Unix socket](#unix-socket) accepts any host.
- Requests with an `Origin` header, or with a `Sec-Fetch-Site` header other than `same-origin` or `none`, are rejected on every path. Browsers send `Origin` with every `POST`, and `Sec-Fetch-Site` with every request to an HTTPS or loopback address.

### Status codes

For AuthZEN, see [Decision mapping](authzen.md#decision-mapping).

Responses with status 200 from `/pdp` have a XACML `Response` as their body, and so do those with 400 for the body of a request. All others have a short text and no decision.

| Status of `/pdp` | Cause |
|---|---|
| 200 | The request is valid. The body has the decision, which can be `Deny` or `Indeterminate`. |
| 400 | The body isn't a valid XACML request. The decision is `Indeterminate` with `syntax-error`. Without a XACML body: the request isn't valid HTTP, has a `#` in its target, doesn't have exactly one valid `Host` header, or its body can't be read. |
| 401 | `--tokens` is set, and the request has neither a valid token nor a client certificate. Or the [client certificate](#client-certificates) of the connection is no longer valid. The body isn't read, and the connection is closed. |
| 403 | The request comes from a [web page](#host-names) |
| 404, 405 | Unknown path or method |
| 406 | `Accept` has none of the media types |
| 408 | The body took longer than `--body-timeout` |
| 413 | The body is over `document_bytes` of `--request-limits` |
| 415 | `Content-Type` is missing or not one of the media types |
| 421 | The [host name](#host-names) isn't allowed |
| 431 | The headers are over the [limit](#limits) |
| 500 | Internal error |
| 501 | `Transfer-Encoding` is something else than `chunked`, or is there twice |
| 503 | All threads are busy and the queue is full, or the client has [its share of the queue](#limits), or a destination of the [audit log](audit-log.md#when-records-cant-be-written) with `stop` can't accept records. `Retry-After` is 1 second. |

A valid request gets status 200, as [section 4.2.3](https://docs.oasis-open.org/xacml/xacml-rest/v1.1/os/xacml-rest-v1.1-os.html) of the profile requires, with `Indeterminate` and `processing-error` if:

- The evaluation exceeds `--budget`.
- The request exceeds another limit than its size, or uses an unsupported feature.
- The response is over `--response-bytes`, or is JSON and has a `double` that is `NaN`, `INF`, `-INF`, or `-0`, which the [JSON format](reference.md#json) can't represent.

Every authenticated client can request decisions, so 403 never means that a client lacks a permission. A client with an invalid certificate gets no HTTP response, because the server closes the connection.

### Differences from the library

- All attributes must be in the request. There's no `AttributeProvider`.
- A request with `scope` `Children` or `Descendants` is `Indeterminate`. There's no `ResourceHierarchy`.
- `current-time`, `current-date`, and `current-dateTime` come [only from the server's clock](guide.md#compare-with-the-current-time), because the client writes the request. To accept them from the request, as [section 10.2.5](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047231) of the core specification requires, set `--current-time request`. A client can then choose the time that a policy compares.

`XACMLAuthzDecisionQuery` of the SAML profile, which the REST Profile makes optional, isn't supported.

## Policies

`--policies` names a folder:

```text
policies/
  payments.xml        root policy
  support.xml         root policy
  references/
    shared.xml        for PolicyIdReference and PolicySetIdReference
```

- `*.xml` files directly in the folder are root policies. A request is evaluated against them, in the order of their names.
- `*.xml` files in `references` are evaluated only if a policy refers to them.
- With several root policies, `--combine` is required. It takes `deny-overrides`, `permit-overrides`, `deny-unless-permit`, `permit-unless-deny`, `first-applicable`, or `only-one-applicable`.
- Any other file or folder is an error, so that a misspelled name can't leave out a policy. Names that start with `.` are ignored.
- A symbolic link to a file outside the folder is an error.

The folder has the same rules as [`PolicyFolder`](reference.md#policy-folder) of the library.

`--policy` and `--reference` add single files with any name, before those in the folder. They work without `--policies` too. A reference resolves to a `--reference` file if one matches, and otherwise to the folder.

The server doesn't start if there's no root policy, or if any policy is invalid. A `--reference` file that no policy refers to is read only for its ID and version, and `--policy-limits` applies to it only with `document_bytes` and `nodes`.

### Reload

The server reads all policies, TLS files, and tokens again:

- After `SIGHUP`
- After `POST /reload` to the [admin listener](#admin-listener)
- With `--watch-interval`, after a file has changed: only the [part](#reload) with that file

It loads four parts at the same time, each by itself. An error in one doesn't stop the others, and neither does storage that doesn't answer:

| Part | Files | Applies to |
|---|---|---|
| `tokens` | `--tokens` | The next request, on open connections too |
| `server_certificate` | `--tls-cert`, `--tls-key` | New connections |
| `client_ca` | `--client-ca` | New connections. Open ones with a client certificate are [closed](#client-certificates) at their next request if the file has other certificates than before. |
| `policies` | `--policies`, `--policy`, `--reference` | The next request |

- A valid part replaces the one in use. A request is evaluated against either the old policies or the new ones.
- An invalid part leaves the one in use, so a wrong policy file doesn't keep a removed token valid. The error is logged, `/health/ready` on the admin listener has `"last_reload":"failed"` for the part, `xacml_last_load_failed` is 1, and `xacml_failed_loads_total` increases.
- A load that takes longer than 60 seconds counts as failed. It goes on, and the part is replaced when it ends. Until then, the part isn't loaded again.
- Token, certificate, and key files can have up to 1 MiB.
- When the server starts, an error in any part ends it.

Both sets of policies are in memory during a reload. The settings themselves aren't read again.

> **Warning:** Until a reload succeeds, removed tokens and old policies stay in use. Set an alert on `xacml_last_load_failed`.

With `--watch-interval`, the server compares paths, link targets, lengths, and modification times of each part at that interval. Names that start with `.` don't count. It reloads a part:

- When two comparisons in a row see the same new state
- After 5 comparisons that each see another state, with a warning in the log. A file that changes all the time can't hold off a new policy.
- After a failed reload, even without a change: after 1 interval, then 2, 4, and so on, up to 60

If you change several files one after the other, a reload in between can read some old files and some new ones. Replace them as a whole instead: write a new folder, and point a symbolic link to it. Kubernetes does that for a mounted ConfigMap or Secret.

## Settings

The command line takes precedence over the environment, and the environment over the file of `--config`:

```text
# Names are those of the options, without the dashes.
policies = /policies
combine = deny-overrides
listen = 0.0.0.0:8443
tls-cert = /tls/tls.crt
tls-key = /tls/tls.key
tokens = /secrets/tokens
```

A value is the rest of the line. Repeat the line for settings that can be repeated. Options without a value are `true` or `false` in the file and in variables.

Settings that would do nothing are errors too:

- An empty value, such as `XACML_SERVER_TOKENS=`. Leave the setting out instead.
- 0 for a limit, except for `--queue`: with 0, a request gets status 503 if no thread is free
- A setting whose condition isn't met, such as `--socket-mode` without a Unix socket, or `--insecure-listen` with TLS

An option that can't be repeated is an error if it's there twice. An unknown name in the file, an unknown option, or an unknown variable that starts with `XACML_SERVER_` is an error. The exceptions are `XACML_SERVER_SERVICE_*` and `XACML_SERVER_PORT*`, which Kubernetes sets for a service named `xacml-server`.

| Option | Variable | Value | Default |
|---|---|---|---|
| `--config` | `XACML_SERVER_CONFIG` | File with settings. It can't have `config` or `health-check`. | None |
| `--policies` | `XACML_SERVER_POLICIES` | [Folder of policies](#policies) | None |
| `--policy` | `XACML_SERVER_POLICY` | Root policy. Can be repeated. Separate files with `:` in the variable. | None |
| `--reference` | `XACML_SERVER_REFERENCE` | Policy for references. Can be repeated. Separate files with `:` in the variable. | None |
| `--combine` | `XACML_SERVER_COMBINE` | Policy-combining algorithm for several root policies. With one, it also applies, such as `deny-unless-permit` to a policy that isn't for the request. | None |
| `--current-time` | `XACML_SERVER_CURRENT_TIME` | `system`, or `request` to [let clients set the time](#differences-from-the-library) | `system` |
| `--watch-interval` | `XACML_SERVER_WATCH_INTERVAL` | Seconds between checks for changed files, to [reload](#reload) them | Off |
| `--listen` | `XACML_SERVER_LISTEN` | IP address and port for decisions, or `unix:` and the path of a [Unix socket](#unix-socket) | `127.0.0.1:8080` |
| `--insecure-listen` | `XACML_SERVER_INSECURE_LISTEN` | Allows an address in `--listen` that other machines can reach without [TLS](#tls) | Off |
| `--admin-listen` | `XACML_SERVER_ADMIN_LISTEN` | The same for the [admin listener](#admin-listener) | Off |
| `--insecure-admin-listen` | `XACML_SERVER_INSECURE_ADMIN_LISTEN` | Allows an address in `--admin-listen` that other machines can reach | Off |
| `--socket-mode` | `XACML_SERVER_SOCKET_MODE` | File mode of the Unix socket for decisions, octal | `600` |
| `--admin-socket-mode` | `XACML_SERVER_ADMIN_SOCKET_MODE` | File mode of the Unix socket of the admin listener, octal | `600` |
| `--allowed-host` | `XACML_SERVER_ALLOWED_HOST` | [Host name](#host-names) without a port that requests can have. Can be repeated. Separate names with `:` in the variable. | None |
| `--tls-cert` | `XACML_SERVER_TLS_CERT` | PEM file with the server's certificate chain | None |
| `--tls-key` | `XACML_SERVER_TLS_KEY` | PEM file with the server's private key | None |
| `--client-ca` | `XACML_SERVER_CLIENT_CA` | PEM file with CA certificates for [client certificates](#client-certificates) | None |
| `--tokens` | `XACML_SERVER_TOKENS` | File with [bearer tokens](#bearer-tokens) of clients | None |
| `--authzen` | `XACML_SERVER_AUTHZEN` | Turns on the [AuthZEN](authzen.md) API | Off |
| `--authzen-identifier` | `XACML_SERVER_AUTHZEN_IDENTIFIER` | URL of the server for the [AuthZEN metadata](authzen.md#paths). Requires `--authzen`. | None |
| `--authzen-obligations` | `XACML_SERVER_AUTHZEN_OBLIGATIONS` | AuthZEN decision for a `Permit` with obligations: `deny`, or `context` for [`true` with the obligations in the `context`](authzen.md#decision-mapping). Requires `--authzen`. | `deny` |
| `--threads` | `XACML_SERVER_THREADS` | Decisions evaluated at once. Also the number of network threads, but at most one per core. | Number of cores, at most 4. More can be set, up to 1,024. |
| `--queue` | `XACML_SERVER_QUEUE` | Requests that wait for a thread, at most 1,048,576 | `256` |
| `--connections` | `XACML_SERVER_CONNECTIONS` | Open connections, at most 1,048,576. The process needs a limit on open files (`ulimit -n`) of at least 100 more, or the server doesn't start. Set that limit much higher: in a flood of new connections, more files are open, as closed connections take a moment to end. At the limit, the server logs a warning, waits 50 ms, and then accepts connections again. | `256` |
| `--connections-per-address` | `XACML_SERVER_CONNECTIONS_PER_ADDRESS` | Open connections of one client address. All clients behind a proxy or NAT have the same one, and so do those in an IPv6 `/64` network. | Half of `--connections` |
| `--header-timeout` | `XACML_SERVER_HEADER_TIMEOUT` | Seconds to receive the headers of the next request, or to finish a TLS handshake. Also closes idle connections. | `30` |
| `--body-timeout` | `XACML_SERVER_BODY_TIMEOUT` | Seconds to receive a body, and to send a response | `10` |
| `--shutdown-delay` | `XACML_SERVER_SHUTDOWN_DELAY` | Seconds after `SIGTERM` in which the server still accepts connections | `0` |
| `--shutdown-timeout` | `XACML_SERVER_SHUTDOWN_TIMEOUT` | Seconds after that to finish open requests | `5` |
| `--budget` | `XACML_SERVER_BUDGET` | [Evaluation steps](concepts.md#evaluation-steps) per request | `10000000` |
| `--request-limits` | `XACML_SERVER_REQUEST_LIMITS` | [Limits](reference.md#limits) on a request, such as `nodes=1000,depth=20`. The names are `document_bytes`, `nodes`, `depth`, `expression_depth`, `attributes`, and `namespaces`. Others keep their defaults. | `document_bytes=1048576`, and `Limits::requests()` for the others |
| `--policy-limits` | `XACML_SERVER_POLICY_LIMITS` | The same limits on a policy document | `Limits::policies()` |
| `--response-bytes` | `XACML_SERVER_RESPONSE_BYTES` | Size of a response | `1048576` |
| `--audit-log` | `XACML_SERVER_AUDIT_LOG` | Writes a [record of each decision](audit-log.md) to standard output: `json`, `opa`, `ocsf`, `ecs`, `cef`, or `leef` | Off |
| `--audit-include` | `XACML_SERVER_AUDIT_INCLUDE` | Path of a [value that these records have too](audit-log.md#what-records-leave-out), such as `/decision/subject`. Can be repeated. Separate paths with `:` in the variable. | None |
| `--audit-attribute` | `XACML_SERVER_AUDIT_ATTRIBUTE` | [Attribute of the request](audit-log.md#what-records-leave-out) that these records have: its category and ID with a space between. Can be repeated. Separate attributes with `,` in the variable. | None |
| `--audit-config` | `XACML_SERVER_AUDIT_CONFIG` | JSON file with the [destinations](audit-log.md#destinations) of the audit log. Replaces the three options above. | None |
| `--log-format` | `XACML_SERVER_LOG_FORMAT` | `text` or `json` | `text` |
| `--log-level` | `XACML_SERVER_LOG_LEVEL` | `error`, `warn`, `info`, or `debug` | `info` |
| `--log-policy-errors` | `XACML_SERVER_LOG_POLICY_ERRORS` | Logs the text of load errors, which can quote a policy | Off |
| `--health-check` | `XACML_SERVER_HEALTH_CHECK` | Asks a running server with the same settings and exits with 0 or 1: `live` if it runs, `ready` if it [takes requests](#http-interface) | None |

`--help` lists the options, and `--version` prints the version.

Exit codes: 0 after `SIGTERM` or `SIGINT`, 2 for an invalid option, variable, or `--config` file, and 1 for any other error at the start, such as an invalid policy or `--audit-config` file.

## Authentication

The REST Profile leaves the authentication of PEPs to the implementation. This server supports client certificates and bearer tokens. With both, one of them is enough, but a client that sends an invalid one is refused even if the other is valid. Without either, everyone who can reach the server can request decisions.

`/`, `/pdp`, and the [AuthZEN](authzen.md) paths for decisions require authentication. The AuthZEN metadata, `/health/live`, and `/health/ready` don't, unless client certificates are the only way to authenticate. On this listener, `/health/ready` has only the status.

If other machines can reach `--listen`, the server doesn't start without TLS unless `--insecure-listen` is set. With tokens, it requires TLS even then. If there's no authentication, it logs a warning. In that case, restrict access with a firewall, a network policy, or a proxy that authenticates clients.

### TLS

`--tls-cert` and `--tls-key` turn on TLS 1.2 and 1.3. A [reload](#reload) replaces the server's certificate for new connections. Open connections stay until the client closes them or they're idle for `--header-timeout`.

### Client certificates

```sh
target/release/xacml-rust-server --policies policies --listen 0.0.0.0:8443 \
  --tls-cert server.pem --tls-key server-key.pem --client-ca pep-ca.pem
```

- A client needs a certificate from a CA in `--client-ca` with the extended key usage `clientAuth`. Certificates without an extended key usage are rejected. Without `--tokens`, the handshake fails if the client has none.
- Every certificate from that CA is accepted, whatever its name. Use a CA that issues certificates only to PEPs.
- The dates of the CA certificates in `--client-ca` aren't checked. Remove an expired CA from the file.
- Revocation isn't checked. Use certificates with a short lifetime, or replace the CA and reload.
- The server checks at each request that the client's certificates haven't expired, and that the certificates in `--client-ca` are still those of the handshake. Otherwise, it returns 401 and closes the connection. PEPs that keep connections open must connect again and repeat the request.
- TLS sessions aren't resumed, so every connection has a full handshake.

### Bearer tokens

`--tokens` names a file with a name and a token on each line:

```text
# openssl rand -hex 32
shop 5f0c...
billing 9a41...
```

A client sends its token as [RFC 6750](https://www.rfc-editor.org/rfc/rfc6750#section-2.1) defines it: `Authorization: Bearer <token>`.

- A token has at least 32 characters, from `A-Z`, `a-z`, `0-9`, and `-._~+/=`. Generate it at random.
- A name can have several tokens. To rotate one, add the new token and reload, change the client, then remove the old token and reload.
- A reload applies to the next request, on open connections too.
- The server keeps only SHA-256 hashes of the tokens in memory, and never logs a token.

## Unix socket

`--listen unix:/run/xacml/pdp.sock` listens on a Unix socket, for applications on the same machine or in the same pod:

```sh
curl --unix-socket /run/xacml/pdp.sock http://localhost/pdp \
  -H 'Content-Type: application/xacml+xml' --data-binary @request.xml
```

`--socket-mode` sets who can connect. The default, `600`, allows only the user of the server. If the admin listener is a Unix socket too, `--admin-socket-mode` sets its mode, so access to decisions doesn't include `/reload`.

The server must be able to write to the socket's folder. It replaces a socket only if a connection to it is refused, which means that no program listens. For any other file, it doesn't start. It removes the socket when it stops.

## Admin listener

`--admin-listen 127.0.0.1:8181` opens a second listener:

| Path | Method | Response |
|---|---|---|
| `/reload` | `POST` | 200 after a [reload](#reload), 500 if any part failed, 409 if another request to `/reload` is running. The body has a line for each part. |
| `/metrics` | `GET` | Metrics in the Prometheus text format |
| `/health/live` | `GET` | The same as on the listener for decisions |
| `/health/ready` | `GET` | The same, and for each part of a [reload](#reload) when it was loaded and whether the last reload failed. With an audit log, `audit_log` is `failed` while clients get 503 because of it, and `audit_destinations` has the state of each destination. |

It has no TLS and no authentication, so keep it on the loopback address, a Unix socket, or a network that only administrators and monitoring can reach. An address that other machines can reach requires `--insecure-admin-listen`. `/reload` and `/metrics` don't exist on the listener for decisions.

```sh
curl http://127.0.0.1:8181/health/ready
```

```json
{"status":"ready","tokens":{"loaded_at":1798189020,"last_reload":"ok"},"policies":{"loaded_at":1798189020,"last_reload":"failed","last_reload_failed_at":1798189080},"audit_log":"ok","audit_destinations":{"siem":{"failing":true,"last_error":"connect","last_error_at":1798189075}}}
```

`status` is `ready`, `not_ready` because of the audit log, or `stopping`. Times are in seconds since 1970. [`last_error`](audit-log.md#errors-of-a-destination) stays after the destination works again.

It has 32 connections, and closes each one after its response. When all are in use, a new one takes the place of the oldest, except for one that waits for a reload.

| Metric | Counts |
|---|---|
| `xacml_decisions_total{decision="..."}` | Decisions by result. A request can have several. An AuthZEN evaluation that gets an error instead of a decision isn't counted. |
| `xacml_http_responses_total{code="..."}` | HTTP responses of both listeners by status, except 400 and 431 for requests that aren't valid HTTP |
| `xacml_refused_connections_total` | Connections closed because of `--connections`, `--connections-per-address`, or the limit of the admin listener |
| `xacml_failed_tls_handshakes_total` | Failed TLS handshakes |
| `xacml_failed_loads_total{part="..."}` | Failed reloads by [part](#reload) |
| `xacml_last_load_failed{part="..."}` | Gauge: 1 if the last reload of the part failed, else 0 |
| `xacml_unlogged_decisions_total` | Requests that got 503 because they [couldn't be recorded](audit-log.md#when-records-cant-be-written) |
| `xacml_audit_events_total{result="..."}` | Events for the [audit log](#audit-log): `accepted`, `dropped`, or `refused` with `stop` |
| `xacml_audit_omitted_records_total` | Records of requests with several decisions that were [left out](audit-log.md#when-records-cant-be-written) |
| `xacml_audit_records_total{destination="...",result="..."}` | Records by destination: `sent`, `dropped`, `refused` by the receiver, which go to [`refused_records`](audit-log.md#destinations) if it's set, or `skipped` because the format has no form for them |
| `xacml_audit_waiting_records{destination="..."}` | Gauge: records that wait |
| `xacml_audit_oldest_record_seconds{destination="..."}` | Gauge: age of the oldest of these |
| `xacml_audit_failing{destination="..."}` | Gauge: 1 while the destination can't be written or reached |

For probes, use the admin listener if you can. Probes on the listener for decisions fail when authenticated clients use all its connections, and need a client certificate if `--client-ca` is set without `--tokens`. `--health-check` uses the admin listener if it's set. With TLS, it needs one.

To decide whether to restart the server, use `/health/live` or `--health-check live`. `ready` fails while a receiver of the audit log with `stop` is down, and a restart doesn't help then: records in memory are lost.

## Limits

| When | The server |
|---|---|
| `--connections` are open | Closes a connection that hasn't had an authenticated request to `/`, `/pdp`, or an [AuthZEN](authzen.md) path for decisions: the oldest one of the address that has the most of these. If all have had one, closes the new connection. Without authentication, any request to these counts. |
| An address has `--connections-per-address` | The same, among the connections of that address |
| A client has its share of connections: half of `--connections` or of `--connections-per-address`, whichever is less | Can close further connections of this client for new ones, as if they weren't authenticated |
| All `--threads` are busy | Lets clients take turns: a free thread goes to the client that has waited longest for its turn, not to the oldest request. With 3 or more threads, a client that already has all but one goes behind the others that wait. Without authentication, a client is an address. |
| `--threads` and `--queue` are full | Returns 503 |
| A client has half of `--threads` and `--queue` together | Returns 503 to that client. Without authentication, there's no such limit. |
| Headers or a TLS handshake are too slow | Closes the connection |
| Headers are over 64 KiB, or more than 100 | Closes the connection or returns 431. Headers of less than 128 KiB can pass if they arrive at once. |
| A body is too large | Returns 413 without reading it, if `Content-Length` is set. Otherwise, it stops at the limit. |
| A client doesn't read its response within `--body-timeout` | Closes the connection |

A client is the subject of a certificate or the name of a token. With both `--client-ca` and `--tokens`, a share is a third instead of half, because one client can have a certificate and a token. A client with tokens under two names has two shares.

With the defaults, a client keeps up to 64 connections. For a client that needs more, or for many clients behind one proxy, raise `--connections-per-address` and `--connections`.

The network threads don't evaluate policies, so slow decisions don't delay other connections. They do parse the JSON of AuthZEN requests, up to the limits of `--request-limits`. If a client disconnects, its evaluation still runs to the end or to `--budget`. A request that waits for a thread is dropped, unless the client sent more after it.

### Memory

Plan memory for the [policies](security.md#your-responsibilities), and in addition:

- `--connections` × (`document_bytes` + 128 KiB), if all clients send large requests at once
- `--threads` × 200 MiB, to [parse and evaluate](security.md#your-responsibilities) requests with many small elements. The default `nodes` and `--budget` limit this. A higher `document_bytes` adds little: with 2 MiB instead of 1 MiB, the highest use rose from 2,333 to 2,404 MiB.
- `--connections` × `--response-bytes`, if clients read slowly
- With an [audit log](#audit-log), 32 MiB for events and 32 MiB for each destination

glibc keeps freed memory for each thread, so the server can take about 1.5 times this sum. Under attack, it took this much at most:

| Threads | CPUs | Sum without an audit log | Highest use with `MALLOC_ARENA_MAX=2` | Highest use without it |
|---|---|---|---|---|
| 2 | 2 | 944 MiB | 669 MiB, with an audit log | 1,396 MiB, with an audit log |
| 4 | 4 | 1,344 MiB | 958 MiB | 1,891 MiB |
| 4 | 8 | 1,344 MiB | 902 MiB | 1,972 MiB |
| 4 | 16 | 1,344 MiB | 857 MiB, with an audit log | 2,039 MiB |
| 16 | 16 | 3,744 MiB | 1,638 MiB | 5,322 MiB |

These are the highest figures of the container (`memory.peak`). In the runs with an audit log, its limit was 2 GiB. The others had none. 64 clients with 256 connections, and then one client with 64, sent requests that take much memory to read, evaluate, or answer: XML, JSON, and AuthZEN bodies of up to 1 MiB with many elements, attributes, or long values, for policies with XPath, regular expressions, and large bags. Some waited to read their responses, and some closed their connections early. The attack ran in rounds for 11 to 35 minutes, and the table has the highest of all runs. In the last round, the highest use rose by at most 5% with the variable, and by at most 11% without it.

By default, the server has a thread for each CPU, at most 4. 2 GiB is enough for 2 CPUs, and leaves room for the policies. With 3 or more CPUs, use 3 GiB, or limit the container to 2 CPUs. [Sizes](deployment.md#sizes) has settings for 1 and 4 GiB.

Alternatively, set the environment variable `MALLOC_ARENA_MAX=2`. It lowers the highest use to about half, but can cost speed. At full load, compared with the server without it:

| Request | 4 threads | 8 threads |
|---|---|---|
| Small, one policy | 1% to 4% fewer requests per second | 0% to 2% fewer |
| 100 attributes with 8 values each, 50 policies with 200 rules | 20% fewer | 32% fewer |
| 1 MB of XACML/XML | 1% fewer to 5% more | 11% more |
| 1 MB of XACML/JSON | 14% to 18% more | 33% more |

The server keeps most of this memory afterwards. Lower `document_bytes` and `--connections` if your requests are small.

## Audit log

`--audit-log json` writes a record of each decision, each refused caller, and each load of policies, tokens, and certificates to standard output. `--audit-config` names a file with other destinations, such as files, syslog, or an HTTP service. [Audit log](audit-log.md) describes the records, what they leave out, and what happens if they can't be written.

## Logs

The server logs to standard error, one line per event, as text or as JSON with `--log-format json`: startup, reloads, shutdown, and refused connections and requests. File names are logged. Policy content is logged only with `--log-policy-errors`. Attribute values, status messages, and tokens are never logged.

Lines that a client can cause, such as for failed TLS handshakes or missing tokens, are limited to one of each kind in 10 seconds. `left_out` is the number of events since the last one.

`--log-level debug` adds a line for each XACML response, and for each AuthZEN evaluation: decision ID, client, decisions with their status codes, IDs of the policies that applied, trace ID, request ID, and duration. The client is the subject of its certificate or the name of its token. This is for troubleshooting: a line that can't be written is lost. For a record of each decision, use the [audit log](#audit-log).

If the program that reads standard error stops reading, the server waits for it, and at `debug` so does each decision.

## Shutdown

After `SIGTERM` or `SIGINT`:

1. `/health/ready` returns 503. The server still accepts connections for `--shutdown-delay`, but closes each one after its next response, so that clients connect to another server. A second signal ends the delay.
2. The server closes its listener for decisions and idle connections, and finishes open requests, including those of which only a part of the headers has arrived. The admin listener stays open.
3. After `--shutdown-timeout`, it closes the remaining connections.
4. The audit log gets `--shutdown-timeout`, but at least 5 seconds, to write the records that wait. If some are lost, a warning says how many.
