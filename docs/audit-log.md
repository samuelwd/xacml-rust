# Audit log of the HTTP server

[`xacml-rust-server`](server.md) can record each decision, each refused caller, and each load of policies, tokens, and certificates. It's off without `--audit-log` or `--audit-config`.

- [Records](#records)
- [What records leave out](#what-records-leave-out)
- [Destinations](#destinations)
- [When records can't be written](#when-records-cant-be-written)
- [Errors of a destination](#errors-of-a-destination)

```sh
target/release/xacml-rust-server --policies policies --audit-log json \
  --audit-include /decision/subject \
  --audit-attribute 'urn:oasis:names:tc:xacml:3.0:attribute-category:resource urn:oasis:names:tc:xacml:1.0:resource:resource-id'
```

```json
{"v":1,"time":"2026-12-25T09:14:28.102178Z","id":"8fb33036-db09-4a41-858b-c535880161de","type":"access.request.decide","outcome":"success","severity":"info","service":{"host":"pdp-1","instance":"fbc0e7d3-b6c8-41ad-96ef-8a36ae9bd301","name":"xacml-rust-server","version":"0.1.0"},"address":"172.17.0.1:58206","details":{"decision_id":"8fb33036-db09-4a41-858b-c535880161de","revision":"sha256:5ca186a0c29149d0cc1ff06528da9d13007b81233bcf506eed76fa12fb992345"},"decision":{"duration_ns":39628,"effect":"permit","input":[{"category":"urn:oasis:names:tc:xacml:3.0:attribute-category:resource","id":"urn:oasis:names:tc:xacml:1.0:resource:resource-id","values":["invoice-7"]}],"path":"urn:example:team-policy","policies":[{"id":"urn:example:team-policy","version":"1.0"}],"steps":27,"subject":{"id":"alice","kind":"subject"}},"withheld":["/decision/action","/decision/resource"]}
```

`--audit-log` writes to standard output, a line for each record:

| Format | |
|---|---|
| `json` | The [record](../vendor/audit-log/docs/audit-log.md#the-record), with all members |
| `opa` | [OPA's decision log event](https://www.openpolicyagent.org/docs/management-decision-logs) for the console. Decisions alone. The ID of the record is `audit_log.id`: use it to find duplicates. |
| `ocsf`, `ecs`, `cef`, `leef` | For a SIEM: [what each leaves out](../vendor/audit-log/docs/audit-log.md#formats) |

## Records

| `type` | When |
|---|---|
| `access.request.decide` | A decision of `/pdp` or [AuthZEN](authzen.md). A request with [several decisions](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-multiple-v1.0-spec-os.html) and an AuthZEN batch have one for each. |
| `access.caller.refuse` | A request without a valid token or certificate, or a failed TLS handshake. `reason` is `unauthenticated`, `certificate_ended`, or `handshake`. Equal ones of a minute are one record with a `count`. |
| `policy.set.load` | The policies were loaded, with their number and `revision` in `details`, or couldn't be. `reason` is `unreadable`, `invalid`, `timeout`, or `internal`. The text of the error is in the [log](server.md#logs). |
| `server.files.load` | Tokens, the server's certificate, or the client CA were loaded, or couldn't be. `details.part` is the [part](server.md#reload), and `reason` as for policies. |
| `access.records.omit` | Records of a request with several decisions were [left out](#when-records-cant-be-written). `details.records` is their number. |
| `server.process.start`, `server.process.stop` | The server started or stopped. `details.settings` of the first has the names of the options that are set, not their values. |
| `audit_log.records.drop`, `audit_log.file.recover`, `audit_log.chain.checkpoint` | [Records of the log itself](../vendor/audit-log/docs/audit-log.md#events): dropped records, a file or spool that was changed or damaged, and the state of a hash chain. The format `opa`, which has only decisions, leaves them out. |

An invalid XACML request is a decision: `Indeterminate` with `syntax-error`. Overload and all other requests that get an error have no record. The [metrics](server.md#admin-listener) count responses by status.

A record says that something was decided. It doesn't say that the client got the response:

- A client can close the connection before the response. A request to `/pdp` whose evaluation ends still has its records. An AuthZEN request whose client closes the connection before the evaluations end has none.
- A request with several decisions can end with 503 after some of its records were written.

A decision has:

| Member | Value |
|---|---|
| `details.decision_id` | The `Decision-Id` header of the response. All records of a response have the same. It's also the `id` of the record if the response has one decision. |
| `outcome` | `failure` for `indeterminate`, and `success` for every other `effect`, `deny` too. To find refusals, use `decision.effect`, or `details.answer` for AuthZEN. |
| `details.index` | Place in the response, from 0, if it has several decisions |
| `decision.effect` | `permit`, `deny`, `not_applicable`, or `indeterminate` |
| `details.answer` | For AuthZEN: whether the client was told `true` or `false` |
| `decision.reasons` | Status codes without `urn:oasis:names:tc:xacml:1.0:status:`. `obligations` for a `Permit` that AuthZEN clients get as `false` because of [its obligations](authzen.md#decision-mapping). |
| `decision.path` | ID of the root policy. Missing if `--combine` is set. |
| `decision.policies` | IDs and versions of the policies that applied |
| `decision.obligations`, `details.advice` | IDs |
| `details.revision` | Hash of the policies in use. It depends on the text of the root policies in their order, and on the text of the policies for references, but not on file names. |
| `decision.duration_ns`, `decision.steps` | Time and [evaluation steps](concepts.md#evaluation-steps). The time is missing for one of several XACML decisions. |
| `decision.subject`, `decision.action`, `decision.resource` | The attributes `subject-id` of the `access-subject`, `action-id`, and `resource-id`, if they have one value. For AuthZEN, the type and ID, and the name of the action. |
| `decision.input` | The attributes of `--audit-attribute`, each with its values as text |
| `details.error` | The status message, which can quote values |
| `actor` | Its `kind` is `token` or `certificate`, and its `id` the name of the token or the subject of the certificate |
| `address` | Address and port of the client, or `unix` for a [Unix socket](server.md#unix-socket) |
| `request_id`, `trace_id`, `span_id` | From `X-Request-Id` if it's visible ASCII of at most 256 bytes, and from `traceparent` |

With `CombinedDecision="true"`, there is one record for all individual decisions. It has only the subject, action, resource, and attributes that are the same in all of them.

## What records leave out

`subject`, `action`, `resource`, `input`, and `error` are left out, and `withheld` names those that the request had. `--audit-include` writes the value at a path in the record:

```text
audit-include = /decision/subject
audit-include = /decision/action
audit-include = /details/error
```

`--audit-attribute` writes the values of one attribute of the request. It takes the category and the ID as they are in a policy, with a space between. For AuthZEN, use the identifiers of the [request mapping](authzen.md#request-mapping). In the variable `XACML_SERVER_AUDIT_ATTRIBUTE`, separate attributes with `,`.

- Attributes from an `AttributeProvider` or in `Content` are never written.
- [Secrets of a known form](../vendor/audit-log/docs/audit-log.md#secrets), such as a JSON Web Token, are replaced with `[secret]`. Other secrets, and short ones such as `Bearer` with fewer than 8 characters after it, are written. The name of an attribute isn't checked: don't choose one that has passwords or tokens.
- Records have at most 64 KiB, texts 1,024 bytes, and lists of policies and obligations 32 entries. `cut` names what was shortened.
- The attributes of one request can take an eighth of the smallest `queue_bytes`, 4 MiB by default. The first record whose attributes don't fit and those after it don't have `input`, and `withheld` names it.

## Destinations

`--audit-config` names a JSON file with any number of destinations. It replaces the three options above, is read when the server starts, and can have up to 1 MiB:

```json
{
  "destinations": [
    {"type": "file", "path": "/var/log/pdp/audit.log", "chain": true, "keep": 90, "on_full": "stop"},
    {"type": "syslog", "address": "tls://siem.example.com:6514", "ca": "/tls/siem-ca.pem", "format": "ocsf", "spool": "/var/lib/pdp/siem"}
  ],
  "include": ["/decision/subject", "/decision/action"],
  "attributes": [
    {"category": "urn:oasis:names:tc:xacml:3.0:attribute-category:resource", "id": "urn:oasis:names:tc:xacml:1.0:resource:resource-id"}
  ],
  "hash": ["/decision/subject/id"],
  "hash_key": "/run/secrets/audit-hash-key",
  "labels": {"environment": "production"}
}
```

| Member | Value | Default |
|---|---|---|
| `destinations` | [Destinations](#members-of-a-destination), at least one | Required |
| `include`, `mask`, `hash` | Paths whose values are [written, replaced with `[masked]`, or hashed](../vendor/audit-log/docs/audit-log.md#privacy). `mask` wins over `hash`, and `hash` over `include`. | None |
| `hash_key` | File with the key for `hash`, of at least 32 bytes. The file can have at most 1 MiB. Required for `hash`. | None |
| `attributes` | Attributes as for `--audit-attribute`. Without them, a path below `/decision/input` is an error. | None |
| `labels` | Object with up to 16 texts for each record, written as they are | None |
| `instance` | Name of this server for each record | A random ID |
| `record_bytes` | Longest record, from 4 KiB to 1 MiB | 65536 |
| `text_bytes` | Longest text, up to 64 KiB | 1024 |
| `queue_records`, `queue_bytes` | Events that can wait to become records: up to 1,048,576, and from 64 KiB to 4 GiB | 8192, 32 MiB |

### Members of a destination

| `type` | Records go to | Required | Optional |
|---|---|---|---|
| `stdout` | Standard output | | |
| `file` | A file | `path` | `rotate_bytes`, `rotate_seconds`, `keep`, `sync_seconds`, `chain` |
| `opa` | A service with OPA's [decision log API](https://www.openpolicyagent.org/docs/management-decision-logs) | `url` | `token` |
| `http` | An HTTP service, as JSON | `url` | `token`, `lines` |
| `otlp` | An OpenTelemetry collector | `url` | `token` |
| `splunk` | Splunk's HTTP Event Collector | `url`, `token` | `index`, `source`, `source_type` |
| `elasticsearch` | Elasticsearch | `url` | `token`, `data_stream` |
| `syslog` | A syslog receiver | `address` | `facility`, `message_bytes`, `server_name` |

| Member | Value | Default |
|---|---|---|
| `name` | Name in metrics, health, and logs: 1 to 100 of `A-Z a-z 0-9 - . _`. Each destination needs its own. | The type |
| `format` | As for `--audit-log`. `cef` and `leef` don't work with `opa`, and with `http` only if `lines` is `true`. | `json`, `opa` for `opa`, `ecs` for `elasticsearch` |
| `on_full` | [`drop` or `stop`](#when-records-cant-be-written) | `drop` |
| `queue_records`, `queue_bytes` | Records that can wait in memory: up to 1,048,576, and from 1 KiB to 1 GiB | 8192, 32 MiB |
| `path` | The file. Its folder must exist. | |
| `rotate_bytes` | Size at which a new file begins, from 64 KiB | 100 MiB |
| `rotate_seconds` | Age at which a new file begins | None |
| `keep` | Number of old files. The oldest ones are deleted. | All |
| `sync_seconds` | Time between two `fdatasync` of the file or spool, up to 3600. It can take 0.25 seconds longer. 0 for each write. | 1 |
| `chain` | `true` for a [hash chain](../vendor/audit-log/docs/audit-log.md#hash-chain) | `false` |
| `token` | File with a bearer token, with the token of Splunk's collector, or with an API key of Elasticsearch | None |
| `lines` | `true` for JSON lines instead of an array | `false` |
| `index`, `source`, `source_type` | Splunk's metadata | The token's index, `xacml-rust-server`, `_json` |
| `data_stream` | Data stream of Elasticsearch | `logs-audit_log-default` |
| `url` | `https://<host>`, with a port, path, and query if the receiver needs them | |
| `address` | `tls://<host>:<port>`, `tcp://<host>:<port>`, or `unix:<path>` | |
| `facility` | 0 to 23 | 13 |
| `message_bytes` | Longest syslog message, from 2 KiB to 2 MiB | 8000 |
| `server_name` | Name that the certificate must have | The host in `address` |

All types except `stdout` and `file` also have:

| Member | Value | Default |
|---|---|---|
| `spool` | Folder where records wait while the receiver is down | None |
| `spool_bytes` | Its size, from 1 MiB. The volume needs [4 MiB more](#when-records-cant-be-written). | 256 MiB |
| `batch_records`, `batch_bytes` | Most in one request: up to 100,000, and up to 64 MiB | 500, 1 MiB |
| `timeout_seconds` | Time for one request, up to 3600 | 10 |
| `refused_records`, `refused_bytes` | File for the records that the receiver refuses, and its size | None, 100 MiB |
| `ca` | PEM file with the CA certificates for the receiver, instead of those of the system | None |
| `cert`, `cert_key` | PEM files with a client certificate and its key | None |
| `insecure` | `true` allows `http` and `tcp` to another machine | `false` |

- Members with `url` can also have `header_files`: an object with names of headers, and files with their values.
- A query in `url` is sent as it is. Never write a key into it: use `token` or `header_files`.
- Without `ca`, the server trusts the certificates of the system. The image has those of Debian, so update the image to update them.
- A member that has no effect is an error, such as `sync_seconds` without a `spool` for a receiver.
- Files with credentials are read again for each connection or request, so you can replace them.
- [How each destination confirms and repeats](../vendor/audit-log/docs/audit-log.md#delivery) is in the documentation of the crate `audit-log`.

## When records can't be written

Records are written after the response, by other threads. What happens if a destination can't keep up depends on its `on_full`:

| `on_full` | |
|---|---|
| `drop` | Decisions go on. Records without room are dropped and counted, and a record `audit_log.records.drop` says how many, except in the format `opa`. |
| `stop` | Clients get status 503 and no decision, and `/health/ready` returns 503 on both listeners. A receiver with a `spool` counts as full only if its spool is, or if the folder can't be written. |

`stop` means that every decision a client gets has a record in the queue or spool of each destination with `stop`. It doesn't mean that a receiver kept the record:

- A receiver that refuses records, such as with status 400, counts as working. The server logs a warning and counts them in `xacml_audit_records_total` with `result="refused"`. Set `refused_records` to keep them in a file.
- If the process is killed, records that wait in memory are lost.
- A syslog receiver confirms nothing, so a record leaves the spool once the operating system has it. If the process ends before the receiver has read it, the record is lost, also with a `spool`.

Give each receiver with `stop` a `spool`. Without one, all clients get status 503 from the first failure until the receiver takes a record again. While a receiver is slow, one client can fill the queue, with the same effect for all.

If a receiver fails over a single record, the server sets the record aside, sends the others, and tries it again. With a `spool`, such records take up to 4 MiB of the folder beside `spool_bytes`. In a container, give the volume of the folder that much more than `spool_bytes`.

A request can have 1,000 decisions. Its records take only the first half of a queue, and at most a quarter of the smallest `queue_bytes`, so they don't push out those of other clients. Beyond that, the remaining records of the request are left out, and `access.records.omit` says how many. This happens when all destinations are half full, so that one that is down doesn't cost the others their records. If a destination has `stop`, the request gets status 503 instead.

Many small requests can still fill a queue. The [limits](server.md#limits) on connections and waiting requests slow a client down.

With `keep`, clients that cause many records push out the oldest files. Copy the files elsewhere, or add a receiver.

The server logs when a destination fails, when it works again, and how many records were dropped or refused. When it stops, it logs a warning if records are lost, or if they were dropped or a file was changed and no record says so. The [admin listener](server.md#admin-listener) has the state and the metrics of each destination.

## Errors of a destination

`last_error` in [`/health/ready`](server.md#admin-listener) of the admin listener:

| `last_error` | Cause |
|---|---|
| `write` | The file, standard output, or spool can't be written, such as on a full disk |
| `spool_full` | The spool has `spool_bytes` |
| `spool_damaged` | A part of the spool was damaged on the disk, and is lost |
| `spool_unreadable` | The spool can't be read now |
| `connect` | No connection to the receiver, or it broke |
| `timeout` | The receiver took longer than `timeout_seconds` |
| `tls` | The certificate of the receiver isn't trusted, has another name, or has expired |
| `credential` | A token, certificate, or key file, or the CA certificates of the system, can't be read |
| `unauthorized` | The receiver refused the credentials |
| `redirect` | The receiver answered with a redirect, which the server doesn't follow |
| `busy` | Status 408, 425, 429, or 5xx |
| `settings` | The receiver doesn't take records at this address or with these settings, or its name has a link-local or multicast address |
| `refused` | The receiver [refused records](#when-records-cant-be-written) |
| `unconfirmed` | The receiver didn't confirm in time that it has the records |
| `answer` | The response of the receiver can't be read |
