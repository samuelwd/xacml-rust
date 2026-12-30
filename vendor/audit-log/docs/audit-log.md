# Reference

- [Settings](#settings): [log](#log), [service](#service-service), [destinations](#destinations), [every destination](#every-destination), [file](#file-logfile), [remote destinations](#remote-destinations), [HTTP](#http-endpoint), [syslog](#syslog-syslog)
- [Events](#events): [catalog](#catalog), [decision servers](#decision-servers), [repeated events](#repeated-events), [the crate's own events](#the-crates-own-events)
- [The record](#the-record)
- [Privacy](#privacy): [what the application removes](#what-the-application-removes), [secrets](#secrets)
- [Formats](#formats)
- [Delivery](#delivery): [records set aside](#records-set-aside), [when a destination is full](#when-a-destination-is-full), [confirmation](#confirmation), [shutdown](#shutdown), [your own transport](#your-own-transport)
- [Status and errors](#status-and-errors): [status](#status), [start errors](#start-errors)
- [Failures](#failures): [files on disk](#files-on-disk)
- [Hash chain](#hash-chain): [verify](#verify), [checkpoints](#checkpoints)
- [SIEMs](#siems): [Splunk](#splunk), [Elasticsearch](#elasticsearch), [OpenTelemetry Collector](#opentelemetry-collector), [IBM QRadar](#ibm-qradar), [ArcSight](#arcsight), [Microsoft Sentinel](#microsoft-sentinel), [Google SecOps](#google-secops), [Datadog](#datadog), [OPA decision log service](#opa-decision-log-service)
- [Kubernetes](#kubernetes)
- [FIPS mode](fips.md)
- [Performance](#performance)
- [What's tested](#whats-tested)

## Settings

### Log

| Setting | Default | Range | Effect |
|---|---|---|---|
| `Builder::catalog` | Only the crate's own types | | Event types that can be written |
| `Builder::privacy` | Nothing allowed | | See [Privacy](#privacy). A path that names nothing in a record is an error at `start`. |
| `Builder::to` | None: `start` returns `NoDestination` | | Adds a destination |
| `Builder::queue` | 8,192 events, 32 MiB | 1 to 1,048,576 events, 64 KiB to 4 GiB | Events that wait to be made into records |
| `Builder::longest_record` | 64 KiB | 4 KiB to 1 MiB | A longer record loses its input, then its result, details, targets, and so on. `cut` names what was removed. The type, time, ID, outcome, trace, and the service's name always stay. |
| `Builder::longest_text` | 1,024 bytes | 1 byte to 64 KiB | Longest text in an input or result |

Other limits, which have no setting:

| What | Limit |
|---|---|
| Input or result | 256 members in an object, 256 elements in an array, and 14 levels (16 from the record). A member whose name is longer than 256 bytes is left out. |
| Record | 10,000 values |
| Event | 16 targets and 32 details |
| Decision | 32 policies, revisions, reasons, and obligations each |
| ID or name | 256 bytes |
| `Event::reason` | 512 bytes. A reason of a decision has 256. |
| Declared text (`Field::text`) | At most 4,096 bytes. A list has at most 64 texts. |
| Event types | 32 details for each type. Names of types and details have at most 64 bytes, and titles 128. |
| Path in `Privacy` | 512 bytes and 32 segments |
| `withheld`, `masked`, and `cut` | 32 places each, then `<number> more` |

`cut` names each text and list that was longer.

### Service (`Service`)

| Setting | Default | Effect |
|---|---|---|
| `new(name, version)` | | In each record |
| `instance` | None | ID of this instance, such as the name of a pod |
| `host` | The system's host name | |
| `vendor` | The service's name | Vendor in CEF, LEEF, and OCSF |
| `label` | None | Name and value in `service.labels`. At most 16. Later ones are ignored. |

These values are written as they are, without a check for [secrets](#secrets).

### Destinations

| `Destination::` | Default format | Sent as |
|---|---|---|
| `stdout()`, `writer(writer)` | `Json` | One line for each record |
| `file(LogFile)` | `Json`, the only one for a hash chain | One line for each record |
| `http(Endpoint)` | `Json`. A JSON format only. | `POST <url>` with a JSON array |
| `http_lines(Endpoint)` | `Json` | `POST <url>` with one record on each line, as `application/x-ndjson`, or as `text/plain` for CEF and LEEF |
| `opa(Endpoint)` | `Opa` | `POST <url>/logs` with a JSON array |
| `splunk(Splunk)` | `Json` | `POST <url>/services/collector/event` |
| `elasticsearch(Elasticsearch)` | `Ecs`, the only one | `POST <url>/<data stream>/_bulk` |
| `otlp(Endpoint)` | `Json` | `POST <url>/v1/logs` with OTLP in JSON |
| `syslog(Syslog)` | `Json` | One RFC 5424 message for each record |
| `transport(transport)` | `Json` | By [your own `Transport`](#your-own-transport) |

### Every destination

| Setting | Default | Range | Effect |
|---|---|---|---|
| `name` | The method in the table above. `http` for `http_lines` too. | | Name in `status`. Each destination needs its own. |
| `format` | In the table above | | See [Formats](#formats) |
| `on_full` | `OnFull::Drop` | | `Stop`: `record` returns an error when the destination can't take more |
| `queue` | 8,192 records, 32 MiB | 1 to 1,048,576 records, 1 KiB to 1 GiB | Records in memory. With `Stop`, events that were accepted before the bytes were reached come on top. |

### File (`LogFile`)

| Setting | Default | Range | Effect |
|---|---|---|---|
| `new(path)` | | | Folder must exist. Files get mode 600. Only the service should be able to write to the folder. |
| `rotate_at` | 100 MiB | 64 KiB or more | Renames the file to `<path>.<UTC time>`, for example `audit.log.20261224T153045Z`. If the clock was set back, the new name has the time of the last one and a number. |
| `rotate_after` | Never | 1 s or more | Rotates by age, which goes on over a restart. An empty file isn't rotated. |
| `keep` | All | | Number of rotated files. The oldest ones are deleted, by the time and number in their names. A caller who can cause many records can push older ones out: send the records to another destination too. |
| `sync` | `Sync::Every(1 s)` | | When `fdatasync` is called. `Every`: this long after a write, and up to 250 ms later. `Always`: before `record_and_wait` returns `Ok`. `Never`: up to the operating system. |
| `chain` | Off | | See [Hash chain](#hash-chain) |
| `checkpoints` | 10,000 lines or 10 minutes | | How often the state of the chain is [sent to the other destinations](#checkpoints) |

### Remote destinations

| Setting | Default | Range | Effect |
|---|---|---|---|
| `spool` | None | | Folder that keeps records on disk until they're [`sent`](#delivery). Delivered records stay in the last file until it's full or the log starts again. It has up to an eighth of `Spool::size`, 16 MiB at most. The folder is created with mode 700 if it's missing. Each destination needs its own. |
| `Spool::size` | 256 MiB | 1 MiB or more, and at least twice `longest_record` | Most bytes in the spool. [Records set aside](#records-set-aside) can take up to 4 MiB more. |
| `Spool::sync` | `Sync::Every(1 s)` | | As for a file |
| `batch` | 500 records, 1 MiB | 1 to 100,000 records, up to 64 MiB | Most sent in one request. The bytes are those of the records and the commas between them, before compression and without what a receiver's own format adds. A single record can be larger. |
| `linger` | 500 ms | Up to 60 s | How long a batch that isn't full waits |
| `timeout` | 10 s | 1 ms to 1 h | For one request, or for a syslog connection with its TLS handshake. For syslog, the name lookup comes on top, and a search for a message that ends connections can take up to about 2 s even if the timeout is shorter. |
| `retry` | 500 ms, 60 s | | First and longest wait after a failure. The wait doubles, less a random part of up to half. `Retry-After` can ask for up to one hour. |
| `refused_records` | None | | File for records that the receiver will never take, and its largest size. `fdatasync` follows each record. The file is locked with `<path>.lock`, and made anew if it was moved or removed. Without it, or once it's full, `audit_log.records.drop` tells how many were lost. |

### HTTP (`Endpoint`)

| Setting | Default | Effect |
|---|---|---|
| `new(url)` | | `https://`. `http://` only for `localhost` and loopback addresses. |
| `plain_http` | Off | Allows `http://` to other hosts |
| `bearer_file`, `basic_file`, `header_file` | | Credentials, read from the file for each request. Neither they nor the path of the URL are in what the HTTP library writes to the `log` crate. At the level `trace` it writes the records themselves: leave `ureq` and `ureq_proto` above it. |
| `header` | | A header that isn't secret |
| `ca_file` | The system's certificates | Trusts only the certificates in a PEM file. A destination with TLS doesn't start without `ca_file` on a system that has no CA certificates, such as an image made from scratch. |
| `client_certificate` | None | PEM files with the certificate chain and the private key, which can't be encrypted |
| `gzip` | On. Off for `Destination::http` and `http_lines`. | Compresses requests |

`Splunk` adds `index`, `source` (the service's name), and `source_type` (`_json`). `Elasticsearch` adds `api_key_file` and `data_stream` (`logs-audit_log-default`).

`HTTPS_PROXY` and similar variables are ignored.

### Syslog (`Syslog`)

| Setting | Default | Effect |
|---|---|---|
| `tls(address)`, `tcp(address)`, `unix(path)` | | `<host>:<port>` with octet counting, or a datagram socket |
| `facility` | 13 (log audit) | 0 to 23. The severity of the message is 6 for `info`, 5 for `low`, 4 for `medium`, and 3 for `high`. |
| `app_name`, `hostname` | The service's name and host | Characters other than printable ASCII are replaced with `_` |
| `longest_message` | 8,000 bytes, from 2,048 bytes to 2 MiB | Longest message with its header. A longer record loses parts as with `longest_record`, and `cut` names them. |
| `server_name` | The host in the address | Name that the certificate must be valid for |
| `ca_file`, `client_certificate` | As for HTTP | Read again for each connection |

Set `longest_message` to at most what the receiver takes. rsyslog takes 8,096 bytes unless its [`maxMessageSize`](https://docs.rsyslog.com/doc/configuration/global/index.html) says otherwise, and syslog-ng 64 KiB (`log-msg-size()`). A receiver that gets a longer message cuts it, and can read the rest as another message, or closes the connection.

## Events

### Catalog

An event type is `noun.subject.verb` in lowercase, with 3 to 6 segments. The application declares each one with its details:

```rust
use audit_log::{Catalog, Category, Event, EventType, Field, Outcome, Party, Severity};

let catalog = Catalog::new([EventType::new("user.role.grant", "Role granted")
    .category(Category::Update)
    .severity(Severity::Medium)
    .field(Field::text("role", 64))
    .field(Field::text("justification", 1024).private())])?;

let event = Event::new("user.role.grant")
    .actor(Party::new("user", "alice"))
    .target(Party::new("user", "bob"))
    .outcome(Outcome::Success)
    .detail("role", "auditor");
```

| `Field` | Value |
|---|---|
| `text(name, longest)` | A text. A longer one is cut. |
| `integer(name)` | An integer |
| `flag(name)` | A Boolean |
| `texts(name, most, longest)` | A list of texts |

`Catalog::new` returns `CatalogError` for a name that isn't allowed or is declared twice, for a detail with the name of a [secret](#secrets), such as `token`, and for two types that declare a detail of the same name with different kinds of values. Names that begin with `audit_log.` are reserved.

`category` and `severity` set the class of the event in OCSF, ECS, CEF, and LEEF, and the severity of a syslog message. An `Event` can also have an `address`, a `reason`, a `request_id`, a `trace` from a W3C `traceparent`, a time of its own (`at`), and an ID from `Logger::new_id` (`id`), for example to return it in a response.

For an event whose type isn't in the catalog, `record` returns `Refused::Undeclared`, and `audit_log.type.refuse` is written with the name of the type and none of its content. A detail that isn't declared, or that has another type, is left out and named in `undeclared`.

### Decision servers

With the feature `decision`, `decision_server_events()` returns these types for the catalog of a server that makes authorization decisions:

| Constant | Type | Details |
|---|---|---|
| `DECIDED` | `access.request.decide` | `decision_id`, `index`, `answer`, `advice` |
| `CALLER_REFUSED` | `access.caller.refuse` | |
| `LOADED` | `policy.set.load` | `policies`, `revision`, `source` |
| `POLICY_CHANGED` | `policy.document.update` | `revision` |
| `POLICY_DELETED` | `policy.document.delete` | |
| `DATA_CHANGED` | `policy.data.update` | `path` |
| `STARTED` | `server.process.start` | `version`, `settings` |
| `STOPPED` | `server.process.stop` | |

`Event::decision` makes an event of the type `access.request.decide`. Its details:

| Detail | Value |
|---|---|
| `decision_id` | The ID that the server gave its answer. All records of a batch have it. At most 256 bytes. |
| `index` | The place in the batch, from 0 |
| `answer` | `true` or `false`: what the caller was told. It can differ from `effect`: a permit with an obligation that the answer can't express is answered `false`. |
| `advice` | The IDs of the advice that came with the decision, 32 at most. Obligations, which have to be fulfilled, are in `decision.obligations`. |

### Repeated events

For events that a caller can repeat at will, such as a refused certificate, set `Event::repeats`. The first of equal events is then written at once, and the others of the same minute as one record with a `count`. Events are equal if their type, outcome, actor, address, reason, targets, and details are. Give `address` without its port, as two connections have different ports. The counts wait in memory, up to 1,024 different events and 4 MiB. Beyond that, failures are counted by their type alone, and other events are written one by one. So are decisions, and events for `record_and_wait`.

### The crate's own events

All but `audit_log.type.refuse` have the name of a destination in `destination`.

| Type | Meaning |
|---|---|
| `audit_log.records.drop` | `records`: how many records the destination in `destination` dropped, lost in a damaged spool, or had refused by the receiver without a file to keep them. Every destination gets it, also one whose queue is full, but none with the format `Opa` or `OpaConsole`. |
| `audit_log.file.recover` | `cut_bytes`: an unfinished last line was moved to `<path>.cut`. `missing_records`: lines are missing at the end. `removed_bytes`: the file was emptied, shortened, or deleted while the service ran. `moved_bytes`: it was moved. Use `rotate_at` and `rotate_after`, not `logrotate`. `last_line_changed`: the last line isn't the one that `<path>.head` has. `unsynced_records`: `fdatasync` failed for lines that are in the file, so a power failure can lose them. |
| `audit_log.chain.checkpoint` | The state of a [hash chain](#checkpoints), in `sequence` and `hash` |
| `audit_log.type.refuse` | An event had a type that isn't in the catalog. `undeclared_type` has its name. |

## The record

`Format::Json` writes one object on each line. Members without a value are left out.

| Member | Value |
|---|---|
| `v` | 1, the version of this form |
| `time` | RFC 3339 in UTC, with microseconds |
| `id` | UUID. Receivers can use it to remove duplicates. Don't take it from a client: a receiver could drop another record with the same ID. |
| `type`, `outcome`, `severity` | `outcome`: `success`, `failure`, or `unknown`. `severity`: `info`, `low`, `medium`, or `high`, from the catalog. A denied decision has the outcome `success`. Only `indeterminate` is a `failure`. To find refusals, see [Formats](#formats). |
| `service` | `name`, `version`, `instance`, `host`, and `labels` |
| `actor` | Who did it: `kind`, `id`, and `name` |
| `address` | Where the caller came from |
| `targets` | What it was done to |
| `reason`, `request_id` | |
| `trace_id`, `span_id`, `trace_flags` | From W3C `traceparent` |
| `count` | How many equal events this one stands for |
| `details` | The declared details |
| `decision` | `effect` (`permit`, `deny`, `not_applicable`, `indeterminate`, `undefined`, or `other`), `path`, `subject`, `action`, `resource`, `policies`, `revisions`, `reasons`, `obligations`, `duration_ns`, `steps`, `input`, and `result` |
| `withheld` | Places that were left out because nothing allows them, or that the application took out itself |
| `masked` | Places that were masked or hashed, by this crate or by the application |
| `cut` | Places that were shortened or removed because of a limit |
| `undeclared` | Details that the catalog doesn't have |
| `chain` | See [Hash chain](#hash-chain) |

`Decision::input` and `Decision::result` take a `serde_json::Value`, or your own type with the trait `Document`. `Document::to_json` is called on the log's own thread, and only if the [privacy settings](#privacy) have a path in the input or result.

Places in `withheld`, `masked`, and `cut` use the index in the event. The index in the record is lower if earlier elements were left out.

Characters that can break or disguise a line (controls, U+2028, U+2029, direction marks, U+FEFF) are written as `\uXXXX`.

## Privacy

By default a decision's `subject`, `action`, `resource`, `input`, and `result` are left out, as are details declared with `Field::private`. `withheld` names them. Everything else is written: `actor`, `address`, `targets`, `reason`, `request_id`, the other details, and a decision's `path`, `policies`, `revisions`, `reasons`, and `obligations`. Mask or hash what is personal data that you can't keep.

```rust
let privacy = Privacy::new()
    .allow("/decision/action")?
    .allow("/decision/input/request")?
    .mask("/decision/input/request/headers")?
    .hash_key(HashKey::from_file("/run/secrets/audit-hash-key")?)
    .hash("/decision/subject/id")?
    .hash("/actor/id")?;
```

| Method | Effect on the value at the path and everything below it |
|---|---|
| `allow` | Written |
| `mask` | `[masked]` |
| `hash` | `hmac-sha256:<key name>:<hash>`. Equal values have equal hashes, so records about one person can be joined. An object or array gets one hash. |

If several apply, `mask` wins over `hash`, and `hash` over `allow`.

A path begins with `/actor`, `/address`, `/targets`, `/reason`, `/request_id`, `/details`, or `/decision`. The other members, and a decision's `effect`, `duration_ns`, and `steps`, are always written. `start` returns `UnknownPath` for a path to one of them, or to a member that doesn't exist.

A path is a [JSON Pointer](https://www.rfc-editor.org/rfc/rfc6901) into the record in its own JSON form, whatever the destination's format. `*` as a whole segment matches any member or element. `~0` is `~`, `~1` is `/`, and `~2` is `*`.

Names are compared byte for byte. HTTP header names have no fixed case, so convert them to lowercase before you put them in an input. The names of members above an allowed, masked, or hashed value are written: `mask("/decision/input/users/*/email")` writes the names of the members of `users`.

The hash key needs at least 32 bytes, for example from `openssl rand -hex 32`. Its file can have at most 1 MiB. Keep the key from readers of the log, who could use it to hash guesses and compare them with the log. A reader who can also send requests doesn't need the key: a request with the guess writes its hash to the log. audit-log doesn't check the file mode of key and credential files, so make them readable only for the service.

### What the application removes

An application that takes values out of the input or the result itself, or replaces them, can say so with `Decision::erased` and `Decision::masked`. Both take the place in the record and not the value: `/decision/input/user/email`. `withheld` or `masked` then names the place, and OPA's event has it in `erased` or `masked` as `/input/user/email`.

The place is named only if a value there would be written. Otherwise its name could tell what nobody may see, and `withheld` has only `/decision/input` or `/decision/result`. Each list names 32 places at most. The others are counted, as in `8 more`, and so are texts that aren't a place in the input or the result.

### Secrets

These become `[secret]`, whatever the settings allow:

- Members whose name, without case and separators, contains `accesskey`, `apikey`, `assertion`, `bearer`, `clientkey`, `codeverifier`, `connectionstring`, `connectsid`, `cookie`, `credential`, `encryptionkey`, `hmackey`, `jsonwebtoken`, `mfacode`, `otpcode`, `passcode`, `passphrase`, `passwd`, `password`, `pincode`, `privatekey`, `pwd`, `recoverycode`, `samlart`, `samlresponse`, `secret`, `sessid`, `sessionid`, `sessionkey`, `sharedkey`, `signingkey`, `token`, or `verificationcode`
- Members whose name is `auth`, `authorization`, `proxyauthorization`, `seed`, `session`, or `sid`, or ends with the word `cvc`, `cvv`, `jwe`, `jws`, `jwt`, `otp`, `pass`, `pin`, `sig`, `signature`, or `totp`, as in `smtp_pass` and `userPin`
- Texts that contain one of these forms:
  - A PEM private key
  - A JSON Web Token of 20 characters or more, with a dot
  - `Bearer` and a value of 8 characters or more
  - `Basic`, `DPoP`, `ApiKey`, `Splunk`, or `Negotiate` and a value of 8 characters or more, or `Token` and one of 16 or more. The value has a digit, `=`, or a capital letter after its first character.
  - `Digest` and its parameters
  - A known prefix with 16 characters or more after it: `AIza`, `AKIA`, `ASIA`, `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`, `glpat-`, `hvs.`, `npm_`, `pypi-`, `rk_live_`, `sk_live_`, `sk-`, `xapp-`, `xoxa-`, `xoxb-`, `xoxp-`, or `xoxr-`
  - A URL with a password, a signature (`sig=`, `X-Amz-Signature=`), or an authorization code of 10 characters or more (`?code=`)
  - `password=…` or `password: …`, or the same with another of the names above, except `seed`, `session`, `sig`, and `signature`
- The value in `{"name": "password", "value": "…"}`, and in `["x-api-key", "…"]` if the pair is in an array

**A secret in another form is written**, for example `Bearer` with a short token. Allow only the paths that you need.

## Formats

| Format | Notes |
|---|---|
| `Json` | The record above |
| `Opa` | OPA's [decision log event](https://www.openpolicyagent.org/docs/management-decision-logs). Only decisions: other events are counted in `skipped`. `OpaConsole` adds the members that OPA writes to its console. |
| `Ocsf` | OCSF 1.10.0. Decisions and `Category::Access`: API Activity (6003). `Create`, `Read`, `Update`, and `Delete`: Entity Management (3004). `Start` and `Stop`: Application Lifecycle (6002). Others: Base Event (0). In API Activity, `actor.application` is the caller and `actor.user` the subject. |
| `Ecs` | ECS 9.6.0. What ECS has no field for is under `audit_log`. |
| `Cef` | CEF 0. Policies, action, resource, trace, request, and caller are in `cs1` to `cs6`, several targets in `flexString1`, and what is missing in `flexString2` (`leftOut`). |
| `Leef` | LEEF 2.0 with tabs. LEEF has no escapes, so a tab in a value becomes `U+0009`. `leftOut` has what is missing. |

`Json` is the record. No other format has `trace_flags`. `Ocsf` and `Ecs` have what else they have no field for under `unmapped` and `audit_log`. The others leave parts out:

| Format | Left out |
|---|---|
| `Cef` | Effect (`act` is `allowed` or `denied` by `answer`, or else by the effect, where `indeterminate`, `not_applicable`, and `undefined` are `denied`), obligations, steps, duration, revisions, input, result, names of the caller, resource, and targets, the subject's kind, `path` if there's an action, the event's `reason` if the decision has reasons, span ID, and the service's instance and labels. The details in `msg` end at 1,023 bytes. |
| `Leef` | The same without the effect, which is in `effect`, and with all details. The user's ID if there's a name. |
| `Opa` | Every event that isn't a decision. The effect if there's a result, the outcome if it's `success`, severity, steps, and the service's name and host. |

To find refusals, search for what the caller was told:

| Format | Field |
|---|---|
| `Ocsf` | `action_id: 2` |
| `Ecs` | `event.type: denied` |
| `Cef` | `act=denied` |
| `Leef` | `cat=denied` |
| `Json`, also over OTLP | `details.answer: false`. In a record without `answer`: any `decision.effect` but `permit`. |
| `Opa` | `audit_log.details.answer: false`, as `result` is the effect of the policies. Without `answer`: any `result` but `true`. |

The first four follow `answer`, and in a record without it the effect. If `answer` is masked, they say neither. A record that is cut because of its length keeps `answer`. A permit that was answered `false` is found by `answer: false` together with the effect `permit`, except in `Cef`, which has no effect.

In `Cef` and `Leef`:

- The user (`suid`, `usrName`) is the subject of a decision, and empty if that is withheld. The caller is in `caller`.
- `leftOut` is an object with the record's `withheld`, `masked`, `cut`, and `undeclared`, and with the fields of `Cef` that were cut.
- A list has commas between its elements. If an element has a comma itself, the list is a JSON array.

The `decision_id` of `Opa` is the detail `decision_id` if there's one. The record's own ID is then `audit_log.id`: it's the one to remove duplicates by, as all records of a batch have the same `decision_id`.

`audit_log`, which isn't a member of OPA's own event, has the caller, outcome, targets, reason, request ID, details, policies, reasons, obligations, `count`, and what `erased` and `masked` can't name.

If the decision has no input, `input` has its subject, action, and resource. If its input was left out of the record, there's no `input`, `erased` names it, and `audit_log` has the subject, action, and resource.

## Delivery

Each record is made once, on the log's own thread, and goes to the queue of each destination. Each destination has its own thread, and one with a spool has two.

A record counts as `sent` when:

| Destination | |
|---|---|
| File, standard output | The operating system has it (`write`) |
| HTTP, OPA service | The receiver answered with a status from 200 to 299 |
| OTLP | The same, with an empty body or a JSON object. After a partial success, the whole batch counts as refused, as the answer doesn't say which records were rejected. |
| Splunk | It was accepted: a status from 200 to 299 and an answer with Splunk's `text` and `code`. With [indexer acknowledgment](https://help.splunk.com/en/splunk-enterprise/get-data-in/collect-http-event-data/about-http-event-collector-indexer-acknowledgment), when Splunk acknowledges it. |
| Elasticsearch | Its item in the answer has a status from 200 to 299, or 409 because the same document is already there |
| Syslog | The operating system has it, and the spool then lets go of it. The receiver may not have read it yet, so it's lost if the application ends and the connection breaks. After a broken connection, the batches of the last 5 minutes are sent again, up to 4 MiB and at least the last one. If the receiver closed the connection in good order, a batch is sent again only once. On Linux, a connection counts as broken when the receiver confirms nothing for 30 seconds. |

Answers other than 200 to 299 over HTTP:

| Status | Effect |
|---|---|
| 400, 413, 422 | The batch is halved until the record at fault is found. It goes to `refused_records`. |
| 425, 429, and any 5xx with `Retry-After` | Sent again after `Retry-After` or the backoff, whichever is longer |
| Other 5xx, 408, 3xx, 401, 403, 404, others, no complete answer after the request was sent, and an answer that can't be read | Sent again after the backoff. From the second failure on the batch is halved, until a record fails alone. That one is set aside. `status` has the reason. |

[OTLP](https://opentelemetry.io/docs/specs/otlp/#failures-1) lets a client drop records after a status such as 401 or 404. This crate keeps them.

For Splunk, Elasticsearch, and OTLP, the answer about a batch may have 64 KiB and 256 bytes for each record. A longer one is no confirmation.

A receiver that answers every request with 400 because of its own settings gets every record refused. Set `refused_records` to keep them.

### Records set aside

A receiver can fail over what is in one record, for example with a 500, or with a 403 from a filter in front of it. A record that fails alone is set aside, and the others are sent. It's then tried by itself, with a backoff of its own:

- It's refused after 12 such failures, if the receiver took another request after each of them and none of the others failed in between.
- If the receiver is down, every request fails, so no record is refused, however long that lasts.
- At most 64 records or 4 MiB are set aside. With a spool they're in its file `aside`, and are tried again after a restart. The file doesn't count toward the size of the spool, so that a record can be set aside in a full one too.
- If more records fail alone, they wait in memory, and the others are still sent. As soon as one that was set aside is refused, the next one takes its place. If a spool gets half full meanwhile, they're written again behind the newest records, which frees the room of those that the receiver has.
- At a shutdown without a spool they go to `refused_records`. Without that file they're tried until the deadline, and are lost then.
- A document that Elasticsearch answers with 429 or 503 four times is set aside too, but never refused.

A syslog receiver gives no answers. If it closes three connections in a row right after something was sent, the messages are sent in ever smaller parts, until one closes the connection alone. That one is tried again over a connection of its own, and dropped after 8 such failures, if other messages arrived after each of them.

### When a destination is full

With `OnFull::Stop`:

- `record` reserves a place in the queue and never blocks. It returns `Refused::Full` if there's none, and `Refused::Unwritable` while a file or spool can't be written, or the spool is full.
- A receiver that is down doesn't stop the service as long as its spool has room. Without a spool, `record` returns `Refused::Unwritable` from the first failure until the receiver takes a record or the one that failed is set aside.

### Confirmation

`record_and_wait` returns `Ok` only if the record is kept. It waits for these destinations:

| Destination | Waits until |
|---|---|
| File | The line is in the file, after `fdatasync` with `Sync::Always` |
| Remote with a spool | The record is in the spool. For syslog, it can [still be lost](#delivery). |
| Remote without a spool, standard output, or a writer, with `OnFull::Stop` | The receiver or writer took the record, or it's in `refused_records` |
| The same with `OnFull::Drop` | It doesn't wait, so that a SIEM that is down doesn't hold up the service |

| Error | Meaning |
|---|---|
| `Refused::Late` | The time is over. The record is on its way and may still be written. |
| `Refused::Dropped` | A destination that it waits for had no room and dropped the record. The others may have it. |
| `Refused::Unwritable` | As for `record`, or the receiver refused the record and it isn't in `refused_records`, or the record is written but not safe, because `fdatasync` failed and the line can't be taken back |
| `Refused::Unconfirmed` | There's no destination to wait for, or its format has no form for the event, such as `Opa` for an event that isn't a decision. The record is on its way. |
| `Refused::Full`, `Closed`, `Undeclared` | As for `record` |

### Shutdown

`shutdown` writes what is waiting until its deadline, and returns:

| `Shutdown` | |
|---|---|
| `records` | Records that were still waiting at the deadline and are lost, counted for each destination. Records that were dropped earlier are in [`status`](#status). |
| `spooled` | Records in spools |
| `untold` | Records that were dropped or refused at any time, without an `audit_log.records.drop` that says so |
| `checkpoints` | Last [checkpoint](#checkpoints) of each chain |

A file found moved or changed during the shutdown adds one to `untold` or `records`. The records that the log makes about itself count too. Dropping the `AuditLog` does the same with 5 seconds.

### Your own transport

With the feature `forward`, implement `Transport` to send records to a receiver that the crate has no destination for:

```rust
use std::time::Duration;

use audit_log::{Delivery, Destination, Item, Spool, Transport, Trouble};

struct Topic(Client);

impl Transport for Topic {
    fn send(&mut self, records: &[Item], timeout: Duration) -> Delivery {
        match self.0.publish(records.iter().map(|record| record.bytes()), timeout) {
            Ok(()) => Delivery::Taken,
            Err(_) => Delivery::Again(Trouble::Connect, None),
        }
    }
}

Destination::transport(Topic(client)).name("topic").spool(Spool::new("/var/lib/app/topic"))
```

| `Delivery` | Effect |
|---|---|
| `Taken` | The records count as `sent` |
| `Each(Vec<Fate>)` | One `Fate` for each record, in the same order: `Taken`, `Again`, `Failed`, or `Refused` |
| `Again(Trouble, Option<Duration>)` | Sent again after the backoff, or after this time if it's longer |
| `Failed(Trouble)` | The same, but from the second failure on in smaller batches, until a record fails alone and is [set aside](#records-set-aside) |
| `Refused` | The batch is halved until the record at fault is found. That one goes to `refused_records`. |

`prepare` is called once at `start`, and its error is a `StartError::Settings`. `idle` is called while there's nothing to send. An `Item` has the record in the destination's format (`bytes`), and its `id`, `kind`, `time`, `severity`, and `trace`.

## Status and errors

### Status

`AuditLog::status` and `Logger::status` return the counts since the start:

| `Status` | |
|---|---|
| `accepted` | Events that were queued, also those of a type that isn't in the catalog |
| `dropped` | Events dropped before any destination, because the log's own queue was full |
| `refused` | Events for which `record` returned `Full` or `Unwritable` |
| `waiting` | Events that aren't records yet |
| `destinations` | A `DestinationStatus` for each destination |

| `DestinationStatus` | |
|---|---|
| `name` | |
| `sent` | See [Delivery](#delivery) |
| `waiting`, `oldest` | Records in memory or in the spool, and the age of the oldest one |
| `dropped` | Dropped because the queue or spool was full, or lost in a damaged spool |
| `refused` | Records that the receiver will never take, also those in `refused_records` |
| `skipped` | Events that the format has no form for |
| `failing` | Whether the last attempt failed, the destination's thread panicked, or values are written as [`[unhashed]`](fips.md#when-the-module-fails-later) |
| `trouble` | The last `Trouble`, and its time |
| `fips_error` | The text of the last `Trouble::Fips`, which says which check of the module failed |
| `chain` | Last line of a chained file |

| `Trouble` | Cause |
|---|---|
| `Write` | The file, standard output, or spool can't be written, or a thread panicked |
| `SpoolFull`, `SpoolDamaged`, `SpoolUnreadable` | |
| `Connect`, `Timeout`, `Tls` | No connection, no answer in time, or an untrusted, expired, or wrong certificate |
| `Credential` | A credential, certificate, or key file can't be read |
| `Unauthorized` | 401, 403, or 407 |
| `Redirect` | 3xx |
| `Busy` | 408, 425, 429, or 5xx. Without `Retry-After`, 501, 505, and 506 are `Settings`. |
| `Settings` | Another status, such as 404, or a name that leads to an address that isn't allowed |
| `Refused` | The receiver refused records for their content |
| `Unconfirmed` | No acknowledgment from Splunk in time |
| `Answer` | The answer can't be read |
| `Fips` | The OpenSSL FIPS module can't be used. See [FIPS mode](fips.md#when-the-module-fails-later). |

For a readiness check, call `Logger::ready`. It returns the error that `record` would return now.

### Start errors

`Builder::start` returns `StartError`. A receiver that can't be reached isn't an error.

| `StartError` | Cause |
|---|---|
| `NoDestination` | |
| `SameName` | Two destinations have the same name |
| `NoHashKey` | `Privacy::hash` without `Privacy::hash_key` |
| `UnknownPath` | See [Privacy](#privacy) |
| `ChainFormat` | A hash chain with a format other than `Json` |
| `Catalog` | A detail of the application has the name of one of the crate's own details and another kind of value |
| `Settings` | A setting of a destination, such as `http://` to another host without `plain_http`, a credential file that can't be read, or a spool that is smaller than two of the longest records |
| `Open` | A file or spool can't be opened, or another process has it |
| `Thread` | The operating system has no more threads |
| `Fips` | The OpenSSL FIPS module can't be used. See [FIPS mode](fips.md). |

## Failures

| | File | Standard output | Remote with a spool | Remote without a spool |
|---|---|---|---|---|
| **Queue full** | `Drop`: dropped, counted, and told in `audit_log.records.drop`. `Stop`: `Refused::Full`. | Same | Same. If the spool is full, `Stop`: `Refused::Unwritable`. | Same |
| **Slow or dead** | Records wait in the queue | Same | Records wait in the spool | Records wait in memory. `Stop`: `Refused::Unwritable`. |
| **Fails over one record** | | | The record is [set aside](#records-set-aside), and the others go on | Same |
| **Disk full** | A line written in part is taken back. Tried again after 50 ms to 5 s. | | As for a file. Records already in the spool are still sent. If the receiver fails over one of them, it can't be set aside, and a full spool takes new records only once the disk can be written again. The same goes for a folder that can't be written. | |
| **Disk can't be read** | | | `status` has `SpoolUnreadable`. Tried again, and nothing is given up. | |
| **`fdatasync` fails** | `status` says so. `Always`: the lines are taken back and written again. `Every`: `audit_log.file.recover` tells how many lines may not be on the disk. | | As for a file, but only `status` tells of it with `Every` | |
| **File moved, emptied, or removed** | Seen within a second. The chain goes on, in a new file if it was moved or removed. `audit_log.file.recover` tells how many bytes were removed or moved, and the checkpoint is sent at once. | | The spool belongs to the crate. Don't change it. | |
| **Service killed** | Lines written stay. Lines in memory are lost. | Same | Records in the spool are sent after the next start. Syslog: records that the operating system had and the receiver didn't read are lost. | Records in memory are lost |
| **Killed in mid-line** | At the next start, the unfinished line moves to `<path>.cut`, and `audit_log.file.recover` says so | The reader sees half a line | An unfinished record counts as dropped, and `audit_log.records.drop` says so. So does each damaged one. | |
| **Power failure** | Lines in memory are lost. So is what was written in the last 1.25 s with `Every(1 s)`, but nothing that was confirmed with `Always`. | | Same. Records that the receiver has can be sent again. | |
| **Your writer or transport panics** | `status` says so, and with `Stop` nothing more is accepted | Same | Same | Same |
| **Your `Document` panics** | The record is written without the input or result, and names it in `cut` | Same | Same | Same |
| **Clock jumps** | `time` jumps. The order of lines, the chain, and the waits don't depend on it, except for a `Retry-After` with a date. | Same | Same | Same |

### Files on disk

| Path | Content |
|---|---|
| `<path>` | The log |
| `<path>.<UTC time>`, `<path>.<UTC time>.<number>` | Rotated files, oldest first in `rotated_files` |
| `<path>.head` | State of the hash chain after the last line |
| `<path>.cut`, `<path>.cut.<number>` | Unfinished lines from after a crash. Never deleted. |
| `<path>.lock` | Lock, also for the file of `refused_records` |
| `<spool>/<number>.spool` | Records that wait |
| `<spool>/position` | How far the receiver has them |
| `<spool>/aside` | [Records set aside](#records-set-aside) |
| `<spool>/spool.lock` | Lock |

A file is locked with `<path>.lock`: a second process that opens it gets an error. A file system without locks, such as some network file systems, doesn't keep it out. A file is refused if it's a symbolic link, has a second hard link, belongs to another user, can be written by its group or others, or can be read by others than its owner and group.

## Hash chain

`LogFile::chain` adds `chain` as the last member of each line:

```json
{"v":1,"time":"…","id":"…","chain":{"seq":42,"prev":"<hash of line 41>","hash":"<hash of this line>"}}
```

`hash` is the SHA-256, in lowercase hexadecimal, of these bytes:

```text
"audit-log chain 1" LF
the line from its first byte up to, but not including, `,"hash":"`
```

The hash covers the bytes as written, so nothing has to be parsed or sorted to verify it. `seq` starts at 1, and `prev` of line 1 is 64 zeros. The chain goes on across rotated files and restarts. The last state is also in `<path>.head`.

### Verify

```rust
use audit_log::{Checkpoint, rotated_files, verify};

let log = std::path::Path::new("/var/log/pdp/audit.log");
let mut files = rotated_files(log);
files.push(log.to_owned());
let kept: Checkpoint = std::fs::read_to_string("/mnt/worm/audit.checkpoint")?.parse()?;
match verify(&files, &[kept])? {
    Some(found) => println!("{} lines from {}, last {}", found.lines, found.first, found.last),
    None => println!("no lines"),
}
```

`Verified::first` is the number of the first line. If it's above 1, the lines before it aren't in the files that were read: they were in older files, or somebody removed them. `verify` can't tell which.

[`verify`](../examples/verify.rs) reads the log and its rotated files, and returns the first problem, with the file and line, in `VerifyError::Broken`. A file that can't be read is `VerifyError::Io`. In [FIPS mode](fips.md), `VerifyError::Fips` says that the hashes couldn't be checked.

| Problem | Cause |
|---|---|
| `Changed` | A byte of the line was changed |
| `Sequence` | Lines were removed, added, repeated, or moved, or the number is the highest possible one, after which no line can follow |
| `Previous` | A line was replaced and its hash made anew |
| `NoChain`, `Unfinished` | Not a line of the chain, or without its end |
| `Checkpoint` | The line isn't the one that a checkpoint has: lines up to it were rewritten |
| `VerifyError::EndsBefore` | Lines at the end are missing: the chain ends before a checkpoint |
| `VerifyError::BeforeFirst` | A checkpoint is older than the first line of the files. Add the older files, or leave the checkpoint out. |

**What a chain without checkpoints can't show:** the hash has no key, so whoever can write the file can remove lines at its end, or rewrite any part and make all later hashes anew. `<path>.head` doesn't help, as it can be changed too.

### Checkpoints

A checkpoint is `<sequence>:<hash>` of a line. Keep checkpoints where whoever can write the log can't change them. Then every change from the first line in the files up to the last checkpoint shows. Lines that were removed before the first line show only in `Verified::first`. There are three ways to get checkpoints:

- `audit_log.chain.checkpoint` events, which go to every other destination at the start, every 10,000 lines or 10 minutes, and at the shutdown. Lines that only have the checkpoints of other chained files don't cause a checkpoint. A checkpoint is their `<details.sequence>:<details.hash>`. The formats `Opa` and `OpaConsole` have only decisions, so if no other destination has another format, use one of the next two.
- `Shutdown::checkpoints`, with the name of each destination
- `DestinationStatus::chain`

## SIEMs

### Splunk

```rust
let endpoint = Endpoint::new("https://splunk.example.com:8088").ca_file("/etc/ssl/splunk-ca.pem");
let splunk = Splunk::new(endpoint, "/run/secrets/splunk-hec-token").index("audit");
Destination::splunk(splunk).spool(Spool::new("/var/lib/app/splunk"))
```

Indexer acknowledgment is used if the token has it on. Splunk Cloud Platform doesn't support it. Splunk doesn't remove duplicates: search with `| dedup id`.

A status 400 with Splunk's code 7, 10, 11, or 14 (a wrong index, channel, or acknowledgment setting) refuses no record. The batch is sent again.

With acknowledgment, one batch is on its way at a time. If Splunk takes 10 s to acknowledge one, the default batch of 500 records gives 50 records per second. Set a larger one with `batch`, up to 100,000 records and 64 MiB. A batch without an acknowledgment is sent again after 5 minutes.

### Elasticsearch

```rust
let endpoint = Endpoint::new("https://elastic.example.com:9200").ca_file("/etc/ssl/elastic-ca.pem");
let elastic = Elasticsearch::new(endpoint)
    .api_key_file("/run/secrets/elastic-api-key")
    .data_stream("logs-myapp.audit-production");
Destination::elasticsearch(elastic).spool(Spool::new("/var/lib/app/elastic"))
```

The API key needs `create_doc` and `auto_configure` on the data stream. The document ID is the record ID and the beginning of a hash of the document, so a record that is sent twice is stored once in a backing index. To find a record, search for `event.id`.

A document that fails with 400, 413, or 422 in the answer goes to `refused_records`, for example because it doesn't fit the mapping of the data stream.

### OpenTelemetry Collector

```rust
Destination::otlp(Endpoint::new("http://localhost:4318")).spool(Spool::new("/var/lib/app/otlp"))
```

The record is the body of the log record. Its event type is `eventName`.

### IBM QRadar

```rust
Destination::syslog(Syslog::tls("qradar.example.com:6514")).format(Format::Leef)
```

### ArcSight

```rust
Destination::syslog(Syslog::tls("connector.example.com:6514")).format(Format::Cef)
```

### Microsoft Sentinel

Send CEF to rsyslog or syslog-ng on a Linux host with the [Azure Monitor Agent](https://learn.microsoft.com/en-us/azure/sentinel/connect-cef-syslog-ama), which forwards it to the `CommonSecurityLog` table:

```rust
Destination::syslog(Syslog::tls("forwarder.example.com:6514")).format(Format::Cef)
```

### Google SecOps

Send syslog or a file to the [Bindplane collector](https://docs.cloud.google.com/chronicle/docs/ingestion/use-bindplane-agent), or OTLP to an OpenTelemetry Collector that exports to Google SecOps.

### Datadog

Send OTLP to the [Datadog Agent](https://docs.datadoghq.com/opentelemetry/setup/otlp_ingest_in_the_agent/) or to an OpenTelemetry Collector with the Datadog exporter.

### OPA decision log service

```rust
Destination::opa(Endpoint::new("https://logs.example.com/opa").bearer_file("/run/secrets/opa-token"))
```

Batches go to `<url>/logs` as a JSON array compressed with gzip.

## Kubernetes

- To have the cluster collect records, use `Destination::stdout()`. The runtime writes them to the node. Use a file for a hash chain: `stdout` has none.
- Put a file or spool on a persistent volume with one writer. On an `emptyDir`, records survive a restart of the container but not the removal of the pod.
- With `fsGroup`, set `fsGroupChangePolicy: OnRootMismatch`. Without it, Kubernetes can make the files writable by the group when it mounts the volume, for example after scaling to 0 and back. `start` then returns `StartError::Open`. The records stay in the spool.
- Mount credentials and the hash key from a `Secret`. New contents are used without a restart, except for the hash key. Syslog uses a new certificate only from its next connection on. A `subPath` mount isn't updated.
- Set `Service::instance` to the pod's name.
- Set `terminationGracePeriodSeconds` above the deadline that you give to `shutdown`.

## Performance

Time that `Logger::record` takes in the caller's thread:

| | Median | 99th percentile | 99.9th percentile |
|---|---|---|---|
| `OnFull::Drop` | 0.39 µs | 2.9 µs | 12.3 µs |
| `OnFull::Stop` | 0.40 µs | 2.7 µs | 10.8 µs |

Records a second for one destination, from the first call of `record` until all are sent:

| | Median | Five rounds |
|---|---|---|
| JSON to a file | 56,400 | 47,100 to 61,400 |
| JSON to a file with a hash chain | 62,300 | 49,800 to 65,500 |
| JSON through a spool | 48,200 | 46,500 to 50,100 |
| JSON, not stored | 59,400 | 48,600 to 63,100 |
| OCSF, not stored | 37,600 | 36,200 to 39,800 |
| JSON with the input, not stored | 34,200 | 25,800 to 35,200 |
| OPA with the input, not stored | 29,300 | 27,800 to 31,200 |
| JSON with the input, to a file with a hash chain | 29,400 | 28,500 to 31,300 |

One thread makes the records of all destinations, so its speed limits the whole log. The rounds of the first two rows overlap: they don't show that a hash chain makes the log faster.

- **Date and machine:** December 25, 2026, three cores of an Intel Xeon Platinum 8375C at 2.9 GHz, Linux 6.18, Rust 1.100.0, XFS on an Amazon EBS volume, with no other significant work on the machine
- **Record:** a decision with a subject, action, resource, policy, duration, caller, address, and request ID. Its input has 11 values and is left out unless the row says otherwise.
- **Time of a call:** 200,000 calls from one thread, with a pause of 20 µs after each. Making the event takes another 0.3 µs.
- **Records a second:** 300,000 records, given as fast as one thread can. The queue is large enough for all of them.
- **Files and spool:** `Sync::Every(1 s)`, the default. The spool has 4 GiB, `linger` is 0, and its receiver takes each batch at once.
- **Figures:** the median of five rounds. For the calls, that's the median of each round's percentile.
- **Not measured:** receivers over a network, several destinations, several calling threads, and `Sync::Always`

To repeat it, run `cargo bench --features decision,ocsf,forward --bench cost`.

## What's tested

- 508 tests and the 16 examples in the API comments run on each change. 236 of the tests come from other projects, in `tests/ported`. [NOTICE](../NOTICE) has their sources and licenses.
- Formats: OCSF against the JSON schema of version 1.10.0, ECS against its field list, OPA against events recorded from OPA 1.22.2, OTLP against the example of `opentelemetry-proto`, and syslog messages against a strict reader that passes the cases of `go-syslog`
- Real receivers (`tests/live/run.sh`): Elasticsearch 9.6.0, the OpenTelemetry Collector 0.167.0, rsyslog 8.2504.0, and syslog-ng 4.8.1, each of which stores every record, and [`ocsf-server`](https://github.com/ocsf/ocsf-server), which reports no error or warning for the OCSF events. rsyslog and syslog-ng run with their default limit for the length of a message.
- Splunk: a stand-in made from Splunk's documentation, not Splunk itself
- Fuzzing: `cargo +nightly fuzz run record`
