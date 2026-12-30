# Changelog

This project follows [Semantic Versioning](https://semver.org). Before 1.0, a minor version can contain breaking API changes.

## 0.4.0

- The new feature `fips-aws-lc` uses the FIPS module of AWS-LC, a FIPS 140-3 validated module, for all cryptography, TLS included. The destinations `http`, `splunk`, `elasticsearch`, `otlp`, and `syslog-tls` work with it. It needs Linux and can't be combined with `digests` or `fips`. See [FIPS mode](docs/fips.md).

## 0.3.0

- `Destination::splunk` no longer counts records as sent if Splunk's answer has an acknowledgment ID that isn't a number. It sends them again.
- `Destination::splunk` no longer counts a record as sent because of an acknowledgment for another record with the same ID.
- `Destination::splunk` waits for an acknowledgment only until the timeout. Before, the last request could take 100 ms longer.
- `Destination::syslog` with a `timeout` of one second or less delivers records again after the receiver closed several connections in a row. Before, it could stop until the next start.
- A destination with a spool sends its records if `Destination::batch` has a limit of 1 byte.
- If two records with the same ID are set aside, each is retried after its own wait.
- Chained files with a small number of lines in `LogFile::checkpoints` no longer answer each other's checkpoints with new checkpoints without end.
- `verify` finds a missing line break after a line of the greatest length.
- A mask or hash for `/decision` replaces `path`, `policies`, `revisions`, `reasons`, and `obligations`. Before, these members were missing in the record.
- `Format::Ocsf` has a single target under `unmapped` if the event's class has no attribute for it, and `targets` that are masked or hashed as a whole.
- **Breaking:** `Format::Opa` and `Format::OpaConsole` write no `input` if the decision's input was left out of the record, as OPA does. `erased` names it, and the subject, action, and resource are under `audit_log`. Before, `input` had the subject, action, and resource.
- Failures with `Event::repeats` and types outside the catalog no longer take memory once the table of repeated events is full.
- The age of a file isn't computed from a first record with an impossible date, such as February 31.

## 0.2.1

- Fixes a loss of records with `Syslog::unix`. If the socket accepted or refused the first record of a batch and then failed, for example because the collector restarted, the rest of the batch was not sent, and `DestinationStatus` counted it as sent or refused.

## 0.2.0

- The `fips` feature uses a FIPS 140-3 validated module, the OpenSSL FIPS Provider, for all cryptography. Files, spools, and hashed values are the same as without it. See [FIPS mode](docs/fips.md).
- **Breaking for `default-features = false`:** the RustCrypto crates come with the new default feature `digests`. A build needs `digests` or `fips`.
- `HashKey::from_bytes` makes a key from bytes. On failure, it returns an `io::Error` with the reason.
- audit-log overwrites its own copies of a hash key when they are dropped.
- `HashKey::from_file` refuses a file of more than 1 MiB. Before, it had no limit.
- `DestinationStatus::fips_error` has the last failed check of the module.
- `StartError::Fips`, `VerifyError::Fips`, and `Trouble::Fips`. Only a build with `fips` returns them.

## 0.1.0

First release.

### Records

- `Catalog` with the event types of the application and their details: texts, integers, Booleans, and lists of texts
- `Event::decision`, with the Cargo feature `decision`, and the [event types of a decision server](docs/audit-log.md#decision-servers). The details `decision_id`, `index`, `answer`, and `advice` have what the caller was told.
- `Decision::erased` and `Decision::masked` name [what the application removed](docs/audit-log.md#what-the-application-removes) from the input or result.
- `Event::repeats` [counts equal events](docs/audit-log.md#repeated-events) in one record each minute.
- W3C `traceparent`, request ID, and a UUID for each record
- Formats: JSON, OPA's decision log event, OCSF 1.10.0, ECS 9.6.0, CEF, and LEEF 2.0

### Privacy

- `Privacy` allows, masks, or hashes values [by path](docs/audit-log.md#privacy). A decision's subject, action, resource, input, and result are left out by default.
- [Secrets](docs/audit-log.md#secrets) with a known name or form are replaced with `[secret]`.

### Destinations

- Standard output, any `Write`, and files with rotation
- HTTP, OPA's decision log service, Splunk HTTP Event Collector, Elasticsearch, and OTLP/HTTP
- Syslog over TLS, TCP, and Unix sockets. `Syslog::longest_message` limits a message to 8,000 bytes by default.
- `Transport` for [your own](docs/audit-log.md#your-own-transport)

### Delivery

- `Spool` keeps records on disk over an outage and a restart. Syslog has no confirmation, so it can still lose some.
- Retries with backoff and `Retry-After`. Records over which a receiver fails repeatedly are [set aside](docs/audit-log.md#records-set-aside), and `refused_records` keeps those that it will never take.
- `OnFull::Drop` counts lost records and reports them to every destination. `OnFull::Stop` returns an error from `record`.
- `record_and_wait` returns once the record is [kept](docs/audit-log.md#confirmation).
- `status` and `ready` for [metrics and readiness checks](docs/audit-log.md#status-and-errors)

### Hash chain

- `LogFile::chain` adds a [SHA-256 chain](docs/audit-log.md#hash-chain) over rotated files and restarts. Checkpoints go to the other destinations.
- `verify` and `examples/verify.rs` find changed, removed, added, and moved lines.
