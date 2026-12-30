# audit-log

Audit records and decision logs for Rust services: files with a hash chain, syslog, [OPA's decision log protocol](https://www.openpolicyagent.org/docs/management-decision-logs), and forwarding to SIEMs.

Records who did what, and the outcome, and delivers each record to one or more destinations. For diagnostics (a warning, an error, a timing), use [`tracing`](https://docs.rs/tracing).

## Features

### Records

- **Declared event types:** a `Catalog` lists each event type and its details. A detail that isn't declared is left out, and the record says so.
- **Decisions:** `Event::decision` has the subject, action, resource, effect, policies, reasons, obligations, input, and result of an authorization decision. Needs the Cargo feature `decision`.
- **Repeated events:** with `Event::repeats`, equal events, such as refused certificates, are [counted in one record each minute](https://github.com/samuelwd/audit-log-rust/blob/main/docs/audit-log.md#repeated-events).
- **Correlation:** W3C `traceparent`, request ID, and a UUID for each record

### Destinations

| Destination | Cargo feature | Delivery |
|---|---|---|
| Standard output, any `Write` | | Written |
| File with rotation and an optional hash chain | | Written, or `fdatasync` |
| HTTP: JSON array or JSON lines | `http` | Confirmed by the status |
| OPA decision log service | `http`, `decision` | Confirmed by the status |
| [Splunk HTTP Event Collector](https://help.splunk.com/en/splunk-enterprise/get-data-in/collect-http-event-data/format-events-for-http-event-collector) | `splunk` | Confirmed, with indexer acknowledgment if it's on |
| Elasticsearch data stream | `elasticsearch` | Confirmed for each record |
| [OTLP/HTTP](https://opentelemetry.io/docs/specs/otlp/#otlphttp) logs | `otlp` | Confirmed by the status |
| Syslog, [RFC 5424](https://www.rfc-editor.org/rfc/rfc5424), over TCP or a Unix socket | `syslog` | Not confirmed |
| Syslog over TLS, [RFC 5425](https://www.rfc-editor.org/rfc/rfc5425) | `syslog-tls` | Not confirmed |
| Your own `Transport` | `forward` | As it reports |

Microsoft Sentinel, Google SecOps, and Datadog are reached [through a collector](https://github.com/samuelwd/audit-log-rust/blob/main/docs/audit-log.md#siems).

### Formats

Its own JSON, OPA's decision log event (`decision`), [OCSF](https://schema.ocsf.io/1.10.0/) 1.10.0 (`ocsf`), [ECS](https://www.elastic.co/docs/reference/ecs) 9.6.0 (`ecs`), CEF (`cef`), and LEEF 2.0 (`leef`). Each destination has its own.

### Delivery

- A queue and a thread for each destination, so that a dead receiver delays no other destination
- An optional `Spool` on disk, which keeps records over an outage and a restart. Syslog has [no confirmation](#limitations), so it can still lose some.
- Retries with backoff, jitter, and `Retry-After`. If a receiver takes part of a batch, only the rest is sent again. A record over which a receiver fails repeatedly is [set aside](https://github.com/samuelwd/audit-log-rust/blob/main/docs/audit-log.md#records-set-aside), and the others go on.
- `OnFull::Drop` counts what is lost, and every destination gets a record with the count, except those with OPA's format. `OnFull::Stop` returns an error from `record`, so that a server can refuse to answer.
- `status` counts the records sent, dropped, refused, and waiting for each destination, for metrics and readiness checks

### Safety

- Leaves out the subject, action, resource, input, and result of a decision unless you [allow them by path](https://github.com/samuelwd/audit-log-rust/blob/main/docs/audit-log.md#privacy)
- Masks values, or replaces them with HMAC-SHA-256, before anything is written, the spool included
- Replaces values with names such as `password` or `client_secret`, and [most](https://github.com/samuelwd/audit-log-rust/blob/main/docs/audit-log.md#secrets) bearer tokens, JSON Web Tokens, and private keys, with `[secret]`
- Escapes line breaks, control characters, and direction marks in every format
- Limits a syslog message to 8,000 bytes by default, as a receiver can take the rest of a longer one for another message
- Bounds each text, document, record, queue, spool, and answer of a receiver
- Verifies TLS certificates and follows no redirect
- Refuses link-local addresses and the addresses of the metadata services of Alibaba Cloud, AWS, Azure, Google Cloud, and Oracle Cloud as receivers, whatever name leads to them
- Creates files with mode 600
- Can use a FIPS 140-3 validated module for its cryptography. See [FIPS mode](#fips-mode).
- Contains no `unsafe` code. Some dependencies do.

### Tests and tools

- Tests with Elasticsearch, the OpenTelemetry Collector, rsyslog, syslog-ng, and an OCSF server [in containers](https://github.com/samuelwd/audit-log-rust/blob/main/docs/audit-log.md#whats-tested)
- `verify`, a program that checks a [hash chain](#verify-a-hash-chain), a benchmark, and a fuzz target

## Performance

| | |
|---|---|
| Time of `record` in the caller's thread, with `OnFull::Drop` | 0.39 µs (median), 2.9 µs (99th percentile) |
| Records a second, JSON to a file | 56,400 |
| Records a second, JSON through a spool | 48,200 |
| Records a second, JSON with the decision's input, to a file with a hash chain | 29,400 |

Measured on three cores of an Intel Xeon Platinum 8375C on December 25, 2026, with small decisions and one destination. [Performance](https://github.com/samuelwd/audit-log-rust/blob/main/docs/audit-log.md#performance) has the method and the other formats.

## FIPS mode

**audit-log has no FIPS certificate, and using it doesn't make your program compliant.** FIPS 140-3 certificates are for cryptographic modules. audit-log can use one of these for its cryptography:

| Module | Feature | FIPS 140-3 validation | Tested systems |
|---|---|---|---|
| AWS-LC 4 Cryptographic Module (static), version 4.0.0 | `fips-aws-lc` | Level 1, certificate [5596](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5596), active until November 18, 2031 | Amazon Linux 2023, on Intel Xeon, AMD EPYC, and Graviton4 processors |
| OpenSSL FIPS Provider, version 3.5.9 | `fips` | Level 1, certificate [5586](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5586), active until November 12, 2031 | Ubuntu, Debian 11.5 and 12, FreeBSD, Windows, and macOS, on the processors in the security policy |

- **`fips-aws-lc`:** The module becomes part of your program, on Linux. It does the cryptography of hash chains, spools, hashed values, and TLS, and works with every destination. By default, the build compiles a later version than the certified one, so [build and link the certified version](https://github.com/samuelwd/audit-log-rust/blob/main/docs/fips.md#the-certified-version-of-aws-lc) yourself.
- **`fips`:** You install and configure OpenSSL and its module. Destinations that use TLS aren't available: HTTP, Splunk, Elasticsearch, OTLP, and syslog over TLS.

The files are the same in every build, so you can switch at any time.

See [Compliance](https://github.com/samuelwd/audit-log-rust/blob/main/docs/fips.md#compliance) for the Rust libraries that call the module and what you must check, and [FIPS mode](https://github.com/samuelwd/audit-log-rust/blob/main/docs/fips.md) for the setup and all limits.

## Limitations

- A receiver can get a record twice. The record ID is the same.
- A hash chain alone doesn't show that lines at the end were removed, or that lines were changed and all later hashes made anew. [Checkpoints](https://github.com/samuelwd/audit-log-rust/blob/main/docs/audit-log.md#checkpoints) kept elsewhere do.
- Syslog has no confirmation. After a broken connection, what was sent in the last 5 minutes, up to 4 MiB, is sent again. Anything older can be lost unnoticed, and so can what was on its way when the application ended, with a spool too.
- With indexer acknowledgment, Splunk gets [one batch at a time](https://github.com/samuelwd/audit-log-rust/blob/main/docs/audit-log.md#splunk).
- A secret is recognized by its name or its form. One with neither is written if you allow its path.
- Receivers in private networks are allowed, so an address must not come from a user.
- Whoever can write to the folder of a file or spool can replace its files. On a file system without locks, nothing keeps out a second process.
- Private keys for client certificates can't be encrypted.
- No HTTP proxy
- The HTTP destinations need `ureq` 3.6. An application that needs a later 3.x release of `ureq` can't use them until a release of this crate takes it.
- Threads don't survive a `fork`. Start the log in the process that writes the records.

## System requirements

- Rust 1.100 or later
- A C compiler for the features `http`, `splunk`, `elasticsearch`, `otlp`, and `syslog-tls`
- OpenSSL 3.5 or later for the feature `fips`
- Linux and a C compiler for the feature `fips-aws-lc`, and also Go and CMake unless you link a module that you built
- Tested on Linux x86-64

## Usage

```toml
[dependencies]
audit-log = { version = "0.4", features = ["decision", "ocsf", "syslog-tls"] }
```

The default feature `digests` provides SHA-256 and HMAC-SHA-256 with the RustCrypto crates. With `default-features = false`, add `digests`, or [`fips-aws-lc` or `fips`](https://github.com/samuelwd/audit-log-rust/blob/main/docs/fips.md).

A server that makes decisions, with a chained file that it can't do without, and a SIEM:

```rust,no_run
use std::time::Duration;

use audit_log::{
    AuditLog, Catalog, Decision, Destination, Effect, Event, Format, LogFile, OnFull, Party, Privacy, STARTED,
    Service, Spool, Syslog, decision_server_events,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let file = LogFile::new("/var/log/pdp/audit.log").keep(90).chain();
    // Syslog has no confirmation, so the SIEM can miss records that the file has.
    let siem = Syslog::tls("siem.example.com:6514").ca_file("/etc/ssl/siem-ca.pem");

    let log = AuditLog::builder(Service::new("payments-pdp", env!("CARGO_PKG_VERSION")))
        .catalog(Catalog::new(decision_server_events())?)
        .privacy(Privacy::new().allow("/decision/action")?.allow("/decision/resource")?)
        .to(Destination::file(file).on_full(OnFull::Stop))
        .to(Destination::syslog(siem).format(Format::Ocsf).spool(Spool::new("/var/lib/pdp/siem")))
        .start()?;

    let logger = log.logger(); // Clone it for each thread.
    logger.record(Event::new(STARTED))?;

    // For each request, after the decision and before the answer. The record has no subject:
    // allow or hash `/decision/subject` above to write it.
    let decision = Decision::new(Effect::Deny)
        .subject(Party::new("user", "alice"))
        .action("read")
        .resource(Party::new("account", "42"))
        .policy("payments-read", Some("1.0".into()));
    let event = Event::decision(decision).actor(Party::new("certificate", "CN=billing"));
    if logger.record(event).is_err() {
        // The record can't be kept: answer with 503, not with the decision.
    }

    let left = log.shutdown(Duration::from_secs(5));
    println!(
        "lost: {}, dropped without a record: {}, in the spool: {}",
        left.records, left.untold, left.spooled
    );
    Ok(())
}
```

`record` doesn't block and does no I/O. With `OnFull::Stop`, it returns `Refused` as soon as the destination's queue is full or its file can't be written, or, without a spool, after the first failure of its receiver. It always returns `Refused::Undeclared` for an event type that isn't in the catalog. To answer only after the record is in the file, call `record_and_wait`: it [waits for each file and spool](https://github.com/samuelwd/audit-log-rust/blob/main/docs/audit-log.md#delivery), whatever their `OnFull`, and returns `Ok` only if the record is kept.

### Verify a hash chain

From the root of the repository:

```sh
cargo run --example verify -- --checkpoint audit.checkpoint /var/log/pdp/audit.log
```

In your own code, call [`verify`](https://github.com/samuelwd/audit-log-rust/blob/main/docs/audit-log.md#verify).

## Documentation

- [Reference](https://github.com/samuelwd/audit-log-rust/blob/main/docs/audit-log.md): settings, events, the record, privacy, formats, delivery, errors, failures, SIEMs, Kubernetes
- [FIPS mode](https://github.com/samuelwd/audit-log-rust/blob/main/docs/fips.md)
- [API docs](https://docs.rs/audit-log)
- [Changelog](https://github.com/samuelwd/audit-log-rust/blob/main/CHANGELOG.md)

## Support

Report bugs in the [issue tracker](https://github.com/samuelwd/audit-log-rust/issues). Include the crate version, the settings of the log and its destinations without credentials, the event, and the expected and actual record.

Report vulnerabilities privately, as described in [SECURITY.md](https://github.com/samuelwd/audit-log-rust/blob/main/SECURITY.md).

## Contributing

For a large change, open an issue first to agree on the approach. Add a test that fails without your change, and run the checks:

```sh
sh scripts/check.sh
```

To run the tests with real receivers, you need Docker, curl, and openssl:

```sh
bash tests/live/run.sh cargo test --features cef,decision,ecs,elasticsearch,leef,ocsf,otlp,splunk,syslog-tls --test live -- --ignored
```

## License

[Apache License 2.0](https://github.com/samuelwd/audit-log-rust/blob/main/LICENSE). Copyright 2026 samuelwd. The [notice](https://github.com/samuelwd/audit-log-rust/blob/main/NOTICE) lists the projects whose test cases are used.
