# FIPS mode

- [Requirements](#requirements)
- [Build](#build)
- [Configure OpenSSL](#configure-openssl)
- [Checks of the module](#checks-of-the-module)
- [When the module fails later](#when-the-module-fails-later)
- [What runs outside the module](#what-runs-outside-the-module)
- [Speed](#speed)
- [Run the tests](#run-the-tests)

With the Cargo feature `fips`, audit-log uses a FIPS 140-3 validated module, the OpenSSL FIPS Provider, for all cryptographic operations: the SHA-256 of hash chains and spools, the HMAC-SHA-256 of values that the privacy settings hash, and random numbers. No other crate in the build does cryptography or makes random numbers.

Only the module is validated. audit-log isn't, and using it doesn't make your program compliant. Which module version, platform, and configuration the certificate covers is in the module's security policy.

Hash chains, spools, and hashed values are the same bytes with and without `fips`. A build with one continues and verifies the files of the other, and the same key gives the same hashes.

## Requirements

- OpenSSL 3.5 or later, with its headers and `pkg-config` to build audit-log
- An OpenSSL FIPS Provider. Tested with 3.5.9 (certificate [5586](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5586)) on Linux x86-64.

## Build

```toml
[dependencies]
audit-log = { version = "0.3", default-features = false, features = ["fips", "decision", "syslog"] }
```

A build with `fips` and one of these features fails with an error that names it:

| Feature | Reason |
|---|---|
| `digests` | It adds the RustCrypto crates. It's a default feature, so set `default-features = false`. |
| `http`, `splunk`, `elasticsearch`, `otlp`, `syslog-tls` | Their TLS uses AWS-LC. |

These destinations remain: standard output, any `Write`, files, syslog over TCP or a Unix socket, and your own `Transport`. To send records over TLS, use a `Transport`, or a local collector that reads the file or receives syslog.

Cargo combines the features of all crates in a build. If another dependency uses audit-log with its default features, the build fails with the same error.

Other crates in your program can still bring their own cryptography. List them with `cargo tree -e normal,build`.

## Configure OpenSSL

Your program or its environment loads the module. audit-log doesn't load a provider, and doesn't change the OpenSSL settings of the process. For example, set `OPENSSL_CONF` to a file like this, with the configuration that `openssl fipsinstall` wrote:

```ini
config_diagnostics = 1
openssl_conf = init
.include /usr/local/ssl/fipsmodule.cnf

[init]
providers = providers
alg_section = algorithms

[providers]
fips = fips_sect
base = base_sect

[base_sect]
activate = 1

[algorithms]
default_properties = fips=yes
```

- **`default_properties = fips=yes`:** Required. audit-log refuses to start without it, also if the module is the only provider.
- **`base`:** Has no cryptography.
- **`default`:** Not needed. If your program loads it too, it can't answer while `default_properties` is `fips=yes`.
- **Other providers:** One whose algorithms claim `fips=yes` is refused if it has SHA-256, HMAC keys, or Ed25519 keys, wherever it is in the list.

## Checks of the module

audit-log checks the module when a log starts, when a key is made, and before each cryptographic operation:

1. SHA-256 requested with `provider=fips,fips=yes` is available.
2. SHA-256 requested by name only is the same object.
3. MD5 requested by name only is refused, and X25519 too, unless the module offers it as approved.
4. SHA-256 requested with `provider!=fips` is refused as unsupported.
5. HMAC keys and Ed25519 keys requested with `provider!=fips` are refused as unsupported too. This check also fails if the program has set a method of its own for such a key. Before an operation, it includes only the kind of key that the operation uses.

| Failed check | Result |
|---|---|
| In `Builder::start`, before a file or spool is opened. Also for a log without a hash. | `StartError::Fips` |
| In `verify`, before a file is opened | `VerifyError::Fips` |
| In `HashKey::from_file`, before the file is read, and in `HashKey::from_bytes` | An `io::Error` with the same text |
| In `HashKey::new` | `None` |

Each check first empties OpenSSL's error queue of the current thread, because errors from earlier calls would change its result. If your program calls OpenSSL itself, read its errors before you call audit-log, and in a `Transport` before `send` returns.

The error text says which check failed, and has OpenSSL's error codes if there are any. There is no fallback to another implementation.

SHA-256, and HMAC and Ed25519 keys, are requested with `provider=fips,fips=yes`. The `openssl` crate has no way to do that for the HMAC operation. OpenSSL selects its provider by the default properties of the process, so checks 4 and 5 look for any other provider that it could select.

Random numbers come from the module, as the private key of a new Ed25519 key pair. OpenSSL's general random number functions aren't used, because `RAND_set_rand_method`, or `random` and `random_provider` in the configuration, can replace their generator with one outside the module. Such a setting has no effect on audit-log.

The checks don't detect:

- **OpenSSL engines:** An engine that your program makes the default for digests, HMAC, or Ed25519 is used instead of the module, even for a digest requested with `provider=fips`. Don't load one. OpenSSL has deprecated engines since 3.0.
- **An HMAC operation of another provider:** The `openssl` crate can't request it by property. OpenSSL uses it only from a provider that also has HMAC keys, which check 5 refuses.
- **Changes during an operation:** A change of the default properties or providers between a check and its operation. Set the properties and load the providers at startup, and don't load another provider afterward.
- **The module itself:** The checks rely on the name `fips` of the provider and on the properties `provider=fips` and `fips=yes` of its algorithms. They can't distinguish the module from another provider with the same name and properties. They also can't tell whether the file is the validated module, or whether it's configured as its security policy requires.

The module refuses HMAC keys of less than 14 bytes. audit-log requires at least 32 bytes in every build. It overwrites its own copy of a key when the last clone of the `HashKey` is dropped. Other copies can remain in the memory of OpenSSL or your program.

## When the module fails later

If the module stops working while a log runs, `AuditLog::status` reports `Trouble::Fips` and `failing` for each destination that needs it. `fips_error` has the check that failed. The effect depends on what needs a hash:

| Needs the module | Effect |
|---|---|
| File with a hash chain | No line is written without its hash. Records wait in the queue, and audit-log retries after 50 ms to 5 s. |
| Spool | It's neither written nor read, and no record counts as damaged. Records wait in the queue and in the spool. Some can be sent twice after a restart. |
| Value that the privacy settings hash | The record is written to every destination with `[unhashed]` in place of the value, and `masked` contains its path. The value isn't stored anywhere, so it can't be hashed later. |
| Nothing: a file without a hash chain, or another destination without a spool | None |

- **`OnFull::Stop`:** `record` and `ready` return `Refused::Unwritable` after the first record that couldn't be written to the file or spool, or that has an `[unhashed]` value. Records that were accepted before can also have `[unhashed]`.
- **`record_and_wait`:** It returns `Ok` for a record with `[unhashed]`, because the record is written.
- **`OnFull::Drop`:** A full queue drops records and counts them, as it does when the disk is full.
- **Shutdown:** `Shutdown::records` counts the records that are still in a queue.

When the module works again, the log continues without a restart.

## What runs outside the module

- **Record IDs:** SipHash of a counter, with a random key from the module. An ID identifies a record and isn't a secret.
- **The jitter of retries, and the seeds of hash tables:** They have no security function, and come from the Rust standard library.

## Speed

No difference between the two builds was measurable. Rounds of the same build differ by up to 47%, which is more than the differences in this table. Records per second:

| | Without `fips` | With `fips` |
|---|---|---|
| JSON to a file | 122,000 | 125,000 |
| JSON to a file, with a hash chain | 124,000 | 128,000 |
| JSON to a file, with a hash chain and the input | 65,000 | 66,000 |
| JSON through a spool | 130,000 | 132,000 |

- **Machine:** 8 cores of an Intel Xeon Platinum 8375C, with the files on a tmpfs
- **Figures:** The median of ten rounds, with the two builds in turn, on December 29, 2026, with OpenSSL FIPS Provider 3.5.9
- **`record`:** A median of 150 to 165 ns in both builds. Hashes are made in other threads.
- **Not measured:** Records with hashed values. A hash of a 20-byte value takes about 5.6 µs with `fips` and 0.1 µs without, and one of a 600-byte line 3.2 µs and 0.3 µs. The checks of the module take most of that time.

To repeat the measurement, run `cargo bench --no-default-features --features fips,decision,ocsf,forward --bench cost` with `fips-env.sh`.

## Run the tests

[`check-fips.sh`](../scripts/check-fips.sh) checks that the build has no other cryptography, with every combination of features. With the folder of a module, it also runs the tests with `fips`:

```sh
sh scripts/check-fips.sh <module folder>
```

The folder contains `fips.so`, `libcrypto.so.3`, `libssl.so.3`, and `openssl`. [`fips-env.sh`](../scripts/fips-env.sh) writes an OpenSSL configuration to `target/fips` and runs a command with it:

```sh
sh scripts/fips-env.sh <module folder> cargo test --no-default-features --features fips,decision,syslog
```

The tests include:

- A chained file with hashed values and a spool written by version 0.1.0, which each build reads and continues, and whose bytes each build reproduces
- Results compared with RustCrypto's, and examples published with FIPS 180-4 and in RFC 4231
- Processes with another provider that claims `fips=yes`, before the module and after it. One that has SHA-256, HMAC keys, or Ed25519 keys is refused, and one that has only the HMAC operation isn't used.
- Processes without a module, with only OpenSSL's `default` provider, and without `default_properties`. Nothing starts in them, and no file is created.
- Processes with an OpenSSL random number generator from outside the module, which audit-log doesn't use
- A process whose default properties change while a log runs, and change back
- A failure of the module at each operation of a chained file and a spool. No record is lost, and every chain verifies.
