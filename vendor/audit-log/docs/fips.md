# FIPS mode

- [Compliance](#compliance)
- [Requirements](#requirements)
- [Build](#build)
- [The certified version of AWS-LC](#the-certified-version-of-aws-lc)
- [Configure OpenSSL](#configure-openssl)
- [Checks of the module](#checks-of-the-module)
- [What's refused](#whats-refused)
- [Approved operations with AWS-LC](#approved-operations-with-aws-lc)
- [When the module fails later](#when-the-module-fails-later)
- [What runs outside the module](#what-runs-outside-the-module)
- [Speed](#speed)
- [Run the tests](#run-the-tests)

Two Cargo features make audit-log use a FIPS 140-3 validated module for the SHA-256 of hash chains and spools, the HMAC-SHA-256 of values that the privacy settings hash, random numbers, and TLS. Choose one:

| | `fips` | `fips-aws-lc` |
|---|---|---|
| Module | OpenSSL FIPS Provider | FIPS module of AWS-LC |
| Destinations with TLS (`http`, `splunk`, `elasticsearch`, `otlp`, `syslog-tls`) | No | Yes |
| Where the module is | A shared library, which you install and configure | Part of your program |
| Systems | Where OpenSSL and its module run | Linux |

No other crate in the build does cryptography or makes random numbers, except for [the parts listed below](#what-runs-outside-the-module).

Hash chains, spools, and hashed values are the same bytes in every build. A build with one feature continues and verifies the files of the other, and the same key gives the same hashes.

## Compliance

FIPS 140-3 certificates are for cryptographic modules, not for the programs that use them. The Cryptographic Module Validation Program (CMVP) of NIST and the Canadian Centre for Cyber Security issues them, after an accredited laboratory has tested the module. **audit-log has no certificate, and using it doesn't make your program or system compliant.**

These modules can do the cryptography in FIPS mode:

| | AWS-LC | OpenSSL |
|---|---|---|
| Module | AWS-LC 4 Cryptographic Module (static) | OpenSSL FIPS Provider |
| Version | 4.0.0 | 3.5.9 |
| Certificate | [5596](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5596), FIPS 140-3, Level 1 | [5586](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5586), FIPS 140-3, Level 1 |
| Status on December 30, 2026 | Active until November 18, 2031 | Active until November 12, 2031 |
| Tested systems | Amazon Linux 2023, on Intel Xeon, AMD EPYC, and Graviton4 processors | Ubuntu, Debian 11.5 and 12, FreeBSD, Windows, and macOS, on the processors in the security policy |
| Security policy | [140sp5596](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5596.pdf) | [140sp5586](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5586.pdf) |

The Rust libraries between audit-log and the module have no certificate:

| Library | Purpose |
|---|---|
| `aws-lc-rs` | Rust API of AWS-LC |
| `aws-lc-fips-sys` | Compiles AWS-LC's module, or links the one that you built |
| `rustls`, `rustls-webpki` | TLS, and the checks of its certificates, with the algorithms of `aws-lc-rs` |
| `openssl` | Rust API of OpenSSL |

If you must use validated cryptography:

1. **Version:** Use the version that the certificate names. By default, a build with AWS-LC compiles a later version, which this certificate doesn't cover. [Link the certified version](#the-certified-version-of-aws-lc) instead. For OpenSSL, install 3.5.9. The FIPS module of another vendor, such as a Linux distribution, needs a certificate of its own.
2. **System:** Run your program on a system that the security policy lists. A container uses the kernel and processor of its host.
3. **Configuration:** Build, install, and configure the module as its security policy requires.
4. **Other cryptography:** Check the other crates in your program with `cargo tree -e normal,build`.
5. **Assessor:** Ask your assessor about [two steps of TLS](#approved-operations-with-aws-lc) with AWS-LC, and about [RSA keys with a small exponent](#whats-refused) if your receivers use them.

## Requirements

For `fips`:

- OpenSSL 3.5 or later, with its headers and `pkg-config` to build audit-log
- An OpenSSL FIPS Provider. Tested with 3.5.9 (certificate [5586](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5586)) on Linux x86-64.

For `fips-aws-lc`:

- Linux. Tested on x86-64. A build for another system fails with an error.
- Go, CMake, and a C compiler, with which the crate `aws-lc-fips-sys` builds the module. A [module that you built yourself](#the-certified-version-of-aws-lc) needs only the C compiler.

## Build

With AWS-LC:

```toml
[dependencies]
audit-log = { version = "0.4", default-features = false, features = ["fips-aws-lc", "decision", "splunk", "syslog-tls"] }
```

A build with `fips-aws-lc` and `digests` or `fips` fails with an error that names both.

If `bindgen` doesn't compile because `ParseQuote` isn't implemented, it and `prettyplease` have different versions of `syn` in your `Cargo.lock`. Run `cargo update -p prettyplease` if `bindgen` has `syn` 3, or `cargo update -p prettyplease --precise 0.2.37` if it has `syn` 2.

`rustls` always depends on `aws-lc-sys` too, which is AWS-LC without the FIPS module. Cargo compiles it, but your program contains none of its functions unless another crate uses them. This prints 0 for a program that isn't stripped:

```sh
nm <program> | grep -c ' [Tt] aws_lc_0_'
```

Cargo combines the features of all crates in a build, so other crates that use `aws-lc-rs`, or rustls with AWS-LC, use the FIPS module too.

With OpenSSL:

```toml
[dependencies]
audit-log = { version = "0.4", default-features = false, features = ["fips", "decision", "syslog"] }
```

A build with `fips` and one of these features fails with an error that names it:

| Feature | Reason |
|---|---|
| `digests` | It adds the RustCrypto crates. It's a default feature, so set `default-features = false`. |
| `http`, `splunk`, `elasticsearch`, `otlp`, `syslog-tls` | Their TLS uses AWS-LC. Use `fips-aws-lc` for them. |

These destinations remain with `fips`: standard output, any `Write`, files, syslog over TCP or a Unix socket, and your own `Transport`. To send records over TLS with OpenSSL, use a `Transport`, or a local collector that reads the file or receives syslog.

Cargo combines the features of all crates in a build. If another dependency uses audit-log with its default features, the build fails with the same error.

Other crates in your program can still bring their own cryptography. List them with `cargo tree -e normal,build`.

## The certified version of AWS-LC

Certificate [5596](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5596) is for the static module of AWS-LC FIPS 4.0.0 on Amazon Linux 2023. The releases 0.14 of `aws-lc-fips-sys` build versions 4.1.0 to 4.3.0, which the certificate doesn't name.

If you need the certified version, build 4.0.0 from the source archive that its security policy names, as the policy describes. Then set these variables when you build your program:

| Variable | Value |
|---|---|
| `AWS_LC_FIPS_SYS_SYSTEM_DIR` | The folder in which the module is installed, with `include` and `lib` |
| `AWS_LC_FIPS_SYS_SYSTEM_BINDINGS` | A file with the Rust bindings for its headers, made with `bindgen` |

A program contains the version that it was linked with, so check the version in the program that you ship: `strings <program> | grep '^AWS-LC FIPS [0-9]'`.

## Configure OpenSSL

This section is only for `fips`. AWS-LC needs no configuration.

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

audit-log checks the module when a log starts, when a key is made, and before each hash, HMAC, and random number.

With `fips-aws-lc`, it checks that `aws-lc-rs` was built with the FIPS module. When a log starts, it also checks that rustls uses only approved algorithms, and it checks each TLS configuration before it's used. AWS-LC tests itself when your program starts, before `main`, and tests some algorithms at their first use. **If one of these tests fails, AWS-LC ends the process.** audit-log can't prevent that or report it.

With `fips`, it checks the settings of OpenSSL:

1. SHA-256 requested with `provider=fips,fips=yes` is available.
2. SHA-256 requested by name only is the same object.
3. MD5 requested by name only is refused, and X25519 too, unless the module offers it as approved.
4. SHA-256 requested with `provider!=fips` is refused as unsupported.
5. HMAC keys and Ed25519 keys requested with `provider!=fips` are refused as unsupported too. This check also fails if the program has set a method of its own for such a key. Before an operation, it includes only the kind of key that the operation uses.

In both builds, a failed check has these results:

| Failed check | Result |
|---|---|
| In `Builder::start`, before a file or spool is opened. Also for a log without a hash. | `StartError::Fips` |
| In `verify`, before a file is opened | `VerifyError::Fips` |
| In `HashKey::from_file`, before the file is read, and in `HashKey::from_bytes` | An `io::Error` with the same text |
| In `HashKey::new` | `None` |

The error text says which check failed. There is no fallback to another implementation, and no setting turns the checks off.

The rest of this section is about OpenSSL. Each check first empties OpenSSL's error queue of the current thread, because errors from earlier calls would change its result. If your program calls OpenSSL itself, read its errors before you call audit-log, and in a `Transport` before `send` returns.

The error text has OpenSSL's error codes if there are any.

SHA-256, and HMAC and Ed25519 keys, are requested with `provider=fips,fips=yes`. The `openssl` crate has no way to do that for the HMAC operation. OpenSSL selects its provider by the default properties of the process, so checks 4 and 5 look for any other provider that it could select.

Random numbers come from the module, as the private key of a new Ed25519 key pair. OpenSSL's general random number functions aren't used, because `RAND_set_rand_method`, or `random` and `random_provider` in the configuration, can replace their generator with one outside the module. Such a setting has no effect on audit-log.

The checks don't detect:

- **OpenSSL engines:** An engine that your program makes the default for digests, HMAC, or Ed25519 is used instead of the module, even for a digest requested with `provider=fips`. Don't load one. OpenSSL has deprecated engines since 3.0.
- **An HMAC operation of another provider:** The `openssl` crate can't request it by property. OpenSSL uses it only from a provider that also has HMAC keys, which check 5 refuses.
- **Changes during an operation:** A change of the default properties or providers between a check and its operation. Set the properties and load the providers at startup, and don't load another provider afterward.
- **The module itself:** The checks rely on the name `fips` of the provider and on the properties `provider=fips` and `fips=yes` of its algorithms. They can't distinguish the module from another provider with the same name and properties. They also can't tell whether the file is the validated module, or whether it's configured as its security policy requires.

## What's refused

| Not approved | With `fips-aws-lc` | With `fips` |
|---|---|---|
| HMAC key of less than 14 bytes (112 bits) | Refused. Every build requires at least 32 bytes for a `HashKey`. | The same |
| Receiver that has only X25519 for the key exchange | `Trouble::Tls` | No TLS |
| Receiver that has only ChaCha20-Poly1305 | `Trouble::Tls` | No TLS |
| Receiver with TLS 1.2 that doesn't support the extended master secret ([RFC 7627](https://www.rfc-editor.org/rfc/rfc7627)) | `Trouble::Tls` | No TLS |
| Certificate or signature of a receiver with an RSA key of less than 2,048 bits or an odd number of bits | `Trouble::Tls` | No TLS |
| Client certificate with such a key | `StartError`, or `Trouble::Credential` if the file changes later | No TLS |

These remain for TLS with `fips-aws-lc`:

- **Versions:** TLS 1.3 and 1.2
- **Encryption:** AES-128-GCM and AES-256-GCM
- **Key exchange:** X25519MLKEM768, P-256, and P-384. X25519MLKEM768 is approved because of its ML-KEM part.
- **Signatures:** ECDSA, Ed25519, ML-DSA, and RSA with an even number of bits from 2,048 to 8,192. RSA keys with a public exponent of 65,536 or less, such as 3, are accepted. The module reports them as approved, but FIPS 186-5 requires a larger exponent.

On Linux, `rustls-platform-verifier` reads the CA certificates of the system and verifies with the same algorithms. Certificates from `Endpoint::ca_file` and `Syslog::ca_file` are verified with the same algorithms.

audit-log overwrites its own copy of an HMAC key when the last clone of the `HashKey` is dropped. Other copies can remain in the memory of the module or your program.

## Approved operations with AWS-LC

AWS-LC has an indicator that reports whether an operation was approved. `aws-lc-rs` doesn't read it, so audit-log refuses what isn't approved with its own checks. These are the results of the indicator with version 4.0.0, for each operation of audit-log and in connections as a client, with client certificates and with data in both directions:

| Operation | Reported as approved |
|---|---|
| SHA-256, HMAC-SHA-256, random numbers | Yes |
| TLS 1.2 and 1.3: AES-128-GCM and AES-256-GCM, encryption and decryption | Yes |
| Key exchange over P-256 and P-384, in TLS 1.3 also X25519MLKEM768 | Yes |
| Making and verifying signatures with ECDSA (P-256, P-384, and P-521), Ed25519, and RSA (2,048 bits). ML-DSA was measured outside a connection. | Yes |
| SHA-256 and SHA-384 of the handshake | Yes |
| TLS 1.2: derivation of the extended master secret | Yes |
| TLS 1.2: derivation of the record keys from the master secret, and the `Finished` messages | **No** |
| TLS 1.3: HKDF-Expand, and the HMAC of the `Finished` messages | Yes |
| TLS 1.3: HKDF-Extract | **No** |

The module computes the operations with "No" too. In TLS 1.2, its indicator only recognizes the label `extended master secret`. For HKDF-Extract alone, it has no report. The module's security policy lists HKDF and the TLS 1.2 key derivation with the extended master secret as approved algorithms, but also says that the indicator shows which services are approved. If you must show that every operation is approved, ask your assessor about these two.

The indicator doesn't check the length of an HMAC key: it reports a key of 13 bytes as approved. For AES-GCM with a nonce from outside the module, X25519, ChaCha20-Poly1305, the TLS 1.2 master secret without RFC 7627, and an RSA key of 2,049 bits, it reports "not approved".

## When the module fails later

With OpenSSL, the module can stop working while a log runs, for example if your program changes its settings. If a self-test of AWS-LC fails, AWS-LC ends the process, so with `fips-aws-lc` this section only applies if one of audit-log's own checks fails.

`AuditLog::status` reports `Trouble::Fips` and `failing` for each destination that needs it. `fips_error` has the check that failed. The effect depends on what needs the module:

| Needs the module | Effect |
|---|---|
| File with a hash chain | No line is written without its hash. Records wait in the queue, and audit-log retries after 50 ms to 5 s. |
| Spool | It's neither written nor read, and no record counts as damaged. Records wait in the queue and in the spool. Some can be sent twice after a restart. |
| Value that the privacy settings hash | The record is written to every destination with `[unhashed]` in place of the value, and `masked` contains its path. The value isn't stored anywhere, so it can't be hashed later. |
| `http`, `splunk`, `elasticsearch`, and `otlp`, also without TLS, and `syslog-tls`, with `fips-aws-lc` | Nothing is sent. Records wait in the queue or the spool. |
| Nothing: a file without a hash chain, standard output, a `Write`, or syslog without TLS, each without a spool | None |

- **`OnFull::Stop`:** `record` and `ready` return `Refused::Unwritable` after the first record that couldn't be written to the file or spool, or that has an `[unhashed]` value. Records that were accepted before can also have `[unhashed]`.
- **`record_and_wait`:** It returns `Ok` for a record with `[unhashed]`, because the record is written.
- **`OnFull::Drop`:** A full queue drops records and counts them, as it does when the disk is full.
- **Shutdown:** `Shutdown::records` counts the records that are still in a queue.

When the module works again, the log continues without a restart.

## What runs outside the module

- **Record IDs:** SipHash of a counter, with a random key from the module. An ID identifies a record and isn't a secret.
- **The jitter of retries, and the seeds of hash tables:** They have no security function, and come from the Rust standard library.
- **Parts of TLS, with `fips-aws-lc`:** rustls reads and writes the messages of the protocol, and compares the `Finished` messages in constant time with the crate `subtle`. `rustls-webpki` and `untrusted` read certificates and check names, dates, and chains. The module does the cryptography of all of them.

## Speed

With OpenSSL, no difference was measurable. Rounds of the same build differ by up to 47%, which is more than the differences in this table. Records per second:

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

With AWS-LC, no difference was measurable either:

| | With `digests` | With `fips-aws-lc` |
|---|---|---|
| JSON to a file | 98,000 | 98,000 |
| JSON to a file, with a hash chain | 88,000 | 101,000 |
| JSON to a file, with a hash chain and the input | 48,000 | 52,000 |
| JSON through a spool | 104,000 | 106,000 |
| Syslog over TLS 1.3 | 185,000 | 221,000 |

- **Machine:** An AMD EPYC 9R45 that was busy with other work, so rounds of the same build differ by up to 75% for files, and by up to 93% for TLS
- **Figures:** The median of five rounds, or of three for syslog, with the two builds in turn, on December 30, 2026, with AWS-LC FIPS 4.0.0
- **`record`:** A median of 170 to 190 ns in both builds
- **Start of the program:** The module's tests of itself take about 10 to 20 ms.

To repeat the measurement with OpenSSL, run `cargo bench --no-default-features --features fips,decision,ocsf,forward --bench cost` with `fips-env.sh`. For AWS-LC, use the feature `fips-aws-lc` without `fips-env.sh`. `cost` doesn't measure syslog over TLS, which was measured with a separate program.

## Run the tests

### AWS-LC

[`check-fips-aws-lc.sh`](../scripts/check-fips-aws-lc.sh) checks that the build has no other cryptography, with each feature, and that the program contains no function of `aws-lc-sys`. It then runs all tests of audit-log with `fips-aws-lc`. It needs `nm`, and Go or the [two variables](#the-certified-version-of-aws-lc):

```sh
sh scripts/check-fips-aws-lc.sh
```

The tests for TLS include, for HTTP and syslog, and with client certificates:

- Receivers with only one approved key exchange and one AES-GCM cipher suite, in TLS 1.2 and 1.3
- Receivers with only X25519, only ChaCha20-Poly1305, no extended master secret, or an RSA key of 2,049 bits. They can't be reached. A build without the feature reaches them.
- `openssl s_server`, if the program `openssl` has version 3.5 or later
- A build with the feature that sends to one without it, and the reverse

Another test simulates a failure at each check of the module during a request, for `http`, `splunk`, `elasticsearch`, and `otlp`.

### OpenSSL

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
