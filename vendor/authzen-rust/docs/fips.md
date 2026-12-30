# FIPS mode

- [Requirements](#requirements)
- [Build](#build)
- [Configure OpenSSL](#configure-openssl)
- [Checks of the module](#checks-of-the-module)
- [Page tokens](#page-tokens)
- [What runs outside the module](#what-runs-outside-the-module)
- [Speed](#speed)
- [Run the tests](#run-the-tests)

With the Cargo feature `server-fips`, the server uses a FIPS 140-3 validated module, the OpenSSL FIPS Provider, for all its cryptographic operations: the SHA-256 and HMAC-SHA256 of [page tokens](reference.md#page-tokens), and the random key for them. The build has no other cryptography or random number generator.

Only the module is validated. authzen-rust isn't, and using it doesn't make your program compliant. Which module version, platform, and configuration the certificate covers is in the module's security policy.

The client has no FIPS mode. Its TLS uses AWS-LC.

## Requirements

- OpenSSL 3.5 or later, with its headers and `pkg-config` to build authzen-rust
- An OpenSSL FIPS Provider. Tested with 3.5.9 (certificate [5586](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5586)) on Linux x86-64.

## Build

```toml
[dependencies]
authzen-rust = { version = "0.2", features = ["server-fips"] }
```

`server-fips` replaces `server`. It has the same API, and includes `fips`.

| Feature | What it does |
|---|---|
| `server-fips` | Adds the server, with OpenSSL |
| `fips` | Adds nothing. The types alone have no cryptography and don't need OpenSSL. |

A build with either of them and one of these features fails with an error that names it:

| Feature | Reason |
|---|---|
| `server` | Its page tokens use RustCrypto. |
| `client`, `signed-metadata` | Their TLS and signatures use AWS-LC. |

Cargo combines the features of all crates in a build. If another dependency uses authzen-rust with one of these features, the build fails with the same error.

Other crates in your program, such as the one for TLS, can still bring their own cryptography. List them with `cargo tree -e normal,build`.

## Configure OpenSSL

Your program or its environment loads the module. authzen-rust doesn't load a provider, and doesn't change the OpenSSL settings of the process. For example, set `OPENSSL_CONF` to a file like this, with the configuration that `openssl fipsinstall` wrote:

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

- **`default_properties = fips=yes`:** Required. The server isn't built without it, also if the module is the only provider.
- **`base`:** Reads and writes keys. It has no cryptography.
- **`default`:** Not needed. If your program loads it too, it can't answer while `default_properties` is `fips=yes`.

## Checks of the module

authzen-rust checks the module when it builds the server, and before each cryptographic operation:

1. SHA-256 requested with `provider=fips,fips=yes` is available.
2. SHA-256 requested by name only is the same object.
3. MD5 requested by name only is refused, and X25519 too, unless the module offers it as approved.
4. SHA-256 and an HMAC key requested with `provider!=fips` are refused as unsupported. When it builds the server, Ed25519 is too.

The properties of a request are combined with `default_properties`, so check 4 fails if any other provider offers one of these algorithms with `fips=yes`, also if it can only generate keys. It also fails for a method that your program has set for HMAC or Ed25519 keys in place of a provider's. OpenSSL's `default` provider doesn't offer them with that property.

| Failed check | Result |
|---|---|
| In `PdpServiceBuilder::build`, before it reads the settings | `BuildError` |
| When a search arrives, with or without a page token | 500, before your `Pdp` searches |
| When the server creates a token for the next page | 500, without the results |

The text of the `BuildError` begins with `the OpenSSL FIPS module can't be used` and says which check failed, with OpenSSL's error codes and reasons if there are any. For a search, the PEP gets `the server can't use page tokens`, and the [`Error` in the extensions](guide.md#log-errors) of the response has the reason as its source. There is no fallback to another implementation.

Evaluations and metadata need no cryptography, so they still work when the module is lost.

SHA-256 and Ed25519 key generation are requested with `provider=fips,fips=yes`. The `openssl` crate has no way to do that for HMAC. OpenSSL selects its provider by the default properties of the process, which is why authzen-rust checks those before each operation. Set them at startup and don't change them, because a change between a check and its operation isn't detected. For HMAC, the same is true of a provider loaded between them, so load none after startup. An OpenSSL engine that replaces SHA-256, HMAC, or Ed25519 isn't detected either, so don't load one.

Each check empties the OpenSSL error stack of its thread. Read the errors of your own OpenSSL calls before you call the server.

The checks rely on the name `fips` of the provider. They can't tell whether the file is the validated module, or whether it's configured as its security policy requires.

## Page tokens

Tokens are the same in both builds. With the same `page_token_key`, a server with `server-fips` accepts the tokens of one with `server`, and the reverse. The [conditions for instances that share a key](reference.md#page-tokens) still apply.

The module refuses HMAC keys of less than 14 bytes. `page_token_key` takes exactly 32, so no key is refused. If you set a key, generate it with an approved random number generator.

Without `page_token_key`, the key is the private key of an Ed25519 key pair that the module generates, which is 32 random bytes. OpenSSL's `RAND_priv_bytes` isn't used, because `RAND_set_rand_method` or a `[random]` section in the OpenSSL configuration can replace its source.

The server overwrites its key in memory when its last clone is dropped, in both builds. Other copies can stay in memory: those of your program, of OpenSSL, and those that Rust leaves when it moves a value.

## What runs outside the module

- **Seed of the module's generator:** The module gets it from the source that its security policy describes, such as the operating system.
- **Seeds of hash tables:** They have no security function, and come from the Rust standard library.
- **Your `Pdp` and your HTTP server:** This includes TLS, and the verification of access tokens.

## Speed

Each operation costs about 4 µs for the checks, and more for OpenSSL's setup of the operation. Time of one resource search with `PdpService` in one thread, without a network, in µs:

| Search | `server` | `server-fips` |
|---|---|---|
| The last page, without a token | 4.3 | 8.8 |
| Creates a token | 4.8 | 15.7 |
| Verifies a token and creates another | 5.3 | 22.5 |

Evaluations cost the same in both builds. Each value is the lowest of several runs on an Intel Xeon Platinum 8375C that other programs used at the same time, so small differences don't count.

## Run the tests

[`check-fips.sh`](../scripts/check-fips.sh) checks that the build has no other cryptography. With the folder of a module, it also runs the tests with `server-fips`:

```sh
sh scripts/check-fips.sh <module folder>
```

The folder contains `fips.so`, `libcrypto.so.3`, `libssl.so.3`, and `openssl`. [`fips-env.sh`](../scripts/fips-env.sh) writes an OpenSSL configuration to `target/fips` and runs a command with it:

```sh
sh scripts/fips-env.sh <module folder> cargo test -p authzen-rust --features server-fips
```

The tests include:

- All tests of the server, and the [conformance suite](conformance.md#conformance-suite) against it
- Page tokens recorded from version 0.1.0, which both builds create and accept, and the same tokens with changed bytes, which both refuse
- Results compared with RustCrypto's, and examples published in FIPS 180-4 and RFC 4231
- Processes without a module, with only OpenSSL's `default` provider, and without `default_properties`. No server is built in them.
- Processes with another provider that offers SHA-256, Ed25519, or HMAC with `fips=yes`, before and after the module. No server is built in them.
- A process whose default properties change after the server was built. Every search then returns 500.
- Processes whose OpenSSL random numbers come from another function, or from another provider. The random key still comes from the module.
