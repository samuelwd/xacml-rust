# FIPS mode

- [Compliance](#compliance)
- [Image](#image)
- [Program](#program)
- [What differs](#what-differs)
- [What the module doesn't report as approved](#what-the-module-doesnt-report-as-approved)
- [What runs outside the module](#what-runs-outside-the-module)
- [Run the tests](#run-the-tests)

The `xacml-rust` library contains no cryptography, so this page is only about [`xacml-rust-server`](server.md).

With the Cargo feature `fips-aws-lc`, the server uses the FIPS 140-3 validated module of AWS-LC for everything: TLS, tokens, page tokens of AuthZEN, and the audit log and its receivers. The program contains no other cryptography. It runs on Linux only.

## Compliance

FIPS 140-3 certificates are for cryptographic modules, not for the programs that use them. The Cryptographic Module Validation Program (CMVP) of NIST and the Canadian Centre for Cyber Security issues them, after an accredited laboratory has tested the module. **`xacml-rust-server` has no certificate, and using it doesn't make your program or system compliant.**

This module does the cryptography in FIPS mode:

| | AWS-LC |
|---|---|
| Module | AWS-LC 4 Cryptographic Module (static) |
| Version | 4.0.0 |
| Certificate | [5596](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5596), FIPS 140-3, Level 1 |
| Status on December 30, 2026 | Active until November 18, 2031 |
| Tested systems | Amazon Linux 2023, on Intel Xeon, AMD EPYC, and Graviton4 processors |
| Security policy | [140sp5596](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5596.pdf) |

The Rust libraries between the server and the module have no certificate:

| Library | Purpose |
|---|---|
| `aws-lc-rs` | Rust API of AWS-LC |
| `aws-lc-fips-sys` | Compiles AWS-LC's module, or links the one that you built |
| `rustls`, `rustls-webpki` | TLS, and the checks of its certificates, with the algorithms of `aws-lc-rs` |

If you must use validated cryptography:

1. **Version:** Use the version that the certificate names. By default, a build with AWS-LC compiles a later version, which this certificate doesn't cover. [Link the certified version](#program) instead.
2. **System:** Run the server on a system that the security policy lists. The [image](#image) contains Amazon Linux 2023, but uses the kernel and processor of its host.
3. **Configuration:** Build, install, and configure the module as its security policy requires.
4. **Other cryptography:** Check the other programs in your system, such as a proxy that ends TLS.
5. **Assessor:** Ask your assessor about [two steps of TLS](#what-the-module-doesnt-report-as-approved), and about [RSA keys with a small exponent](#what-differs) if your certificates have them.

## Image

[`Dockerfile.fips`](../crates/xacml-rust-server/Dockerfile.fips) builds the certified version of the module and the server on Amazon Linux 2023, and the image has the same system. Requires Docker with BuildKit.

```sh
docker build -f crates/xacml-rust-server/Dockerfile.fips -t xacml-rust-server:fips .
```

Use the image like [the image without FIPS mode](deployment.md#image). It's larger, because it contains Amazon Linux. `LICENSE` and `NOTICE` are in `/usr/share/xacml-rust-server`.

## Program

Requires Rust, CMake, Go, Perl, a C and C++ compiler, curl, and unzip. Build on Amazon Linux 2023. [`build-aws-lc-fips.sh`](../scripts/build-aws-lc-fips.sh) downloads the source that the security policy names, checks its digest, builds it with the policy's commands, and prints two settings for `cargo build`:

```sh
sh scripts/build-aws-lc-fips.sh <new folder>
export AWS_LC_FIPS_SYS_SYSTEM_DIR=<absolute path of the new folder>/module
export AWS_LC_FIPS_SYS_SYSTEM_BINDINGS=<absolute path of the new folder>/bindings.rs
cargo build --release --locked -p xacml-rust-server --no-default-features --features fips-aws-lc
```

Use absolute paths, as the script prints them.

**Without the two settings, the build uses another version of the module than the one that the certificate names.** `aws-lc-fips-sys` looks for an installed AWS-LC with `OPENSSL_DIR` and `pkg-config`, and otherwise compiles a later version. To turn off this search, set `AWS_LC_FIPS_SYS_USE_SYSTEM=0`.

`fips-aws-lc` replaces the default feature `crypto`. A build with both fails.

## What differs

- The server doesn't start without the module, or if its TLS settings aren't those of FIPS mode. The module tests itself, and ends the process if a test fails.
- The log has the line `all cryptography uses AWS-LC's FIPS module` after the start, and `/health/ready` on the admin listener has `"fips":true`.
- Clients need TLS 1.2 with the extended master secret, or TLS 1.3. The cipher suites are those with AES-GCM, and the groups X25519MLKEM768, P-256, and P-384. A client that offers only X25519 or ChaCha20-Poly1305 can't connect, and neither can one whose certificate has an RSA key with an odd number of bits. The same applies to receivers of the audit log.
- `--tls-key` refuses an RSA key with an odd number of bits.
- Certificates can have ECDSA, Ed25519, ML-DSA, and RSA keys. RSA keys with a public exponent of 65,536 or less, such as 3, are accepted. The module reports them as approved, but FIPS 186-5 requires a larger exponent.

## What the module doesn't report as approved

AWS-LC's module has an indicator that shows whether an operation was approved. In the certified version, it reports approval for the hashes, HMACs, signatures, key exchanges, and record encryption that this mode uses, and for the derivation of the extended master secret in TLS 1.2. It doesn't report approval for two steps of a TLS connection:

- **TLS 1.2:** The derivation of the record keys and of the Finished messages.
- **TLS 1.3:** HKDF-Extract.

The module does both steps. Its security policy lists HKDF and the TLS 1.2 key derivation with the extended master secret as approved algorithms, but also says that the indicator shows which services are approved. If you must show that every step is approved, ask your assessor about these two.

## What runs outside the module

- **Hash tables:** Their seeds come from the operating system. They have no security function.
- **Certificates:** rustls and its `webpki` crate read and check them. The signatures are verified in the module.

`cargo tree` also lists `aws-lc-sys`, which is AWS-LC without FIPS, because rustls depends on it. No code uses it, and the finished program doesn't contain it.

## Run the tests

[`check-fips.sh`](../scripts/check-fips.sh) checks which cryptography the build and the finished program have. With the two settings above, it also runs all tests of the server in FIPS mode. The tests include clients that offer one group, one cipher suite, or no extended master secret, and need the program `openssl`, version 3.5 or later.

```sh
sh scripts/check-fips.sh
```
