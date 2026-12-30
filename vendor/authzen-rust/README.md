# authzen-rust

[OpenID AuthZEN Authorization API 1.0](https://openid.net/specs/authorization-api-1_0.html) for Rust: request and response types, a server for PDPs (Policy Decision Points), and a client for PEPs (Policy Enforcement Points).

The server calls your policy engine through the `Pdp` trait. The client works with any AuthZEN PDP. authzen-rust has no policy language of its own.

## Features

### APIs

- [Access Evaluation](https://openid.net/specs/authorization-api-1_0.html#section-6)
- [Access Evaluations](https://openid.net/specs/authorization-api-1_0.html#section-7), with default values, `execute_all`, `deny_on_first_deny`, and `permit_on_first_permit`
- [Subject, Resource, and Action Search](https://openid.net/specs/authorization-api-1_0.html#section-8), with pagination
- [PDP metadata](https://openid.net/specs/authorization-api-1_0.html#section-9), with `signed_metadata`

[Conformance](https://github.com/samuelwd/authzen-rust/blob/main/docs/conformance.md) lists each section of the specification. The server passes the AuthZEN tests of the [OpenID Foundation's conformance suite](https://github.com/samuelwd/authzen-rust/blob/main/docs/openid-suite.md). authzen-rust isn't certified by the OpenID Foundation.

### Interfaces

| Cargo feature | Adds |
|---|---|
| None | Types, a strict JSON parser, and metadata validation. Depends on `serde` and `serde_json`. |
| `server` | `PdpService`, a tower `Service` for axum, hyper, and other servers |
| `server-fips` | The same server in [FIPS mode](https://github.com/samuelwd/authzen-rust/blob/main/docs/fips.md). Replaces `server`. |
| `server-fips-aws-lc` | The same server in FIPS mode, with AWS-LC in place of OpenSSL. Replaces `server`. |
| `client` | `client::Client` (async) and `client::blocking::Client`, over `reqwest` with rustls |
| `signed-metadata` | Verification of `signed_metadata` in the client |
| `fips-aws-lc` | With `client` and `signed-metadata`: the client in FIPS mode |

### Server

- Page tokens that contain the state of a search. Instances with the same `page_token_key` accept each other's tokens
- A failed evaluation in a batch is a denial with `context.error`, and the other evaluations continue
- The metadata document, with the endpoints of the APIs in `Pdp::apis`
- The `Error` of a failed request, with its source, in the extensions of the response, for your log

### Client

- Endpoints from the metadata of the PDP, with `discover`
- Bearer tokens, API keys in a header, and client certificates
- All pages of a search, with `search_pages`
- `is_unconditional_permit`, which is `true` only for a permit without obligations or another `context`

### Extension points

- **`Pdp`:** Authenticates the PEP, evaluates requests, and runs searches. All methods are async.
- **`BlockingPdp`:** The same methods for an engine that blocks.
- **`bearer_token_with`:** Supplies an access token for each request of the client.

### Safety

- Rejects duplicate JSON members, unpaired surrogates, and numbers that are too large or have too many digits for a double. Integers of 64 bits are exact
- Limits the size, number of values, nesting, and time of requests, the time to send a response, the evaluations in a batch, and concurrent requests ([limits](https://github.com/samuelwd/authzen-rust/blob/main/docs/reference.md#server-limits))
- Returns 500, or a denial in a batch, if a `Pdp` panics or misses its deadline
- Protects page tokens with HMAC-SHA256, and binds them to the caller and the request
- Can use a FIPS 140-3 validated module for its cryptography. See [FIPS mode](#fips-mode).
- The client returns an `Err` for a redirect, a status other than 200, a wrong media type, a non-boolean `decision`, or a batch response of the wrong length
- The client requires `https`, except for loopback addresses if you allow it
- Contains no `unsafe` code

## Performance

Servers built on authzen-rust introduce notable performance gains by leveraging Rust, and the algorithmic improvements of their policy engines, over the following implementations with the same policy:

- [OPA](https://github.com/open-policy-agent/opa) 1.23.3 with [opa-authzen-plugin](https://github.com/dyokto/opa-authzen-plugin) 0.14.0: 4.5x for an evaluation, and 15.0x for a batch of 50
- [AuthzForce AuthZEN PDP](https://github.com/authzforce/authzen) 0.2.0: 1.8x for an evaluation

<!-- summary: written by bench/table.py -->
| Requests per second over HTTP | With authzen-rust | Compared with | Speedup |
|---|---|---|---|
| Evaluation, Rego policy | 18,775 (rego-rust-server) | 4,147 (OPA) | 4.5x |
| Batch of 50, Rego policy | 1,936 (rego-rust-server) | 129 (OPA) | 15.0x |
| Evaluation, XACML policy | 25,826 (xacml-rust-server) | 13,758 (AuthzForce) | 1.8x |
<!-- end of summary -->

Measured on an Intel Xeon Platinum 8375C, with one CPU for each server and 32 connections. The figures include the HTTP server and the policy engine. [rego-rust-server](https://github.com/samuelwd/rego-rust/blob/main/docs/server.md) and [xacml-rust-server](https://github.com/samuelwd/xacml-rust/blob/main/docs/server.md) use `PdpService` with a policy engine of their own.

Time that authzen-rust adds to your policy engine, for one call in one thread without a network:

<!-- calls: written by bench/table.py -->
| Call | Median, µs | 99th percentile, µs |
|---|---|---|
| `PdpService`, evaluation | 5.38 | 9.28 |
| `PdpService`, batch of 50 | 154.46 | 274.08 |
| `PdpService`, resource search | 6.28 | 10.56 |
<!-- end of calls -->

This includes the JSON parser, a tokio task with a deadline for each evaluation, and a policy that is a Rust function (0.07 µs).

[Benchmarks](https://github.com/samuelwd/authzen-rust/blob/main/docs/speed.md) has the method, latencies, CPU time, and memory, and the figures of Cerbos, Keycloak, OpenFGA, and Topaz, which had policies of their own.

## FIPS mode

**authzen-rust has no FIPS certificate, and using it doesn't make your program compliant.** FIPS 140-3 certificates are for cryptographic modules. authzen-rust can use one of these for its cryptography:

| Module | Feature | FIPS 140-3 validation | Tested systems |
|---|---|---|---|
| AWS-LC 4 Cryptographic Module (static), version 4.0.0 | `server-fips-aws-lc` instead of `server`. `fips-aws-lc` with `client` or `signed-metadata`. | Level 1, certificate [5596](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5596), active until November 18, 2031 | Amazon Linux 2023, on Intel Xeon, AMD EPYC, and Graviton4 processors |
| OpenSSL FIPS Provider, version 3.5.9 | `server-fips` instead of `server` | Level 1, certificate [5586](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5586), active until November 12, 2031 | Ubuntu, Debian 11.5 and 12, FreeBSD, Windows, and macOS, on the processors in the security policy |

The API is the same, and a program uses one of the modules:

- **AWS-LC:** For the server, the client, and signed metadata. The module becomes part of your program, on Linux. By default, the build compiles a later version than the certified one, so [build and link the certified version](https://github.com/samuelwd/authzen-rust/blob/main/docs/fips.md#link-the-certified-version) yourself.
- **OpenSSL:** For the server only. You install and configure OpenSSL and its module.

See [Compliance](https://github.com/samuelwd/authzen-rust/blob/main/docs/fips.md#compliance) for the Rust libraries that call the module and what you must check, and [FIPS mode](https://github.com/samuelwd/authzen-rust/blob/main/docs/fips.md) for the setup and all limits.

## Limitations

Not supported:

- Signed authorization responses ([section 11.6](https://openid.net/specs/authorization-api-1_0.html#section-11.6))
- `signed_metadata` with a MAC (`HS256`, `HS384`, `HS512`)
- Transports other than HTTPS with JSON

`PdpService` doesn't terminate TLS, verify access tokens, or limit the request rate. Do this in your HTTP server, your `Pdp::authenticate`, or a reverse proxy.

## System requirements

- Rust 1.88 or later
- A C compiler for the features `client` and `signed-metadata`, which use [AWS-LC](https://github.com/aws/aws-lc-rs)
- OpenSSL 3.5 or later, and its FIPS module, for the feature `server-fips`
- Linux, and CMake and Go or a module that you built, for the features `fips-aws-lc` and `server-fips-aws-lc`
- Tested on Linux x86-64

## Usage

### Server

```toml
[dependencies]
authzen-rust = { version = "0.3", features = ["server"] }
axum = "0.8"
tokio = { version = "1", features = ["macros", "net", "rt-multi-thread"] }
```

Implement `Pdp`, and serve it with `PdpService`:

```rust,no_run
use authzen_rust::server::{Call, Error, Pdp, PdpService};
use authzen_rust::{Decision, EvaluationRequest, http};

struct Owners;

impl Pdp for Owners {
    // Who called. Page tokens are bound to it.
    type Caller = String;

    async fn authenticate(&self, request: &http::request::Parts) -> Result<String, Error> {
        match request.headers.get("authorization").map(|value| value.as_bytes()) {
            // Verify an access token here.
            Some(b"Bearer example-token") => Ok("todo-app".to_string()),
            _ => Err(Error::unauthorized()),
        }
    }

    async fn evaluate(&self, _: &Call<String>, request: &EvaluationRequest) -> Result<Decision, Error> {
        let owner = request.resource.properties.get("owner").and_then(|owner| owner.as_str());
        Ok(Decision::from(owner == Some(&request.subject.id)))
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let service = PdpService::builder(Owners).identifier("https://pdp.example.com").build()?;
    let app = axum::Router::new().fallback_service(service);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:8080").await?;
    axum::serve(listener, app).await?;
    Ok(())
}
```

This serves `/access/v1/evaluation`, `/access/v1/evaluations`, and `/.well-known/authzen-configuration`. Put a reverse proxy with TLS in front of it.

```sh
curl http://127.0.0.1:8080/access/v1/evaluation \
  -H 'Authorization: Bearer example-token' -H 'Content-Type: application/json' -d '{
    "subject": {"type": "user", "id": "alice"},
    "action": {"name": "can_read"},
    "resource": {"type": "todo", "id": "123", "properties": {"owner": "alice"}}
  }'
```

```json
{"decision":true}
```

### Client

```toml
[dependencies]
authzen-rust = { version = "0.3", features = ["client"] }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

```rust,no_run
use authzen_rust::client::Client;
use authzen_rust::{Action, EvaluationRequest, Resource, Subject};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Reads and validates the metadata of the PDP.
    let client = Client::builder("https://pdp.example.com").bearer_token("example-token").discover().await?;

    let request = EvaluationRequest::new(
        Subject::new("user", "alice@example.com"),
        Action::new("can_read"),
        Resource::new("todo", "123").with_property("owner", "alice@example.com"),
    );
    // false for a denial, an error, or a permit with a `context`.
    let permitted = client.is_unconditional_permit(&request).await;
    println!("{permitted}");
    Ok(())
}
```

`evaluate` returns a `Result<Decision, Error>`. Use it to log errors, or if your PDP adds a `context` to permits, for example with obligations. Deny access for every `Err`.

See the [guide](https://github.com/samuelwd/authzen-rust/blob/main/docs/guide.md) for blocking engines, searches, batches, client certificates, and `signed_metadata`.

## Documentation

- [Guide](https://github.com/samuelwd/authzen-rust/blob/main/docs/guide.md)
- [Reference](https://github.com/samuelwd/authzen-rust/blob/main/docs/reference.md): APIs, settings, limits, errors, strict parsing
- [Security](https://github.com/samuelwd/authzen-rust/blob/main/docs/security.md)
- [FIPS mode](https://github.com/samuelwd/authzen-rust/blob/main/docs/fips.md)
- [Conformance](https://github.com/samuelwd/authzen-rust/blob/main/docs/conformance.md)
- [OpenID conformance suite](https://github.com/samuelwd/authzen-rust/blob/main/docs/openid-suite.md)
- [Testing](https://github.com/samuelwd/authzen-rust/blob/main/docs/testing.md): test methods, results, fuzz targets, and injected faults
- [Benchmarks](https://github.com/samuelwd/authzen-rust/blob/main/docs/speed.md)
- [API docs](https://docs.rs/authzen-rust)
- [Changelog](https://github.com/samuelwd/authzen-rust/blob/main/CHANGELOG.md)

## Support

Report bugs in the [issue tracker](https://github.com/samuelwd/authzen-rust/issues). Include the crate version, the request, and the expected and actual response.

Report vulnerabilities privately, as described in [SECURITY.md](https://github.com/samuelwd/authzen-rust/blob/main/SECURITY.md).

## Contributing

See [CONTRIBUTING.md](https://github.com/samuelwd/authzen-rust/blob/main/CONTRIBUTING.md).

## License

[Apache License 2.0](https://github.com/samuelwd/authzen-rust/blob/main/LICENSE). Copyright 2026 samuelwd.
