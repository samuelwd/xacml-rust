# xacml-rust

XACML 3.0 PDP (Policy Decision Point) engine for Rust, implementing the [OASIS XACML 3.0 core specification](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html).

Evaluates requests in your process through a Rust API, or over HTTP with [`xacml-rust-server`](https://github.com/samuelwd/xacml-rust/blob/main/docs/server.md). Reads and writes XACML/XML and XACML/JSON.

## Features

### XACML support

- [XACML 3.0 core](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html):
  - `Policy`, `PolicySet`, and policy references with version matching
  - All data types, and all functions except `access-permitted`
  - All rule-combining and policy-combining algorithms, including the XACML 1.0 and 1.1 ones
  - `VariableDefinition`, `AttributeDesignator`, and `AttributeSelector` (with [XPath 1.0 and part of XPath 2.0](https://github.com/samuelwd/xacml-rust/blob/main/docs/reference.md#xpath))
  - Obligations and advice
- [Multiple Decision Profile 1.0](https://docs.oasis-open.org/xacml/3.0/multiple/v1.0/xacml-3.0-multiple-v1.0.html): `MultiRequests`, repeated attribute categories, `content-selector`, `scope`, and `CombinedDecision`
- [JSON Profile 1.1](https://docs.oasis-open.org/xacml/xacml-json-http/v1.1/os/xacml-json-http-v1.1-os.html): requests and responses, with the Cargo feature `json`

Results on the OASIS conformance suite are in [Conformance](https://github.com/samuelwd/xacml-rust/blob/main/docs/conformance.md).

### Interfaces

- **Rust API:** `Pdp::decide` evaluates a `Request` and returns an `Outcome`.
- **XACML/XML:** `Pdp::respond_to_xml` evaluates a `<Request>` document. `Response::to_xml` serializes the result.
- **XACML/JSON:** `Pdp::respond_to_json` evaluates a request object. `Response::to_json` serializes the result. Needs the Cargo feature `json`.
- **Command line:** `xacml-rust check` reports the errors in policies. `xacml-rust decide` evaluates a request file. Needs the Cargo feature `cli`.
- **HTTP:** The [`xacml-rust-server`](https://github.com/samuelwd/xacml-rust/blob/main/docs/server.md) program evaluates XACML requests in XML or JSON from any language, as defined in the [REST Profile 1.1](https://docs.oasis-open.org/xacml/xacml-rest/v1.1/os/xacml-rest-v1.1-os.html). It also implements the [OpenID AuthZEN Authorization API 1.0](https://github.com/samuelwd/xacml-rust/blob/main/docs/authzen.md), and writes an [audit log](https://github.com/samuelwd/xacml-rust/blob/main/docs/audit-log.md) to standard output, files, syslog, Splunk, Elasticsearch, OpenTelemetry collectors, and other HTTP services.

### Extension points

- **`AttributeProvider` (PIP):** Resolves attributes that aren't in the request, for example from a database or directory.
- **`PolicyProvider`:** Supplies policies and referenced policies while they load, for example from a database. `PolicyFolder` reads them from a folder.
- **`ReloadablePdp`:** Replaces the policies at runtime, while other threads evaluate requests.
- **`ResourceHierarchy`:** Resolves the children and descendants of a resource for `scope` requests.
- **`CustomFunction`:** Adds a function to `<Apply>`, `<Match>`, and higher-order functions, for example a geographic distance or a risk score.
- **`CustomDataType`:** Adds a data type, with its equality, bag, and set functions.

### Safety

- Prevents circular policy references (`PolicyIdReference`, `PolicySetIdReference`) and variable references (`VariableReference`)
- Checks function arguments and data types when it loads a policy
- [Limits](https://github.com/samuelwd/xacml-rust/blob/main/docs/reference.md#limits) the size and depth of XML and JSON documents, and the steps in an evaluation
- Rejects XML documents with a DTD, which prevents XXE and entity expansion attacks
- Matches regular expressions in linear time, which prevents ReDoS
- `CurrentTime::System` ignores the `current-time`, `current-date`, and `current-dateTime` of a request, which a client could set
- Contains no `unsafe` code

## Performance

xacml-rust introduces notable performance gains by leveraging Rust and algorithmic improvements, such as an index of policies and rules, over the following implementation:

- [AuthzForce Core](https://github.com/authzforce/core) 21.1.0: 2.8x to 262x in the tables below, and 1.8x to 8.6x over HTTP (with Core 21.0.1)

Median time per decision, compared with [AuthzForce Core](https://github.com/authzforce/core) 21.1.0:

| Request built in code | xacml-rust | AuthzForce Core | Speedup |
|---|---|---|---|
| 1 policy, 5 attribute values | 0.66 µs | 1.90 µs | 2.8x |
| 1 policy, 10,000 attribute values | 63.3 µs | 1,220 µs | 19.2x |
| 1,000 policies, 5 attribute values | 0.86 µs | 226 µs | 262x |
| 1,000 policies, 1,000 attribute values | 15.2 µs | 537 µs | 35.3x |

| Request parsed from XML | xacml-rust | AuthzForce Core | Speedup |
|---|---|---|---|
| 1 policy, 5 attribute values | 1.27 µs | 57.8 µs | 45.5x |
| 1 policy, 10,000 attribute values | 245 µs | 21,900 µs | 89.3x |
| 1,000 policies, 5 attribute values | 1.47 µs | 306 µs | 208x |
| 1,000 policies, 1,000 attribute values | 34.1 µs | 2,790 µs | 81.8x |

| Request parsed from JSON | xacml-rust | AuthzForce Core | Speedup |
|---|---|---|---|
| 1 policy, 5 attribute values | 2.90 µs | 49.3 µs | 17.0x |
| 1 policy, 10,000 attribute values | 616 µs | 23,400 µs | 37.9x |
| 1,000 policies, 5 attribute values | 3.08 µs | 279 µs | 90.5x |
| 1,000 policies, 1,000 attribute values | 72.2 µs | 2,850 µs | 39.4x |

Measured on an Intel Xeon Platinum 8375C, with both engines limited to the same three cores. The times include building or parsing the request, but not HTTP. For JSON, AuthzForce Core also checks the request against the JSON schema, as its command-line program does. [Benchmarks](https://github.com/samuelwd/xacml-rust/blob/main/docs/speed.md) has the method, the 99th percentiles, and more cases.

| Requests per second over HTTP | xacml-rust-server | AuthzForce | Speedup |
|---|---|---|---|
| XACML/XML | 33,673 | 3,907 | 8.6x |
| XACML/JSON | 30,645 | 7,820 | 3.9x |
| AuthZEN | 25,035 | 13,525 | 1.8x |

Over HTTP, [`xacml-rust-server`](https://github.com/samuelwd/xacml-rust/blob/main/docs/server.md) and the server of AuthzForce (`authzforce/authzen-pdp` 0.2.0, with AuthzForce Core 21.0.1) each had one CPU, their default settings, 1 policy, and 32 connections. The figures include the server and the engine. With an [audit log](https://github.com/samuelwd/xacml-rust/blob/main/docs/audit-log.md) to a file, `xacml-rust-server` handled 14,455 to 16,936 requests per second. [HTTP server](https://github.com/samuelwd/xacml-rust/blob/main/docs/speed.md#http-server) has the latencies and the method.

- Policies and rules are indexed by the attribute values in their targets and conditions.
- Threads can share one `Pdp`.

[Speed improvements](https://github.com/samuelwd/xacml-rust/blob/main/docs/speed-improvements.md) describes each optimization.

## FIPS

The xacml-rust library contains no cryptography, so it doesn't need a FIPS mode.

`xacml-rust-server` uses cryptography for TLS, tokens, and the audit log. **The server has no FIPS certificate, and using it doesn't make your system compliant.** FIPS 140-3 certificates are for cryptographic modules. In FIPS mode, the server uses this one for all of its cryptography:

| Module | Feature | FIPS 140-3 validation | Tested systems |
|---|---|---|---|
| AWS-LC 4 Cryptographic Module (static), version 4.0.0 | `fips-aws-lc` | Level 1, certificate [5596](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5596), active until November 18, 2031 | Amazon Linux 2023, on Intel Xeon, AMD EPYC, and Graviton4 processors |

A [Dockerfile](https://github.com/samuelwd/xacml-rust/blob/main/docs/fips.md#image) builds an image with this version on Amazon Linux 2023. See [Compliance](https://github.com/samuelwd/xacml-rust/blob/main/docs/fips.md#compliance) for the Rust libraries that call the module and what you must check, and [FIPS mode](https://github.com/samuelwd/xacml-rust/blob/main/docs/fips.md) for the build and what differs.

See [Cryptography](https://github.com/samuelwd/xacml-rust/blob/main/docs/security.md#cryptography).

## Limitations

Not supported:

- XACML 2.0 policies
- Administration and delegation profile (`PolicyIssuer`, `access-permitted`)
- JSON requests with the `double` values `NaN`, `INF`, `-INF`, or `-0`, which the [JSON Profile](https://docs.oasis-open.org/xacml/xacml-json-http/v1.1/os/xacml-json-http-v1.1-os.html#_Toc5116203) excludes
- Combiner parameters
- XPath functions from XACML 1.0
- XPath 2.0 type expressions, regular expressions, and date functions ([details](https://github.com/samuelwd/xacml-rust/blob/main/docs/reference.md#xpath-20))
- Custom combining algorithms, and child elements in the values of custom data types
- `xs:integer` values of more than 4,096 digits, and fractional seconds beyond nanoseconds

If a policy uses an unsupported feature, `build` returns a `LoadError`.

## System requirements

Rust 1.100 or later. Tested on Linux x86-64.

## Usage

```toml
[dependencies]
xacml-rust = "0.3"
```

To use the version in the repository instead of a release:

```toml
[dependencies]
xacml-rust = { git = "https://github.com/samuelwd/xacml-rust" }
```

Build the `Pdp` once at startup, and then evaluate requests against it:

```rust
use xacml_rust::{Pdp, Request, Value, category};

const POLICY: &str = r#"
<Policy xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" PolicyId="payments-read" Version="1.0"
    RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit">
  <Target/>
  <Rule RuleId="read" Effect="Permit">
    <Target>
      <AnyOf><AllOf>
        <Match MatchId="urn:oasis:names:tc:xacml:1.0:function:string-equal">
          <AttributeValue DataType="http://www.w3.org/2001/XMLSchema#string">payments</AttributeValue>
          <AttributeDesignator Category="urn:oasis:names:tc:xacml:1.0:subject-category:access-subject"
              AttributeId="team" DataType="http://www.w3.org/2001/XMLSchema#string" MustBePresent="false"/>
        </Match>
        <Match MatchId="urn:oasis:names:tc:xacml:1.0:function:string-equal">
          <AttributeValue DataType="http://www.w3.org/2001/XMLSchema#string">read</AttributeValue>
          <AttributeDesignator Category="urn:oasis:names:tc:xacml:3.0:attribute-category:action"
              AttributeId="action" DataType="http://www.w3.org/2001/XMLSchema#string" MustBePresent="false"/>
        </Match>
      </AllOf></AnyOf>
    </Target>
  </Rule>
</Policy>"#;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let pdp = Pdp::builder().root(POLICY).build()?;

    let request = Request::new()
        .with(category::SUBJECT, "team", [Value::string("payments")])
        .with(category::ACTION, "action", [Value::string("read")]);
    let outcome = pdp.decide(&request)?;

    // Allow the request only for a Permit without obligations.
    let granted = outcome.is_unconditional_permit();
    println!("{granted}");
    Ok(())
}
```

`is_unconditional_permit` returns `true` only for a `Permit` without obligations. If your policies use obligations, check `outcome.decision` and enforce everything in `outcome.obligations`. Deny access if you can't.

Treat `Deny`, `NotApplicable`, `Indeterminate`, and `Err(BudgetExceeded)` as a denial. For `Indeterminate`, `outcome.status` has the status code and message.

See the [guide](https://github.com/samuelwd/xacml-rust/blob/main/docs/guide.md) for policy references, policy folders, reloading, XML and JSON requests, attribute providers, custom functions and data types, multiple decisions, and limits.

### Command line

```sh
cargo install xacml-rust --features cli,json
```

Or install it from the repository:

```sh
git clone https://github.com/samuelwd/xacml-rust.git
cd xacml-rust
cargo install --locked --path crates/xacml-rust --features cli,json
```

From the root of the repository, check a policy and evaluate a request:

```sh
xacml-rust check crates/xacml-rust/tests/data/team.xml
xacml-rust decide --json --policy crates/xacml-rust/tests/data/team.xml --request - <<'EOF'
{"Request": {
  "AccessSubject": [{"Attribute": [{"AttributeId": "urn:example:team", "Value": "payments"}]}],
  "Action": [{"Attribute": [{"AttributeId": "urn:oasis:names:tc:xacml:1.0:action:action-id", "Value": "read"}]}]
}}
EOF
```

```text
{"Response":[{"Decision":"Permit","Status":{"StatusCode":{"Value":"urn:oasis:names:tc:xacml:1.0:status:ok"}}}]}
```

`check` prints nothing for a valid policy. Without `--json`, `decide` reads a `<Request>` and prints a `<Response>`. The exit code is 0 only if every decision is `Permit` without obligations, 1 for any other decision, and 2 for an error. See the [reference](https://github.com/samuelwd/xacml-rust/blob/main/docs/reference.md#command-line) for all options.

### HTTP server

Requires Rust 1.100 or later, Linux or another Unix system, and a C compiler.

```sh
git clone https://github.com/samuelwd/xacml-rust.git
cd xacml-rust
cargo build --release --locked -p xacml-rust-server
mkdir -p policies
cp crates/xacml-rust/tests/data/team.xml policies/
target/release/xacml-rust-server --policies policies
```

Then [request a decision](https://github.com/samuelwd/xacml-rust/blob/main/docs/server.md#request-a-decision).

## Documentation

- [Guide](https://github.com/samuelwd/xacml-rust/blob/main/docs/guide.md)
- [Evaluation model](https://github.com/samuelwd/xacml-rust/blob/main/docs/concepts.md)
- [Reference](https://github.com/samuelwd/xacml-rust/blob/main/docs/reference.md): configuration, command line, limits, errors, functions, data types
- [HTTP server](https://github.com/samuelwd/xacml-rust/blob/main/docs/server.md)
- [AuthZEN](https://github.com/samuelwd/xacml-rust/blob/main/docs/authzen.md)
- [Audit log](https://github.com/samuelwd/xacml-rust/blob/main/docs/audit-log.md) of the server
- [Deployment](https://github.com/samuelwd/xacml-rust/blob/main/docs/deployment.md) of the server with Docker, Docker Compose, and Kubernetes
- [FIPS mode](https://github.com/samuelwd/xacml-rust/blob/main/docs/fips.md) of the server
- [Security](https://github.com/samuelwd/xacml-rust/blob/main/docs/security.md)
- [Conformance](https://github.com/samuelwd/xacml-rust/blob/main/docs/conformance.md): results on the OASIS suite and the JSON Profile
- [Benchmarks](https://github.com/samuelwd/xacml-rust/blob/main/docs/speed.md)
- [Speed improvements](https://github.com/samuelwd/xacml-rust/blob/main/docs/speed-improvements.md)
- [Testing](https://github.com/samuelwd/xacml-rust/blob/main/docs/testing.md)
- [API docs](https://docs.rs/xacml-rust)
- [Changelog](https://github.com/samuelwd/xacml-rust/blob/main/CHANGELOG.md)

## Support

Report bugs in the [issue tracker](https://github.com/samuelwd/xacml-rust/issues). Include the crate version, a minimal policy and request, and the expected and actual decision.

Report vulnerabilities privately, as described in [SECURITY.md](https://github.com/samuelwd/xacml-rust/blob/main/SECURITY.md).

## Contributing

See [CONTRIBUTING.md](https://github.com/samuelwd/xacml-rust/blob/main/CONTRIBUTING.md).

## License

[Apache License 2.0](https://github.com/samuelwd/xacml-rust/blob/main/LICENSE). Copyright 2026 samuelwd.
