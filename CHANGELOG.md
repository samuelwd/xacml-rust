# Changelog

This project uses [Semantic Versioning](https://semver.org). Before version 1.0, a minor version can break the API.

## 0.3.0

- `xacml-rust-server` has a FIPS mode: the feature `fips-aws-lc` uses AWS-LC's FIPS module for all cryptography, and `Dockerfile.fips` builds an image with the certified version. See [FIPS mode](docs/fips.md).
- `xacml-rust-server` uses audit-log 0.4.0 and authzen-rust 0.3.0.

## 0.2.0

- **Breaking:** A `<Function>` or `<VariableReference>` in a policy, or an `<AttributesReference>` in a request, that contains an element or text is refused with a syntax error, as the XACML schema requires. Before, the content was ignored.
- **Breaking:** `anyURI-substring` is `Indeterminate` if the host of the result is in brackets but isn't an IPv6 address, such as `http://[x:y]/`, `http://[fe80::1%25eth0]/`, or `http://[v1.x]/`. RFC 2732, to which XACML 3.0 refers, allows only an IPv6 address there.
- **Breaking:** An XPath expression without an `<XPathVersion>` can't have white space around the target of a processing instruction, as in `processing-instruction(' go ')`. XPath 1.0 and 2.0 give different results for it.
- **Breaking:** The identifier of a `CustomFunction` or `CustomDataType`, and `FUNCTION_PREFIX`, must start with a valid URI scheme. Before, `:name` and `1a:name` were accepted.
- **Breaking:** JSON requests: a `Prefix` in the `Namespaces` of an `xpathExpression` must be a valid XML namespace prefix. Before, names such as `a b`, `1`, and `p:q` were accepted.
- The XPath 1.0 `namespace` axis includes a default namespace that the top element of `<Content>` declares with white space before the `=`, such as `xmlns = "urn:example"`. Before, it was missing if no name used it.
- The XPath 2.0 function `avg` keeps the sign of negative zero, as `sum` does.
- JSON requests: `Content` in Base64 can start with a processing instruction such as `<?xml-stylesheet encoding="UTF-16"?>`. Before, this was read as the encoding of the document, and the request was refused.
- The step budget counts the whole length of a `base64Binary` value in a result. Before, up to 4 characters of each value weren't counted.
- `xacml-rust-server`: the audit log's record of the start lists every setting that was given. Before, a setting whose value is `false` was missing even if it isn't a switch, such as a policy file with that name.
- The documentation of `PolicyFolder` says how to call it from another `PolicyProvider`.
- `xacml-rust-server` uses audit-log 0.3.0:
  - **Breaking:** The audit log format `opa` has no `input` if the input was left out of the record, as in OPA. `erased` names it, and the subject, action, and resource are under `audit_log`. Before, `input` had the subject, action, and resource.
  - Records for Splunk no longer count as sent because of an unreadable acknowledgment, or one for another record with the same ID.
  - Syslog with a timeout of one second or less delivers records again after the receiver closed several connections in a row.

## 0.1.2

- `xacml-rust-server` uses audit-log 0.2.1. A local syslog socket that fails partway through a batch no longer loses records of the audit log.
- The tests of the library's dependencies pass on a machine that hasn't downloaded all packages.

The code of the library is unchanged.

## 0.1.1

- `Outcome::covered_error`: the first error of a rule, policy, or policy set that a combining algorithm covered, so that the decision doesn't show it. Decisions and the XML and JSON formats are unchanged. See [Deny access after any error](https://github.com/samuelwd/xacml-rust/blob/main/docs/guide.md#deny-access-after-any-error).
- A test that the library's dependencies contain no cryptography. See [Cryptography](https://github.com/samuelwd/xacml-rust/blob/main/docs/security.md#cryptography).
- `xacml-rust-server` uses audit-log 0.2.0 and authzen-rust 0.2.0. It no longer starts with a `hash_key` file of more than 1 MiB. Before, the file had no limit.

## 0.1.0

First release.

### Policies

- XACML 3.0 `Policy` and `PolicySet` documents, policy references, and type checking at load
- All functions in section 10.2.8 of the core specification except `access-permitted`, and all combining algorithms in appendix C
- The deprecated identifiers in section A.4, except the XACML 1.0 XPath functions
- XPath 1.0, and part of XPath 2.0, in `AttributeSelector` and `xpathExpression`
- `integer` values of up to 4,096 digits
- `CustomFunction` and `CustomDataType` for functions and data types that XACML doesn't have
- `PolicyProvider` for policies from a database or another source, and `PolicyFolder` for a folder
- `ReloadablePdp` to replace the policies at runtime
- `LoadError` with the document and line of the error

### Requests and results

- Requests built in Rust (`Request`) or parsed from XML
- Requests and responses of the [JSON Profile 1.1](https://docs.oasis-open.org/xacml/xacml-json-http/v1.1/os/xacml-json-http-v1.1-os.html), with the Cargo feature `json`
- `Outcome` with the decision, status, obligations, advice, and the list of applicable policies
- Multiple decisions for one request, and combined decisions (`CombinedDecision="true"`)
- `Pdp::respond_with` to see what each result was about, such as for an audit log
- `CurrentTime::System` to take the current time only from the system clock
- `AttributeProvider` for attributes that aren't in the request
- String comparison in Unicode Normalization Form C, as defined in section 7.1.1

### Command line

- `xacml-rust check` and `xacml-rust decide`, with the Cargo feature `cli`, and `--json` with the feature `json`

### HTTP server

- `xacml-rust-server`, a separate program with the PDP and entry point of the REST Profile of XACML 3.0 Version 1.1, for XML and JSON
- Policies from a folder, and reload on `SIGHUP`, from an admin listener, or when the files change. Tokens, certificates, and policies are reloaded separately.
- OpenID AuthZEN Authorization API 1.0 with `--authzen`: evaluations, batches, and metadata, on the same policies
- [Audit log](docs/audit-log.md) of decisions, refused callers, and loads, to standard output, files, syslog, Splunk, Elasticsearch, OpenTelemetry collectors, OPA's decision log API, and other HTTP services, in JSON, OCSF, ECS, CEF, LEEF, and OPA's format. Failed deliveries are retried, and can wait in a folder.
- TLS, client certificates, bearer tokens, and Unix sockets
- Limits on connections, also for each client address, and on the share of the connections and the queue that a client can use. Clients take turns at the threads.
- Rejects requests from web pages by `Host`, `Origin`, and `Sec-Fetch-Site`
- Health checks, Prometheus metrics, and logs as text or JSON
- `Dockerfile` for x86_64 and arm64, a Docker Compose example, a Helm chart, and Kubernetes manifests

### Limits and performance

- Step limit for each call, and size limits for each document, with lower defaults for requests than for policies
- Index that skips rules and policies that can't affect the decision

### Tests and tools

- Runner for the OASIS conformance suite, seven fuzz targets, and a benchmark against AuthzForce Core
