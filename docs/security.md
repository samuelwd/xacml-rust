# Security

- [Trust](#trust)
- [Protections](#protections)
  - [Unknown parts of a policy](#unknown-parts-of-a-policy)
  - [Attributes of other namespaces](#attributes-of-other-namespaces)
  - [JSON requests](#json-requests)
  - [Errors](#errors)
  - [Custom identifiers](#custom-identifiers)
  - [Slow policies and requests](#slow-policies-and-requests)
  - [Large or hostile documents](#large-or-hostile-documents)
  - [Policies from a provider](#policies-from-a-provider)
  - [Indexes and fast paths](#indexes-and-fast-paths)
  - [Unicode normalization](#unicode-normalization)
  - [Memory safety and arithmetic](#memory-safety-and-arithmetic)
  - [Cryptography](#cryptography)
- [Your responsibilities](#your-responsibilities)
- [Deployment](#deployment)
- [Report a vulnerability](#report-a-vulnerability)

## Trust

| Source | Trusted | Consequence |
|---|---|---|
| Policies | Yes | Policy signatures and authors aren't checked. Anyone who can write a policy controls access. Limits still apply to faulty or slow policies. |
| Structure and size of XML and JSON requests | No | Malformed and oversized documents are rejected. |
| Attribute values and `Issuer` in requests | Yes | They aren't verified. Authenticate the subject and get its attributes from a trusted source before you build the request. |
| `PolicyProvider` and the files of a `PolicyFolder` | Yes | Anyone who can write to the folder, the database, or the connection to it controls access. |
| `AttributeProvider`, `ResourceHierarchy`, `CustomFunction`, and `CustomDataType` | Yes | They run in your process. `budget` doesn't limit their time. |

## Protections

### Unknown parts of a policy

`build` returns a `LoadError` for an unknown element, attribute, function, data type, or combining algorithm, for a type error, and for a missing or circular reference. This includes parts of a policy that nothing uses. An ignored `Condition` or `Target` could otherwise turn a restricted `Permit` into an unrestricted one.

[`BrokenReferences::Indeterminate`](reference.md#settings) disables this check for policy references.

A `PolicyFolder` reads only the ID and version of a file in `references` that nothing refers to.

### Attributes of other namespaces

XACML attributes such as `Effect` have no namespace. `tool:Effect` is never read as `Effect`, even if `tool` is bound to the XACML namespace. In policies and requests, attributes with a prefix are rejected unless the [schema](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047259) allows them:

| Attribute | Handling |
|---|---|
| `xml:id` on `<Attributes>` | Accepted |
| `xsi:schemaLocation` and `xsi:noNamespaceSchemaLocation` on any element | Ignored |
| `xsi:type` and `xsi:nil` | Rejected |
| Any other attribute on `<AttributeValue>` | Ignored in a request, rejected in a policy |
| Attributes inside `<Content>` | Accepted. XPath matches them by namespace and name. |

Remove other annotations, such as those of a policy editor, before you load a policy.

`<Content>` must have exactly one child element. Text next to it is rejected, except white space.

### JSON requests

`Request::from_json` rejects what two JSON parsers can read differently, so that a gateway in front of the PDP and the PDP see the same request:

- An object with the same member twice. Many parsers use the last one.
- An unknown member, such as `"value"` for `"Value"`
- Unpaired surrogates
- Numbers that are too large, instead of rounding them to infinity

xacml-rust reads numbers from the text of the request. The result doesn't change if another crate in the build enables a `serde_json` feature such as `arbitrary_precision`.

The XML in `Content` is parsed like a `<Content>` element, with the same [limits](reference.md#limits), and is rejected if it has a DTD.

### Errors

Evaluation errors are `Indeterminate` and are combined as defined in [section 7](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047165) and [appendix C](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047268). `BudgetExceeded` is an `Err` that ends the call, so no combining algorithm can turn it into a `Permit`.

An error in a `CustomFunction` is `Indeterminate`, and so is a result of another type than it declares. A value of the wrong data type from an `AttributeProvider` or a `ResourceHierarchy` is `Indeterminate` too. A panic in a `CustomFunction` or `CustomDataType` isn't caught: it unwinds through `decide` or `respond`, which return no decision. If you catch panics, for example per connection in a server, deny access. A program built with `panic = "abort"` ends.

### Custom identifiers

`build` returns a `LoadError` if a `CustomFunction` or `CustomDataType` has the identifier of a XACML data type or of another custom one, or if an identifier or `FUNCTION_PREFIX` begins with `urn:oasis:names:tc:xacml:`. An added function can't change what `string-equal` means in a policy.

A `Pdp` tells custom data types apart by Rust type. A request built in Rust with a value of a `CustomDataType` that wasn't added to the `Pdp` is `Indeterminate` with `ProcessingError`, even if its `IDENTIFIER` is the same as that of an added type. This happens if a program has two versions of the crate that defines the type.

### Slow policies and requests

- `budget` limits the steps of each call, including loops over attribute values, long strings, and XPath nodes and values. Operations that take more time or memory count as more steps, such as compiling a regular expression, creating a string, or adding an obligation. Strings with characters outside ASCII count as more because of Unicode normalization.
- A call can make up to 1,000 decisions, which share one `budget`. The data that each further decision reads, copies, or repeats in its result also counts.
- Regular expressions are matched in time linear in the length of the string, which prevents ReDoS. The memory of compiled patterns and match caches is [limited](reference.md#limits).
- `to_xml` and `to_json` return an error for a response over 16 MiB. A small request could otherwise repeat a large attribute in 1,000 results.

> **Note:** The first pass over a request, which matches its attributes to the policies, doesn't count toward `budget`. Its time grows with the number of values in the request and their length. To limit it, lower `document_bytes` and `nodes` of [`request_limits`](reference.md#limits).

### Large or hostile documents

- [`Limits`](reference.md#limits) restricts the size, nodes, depth, attributes, and namespaces of each document. The parts of X.500 names and XPath expressions count as nodes. So do the zeros of a JSON integer with an exponent, because `1e4095` is 585 times as long as its text.
- Depth, attributes, and namespaces are checked before the document is parsed, because parsing time grows with the square of the number of attributes on an element.
- Documents with a DTD are rejected, which prevents XXE and entity expansion attacks. `xsi:schemaLocation` URLs aren't fetched.
- All policies of a `Pdp` share [limits](reference.md#limits) on regular expressions, variables, designators, version comparisons, and index size.

The slowest known 2 MB request within the default limits takes 0.2 to 0.35 seconds to parse, depending on the machine. It has 125 long namespace names, and 125 attributes on each element.

### Policies from a provider

- A document that isn't the policy it was requested as is a `LoadError`: another ID, a `Policy` for a `PolicySet`, or a version that the reference doesn't accept.
- A `PolicyProvider` can't replace a policy that was added with `reference`. It isn't called for the IDs of those policies.
- An error of the provider always fails the load. It's never treated as a missing policy, because `BrokenReferences::Indeterminate` could then leave out a `Deny` policy when a database is unavailable.
- A failed reload keeps the current policies. A successful one replaces all of them at the same time.
- `PolicyFolder` never uses a policy ID as a path. It rejects symbolic links to files outside the folder, and files that it can't read or doesn't recognize.
- On Unix, `PolicyFolder` reads only the regular files that it found when it listed the folder. A link, pipe, device, or other file that replaces one before it's opened is an error, and doesn't block the load.

> **Note:** The check for links prevents mistakes. It doesn't protect against a process that can write to the folder: if one replaces a folder in the path with a link at the right moments, `PolicyFolder` can read a file outside. Such a process can also write its own policies.

### Indexes and fast paths

- **Policy index:** Skips a rule or policy only if the specification proves that its result is `NotApplicable`, or a default decision that another policy already returns. A rule or policy that could be `Indeterminate` is never skipped, including one that depends on a `CustomFunction`. The comments in [`guard.rs`](../crates/xacml-rust/src/guard.rs) cite the section for each case.
- **Index size:** The index of a `Pdp` is limited. Each document has a share that depends on its size, and each `Policy` or `PolicySet` can use only part of that share. Rules and policies that don't fit are evaluated without the index.
- **Hashes:** Every index uses a hash with a random key, which prevents hash-flooding attacks. In the attribute index, the `equal` function of the data type confirms each match.
- **Fast XML reader:** Reads only simple, well-formed requests. All others go to the complete reader, including any request with an unknown attribute, or with a prefixed attribute other than `xsi:schemaLocation` and `xsi:noNamespaceSchemaLocation`.

The tests compare each of these with [plain evaluation](testing.md#comparison-with-plain-evaluation), in every combination.

### Unicode normalization

Strings are compared in Unicode Normalization Form C ([section 7.1.1](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047167)). `é` as one character equals `e` followed by a combining accent.

- A `Deny` for a name can't be bypassed with another encoding of the name.
- A `Permit` for a name applies to all its encodings. The Kelvin sign (U+212A) normalizes to `K`, so a `Permit` for `Kevin` also applies to a user who registered the name with a Kelvin sign.

If users choose their own names, normalize names to Form C before you check that they're unique. For `x500Name`, also ignore case, white space at the ends, and the amount of white space inside.

Lookalike characters, such as Latin and Cyrillic `a`, are different. Identifiers are compared without normalization ([section 7.20](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047200)).

### Memory safety and arithmetic

- The library has no `unsafe` code, and the workspace forbids it. Some dependencies have `unsafe` code.
- Integer arithmetic doesn't wrap. A result of more than 4,096 digits is `Indeterminate`, and arithmetic on values outside 64 bits counts steps in proportion to its time.

### Cryptography

The `xacml-rust` library contains no cryptography, with any of its Cargo features, so it needs no FIPS module. Signatures, encryption, and TLS are up to your program. For the cryptography of `xacml-rust-server`, see [FIPS mode](fips.md). The library's indexes use hash tables with random keys from the Rust standard library, which only protect against hash-flooding attacks.

A test in [`dependencies.rs`](../crates/xacml-rust/tests/it/dependencies.rs) fails if a dependency is added that isn't on its list of packages without cryptography or random number generation.

This doesn't apply to the [`xacml-rust-server`](server.md) program, which uses cryptography for TLS, tokens, and the audit log.

## Your responsibilities

- **Grant access only for `Permit`:** Deny access for `Deny`, `NotApplicable`, `Indeterminate`, and `Err`.
- **Enforce obligations:** Deny access if a `Permit` has an obligation that you don't recognize or can't fulfill ([section 7.18](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047195)). If you handle none, check `Outcome::is_unconditional_permit`.
- **Check the number of decisions:** The client chooses how many decisions an XML or JSON request asks for, and their order. An attacker can put a permitted resource first and a denied one second. If you expect one decision, use `decide` or `Response::single`, not `results[0]`. With `CombinedDecision="true"`, there is one result, and it's `Permit` only if every decision is.
- **Avoid `permit-unless-deny` if an error must deny access:** It returns `Permit` when a `Deny` rule is `Indeterminate` ([section C.7](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047275)). If you can't choose the algorithm, also [check `Outcome::covered_error`](guide.md#deny-access-after-any-error).
- **Restrict who can add policies:** A reference resolves to the newest matching version. A policy with the same ID and a higher version replaces the original.
- **Protect the policy folder:** Only the account that deploys policies should have write access to a `PolicyFolder`, including the parent folders and the targets of links. The PDP needs only read access.
- **Monitor reloads:** If `reload` fails, the PDP continues with the old policies. A new `Deny` isn't enforced until a reload succeeds.
- **Lower the limits:** The defaults accept 16 MiB policies and 4 MiB requests. [Set limits](guide.md#set-limits) shows how to change them.
- **Set timeouts in `AttributeProvider`, `ResourceHierarchy`, and `PolicyProvider`:** `budget` doesn't limit their time. A `PolicyProvider` that never returns blocks the load, and all reloads after it.
- **Limit the time of `CustomFunction` and `CustomDataType`:** `budget` counts the calls and the size of the values, but not the time in your code. `CustomDataType::parse` gets text from clients. A function that takes time quadratic in the length of a string needs its own length limit.
- **Protect status messages:** Those in `Outcome::status` and `Outcome::covered_error` can contain values from policies, requests, `LookupError`, `FunctionError`, and `CustomDataType::parse`. Don't return them to clients.
- **Use `CurrentTime::System` if clients can write request attributes:** By default, a `current-time`, `current-date`, or `current-dateTime` in the request replaces the system clock, as [section 10.2.5](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047231) requires. A client can then choose the time for a policy that permits access only during office hours or until a date. [`CurrentTime::System`](guide.md#compare-with-the-current-time) ignores these attributes. It doesn't apply to an `AttributeDesignator` with an `Issuer`, or to an `AttributeSelector`.
- **Synchronize the system clock:** `current-time`, `current-date`, and `current-dateTime` use it. If it's before 1970, they're `Indeterminate`.
- **Limit memory and concurrency:** `budget` limits work, not memory. Limit the memory of the process and the number of concurrent requests.

Parsing can take up to about 100 times the document size in memory, for documents with many small elements, X.500 names with many parts, or XPath expressions with many steps or operators. With the default limits, plan for this memory in addition to the documents:

| Operation | Plan for | Highest measured |
|---|---|---|
| Parse a request | 100 MB | 84 MB |
| Parse a policy document | 500 MB | 374 MB |
| Regular expressions and index of a `Pdp` | 300 MB more | The limits add up to about 290 MB |
| A decision that uses all 10,000,000 steps | 150 MB | 72 MB |

## Deployment

For the [HTTP server](server.md):

- **Authenticate PEPs:** Set `--client-ca` or `--tokens`, or restrict access to the port. Without them, anyone who can reach the server can ask for decisions, learn from the answers what the policies permit, and use up the connections and the queue. The server listens on the loopback address by default, and doesn't start on another one without TLS unless `--insecure-listen` is set.
- **Verify attributes in the PEP:** The server evaluates the attributes that the client sends. A PEP with a certificate or token can claim any subject.
- **Keep the admin listener private:** It has no authentication. Anyone who reaches it can reload the policies and read the metrics.
- **Set `--allowed-host` if a browser can reach the server:** On a loopback address, the server already rejects other host names than `localhost`. See [Host names](server.md#host-names).
- **Raise `--connections-per-address` behind a proxy or NAT:** All its clients have one address, and share its connections. One client keeps at most half of them.
- **Stop floods in front of the server:** A client that opens thousands of connections per second from hundreds of addresses, or from the address that your clients have, can keep new clients from connecting. Use a firewall or a load balancer that limits new connections. Open connections of authenticated clients aren't affected.
- **Set an alert on `xacml_last_load_failed`:** After a failed reload, the old policies, tokens, or certificates stay in use. A removed token stays valid if the token file has an error.
- **Don't mount policies with `items` in Kubernetes:** A new `Deny` policy that `items` doesn't list is never loaded, and neither the logs nor `xacml_last_load_failed` show it. See [Policies in Kubernetes](deployment.md#policies-in-kubernetes).
- **Reload to revoke access:** To revoke a token, remove it and reload. To revoke a client certificate before it expires, replace the CA and reload. Both apply to the next request on open connections.
- **Make the policy folder read-only for the server:** Anyone who can write to it controls access.
- **Protect the token file and private key:** Only the server's user should be able to read them. The server doesn't check their file modes.
- **Don't pass on responses:** Status messages in a response can contain values from policies.
- **Write only the values that you need to the audit log:** [`--audit-include`](audit-log.md#what-records-leave-out) and `--audit-attribute` can write personal data. Hash or mask it with `--audit-config`.
- **Set `on_full` to `stop` if no decision may lack a record:** By default, decisions go on while the [audit log](audit-log.md#when-records-cant-be-written) can't be written, and the records are lost. Set an alert on `xacml_audit_failing` and on dropped and refused records.
- **Give each receiver a `spool` if you use `stop`:** Otherwise, one client can fill the queue while a receiver is slow, and then no client gets a decision.
- **Keep `--authzen-obligations deny` unless every AuthZEN client enforces obligations:** With `context`, a client that reads only `decision` ignores them. See [Decision mapping](authzen.md#decision-mapping).
- **Limit the memory of the process:** See [Memory](server.md#memory).

Protections in the server:

- Every error is an HTTP status without a decision, or an `Indeterminate` result. `BudgetExceeded` is `Indeterminate`.
- The size of a body, the time to send it and to read the response, and the number of connections and waiting requests are limited. A body takes no more memory if it's sent in small pieces.
- A client that hasn't authenticated can't keep others out by holding connections open: when all are in use, one of these is closed, from the address that has the most. An authenticated client keeps at most half of the connections, of those of its address, and of the queue, and clients take turns at the threads. With both certificates and tokens, it's a third. See [Limits](server.md#limits).
- At every request, not only at the handshake, the server checks that the client certificate hasn't expired and that `--client-ca` still has the CAs that it was accepted with.
- An AuthZEN property can't add a value to the subject, action, or resource of its request. See [Request mapping](authzen.md#request-mapping).
- Requests from web pages are rejected by their `Origin` and `Sec-Fetch-Site` headers, and on a loopback address by their `Host` header.
- The current time comes from the server's clock, not from the request.
- Tokens, the server certificate, the client CA, and the policies are reloaded separately. One that fails or takes longer than 60 seconds stays as it was and is reported, and doesn't stop the others.
- Only the admin listener reports whether a reload failed.
- A request with a fragment in its target, such as `/pdp#x`, gets status 400. If a client sends it before the response to the request before it, the fragment is dropped instead, and the rest of the target counts.
- Requests are read as UTF-8, and an XML declaration with another encoding is rejected, so that a gateway in front of the server doesn't read other characters.
- With `on_full` `stop`, clients get status 503 instead of decisions while the audit log can't be written. Records are written after the response, so [those that wait in memory are lost](audit-log.md#when-records-cant-be-written) if the process is killed. A receiver that refuses records doesn't stop decisions.
- With `keep`, clients that cause many records can push out the oldest files of the audit log.
- The audit log has no attribute values unless the settings name them, and the server never writes its private keys or the tokens and certificates of clients to it. Values that the settings name can contain secrets: only [those of a known form](audit-log.md#what-records-leave-out) are replaced. A record says what was decided, but not [whether the client got the response](audit-log.md#records).
- Logs contain no tokens, attribute values, or status messages. They contain policy text only with `--log-policy-errors`. Responses don't name the server or its version.

## Report a vulnerability

See the [security policy](../SECURITY.md). Don't open a public issue.
