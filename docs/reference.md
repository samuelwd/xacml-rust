# Reference

Types and methods are in the [API docs](https://docs.rs/xacml-rust).

- [Settings](#settings)
- [Policy folder](#policy-folder)
- [Cargo features](#cargo-features)
- [Evaluation methods](#evaluation-methods)
- [Limits](#limits)
- [JSON](#json)
- [Command line](#command-line)
- [Load errors](#load-errors)
- [Status codes](#status-codes)
- [Data types](#data-types)
- [Functions](#functions)
- [Combining algorithms](#combining-algorithms)
- [XPath](#xpath)
- [Regular expressions](#regular-expressions)

## Settings

Methods of `PdpBuilder`, which `Pdp::builder()` returns:

| Method | Sets | Default |
|---|---|---|
| `root` | A `Policy` or `PolicySet` to evaluate, as XML. At least one is required. | None |
| `combine_roots` | The policy-combining algorithm for several `root` policies. Required if there's more than one. | None |
| `reference` | A `Policy` or `PolicySet` for `PolicyIdReference` and `PolicySetIdReference`, as XML | None |
| `policy_provider` | The `PolicyProvider` for root policies and for references that weren't added with `reference`, for example a `PolicyFolder` | None |
| `broken_references` | `BrokenReferences::Refuse`: `build` returns a `LoadError` for a reference to a missing, invalid, or circular policy. `BrokenReferences::Indeterminate`: the reference evaluates to `Indeterminate` ([section 7.15](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047192)). An error of the `PolicyProvider` is a `LoadError` with both. | `Refuse` |
| `limits` | [Limits](#limits) on each policy document | `Limits::policies()` |
| `request_limits` | [Limits](#limits) on each XML or JSON request | `Limits::requests()` |
| `budget` | Maximum [evaluation steps](concepts.md#evaluation-steps) per call | 10,000,000 |
| `current_time` | `CurrentTime::RequestOrSystem`: `current-time`, `current-date`, and `current-dateTime` come from the request, then the `AttributeProvider`, then the system clock. `CurrentTime::System`: they come [only from the system clock](guide.md#compare-with-the-current-time). | `RequestOrSystem` |
| `attribute_provider` | The `AttributeProvider` (PIP) | None |
| `hierarchy` | The `ResourceHierarchy` for requests with a `scope` | None |
| `function` | A [`CustomFunction`](guide.md#add-a-function). Call it once per function. | None |
| `data_type` | A [`CustomDataType`](guide.md#add-a-data-type), as a type argument: `data_type::<Zone>()`. Call it once per data type. | None |

> **Warning:** With `BrokenReferences::Indeterminate`, a missing or invalid `Deny` policy can lead to a `Permit`, because `permit-unless-deny` ignores `Indeterminate`.

## Policy folder

`PolicyFolder::new("policies")` reads these files, each of which has one `Policy` or `PolicySet`:

| Path | Use |
|---|---|
| `policies/*.xml` | Root policies, in the order of their names |
| `policies/references/*.xml` | Policies for references |
| Names that start with a dot | Ignored |
| Anything else, including other folders | `LoadError` of kind `Provider` |

- Both parts are optional.
- Symbolic links are followed. The target must be a regular file in the folder, not a pipe or device. The folder itself can be a link.
- For files in `references`, only the ID and version are read before a reference needs the policy. If nothing refers to a file, errors in the rest of the policy aren't reported.
- If a file or link changes while the folder is read, the folder is read again, for at most 5 attempts in all. After that, `build` returns a `LoadError`.

## Cargo features

| Feature | Adds |
|---|---|
| `cli` | The [`xacml-rust` program](#command-line). It has no additional dependencies. |
| `json` | [`Pdp::respond_to_json`, `Request::from_json`, and `Response::to_json`](#json). It adds the dependencies `serde_core` and `serde_json`. |
| `testing` | An API for this repository's tests. Don't enable it. It can change in any release. |

No feature is enabled by default.

## Evaluation methods

| Method | Input | Returns |
|---|---|---|
| `Pdp::decide` | `&Request` for one decision | `Result<Outcome, BudgetExceeded>` |
| `Pdp::respond` | `&Request` for one or more decisions | `Result<Response, BudgetExceeded>` |
| `Pdp::respond_with` | `&Request`, and a function that's called with each result and [the request that it's for](guide.md#see-what-each-decision-was-about) | `Result<Response, BudgetExceeded>` |
| `Pdp::respond_to_xml` | `<Request>` document as `&str` | `Result<Response, BudgetExceeded>` |
| `Pdp::respond_to_json` | [JSON](#json) request as `&str` | `Result<Response, BudgetExceeded>` |

`Pdp::request_from_xml` and `Pdp::request_from_json` parse a request without evaluating it. They apply `request_limits` and accept [custom data types](#custom-data-types).

`decide` returns `Indeterminate` for a request that has any of these:

- A repeated category
- `<MultiRequests>` references
- A `multiple:content-selector` attribute
- A `scope` attribute other than `Immediate`

With `CombinedDecision="true"`, `respond`, `respond_with`, `respond_to_xml`, and `respond_to_json` return [one combined result](guide.md#combine-the-decisions). `decide` still returns `Indeterminate` for a request in the list above. For any other request it returns the same result as `respond`.

| Method or field | Value |
|---|---|
| `Response::single` | The only result, or `Err(NotOneResult)` if there isn't exactly one |
| `Outcome::is_unconditional_permit` | `true` for a `Permit` without obligations |
| `Outcome::covered_error` | The first error of a rule or policy that the decision doesn't show, or `None`. See [Deny access after any error](guide.md#deny-access-after-any-error). |
| `Outcome::attributes` | The request attributes with `IncludeInResult="true"`, without `current-time`, `current-date`, and `current-dateTime` if `CurrentTime::System` is set |
| `Outcome::policies` | The policies that applied, if `Request::return_policy_ids` is set |
| `Outcome::steps` | The steps of this decision, without skipped rules and policies, and without the steps that split a request into decisions. For a combined decision, the total of all decisions. |

## Limits

Fields of `Limits`. They don't apply to a `Request` built in Rust.

| Field | Limit on | Policies | Requests |
|---|---|---|---|
| `document_bytes` | Document size in bytes | 16,777,216 (16 MiB) | 4,194,304 (4 MiB) |
| `nodes` | XML nodes per document, including attributes. Each part of an X.500 name and each step, predicate, operator, function call, and literal of an XPath expression also counts as one. | 2,000,000 | 200,000 |
| `depth` | Element nesting. Values above 400 are treated as 400. | 100 | 100 |
| `expression_depth` | Expression nesting and `PolicySet` nesting, including variables and references. Values above 100 are treated as 100. | 100 | 100 |
| `attributes` | Attributes per element, including namespace declarations | 64 | 128 |
| `namespaces` | Namespace declarations in scope on an element | 128 | 128 |

A policy over one of these limits returns a `LoadError` of kind `Limit`. An XML or JSON request returns `Indeterminate` with `ProcessingError`.

In a JSON request:

- Each JSON value counts toward `nodes`: objects, arrays, strings, numbers, and Booleans, but not member names. The nodes of the XML in `Content` count too. An integer with an exponent, such as `1e21`, counts as one more for each 8 zeros at its end.
- `depth` limits the nesting of objects and arrays, and separately the nesting of elements in `Content`.
- `namespaces` also limits the `Namespaces` array of an `xpathExpression`.

Fixed limits:

| Limit on | Value | Over the limit |
|---|---|---|
| Decisions per call | 1,000 | One `Indeterminate` with `ProcessingError` |
| Output of `Response::to_xml` or `Response::to_json` | 16 MiB | `Err(InvalidValue)` |
| Namespace name | 1,024 bytes | `Limit` |
| Regular expression length | 4,096 bytes | `Unsupported` |
| Nesting of groups and character classes in a regular expression | 50 | `Unsupported` |
| Memory of one compiled regular expression | 1 MiB | `Unsupported` |
| Memory of all regular expressions in the policies of a `Pdp` | 128 MiB | `Limit` |
| Match cache of a `Pdp` for regular expressions in its policies | 64 MiB | Later matches are slower |
| Match cache of a call for regular expressions computed during evaluation | 16 MiB | Later matches are slower |
| Numbers in a `Version` or version pattern | 16 | `Limit` for a `Version`, `Syntax` for a pattern |
| Version comparisons for all references of a `Pdp` | 10,000,000 | `Limit` |
| Root policies of a `PolicyProvider` and calls to its `policy` method, per build | 10,000 | `Limit` |
| Size of all documents of a `PolicyProvider`, per build | 256 MiB | `Limit` |
| Files in a `PolicyFolder` | 10,000 | `Provider` |
| Size of all files in a `PolicyFolder` | 256 MiB | `Provider` |
| Distinct attribute designators and selectors in the policies of a `Pdp` | 100,000 | `Limit` |
| Variable definitions in the policies of a `Pdp` | 1,000,000 | `Limit` |
| XPath expression length | 4,096 bytes | `Unsupported` |
| Nesting of parentheses, predicates, function calls, `if`, and variables in an XPath expression | 8 | `Unsupported` |
| Integers in an XPath 2.0 expression | 64 bits, signed | `Unsupported` for a literal |
| `xs:decimal` values in an XPath 2.0 expression | 18 fraction digits | `Unsupported` for a literal |
| `integer` | 4,096 digits, not counting leading zeros | `Syntax` |
| Durations | 64 bits, signed, for the seconds of a `dayTimeDuration`, the months of a `yearMonthDuration`, and each number written in one | `Syntax` |
| Nesting of the BER encoding in an `x500Name` | 16 | `Syntax` |
| Year | -999,999 to 999,999, in the time zone of the value and in UTC | `Syntax` |
| Fractional seconds | 9 digits | `Syntax` |
| Policy index of a `Pdp` | About 100 MB | Rules and policies that don't fit are evaluated without the index |

`Limit`, `Unsupported`, `Syntax`, and `Provider` are [`LoadError` kinds](#load-errors). In an XML or JSON request, `Syntax` becomes the status code `SyntaxError`, and `Limit` and `Unsupported` become `ProcessingError`. A value that goes over a limit during evaluation, such as an integer sum, is `Indeterminate`.

## JSON

`Pdp::respond_to_json`, `Request::from_json`, and `Response::to_json` implement the [JSON Profile of XACML 3.0, version 1.1](https://docs.oasis-open.org/xacml/xacml-json-http/v1.1/os/xacml-json-http-v1.1-os.html). They need the Cargo feature `json`.

### Data types

`DataType` is an identifier or its [short name](https://docs.oasis-open.org/xacml/xacml-json-http/v1.1/os/xacml-json-http-v1.1-os.html#_Toc5116199), such as `date`. If it's missing, the type is [inferred](https://docs.oasis-open.org/xacml/xacml-json-http/v1.1/os/xacml-json-http-v1.1-os.html#_Toc5116200):

| `Value` | Data type |
|---|---|
| String | `string` |
| `true`, `false` | `boolean` |
| Whole number written without a decimal point, such as `1000`, `1e3`, or `10e-1` | `integer` |
| Any other number, such as `1000.0`, `1.5e3`, or `1e-3` | `double` |
| Array of `integer` and `double` numbers | `double` |
| Any other array of several types | `string`. Each number is the text in the document: `1.50` is `"1.50"`. |

> **Note:** An `AttributeDesignator` finds only values of its own `DataType`. `1000.0` is a `double`, `"1000"` is a `string`, and both numbers in `[1000, 0.5]` are `double`, so a designator for an `integer` finds none of them. With `MustBePresent="false"`, a Deny rule that uses the attribute then doesn't apply. If clients write the JSON, set `MustBePresent="true"` for these attributes, or accept only requests with a `DataType`.

With a `DataType`:

- An `integer`, `double`, or `boolean` can be a JSON number or Boolean, or a string with the XACML form, such as `"1.5E1"` or `"1"`. `1e3` is an `integer`, but `1000.0`, `1e-3`, and the string `"1e3"` aren't.
- A `string` can be a JSON number or Boolean, which is read as its text.
- An `xpathExpression` must be [an object](https://docs.oasis-open.org/xacml/xacml-json-http/v1.1/os/xacml-json-http-v1.1-os.html#_Toc5116201). Every other type must be a string.
- A [custom data type](guide.md#add-a-data-type) is a string that `CustomDataType::parse` accepts. `DataType` must be its `IDENTIFIER`, because it has no short name and is never inferred. Parse the request with `Pdp::respond_to_json` or `Pdp::request_from_json`. For `Request::from_json`, the type is unknown.

### Requests

| Part | Handling |
|---|---|
| `Value` | One value or an array. An empty array is a `SyntaxError`. |
| `CategoryId`, `XPathCategory` | An identifier or a [short name](https://docs.oasis-open.org/xacml/xacml-json-http/v1.1/os/xacml-json-http-v1.1-os.html#_Toc5116211), such as `AccessSubject`. The other identifiers are compared as they're written. |
| `CodeBase` and `Codebase` | The same category. The profile has both spellings. |
| `CategoryId` in a member such as `Action` | Must be the short name of that member, or missing. For `CodeBase` and `Codebase`, either spelling. |
| Order of `Category`, `AccessSubject`, and the other members | The order in the document is the order of `Request::groups`. |
| `Content` | A string with a `<` is XML. Any other string is Base64 of an XML document in UTF-8, with padding and without line breaks. |
| `XPathVersion` | Required if there's an `xpathExpression` |
| `Namespaces` | Each prefix that the `XPath` uses must be declared, once, except `xml`. A prefix must be a [valid name without a colon](https://www.w3.org/TR/xml-names/#NT-NCName). |

These are a `SyntaxError`:

- An unknown member, or the same member twice in one object. `"\u0056alue"` is the same member as `"Value"`.
- `null`
- One object where the profile has an array, such as `"Action": {}`
- A `double` that is `NaN`, `INF`, `-INF`, or `-0`, or too large for 64 bits, [as a number or as a string](https://docs.oasis-open.org/xacml/xacml-json-http/v1.1/os/xacml-json-http-v1.1-os.html#_Toc5116203)
- An unpaired surrogate, such as `"\ud800"`, or a character that XML can't contain, such as `"\u0000"`

An unknown `DataType`, an unsupported XPath expression, and an unsupported `XPathVersion` are a `ProcessingError`, as in XML.

### Responses

- `Response` is always an array, with one object per decision.
- Categories and data types are full identifiers. Every value has its `DataType`.
- `Value` is an array in `Category`, and a single value in `AttributeAssignment`.
- `integer`, `double`, and `boolean` values are JSON numbers and Booleans. An `integer` can have more digits than a JavaScript number represents exactly. A value of a custom data type is a string, as `Display` writes it.
- `StatusDetail` is an array with one `MissingAttributeDetail` object.
- Empty lists and an `IncludeInResult` of `false` are left out.
- `to_json` returns `Err(InvalidValue)` if a value is a `double` that is `NaN`, `INF`, `-INF`, or `-0`. Use `to_xml` if a policy can return these.

A category whose identifier in XML is literally a short name, such as `Category="Action"`, can't be written in JSON, where it's the standard category.

## Command line

The `xacml-rust` program needs the Cargo feature `cli`.

```text
xacml-rust check [<policy>...] [--policies <folder>] [--reference <file>...]
xacml-rust decide [--policy <file>...] [--policies <folder>] --request <file> [options]
```

| Option | Value | Sets |
|---|---|---|
| `--policy` | One or more files | [`root`](#settings) |
| `--policies` | A folder | `policy_provider`, as a [`PolicyFolder`](#policy-folder) |
| `--combine` | `deny-overrides`, `permit-overrides`, `deny-unless-permit`, `permit-unless-deny`, `first-applicable`, or `only-one-applicable` | `combine_roots`. Required if there are several policies to evaluate. |
| `--reference` | One or more files | `reference` |
| `--request` | A file, or `-` for standard input | The request |
| `--json` | None | Reads the request and prints the response as [JSON](#json) instead of XML. Needs the Cargo feature `json` too. |
| `--quiet` | None | Prints only the decision, one per line for several, instead of the response |
| `--help`, `-h` | None | Prints the options and exit codes |
| `--version`, `-V` | None | Prints the version |

- `--policy` and `--reference` take all arguments up to the next option, and can be repeated.
- `--help` and `--version` can only be used without other arguments, or directly after `check` or `decide`. They exit with 0.
- An argument that starts with `-` is an option. For a file with such a name, write `./-name.xml`.
- `check` and `decide` need at least one policy file or `--policies`.
- `check` loads each policy separately, with all `--reference` files and the `--policies` folder. A policy that refers to another one needs it as a `--reference` or in the folder. Only the first error in the folder is printed.
- `check` doesn't report that several root policies need `--combine`.
- All other [settings](#settings) have their defaults. There's no `AttributeProvider` or `ResourceHierarchy`, and `current-time`, `current-date`, and `current-dateTime` in the request replace the system clock.

| Exit code | `check` | `decide` |
|---|---|---|
| 0 | All policies are valid. | Every decision is `Permit`, without obligations. |
| 1 | Not used | Any other decision. Deny access. |
| 2 | Error | Error. No decision was made. Deny access. |

These are errors:

- Invalid arguments
- A file that can't be read, isn't UTF-8, or is over `document_bytes` of the [limits](#limits). Reading stops at the limit.
- A `LoadError`
- A request that isn't valid. The library returns an `Indeterminate` result for it instead.
- `BudgetExceeded`
- A response that can't be written

Errors go to standard error, one per line, as `file:line: message`. The line of an invalid request is in the message. After an error, `decide` prints no decision. If standard output fails, the output can be incomplete.

## Load errors

`LoadError::kind`:

| Kind | Cause |
|---|---|
| `Xml` | The document isn't well-formed XML, or has a DTD. |
| `Limit` | A document, or all documents together, is over a [limit](#limits). |
| `Syntax` | The document isn't a valid XACML 3.0 policy: for example, an unknown element or attribute, an element or text in a place where the schema doesn't allow it, or a literal that isn't valid for its data type. Also returned for two `reference` policies with the same ID and equal versions (`1.0` and `01.0` are equal), and for no `root` or several without `combine_roots`. |
| `Type` | Function arguments or data types in an expression don't match. |
| `Unsupported` | The policy uses an unsupported function, data type, combining algorithm, or element, or an invalid or unsupported regular expression or XPath expression. |
| `Reference` | A policy reference has no match, or is circular. |
| `Provider` | The `PolicyProvider` returned an error, a policy with another ID or a version that the reference doesn't accept, or two different documents with the same ID and version. |
| `Extension` | The identifier of a `CustomFunction` or `CustomDataType`, or the `FUNCTION_PREFIX`, isn't an absolute URI: it doesn't start with a [scheme](https://www.rfc-editor.org/rfc/rfc3986#section-3.1) and `:`, or it has white space or control characters. Or the identifier is already in use. Also returned for a function whose data type wasn't added. |

`LoadErrorKind` is `#[non_exhaustive]`, so a `match` needs a `_` arm.

| Field | Value |
|---|---|
| `message` | Description, cut after 400 characters. It can quote the policy. |
| `line` | Line in the document, from 1. `None` if the error has no line. |
| `document` | `PolicyDocument::Root(2)` is the second `root` call, and `PolicyDocument::Reference(1)` the first `reference` call. `PolicyDocument::Provided` has the source of a document from the `PolicyProvider`, which is the path for a `PolicyFolder`. `None` if the error isn't in one document, for example if there's no policy. |

## Status codes

`Outcome::status.code` ([section B.8](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047266)):

| Code | Cause |
|---|---|
| `Ok` | No error. `Permit`, `Deny`, and `NotApplicable` always have this code. |
| `MissingAttribute` | An attribute with `MustBePresent="true"` is missing. `Status::missing` names it if an `AttributeDesignator` required it, and is `None` for an `AttributeSelector`. |
| `SyntaxError` | A request or value is malformed. |
| `ProcessingError` | Any other error, such as division by zero, a failed `AttributeProvider` or `CustomFunction`, or an XML or JSON request over a limit |

[Troubleshooting](guide.md#indeterminate) lists common messages.

## Data types

All 17 data types of [section 10.2.7](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047233) are supported: `string`, `boolean`, `integer`, `double`, `time`, `date`, `dateTime`, `anyURI`, `hexBinary`, `base64Binary`, `dayTimeDuration`, `yearMonthDuration`, `x500Name`, `rfc822Name`, `ipAddress`, `dnsName`, and `xpathExpression`. `CustomDataType` [adds others](guide.md#add-a-data-type).

### Numbers

- `Value::Integer` holds an `Integer`. `Integer::to_i64` returns `None` if the value doesn't fit in 64 bits.
- `integer-divide` truncates toward zero, and the result of `integer-mod` has the sign of the dividend.
- `integer-to-double` rounds to the nearest `double`, and to the even one of two equally near. A value outside the range of `double` becomes `INF` or `-INF`.
- `double-to-integer` truncates toward zero. `NaN`, `INF`, and `-INF` are `Indeterminate`.
- An `integer` result of more than 4,096 digits is `Indeterminate`.
- `double-equal` follows IEEE 754: `NaN` isn't equal to `NaN`.

### Dates, times, and durations

- A `date` or `dateTime` without a time zone is compared as UTC.
- Ordering two `time` values is `Indeterminate` if only one has a time zone.
- `time-in-range` applies the time zone of its first argument to limits without one.
- `string-from-time` and `string-from-dateTime` return the value in UTC, with `Z`.
- The [deprecated identifiers](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047257) of `dayTimeDuration` and `yearMonthDuration` are accepted. Responses use the current ones.

### `anyURI`

White space and control characters are invalid. No other syntax is checked, except that the result of `anyURI-substring` must be a valid URI by [RFC 2396](https://www.rfc-editor.org/rfc/rfc2396) and [RFC 2732](https://www.rfc-editor.org/rfc/rfc2732), to which XACML 3.0 refers. A host in brackets must be an IPv6 address without a zone.

### `rfc822Name`

A value must be a `Mailbox` as defined in [RFC 2821, section 4.1.2](https://www.rfc-editor.org/rfc/rfc2821#section-4.1.2):

| Valid | Invalid |
|---|---|
| `ada@example.com` | `Ada <ada@example.com>` |
| A quoted local part, such as `"ada b"@example.com` | `a@evil.com/.good.com` |
| `ada@[10.0.0.1]`, `ada@[IPv6:::1]` | `_` in the domain |
| | Characters outside ASCII |

- `rfc822Name-match` with a pattern that starts with a dot never matches an address literal in brackets.
- For internationalized addresses, use `string`.

### `dnsName`

The last label must start with a letter ([RFC 2396, section 3.2.2](https://www.rfc-editor.org/rfc/rfc2396#section-3.2.2)). `example.1b` and `10.0.0.1` are invalid. Use `ipAddress` for IP addresses.

### `x500Name`

White space at the ends of an attribute value is ignored, and white space inside it is collapsed to one space. This includes white space outside ASCII: `CN=admin` equals a name with a no-break space before `admin`.

Values can be written as `#` and the hexadecimal BER encoding ([RFC 2253, section 2.4](https://www.rfc-editor.org/rfc/rfc2253#section-2.4)):

- An encoded string of a type that names use equals the same string as text: `cn=#0c0161` equals `cn=a`.
- Any other encoded value is compared by its bytes and never equals text. Its tags, lengths, and nesting must be DER. Its contents aren't checked, so `#020101` and `#02020001`, two encodings of the integer 1, aren't equal.
- These are invalid: malformed encodings, tag numbers above 30, indefinite lengths, constructed strings, more than 16 levels, and characters outside ASCII in the older string types.
- To start a text value with `#`, escape it: `cn=\#0c0161`. White space other than plain spaces before the `#` also makes the value text.

### Unicode normalization

`string`, `anyURI`, and `x500Name` values are compared in Normalization Form C ([section 7.1.1](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047167)). This applies to every function that compares, searches, or matches strings. Identifiers, such as `AttributeId`, are compared without normalization ([section 7.20](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047200)). Responses contain the original string.

### Custom data types

- `Value::Custom` holds a `CustomValue`. `Value::custom` creates it, and `Value::as_custom` reads it.
- Two Rust types are different data types, even with the same `IDENTIFIER`. Their values are never equal.
- A `Pdp` can't have two data types with the same `IDENTIFIER`, or two types whose functions have the same identifiers. Neither an `IDENTIFIER` nor a function identifier can begin with `urn:oasis:names:tc:xacml:`.
- In XML and JSON, an unknown data type is a `LoadError` of kind `Unsupported` in a policy, and `Indeterminate` with `ProcessingError` in a request. So is a value in a request built in Rust, if its type wasn't added to the `Pdp`.
- Values are compared one by one. The [indexes](concepts.md#indexes) don't include them.

## Functions

252 of the 253 functions in [section 10.2.8](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047234) are supported. `access-permitted`, from the delegation profile, isn't.

The deprecated function identifiers in [section A.4](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047257) are also supported, except these XACML 1.0 functions:

- `urn:oasis:names:tc:xacml:1.0:function:xpath-node-count`
- `urn:oasis:names:tc:xacml:1.0:function:xpath-node-equal`
- `urn:oasis:names:tc:xacml:1.0:function:xpath-node-match`

Use the functions with the same names under `urn:oasis:names:tc:xacml:3.0:function:`, which take `xpathExpression` arguments.

`CustomFunction` [adds functions](guide.md#add-a-function). Steps of a call of a `CustomFunction`:

| Part | Steps |
|---|---|
| Call | 8, and 1 per argument |
| Values of the arguments | 1 per value, and 1 per 16 bytes of its size |
| Values of the result | 4 per value, and 1 per 4 bytes of its size |
| Message of a `FunctionError` | 1 per 4 bytes |

## Combining algorithms

Identifiers are in [section B.9](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047267). [Evaluation model](concepts.md#combining-algorithms) describes the results.

| Identifier ends in | XACML version in the identifier | Combines |
|---|---|---|
| `deny-overrides`, `ordered-deny-overrides` | 3.0 | Rules and policies |
| `permit-overrides`, `ordered-permit-overrides` | 3.0 | Rules and policies |
| `deny-unless-permit` | 3.0 | Rules and policies |
| `permit-unless-deny` | 3.0 | Rules and policies |
| `first-applicable` | 1.0 | Rules and policies |
| `only-one-applicable` | 1.0 | Policies |
| `deny-overrides`, `permit-overrides` | 1.0 | Rules and policies, with the legacy behavior |
| `ordered-deny-overrides`, `ordered-permit-overrides` | 1.1 | Rules and policies, with the legacy behavior |

The legacy algorithms ([sections C.10](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047278) to [C.13](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047281)) handle `Indeterminate` differently. For example, the legacy policy-combining `deny-overrides` returns `Deny` if a policy is `Indeterminate`.

## XPath

Supported in [`AttributeSelector`](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047135) and `xpathExpression`. [`<XPathVersion>`](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047110) in the nearest `<PolicyDefaults>` or `<PolicySetDefaults>` sets the version of the expressions in a policy, and `<RequestDefaults>` that of the expressions in a request:

| `<XPathVersion>` | Supported |
|---|---|
| `http://www.w3.org/TR/1999/REC-xpath-19991116` | All of [XPath 1.0](https://www.w3.org/TR/1999/REC-xpath-19991116/), except variables |
| `http://www.w3.org/TR/2007/REC-xpath20-20070123` | A [part of XPath 2.0](#xpath-20) |
| None | Expressions with the same result in both versions: paths on any axis but `namespace`, with the predicates `[2]`, `[path]`, and `[path='text']`. The target in `processing-instruction('target')` can't have white space around it, because only XPath 2.0 ignores it. `AttributeSelector` and the XPath functions always need a version in a policy. |

An expression that isn't supported in its version is a `LoadError` of kind `Unsupported`, and so is one that can't select nodes, such as `count(//order)` or `//order/string()`. In an XML request, it makes the decision `Indeterminate`.

- `id()` finds elements by their [`xml:id`](https://www.w3.org/TR/xml-id/) attribute, because documents with a DTD are rejected.
- The `namespace` axis includes a namespace declared outside `<Content>` only if a name inside `<Content>` uses its prefix.
- Strings are compared, searched, and measured in Normalization Form C, as in [other comparisons](#unicode-normalization).
- `AttributeSelector` doesn't support the data types `x500Name`, `rfc822Name`, `ipAddress`, `dnsName`, and `xpathExpression`. For a custom data type, `CustomDataType::parse` gets the text of each selected node, never the string, number, or boolean of an expression that selects none.

### XPath 2.0

Everything in XPath 1.0 is supported with its XPath 2.0 meaning, except the `namespace` axis. These results differ:

| Expression | XPath 1.0 | XPath 2.0 |
|---|---|---|
| `@a < @b` | Compares numbers | Compares strings |
| `@a = 1`, if `@a` isn't a number | False | Error |
| `1 = '1'`, `'1' + 1`, `contains(12, 1)` | Converts the types | Error |
| `string(//a)`, `starts-with(//a, 'x')`, `//a + 1`, if there are several `a` | Uses the first `a` | Error |
| `//none = false()` | True | False |
| `//none + 1` | `NaN` | Empty |
| `1 div 0` | `Infinity` | Error |
| `0.1 + 0.2 = 0.3` | False | True |
| `string(1e6)`, `string(1 div 0e0)` | Invalid | `1.0E6`, `INF` |

An error is `Indeterminate` with `ProcessingError`. A result that isn't a node, such as from `data(//a)`, is `Indeterminate` with `SyntaxError` ([section 7.3.7](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047180)).

Also supported:

- `for`, `some`, `every`, `if`, sequences, `to`, `idiv`, unary `+`, and comments
- `union`, `intersect`, `except`, `eq`, `ne`, `lt`, `le`, `gt`, `ge`, `is`, `<<`, and `>>`
- Steps that are expressions, such as `a/(b, c)` and `a/string()`, and the name test `*:name`
- `abs`, `avg`, `data`, `distinct-values`, `empty`, `ends-with`, `exists`, `index-of`, `lower-case`, `max`, `min`, `reverse`, `root`, `string-join`, `subsequence`, and `upper-case`, without collation arguments

Not supported, and a `LoadError`:

- `instance of`, `treat as`, `castable as`, `cast as`, and constructor functions such as `xs:integer()`
- The tests `element()`, `attribute()`, `document-node()`, `item()`, `schema-element()`, and `schema-attribute()`
- Other functions, such as `matches`, `replace`, `tokenize`, `current-dateTime`, and `doc`

## Regular expressions

The [`regexp-match` functions](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047252) use [XML Schema regular expressions](https://www.w3.org/TR/xmlschema-2/#regexs) with `^` and `$`:

- A pattern matches anywhere in the string. To match the whole string, use `^` and `$`: `admin` also matches `not-an-admin`.
- `{`, `}`, and `]` must be escaped to match literally.
- In a character class, a literal `-` must be first or last, or be written as `\-`.
- `[:digit:]` is a class of the characters listed in it. Use `\d` or `[0-9]` for digits.
- `\i` and `\c` use Unicode general categories instead of the character lists in XML 1.0. For example, `\i` is any letter, `_`, or `:`.
- Back references, groups that start with `(?`, and named blocks such as `\p{IsGreek}` aren't supported.

An invalid or unsupported pattern in a policy returns a `LoadError` of kind `Unsupported`. If the pattern is computed during evaluation, the result is `Indeterminate`.
