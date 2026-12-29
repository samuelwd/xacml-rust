# Conformance

- [Results](#results)
- [Run the suite](#run-the-suite)
- [Known differences](#known-differences)
- [Deprecated features](#deprecated-features)
- [Cases written for this project](#cases-written-for-this-project)
- [Multiple Decision Profile](#multiple-decision-profile)
- [JSON Profile](#json-profile)
- [XPath expressions](#xpath-expressions)
- [Suite configuration](#suite-configuration)
- [Comparison with AuthzForce Core](#comparison-with-authzforce-core)

## Results

OASIS XACML 3.0 conformance suite `xacml3.0-ct-v.0.4`, 487 cases, run on December 25, 2026:

| Result | Cases |
|---|---|
| The whole response matches | 473 |
| `build` rejects the policy, which the suite allows for the case | 4 |
| [Known difference](#known-differences) | 10 |
| **`Permit` where the suite expects another decision** | **0** |

The comparison covers the decision, status code, obligations and advice with their typed arguments, returned attributes, and policy list of each result. It leaves out status messages, which the suite doesn't specify.

The four rejected policies are in IIA004, which has an `AttributeDesignator` without an `AttributeId`, and in IIC003, IIC012, and IIC014, which have type errors.

[Testing](testing.md#oasis-conformance-suite) lists the features that the suite doesn't test.

## Run the suite

Requires Rust, curl, and `sha256sum`. The suite is under the Apache License 2.0.

1. Download the last commit of [Apache OpenAZ](https://github.com/apache/incubator-retired-openaz), a retired project that includes the suite, and check its SHA-256:

   ```sh
   curl -fLO https://github.com/apache/incubator-retired-openaz/archive/d85056d41daefd3adba4af57fc5ca908cd107a48.tar.gz
   echo "7898428d304759fddc1305e3bb95a437540d7f85842194bc7df7dc1219a5c7c9  d85056d41daefd3adba4af57fc5ca908cd107a48.tar.gz" | sha256sum --check
   ```

1. Unpack it, and set `XACML_SUITE` to the suite's folder:

   ```sh
   tar -xzf d85056d41daefd3adba4af57fc5ca908cd107a48.tar.gz
   export XACML_SUITE="$PWD/incubator-retired-openaz-d85056d41daefd3adba4af57fc5ca908cd107a48/openaz-xacml-test/src/test/resources/testsets/conformance/xacml3.0-ct-v.0.4"
   ```

1. From the root of this repository, check the suite's 1,707 files:

   ```sh
   sh scripts/suite.sh "$XACML_SUITE"
   ```

   The script prints `The conformance suite is complete and unchanged.`

1. Run the conformance program:

   ```sh
   cargo run --release -p xacml-rust-conformance
   ```

   The program prints the counts and each difference. The last line is `It passed.`

> **Note:** GitHub generates the archive on download, so its SHA-256 can change. `scripts/suite.sh` checks the files themselves, so it still works if that happens. It rejects Apache OpenAZ commits from before March 2016, which have different policy files.

The program reads the [known differences](#known-differences) from this page. It fails if:

- A case differs and isn't in the table.
- A case in the table no longer differs, or differs in another way.
- xacml-rust returns `Permit` where the suite doesn't.
- The number of cases isn't exactly 487, plus 72 deprecated ones and 8 of this project.

With `XACML_SUITE` set, `cargo test` runs the suite too, and `sh scripts/check.sh` checks its files and runs it. Without `XACML_SUITE`, `cargo test` skips the suite silently, and `scripts/check.sh` prints at the end that it wasn't run.

## Known differences

In IIA023, IIC350, IIC358, IID029, and IIIG300, the suite disagrees with the specification or with a standard that it references. In the other cases, xacml-rust deliberately rejects the policy or writes a value in another form. No case has special handling in the code.

Names that end in `d` are cases for [deprecated features](#deprecated-features), which aren't among the 487.

<!-- known differences -->
| Case | What differs | Why |
|---|---|---|
| IIA006 | refused at load | The policy's designators have the XACML 2.0 attribute `SubjectCategory`, which isn't in the 3.0 schema. `build` rejects unknown attributes. |
| IIA023 | decision, status, attributes | The request has the time zones `-14:30` and `-24:53`. XML Schema allows offsets up to `14:00`, so the values are invalid, which is a syntax error by sections 7.3.3 and B.8. The address `c_clown@NOSE_MEDICO.COM` is also invalid, because RFC 2821 doesn't allow `_` in a domain. |
| IIC350 | decision | The suite expects `double-equal` to return true for `NaN` and `NaN`. Section A.3.1 references IEEE 754, where `NaN` isn't equal to any value. |
| IIC358 | decision | Same as IIC350, with `NaN` plus one and `NaN`. |
| IID029 | decision, status | One of the two policies has a designator for `action-id` in the subject category with `MustBePresent="true"`, so its target is `Indeterminate`. By section C.9, `only-one-applicable` then returns `Indeterminate`. The suite expects the policy to be `NotApplicable`. |
| IIIA030 | refused at load | An XPath expression in an obligation uses the undeclared prefix `md`. |
| IIIA330 | refused at load | Same as IIIA030. |
| IIIE301 | attributes | The selected nodes and decisions match. The suite writes a node as `//md:records/md:record[1]`, and xacml-rust writes its path from the document root. The Multiple Decision Profile doesn't specify the form. |
| IIIF005 | refused at load | The XPath expression `[?]` is invalid. The suite expects `Indeterminate` from each evaluation, and `build` rejects the policy. |
| IIIG300 | policy list | xacml-rust also lists `policy2`, whose `Permit` was overridden. Section 5.48 requires every policy that was fully applicable, "whether or not the Effect was the same". |
| IIIG001d | refused at load | The policy uses the XACML 1.0 `xpath-node-count`, which takes a string. See [Deprecated features](#deprecated-features). |
| IIIG002d | refused at load | The policy uses the XACML 1.0 `xpath-node-equal`. |
| IIIG003d | refused at load | The policy uses the XACML 1.0 `xpath-node-equal`. |
| IIIG004d | refused at load | The policy uses the XACML 1.0 `xpath-node-match`. |
| IIIG005d | refused at load | The policy uses the XACML 1.0 `xpath-node-match`. |
| IIIG006d | refused at load | The policy uses the XACML 1.0 `xpath-node-count`. |
<!-- end -->

## Deprecated features

The suite's folder `xacml3.0-deprecated` has 72 more cases, for the deprecated identifiers in section A.4. xacml-rust matches 66 of them. `build` rejects the policies of the other 6.

Those 6 use the XACML 1.0 XPath functions, which take a string. XACML 3.0 doesn't specify which `<Content>` such an expression applies to. The suite expects `Indeterminate` from an implementation without these functions, so neither result grants access.

## Cases written for this project

[`conformance/own`](../conformance/own/README.md) has 8 cases in the suite's format for functions and combining algorithms that the suite doesn't use. They aren't OASIS cases and are counted separately. The expected responses come from the specification, and `cargo test` always runs them.

The suite's 487 cases don't use 41 of the 253 functions in section 10.2.8. One is `access-permitted`, which xacml-rust doesn't support. These cases use the other 40:

| Case | What it covers | Section |
|---|---|---|
| XR-type-from-string | The 13 `type-from-string` functions | A.3.9 |
| XR-string-from-type | The 13 `string-from-type` functions | A.3.9 |
| XR-regexp-match-types | `regexp-match` for `anyURI`, `ipAddress`, `dnsName`, `rfc822Name`, and `x500Name` | A.3.13 |
| XR-address-bags | Bag functions for `ipAddress` and `dnsName` | A.3.10 |
| XR-string-join-and-compare | `string-concatenate` and `string-equal-ignore-case` | A.3.9, A.3.1 |
| XR-time-in-range | `time-in-range`, with ranges past midnight and times without a time zone | A.3.8 |
| XR-legacy-deny-overrides | XACML 1.0 `deny-overrides`, where it differs from 3.0 | C.10 |
| XR-legacy-permit-overrides | XACML 1.0 `permit-overrides`, where it differs from 3.0 | C.12 |

## Multiple Decision Profile

All five ways to use the [Multiple Decision Profile](https://docs.oasis-open.org/xacml/3.0/multiple/v1.0/xacml-3.0-multiple-v1.0.html) are supported:

| Section | Identifier, after `urn:oasis:names:tc:xacml:3.0:profile:multiple:` |
|---|---|
| 3.1 | `scope`, with a `ResourceHierarchy` |
| 3.2 | `xpath-expression` |
| 3.3 | `repeated-attribute-categories` |
| 3.4 | `reference` |
| [4](https://docs.oasis-open.org/xacml/3.0/multiple/v1.0/xacml-3.0-multiple-v1.0.html#_Toc388943342) | `combined-decision` |

The suite has no case with `CombinedDecision="true"`. The project's tests compare every list of up to four decisions with the rules of section 4.

## JSON Profile

The suite has no JSON requests. With the Cargo feature `json`, the conformance program also writes the request of each case in the format of the [JSON Profile 1.1](https://docs.oasis-open.org/xacml/xacml-json-http/v1.1/os/xacml-json-http-v1.1-os.html), in six variants, and compares the results with those of the XML request. It also compares each JSON response with the XML response.

```sh
cargo run --release -p xacml-rust-conformance --features json
```

| Cases, of 487 | Result |
|---|---|
| 470 | The JSON request has the same result as the XML request. If the XML request is rejected, so is the JSON request. |
| 9 | The request has a `double` that is `NaN`, `INF`, or `-INF`, which the [profile excludes](https://docs.oasis-open.org/xacml/xacml-json-http/v1.1/os/xacml-json-http-v1.1-os.html#_Toc5116203). The JSON request is a `SyntaxError`: IIC350 to IIC355, IIC358, IIC359, and IIIA340. |
| 8 | `build` rejects the policy. |

All 66 deprecated cases with a valid policy and all 8 cases of this project have the same result in JSON.

[JSON](reference.md#json) lists the choices that the profile leaves open.

## XPath expressions

These expressions are valid, and other implementations can give another result for them. [Testing](testing.md#comparison-with-other-programs) has the comparison with libxml2 and Saxon.

| XPath | Expression | Result in xacml-rust |
|---|---|---|
| 1.0 | `a = b = c` | Compares `a = b`, a boolean, with `c` ([section 3.4](https://www.w3.org/TR/1999/REC-xpath-19991116/#booleans)). XPath 2.0 rejects the expression. |
| 1.0 | `sum(//price)`, if a `price` isn't a number | `NaN` ([section 4.4](https://www.w3.org/TR/1999/REC-xpath-19991116/#section-Number-Functions)), and all comparisons with it are false, except `!=` |
| 1.0 | `true() > 0.5`, `(a = b) >= 'x'` | Converts both sides to numbers ([section 3.4](https://www.w3.org/TR/1999/REC-xpath-19991116/#booleans)). In XPath 2.0, these comparisons are type errors. |
| 1.0 | `@a/b + 1`, where the path can never select a node | `NaN`, as for any path that selects nothing ([section 4.4](https://www.w3.org/TR/1999/REC-xpath-19991116/#section-Number-Functions)) |
| 2.0 | `//order[total + 'x']`, if there's no `order` | Selects nothing. An error in a predicate, or in a branch of `if`, is reported only if it's evaluated for a node. |
| 2.0 | `//total = 1 and //order`, if a `total` isn't a number | An error, even without an `order`. `and` and `or` evaluate the left operand first, and the right one only if the result depends on it ([section 3.6](https://www.w3.org/TR/2007/REC-xpath20-20070123/#id-logical-expressions)). |
| 2.0 | `(1, 'x') = 1`, `('x', 1) = 1` | True, and an error. Values are compared in order until a pair matches ([section 3.5.2](https://www.w3.org/TR/2007/REC-xpath20-20070123/#id-general-comparisons)). |
| 2.0 | `exists(//total = 1)`, `//none + //total`, if a `total` isn't a number | An error. The operands and arguments are evaluated even if the result doesn't depend on them ([section 2.3.4](https://www.w3.org/TR/2007/REC-xpath20-20070123/#id-errors-and-opt)). |
| 2.0 | `1 to 4 div 2` | An error, because `div` returns an `xs:decimal` and `to` needs an `xs:integer` |
| 2.0 | `string(2 div 3)` | `0.666666666666666666`. An `xs:decimal` has up to 18 fraction digits, and further digits are cut off. The number of digits is implementation-defined ([functions, section 6.2](https://www.w3.org/TR/2007/REC-xpath-functions-20070123/#op.numeric)). |

An error makes the result `Indeterminate` with `ProcessingError`.

## Suite configuration

The conformance program sets up the PDP as the suite's instructions require:

| Cases | Configuration |
|---|---|
| IIA002 | An `AttributeProvider` returns the one attribute in `PIP.txt`. |
| IID029, IID030 | `combine_roots` is `only-one-applicable`, because these cases have several root policies. |
| IIE001 to IIE003 | The referenced policies are added with `reference`. The cases also run with a `PolicyProvider` and a `PolicyFolder`, with the same result. |
| IIE003 | `broken_references` is `Indeterminate`. With the default, `Refuse`, `build` rejects the policy. |
| IIIC001 to IIIC003 | A `ResourceHierarchy` returns the resources. |

`current_time` keeps its default, `CurrentTime::RequestOrSystem`, which follows section 10.2.5. `CurrentTime::System` doesn't, because it ignores `current-time`, `current-date`, and `current-dateTime` in the request.

## Comparison with AuthzForce Core

These two comparisons with [AuthzForce Core](https://github.com/authzforce/core) 21.1.0 check this project's reading of the specification.

In the OASIS suite, AuthzForce Core matched 447 of the 487 cases. A different program made that comparison, so the number isn't directly comparable with the 473 above. The other 40:

| Cases | Reason |
|---|---|
| 19 | It rejected the policy for its XPath version. |
| 5 | The request has an attribute with values of two data types. |
| 5 | It rejected the policy for an error that the suite expects during evaluation, or doesn't expect at all. |
| 4 | It rejected the policy, as the suite allows. |
| 3 | The request uses a Multiple Decision Profile scheme that it doesn't support. |
| 3 | The case wasn't applicable to that comparison. |
| 1 | The case needs an attribute provider, which wasn't configured. |

In the 8 cases of this project, AuthzForce Core matches on XR-type-from-string, XR-regexp-match-types, XR-address-bags, and XR-string-join-and-compare. It recognizes the algorithms in XR-legacy-deny-overrides and XR-legacy-permit-overrides, but doesn't load them. It differs in the other two cases, where this project follows the text of the specification:

| Check | Expected by this project | Reason |
|---|---|---|
| XR-string-from-type: `string-from-time` and `string-from-dateTime` for a value at `+01:00` or `+02:00` | The same instant in UTC, with `Z` | Section A.3.9 requires the canonical form of XML Schema part 2, which is in UTC (3.2.7.2 and 3.2.8.2). |
| XR-string-from-type: `string-from-double` of `15` | `1.5E1` | Canonical form in section 3.2.5.2 of XML Schema part 2. |
| XR-time-in-range: 12:00 at `+05:00`, between 09:00 and 17:00 without a time zone | In the range | In section A.3.8, the limits "SHALL use the time zone from the first argument". |
