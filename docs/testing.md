# Testing

| Test | Compared with | Latest result |
|---|---|---|
| [OASIS conformance suite](#oasis-conformance-suite) | OASIS's expected responses | 473 of 487 cases match completely. The other 14 are [explained](conformance.md#results), and none returns `Permit` where the suite doesn't. |
| [Unit and integration tests](#unit-and-integration-tests) | Results taken from the specification | All pass |
| [Other implementations](#comparison-with-other-programs) | AuthzForce Core, Saxon, Apache Xerces, and others | All faults found are fixed |
| [Plain evaluation](#comparison-with-plain-evaluation) | xacml-rust without its indexes and single-pass XML parser | No difference in 60,000 generated policies |
| [Fuzzing](#fuzzing) | No reference: finds panics, contradictory results, and slow input | No failure in the latest runs |
| [Time and memory](#time-and-memory) | Fixed bounds for 75 kinds of hostile input | All pass |
| [Memory of the HTTP server](#memory-of-the-http-server) under attack | The memory limit of each [size](deployment.md#sizes) | Within the limit in every round. [Memory](server.md#memory) has the highest use. |
| [Deployment](#deployment) of the image, the Compose example, and the Helm chart | Expected decisions, settings, and exit codes | [All pass](deployment.md#tests) |
| [Mutation testing](#mutation-testing) | No reference: checks the tests themselves | The tests catch every injected fault that changes behavior and needs a test |

Later checks and comparisons with other implementations found faults that all the tests had missed at the time, including requests that got a wrong `Permit`. Those faults are fixed and have tests, but others can remain. See [What isn't covered](#what-isnt-covered).

- [Run the tests](#run-the-tests)
- [OASIS conformance suite](#oasis-conformance-suite)
- [Unit and integration tests](#unit-and-integration-tests)
- [Comparison with other programs](#comparison-with-other-programs)
- [Comparison with a second evaluator](#comparison-with-a-second-evaluator)
- [Comparison with plain evaluation](#comparison-with-plain-evaluation)
- [Fuzzing](#fuzzing)
- [Time and memory](#time-and-memory)
- [Memory of the HTTP server](#memory-of-the-http-server)
- [Deployment](#deployment)
- [Mutation testing](#mutation-testing)
- [What isn't covered](#what-isnt-covered)
- [Speed measurements](#speed-measurements)

## Run the tests

Run these commands from the root of the repository:

| Command | What it runs |
|---|---|
| `cargo test --workspace --features json` | Unit, integration, and documentation tests of the library, the conformance program, and the HTTP server |
| `cargo test -p xacml-rust` | The tests of the library without the Cargo feature `json` |
| `sh scripts/check.sh` | All tests, with and without JSON, `cargo fmt --check`, and Clippy |
| `sh scripts/check-fips.sh` | The server in [FIPS mode](fips.md#run-the-tests). Without a compiled module, only a check of its dependencies, as in `check.sh` |
| `XACML_SUITE=<folder> sh scripts/check.sh` | The same, and the OASIS suite |

To download the suite, see [Run the suite](conformance.md#run-the-suite).

## OASIS conformance suite

The OASIS XACML 3.0 suite has 487 cases, and 72 more for deprecated features. Each case is a policy, a request, and the expected response. The conformance program compares the whole response, not only the decision. It evaluates each case with and without the indexes and with both XML parsers, and fails if any part of the response changes.

[Conformance](conformance.md) lists the results and the reason for each difference.

The suite uses 212 of the 253 functions in the specification, and 116 of them in only one case. It doesn't test the following, which only the unit and integration tests cover:

- Version patterns in policy references
- Errors in string functions
- Some results of the XACML 1.0 and 1.1 combining algorithms
- Policies whose target is `Indeterminate`
- XPath functions in a `Match`
- Limits on steps, size, and depth

## Unit and integration tests

| Tests | What they check |
|---|---|
| [Conformance cases](../conformance/own/README.md) | 8 cases in the suite's format, for 40 functions that the suite doesn't use |
| [Function results](../crates/xacml-rust/tests/data/answers.txt) | Every example in appendix A of the specification, and at least one test for each function in section 10.2.8 except `access-permitted` |
| Truth tables and combining algorithms | Tables 1 to 7 of section 7, and every combining algorithm with every list of up to three rules or policies |
| XPath | Expressions for each section of XPath 1.0, the differences between XPath 1.0 and 2.0, and [1,900 expressions](../crates/xacml-rust/tests/data) with the results of libxml2 or Saxon |
| Policy semantics | Missing attributes, obligations, references, and multiple decisions |
| Policy providers and reloads | Every version pattern with a `PolicyProvider` and with `reference`, files and links in a `PolicyFolder`, and reloads while 8 threads evaluate requests |
| Load errors | Unknown elements, type errors, circular references, and documents over a limit |
| Step limit | An evaluation that runs out of steps never returns `Permit`, with any combining algorithm |
| JSON | Requests of the JSON Profile compared with the same requests in XML, every member missing, repeated, renamed, or `null`, and responses |
| Dependencies | The library is built only from packages without cryptography or random number generation |
| Command line | Output, error messages, and exit codes of the `xacml-rust` program |
| [HTTP server](server.md) | The program over real sockets: status codes, media types, slow and oversized requests, connection and queue limits, shares of clients, turns at the threads, memory for bodies in small pieces, reloads under load and with one invalid part, client certificates that expire or whose CA is replaced, bearer tokens, host names, requests from web pages, Unix sockets, shutdown, and logs. For the [audit log](audit-log.md): what records have and leave out, loads and refused callers, and full queues with `drop` and `stop`. Every conformance case must get the same response as from the library. For [AuthZEN](authzen.md), the conformance suite of authzen-rust, obligations, and the limits that a batch shares. |
| Documentation | The Rust examples in the README, the guide, and the API documentation |

The integration tests are in `crates/xacml-rust/tests/it`, with one file per subject. Those of the HTTP server are in `crates/xacml-rust-server/tests/it`. The image, the Compose example, and the Helm chart have [tests of their own](deployment.md#tests).

The expected results come from this project's reading of the specification. A misreading can be in both the code and the test.

## Comparison with other programs

To find misreadings, xacml-rust was compared with implementations that share no code with it, on generated policies, requests, values, and documents:

| Compared with | What was compared | Amount |
|---|---|---|
| A second evaluator, written from the specification for this comparison | Decisions, obligations, and policy lists | 408,000 policies with 8 requests each |
| AuthzForce Core | Decisions and obligations, with 16 data types | 410,000 decisions and 456,000 conditions |
| AuthzForce Core | XACML 3.0 combining algorithms | 43,932 policies |
| AuthzForce Core and Saxon | Function results, with unusual values and wrong types | 850,160 calls |
| Saxon and the Java class library | XPath selections in `<Content>` | 300,000 documents |
| libxml2 | XPath 1.0 expressions | 582,524 expressions over 6,000 documents |
| Saxon | XPath 1.0 expressions, as Saxon evaluates them in its compatibility mode | 582,524 expressions over 6,000 documents |
| Saxon | XPath 2.0 expressions | 236,666 expressions over 4,000 documents |
| Apache Xerces | Regular expressions | 34,600 patterns with 8 strings each |
| Apache Xerces and the Java class library | Equality of values | 500,000 pairs |
| The Java class library | XML parsing | 52,000 documents |
| Several programs | Valid lexical forms of 15 data types | 180,000 strings |

This found eleven faults in xacml-rust, in `rfc822Name` addresses, character classes in regular expressions, empty CDATA sections and comments in `<Content>`, `x500Name` and `dnsName` values, and two rare forms of XPath 2.0 expressions. All are fixed, and the specification's examples for these features are now tests.

Each remaining difference has a known cause: a limit listed in the [reference](reference.md), a question that the specification leaves open, or a different result from the other program.

The second evaluator supported only strings and integers, without attribute selectors or higher-order functions.

The XPath expressions gave these differences, and [a script](../tools/xpath/differences.py) assigns each one to a cause:

- **XPath 1.0:** 6,720 results differ from Saxon's, and 331 from libxml2's. Three expressions differ from both, each for two separate causes. Saxon's compatibility mode follows XPath 2.0 where it isn't compatible with 1.0: 4,022 of the differences are comparisons such as `a = b = c`, 997 are `sum()` of text that isn't a number, and 903 compare a boolean with `<` or `>`. Another 617 use a path that can never select a node, such as `@a/b`, as a number or a string. For libxml2, 302 are in the document order or in the `following` and `preceding` axes, for attributes and beside the root element.
- **XPath 2.0:** 2,692 results differ from Saxon's. In 2,622 of them, one program reports an error and the other doesn't, because the error is in an operand, a predicate, or a branch that the result doesn't depend on. XPath 2.0 [leaves open](https://www.w3.org/TR/2007/REC-xpath20-20070123/#id-errors-and-opt) which of these errors are reported. Another 43 have no result from Saxon.
- **Nodes instead of an error:** xacml-rust selects a node where Saxon reports an error in 49 XPath 1.0 expressions and 23 XPath 2.0 expressions. For XPath 1.0, libxml2 selects the same nodes in 48 of the 49, and the other one uses the `preceding` axis after the root element. For XPath 2.0, the error is in a part that the result doesn't depend on.

[Conformance](conformance.md#xpath-expressions) lists the results that matter when a policy comes from another implementation.

The programs that compare XPath expressions are in [tools/xpath](../tools/xpath/cases.py). The others aren't in this repository.

## Comparison with a second evaluator

`tests/it/specification.rs` has a second evaluator, written from the text of the core specification, that evaluates every rule in order. The test compares its decisions and number of obligations with those of xacml-rust, for 1,500 generated policies with 6 requests each. They cover targets, conditions, nested policy sets, the combining algorithms, obligations, custom functions that fail, custom data types, integers of more than 64 bits, `current-time`, and combined decisions. The test also compares `Outcome::covered_error` with the errors that the second evaluator meets, and with those that it finds when it evaluates every rule and never stops early.

To compare more policies:

```sh
XACML_SPECIFICATION=60000 XACML_SPECIFICATION_FROM=3000000 \
  cargo test --release -p xacml-rust --test it specification
```

## Comparison with plain evaluation

A fault in the policy index, the hash index for large bags, or the single-pass XML parser could skip a rule that denies. These tests turn off each [optimization](speed-improvements.md) and compare the results:

- **Generated policies:** 1,500 policies with 6 requests each, some with a custom data type and with custom functions that fail for some arguments, evaluated with and without each index, and parsed by both XML parsers. The results must match completely. The step at which `BudgetExceeded` is returned must not depend on the parser.
- **JSON requests:** With the Cargo feature `json`, each request of the generated policies is also written in JSON, in one of 512 variants of short names, inferred types, escapes, and exponents. Its result must match completely, including the steps. The conformance program does the same with the requests of the OASIS suite, and reads each response from XML and from JSON.
- **Mutated requests:** 60,000 mutated XML requests. The full parser must return the same `Request` for each one that the single-pass parser accepts.
- **Attributes in other namespaces:** An attribute such as `other:Effect` is added to every element. The document must be rejected, or evaluate as it did without the attribute.

To compare more policies, set their number and the number of the first one:

```sh
XACML_DIFFERENTIAL=60000 XACML_DIFFERENTIAL_FROM=3000000 \
  cargo test --release -p xacml-rust --test it no_quick_way
```

## Fuzzing

Seven `cargo-fuzz` targets generate policies, requests, XPath expressions, errors of a `PolicyProvider`, and command-line arguments. [Fuzz targets](../fuzz/README.md) lists what makes each one fail and how to run it. No run in this table failed:

| Target | What it checks | Run |
|---|---|---|
| `arguments` | Panics, and command-line arguments that are ignored, used twice, or mistaken for `--help` | 1,155,317 inputs in 10 minutes |
| `decide` | Panics, results that change between evaluations, and a `Permit` that the policy can't return | 1,468,452 inputs in 10 minutes |
| `extension` | Panics, and results that differ between a custom data type and `string` | 48,284 inputs in 10 minutes |
| `json` | Panics, invalid JSON in or out, and JSON requests that differ from the same request in XML | 6,548,452 inputs in 10 minutes |
| `proportion` | Time in proportion to the size of the input | 78,745 inputs in 10 minutes |
| `provider` | Panics, errors of a `PolicyProvider` that are ignored, and results that differ from the same policies added with `reference` | 114,882 inputs in 10 minutes |
| `xpath` | Panics, and an XPath expression accepted without a version that selects other nodes in XPath 1.0 or 2.0 | 574,008 inputs in 10 minutes |

The fuzzer has no expected decision to compare with, so it finds a wrong decision only if xacml-rust contradicts itself.

## Time and memory

These tests check the [limits](security.md#slow-policies-and-requests):

- **Hostile input:** 62 kinds of policies and requests that are made to take much time or memory, such as an unclosed tag with thousands of attributes, and 13 kinds of JSON requests. Each runs in its own process, and its time and memory must stay in proportion to its size and steps.
- **Time per step:** Functions with long and unusual strings. No function can take more than 25 times as long per step as a typical one.

To print the size, steps, time, and memory of each kind, run this command on Linux:

```sh
cargo test --release -p xacml-rust --test it costs -- --nocapture
```

## Memory of the HTTP server

64 clients, and then one client alone, sent the requests that take the most memory to read, evaluate, or answer, on all the connections they can get. The requests were XML, JSON, and AuthZEN, up to the size limit, and some clients read slowly or closed their connections early. Each configuration ran in a container of its own in repeated rounds, and the result is the highest `memory.peak` of the container, which includes memory of the kernel. [Memory](server.md#memory) has the results with and without `MALLOC_ARENA_MAX=2`, for several numbers of CPUs and threads, and [Sizes](deployment.md#sizes) those at each memory limit.

The programs of this attack aren't published. A test in `crates/xacml-rust-server/src/config/tests.rs` checks that each size has the memory that [Memory](server.md#memory) says to plan for its settings.

## Deployment

Scripts in `deploy/test` start the image, the Compose example, and the Helm chart on a new kind cluster, and ask for decisions. They also check the settings of each size, reloads, and updates under load. [Tests](deployment.md#tests) lists what each one does and needs.

## Mutation testing

Faults, such as a reversed comparison, were injected one at a time into a copy of the library, and the tests were run against each:

| Faults | Injected | Caught at first | Not caught at first |
|---|---|---|---|
| In all parts of the library | 110 | 56 by the unit and integration tests, and 23 more by the OASIS suite | 31, of which 3 don't need a test and 28 got new tests |
| In the optimizations | 70 | 68 | 2: one got a new test, and one didn't change any behavior and was replaced |
| Fixes undone one at a time | 147 | 138 | 9, which all got new tests |

The 23 faults that only the OASIS suite caught also got new tests. With the 28 above, the unit and integration tests now catch all 51.

To try it, delete this line from `crates/xacml-rust/src/policy_index.rs`:

```rust
children.extend_from_slice(&by_slot.unless_some);
```

The index then skips a rule whose required attribute is missing. Run `cargo test --workspace --no-fail-fast`. `no_quick_way_changes_an_answer`, `the_engine_decides_as_the_specification_says`, and two tests of the conformance program fail.

## What isn't covered

- **Features not compared with another implementation:** The XACML 1.0 and 1.1 combining algorithms, multiple decisions, attribute providers, and most status codes were checked only against this project's reading of the specification.
- **Shared misreadings:** A comparison can't find a misreading that the other implementation shares.
- **New kinds of hostile input:** Limit the time and memory of your process too. See [Your responsibilities](security.md#your-responsibilities).
- **Other platforms:** The Rust tests ran only on Linux x86-64, and never on a 32-bit system. On arm64, CI tests only the server's image.
- **Dependencies:** They're tested only through xacml-rust, not separately.

## Speed measurements

[Benchmarks](speed.md) has the results and the commands. The comparison with AuthzForce Core follows these rules:

- Both engines get the same files, and the time to build a request is included for both. AuthzForce Core prepares a large bag when it builds the request, so timing only the evaluation would favor it.
- AuthzForce Core gets a longer warm-up for the JIT compiler, and logs only errors.
- Each program checks its decision before it's timed.
- Each case runs in its own process, on a machine with no other significant work.
- Requests that are evaluated once are listed separately from reused ones, because a reused `Request` can have a hash index.
- Each optimization is measured on every case, because it can slow down another one.
