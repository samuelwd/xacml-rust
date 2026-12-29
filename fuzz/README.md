# Fuzz targets

Seven [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) targets. For `decide`, `json`, and `proportion`, each input is a policy, a zero byte, and a request. They load the policy, parse the request, and evaluate it.

## `arguments`

Each input is a list of command-line arguments, separated by zero bytes. A single byte from 1 to 22 stands for an option or another common argument. The target only reads the arguments. Fails if:

- xacml-rust panics.
- The help or the version is selected although there are other arguments.
- An argument is ignored, used twice, or used as the value of the wrong option.

## `decide`

Fails if:

- xacml-rust panics or overflows the stack.
- An input exceeds the fuzzer's time or memory limit.
- The result differs with and without the indexes, or between two evaluations of the same request.
- The single-pass XML parser and the full parser read the request differently.
- An attribute such as `other:Effect` is read as XACML's `Effect`. The target adds one to each policy and request, which must then be rejected or evaluate as before.
- The response isn't well-formed XML.
- A policy without a `Permit` rule returns `Permit`.
- A combined decision is `Permit` although one of its decisions isn't, or isn't `Permit` although all of them are.

## `extension`

The bytes of each input select the parts of a policy and a request that use a custom data type and five custom functions. The same policy is also written with `string`. Fails if:

- xacml-rust panics.
- The policy with the custom data type and the one with `string` have different results.
- The result differs with and without the indexes.
- A function that returns a value of the wrong type has another result than a function that returns an error.
- A wrong `CustomDataType::size` changes a result, instead of only stopping the evaluation.

## `json`

Reads the request as JSON, and also as XML, which it converts to JSON. Fails if:

- xacml-rust panics or overflows the stack.
- An input exceeds the fuzzer's time or memory limit.
- A request that `Request::from_json` accepts isn't valid JSON, or has a `double` that is `NaN` or infinite.
- `Response::to_json` writes invalid JSON.
- A policy without a `Permit` rule returns `Permit`.
- A request in XML and the same request in JSON are read differently, or have different results.

## `proportion`

Fails if loading, parsing, or evaluating takes too long for the size of the input and the number of steps counted. It also repeats a part of each input until the input is large, to find quadratic time. It reads CPU time from `/proc`, so it runs only on Linux.

## `provider`

The bytes of each input select up to eight policies that refer to each other, and the errors of a `PolicyProvider`: another policy than the one that was asked for, a version that the reference doesn't accept, half a document, none, or a `LookupError`. Fails if:

- xacml-rust panics.
- `build` or `reload` succeeds after such an error.
- The policies of a provider without errors have other results than the same policies added with `reference`.
- The results change after a failed `reload`.

## `xpath`

Each input is an XPath expression, a zero byte, and XML for `<Content>`. The expression is evaluated as XPath 1.0 and as XPath 2.0, in an `AttributeSelector` and in a `content-selector` attribute. The attribute is also evaluated without an `<XPathVersion>`. Fails if:

- xacml-rust panics or overflows the stack.
- Evaluation takes too long for the number of steps counted.
- An expression that is accepted without an `<XPathVersion>` has a different result in one of the versions.

No target checks that decisions are correct. [Testing](../docs/testing.md) lists the tests that do, and [how long each target has run](../docs/testing.md#fuzzing).

## Run a target

1. Install a nightly Rust toolchain and cargo-fuzz:

   ```sh
   rustup toolchain install nightly
   cargo install cargo-fuzz
   ```

1. From the root of the repository, run a target for one minute:

   ```sh
   sh quality.sh fuzz decide
   ```

   To run it for longer, add a libFuzzer option, such as `sh quality.sh fuzz decide -max_total_time=600`. `arguments` runs only on Unix.

The fuzzer prints a failing input and saves it in `fuzz/artifacts/<target>`.

## Files

| Path | Contents |
|---|---|
| `fuzz_targets` | The targets |
| `seeds` | Seed inputs for all targets: this project's [conformance cases](../conformance/own/README.md), one input with `<Content>` and XPath, expressions for `xpath`, bytes for `arguments`, `extension`, and `provider`, one with a namespace prefix on every element, and two with JSON requests |
| `xacml.dict` | XACML names and fragments that the fuzzer inserts |
| `corpus` | Inputs that the fuzzer found and kept, not in Git |
