# Conformance cases of this project

8 conformance cases for functions and combining algorithms that the OASIS suite doesn't use. **They aren't OASIS cases**, and they're counted separately. The OASIS suite isn't in this repository.

[Conformance](../../docs/conformance.md#cases-written-for-this-project) lists what each case covers.

## Files

Each case has three files, named as in the OASIS suite:

| File | Contents |
|---|---|
| `<case>Policy.xml` | The policy |
| `<case>Request.xml` | The request |
| `<case>Response.xml` | The expected response, written from the specification |

Case names start with `XR-`, for `xacml-rust`. A comment at the top of each file says that it isn't an OASIS case, cites the section of the specification, and gives the reason for the case.

## Run the cases

`cargo test` always runs them. To run only these cases, use this command from the root of the repository:

```sh
cargo test -p xacml-rust-conformance every_case_of_our_own
```

## Add a case

Add a case only for behavior that neither the OASIS suite nor another test covers:

1. Write the expected response from the specification, not from the output of xacml-rust.
1. Start the name with `XR-`, and copy the comment from an existing case. A test checks both.
1. Add the case to the table in [Conformance](../../docs/conformance.md#cases-written-for-this-project).
