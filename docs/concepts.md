# Evaluation model

## Load-time checks

`build` checks all documents, including rules, variables, and `reference` policies that nothing uses:

- Unknown, missing, and misplaced XML elements and attributes
- Function, data type, and combining algorithm identifiers
- Function arguments and data types
- Literal values, regular expressions, and XPath expressions
- Policy references and variable references, including circular ones

The specification allows a PDP to report some of these errors as `Indeterminate` during evaluation ([section 7.19](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047196)). `build` returns a `LoadError` instead. The exception is a broken policy reference with [`BrokenReferences::Indeterminate`](reference.md#settings).

## Evaluation order

1. The [target](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047184) of the root `Policy` or `PolicySet` is evaluated. If it doesn't match, the result is `NotApplicable`.
1. The [rules](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047188) of a `Policy`, or the children of a `PolicySet`, are evaluated in document order.
1. The combining algorithm stops at the first result that settles the decision. Later rules aren't evaluated, and their attributes aren't requested from the `AttributeProvider`.
1. If the target was `Indeterminate`, the combined result is changed as in [section 7.14](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047191).
1. The obligations and advice of the rules and policies that contributed to the decision are returned ([section 7.18](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047195)).

Several `root` policies are evaluated as the children of one `PolicySet` with an empty target and the algorithm from `combine_roots`.

## Combining algorithms

| Algorithm | Result | `Indeterminate` child |
|---|---|---|
| [`deny-overrides`](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047270) | `Deny` if any child is `Deny`, otherwise `Permit` if any is `Permit` | `Indeterminate`, unless a child is `Deny`, or a child is `Permit` and the error could only have been a `Permit` |
| [`permit-overrides`](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047272) | `Permit` if any child is `Permit`, otherwise `Deny` if any is `Deny` | `Indeterminate`, unless a child is `Permit`, or a child is `Deny` and the error could only have been a `Deny` |
| [`deny-unless-permit`](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047274) | `Permit` if any child is `Permit`, otherwise `Deny` | Ignored |
| [`permit-unless-deny`](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047275) | `Deny` if any child is `Deny`, otherwise `Permit` | Ignored |
| [`first-applicable`](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047276) | The first result other than `NotApplicable` | `Indeterminate`, unless an earlier child is `Permit` or `Deny` |
| [`only-one-applicable`](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047277) | The result of the only policy whose target matches. Policies only. | `Indeterminate`, also if more than one target matches |

> **Warning:** `permit-unless-deny` returns `Permit` when a `Deny` rule fails, for example because of a missing attribute or a failed `AttributeProvider`.

The `ordered-` variants behave the same as the others, because evaluation is always in document order. The [reference](reference.md#combining-algorithms) lists the identifiers, including the XACML 1.0 and 1.1 algorithms.

## Missing attributes and errors

For an attribute that isn't in the request, the `AttributeProvider`, or the [system clock](guide.md#compare-with-the-current-time), the result depends on [`MustBePresent`](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047134):

| `MustBePresent` | Result |
|---|---|
| `false` | An empty bag. A `Match` or `string-is-in` on it is false, so a `Deny` rule that depends on it doesn't apply. |
| `true` | `Indeterminate` with the status code `MissingAttribute` |

If a missing attribute must not lead to a `Permit`, set `MustBePresent="true"` in the `Deny` rule and don't use `permit-unless-deny`.

Other errors, such as division by zero or a `LookupError`, also make the rule or policy `Indeterminate`. The PDP tracks whether it could have been a `Permit`, a `Deny`, or either ([extended Indeterminate](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047187)). With `deny-overrides`:

| Children | Result |
|---|---|
| `Deny`, and a rule that failed | `Deny` |
| `Permit`, and a `Deny` rule that failed | `Indeterminate` |
| `Permit`, and a `Permit` rule that failed | `Permit` |

`outcome.status` has the [status code](reference.md#status-codes) and message for an `Indeterminate`. For the other decisions the code is `Ok`, even if a rule failed. `outcome.covered_error` then has the first error. [Deny access after any error](guide.md#deny-access-after-any-error) describes what it includes.

## Evaluation steps

`budget` limits the steps in one call to `decide`, `respond`, `respond_with`, `respond_to_xml`, or `respond_to_json`. A step is a rule, match, expression, or attribute value that's evaluated. Long strings, regular expression compilation, and other operations that take more time or memory count as more.

A call over the limit returns `Err(BudgetExceeded)`. It ends the whole call, so no combining algorithm can turn it into a `Permit`.

- The count is deterministic. The same `Pdp` and request stop at the same step if the `AttributeProvider`, the `ResourceHierarchy`, and the clock return the same values.
- Steps don't measure time. Time in `AttributeProvider`, `ResourceHierarchy`, `CustomFunction`, and `CustomDataType` isn't counted.
- A call of a `CustomFunction` counts [the size of its arguments and result](reference.md#functions).

## Indexes

### Policy index

`build` indexes the rules of each `Policy` and the children of each `PolicySet` by the attribute values that they compare. Evaluation skips the rules and policies that can't affect the decision.

A rule or policy can be indexed if its target or condition compares a literal with an `AttributeDesignator` of type `string`, `anyURI`, `integer`, or `boolean`. An `integer` literal must fit in 64 bits:

- In a target, with the `equal` function of the type, such as `string-equal`
- In a condition, with `type-is-in`, or with `type-equal` and `type-one-and-only`, also inside `and` and `or`

A comparison with a `CustomFunction` or a custom data type isn't indexed. A `CustomFunction` can fail, and a skipped rule would hide its `Indeterminate`. The rule or policy can still be indexed by another comparison in its target, or in an `and` with the function. If that comparison is false, the result is the same whatever the function returns.

An index is built for a `Policy` or `PolicySet` with at least six such rules or children. Rules and policies that don't fit in the [size limit](reference.md#limits) are evaluated without it.

The decision, status, obligations, `outcome.covered_error`, and `outcome.policies` are the same with and without the index. `outcome.steps` is lower, because skipped rules and policies aren't counted.

### Attribute index

An attribute with 32 or more values gets a hash index at the fifth search in one decision, or after 16 searches of the same `Request`. The index is stored in the `Request`. To benefit from it across decisions, pass the same `Request` instead of a clone, which starts without the index. Custom data types have no attribute index, because `CustomDataType` has no hash.

[Benchmarks](speed.md) has the measurements, and [Speed improvements](speed-improvements.md) describes both indexes.
