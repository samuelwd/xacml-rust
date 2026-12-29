# Speed improvements

Each optimization in xacml-rust, with its cost and the test that guards it. [Benchmarks](speed.md) compares the current version with AuthzForce Core. Source files are in `crates/xacml-rust/src`, and paths that start with `tests/it` are in `crates/xacml-rust`.

| Optimization | Technique | Helps with |
|---|---|---|
| [Policy index](#policy-index) | Inverted index from attribute values to rules and policies | Many rules or policies that compare with a fixed value |
| [Large bags in the policy index](#large-bags-in-the-policy-index) | Bloom filter, and lookups in the opposite direction | Thousands of groups and many small policy sets |
| [Hash index for large bags](#hash-index-for-large-bags) | Hash table built on demand | Bags of 32 or more values that are searched repeatedly |
| [Single-pass XML parser](#single-pass-xml-parser) | Parsing without a document tree | XML requests without `<Content>` |
| [One lookup per attribute](#one-lookup-per-attribute) | Hash table keyed by `AttributeId` | Every request |
| [Inline short strings](#inline-short-strings) | Small-string optimization | Strings of up to 22 bytes |
| [JSON strings without escapes](#json-strings-without-escapes) | One scan instead of two parses | JSON requests with arrays of strings |
| [Type check after storing a bag](#type-check-after-storing-a-bag) | Bulk insert, then one type check | Bags with one data type |
| [Shared attributes in multiple decisions](#shared-attributes-in-multiple-decisions) | References instead of copies, and a hash map of categories | Multiple Decision Profile requests |
| [Randomly keyed hashes](#randomly-keyed-hashes) | Hash with a random key | Policies that are built to cause hash collisions |

## Measured gains

Median time to build a request and evaluate it. "Before" is an unpublished version without the optimizations on this page:

| Case | Before | Current version | Speedup |
|---|---|---|---|
| `team-permit` | 1.10 µs | 0.66 µs | 1.6x |
| `team-deny` | 0.90 µs | 0.63 µs | 1.4x |
| `bag-10000` | 481 µs | 63.3 µs | 7.5x |
| `policies-1000` | 48.9 µs | 0.86 µs | 56.8x |
| `teams-1000x1000` | 305 µs | 15.2 µs | 20.0x |

Median time to parse the same request from XML and evaluate it:

| Case | Before | Current version | Speedup |
|---|---|---|---|
| `team-permit` | 6.75 µs | 1.27 µs | 5.3x |
| `team-deny` | 5.83 µs | 1.15 µs | 5.0x |
| `bag-10000` | 3.84 ms | 245 µs | 15.6x |
| `policies-1000` | 55.4 µs | 1.47 µs | 37.6x |
| `teams-1000x1000` | 646 µs | 34.1 µs | 18.9x |

The current version also has the [limits](#overhead-of-the-limits), which cost part of the gain. "Before" was measured on December 24, 2026, and the current version on December 25, on the same machine with the same [method](speed.md#method-without-http). [Benchmarks](speed.md) describes the [cases](speed.md#cases) and has all figures of the current version.

### Gains by optimization

Speedup from one group of changes alone, measured with two versions in the same run and rounded down. Two measurements were 1% slower:

| Change | Case | Evaluate, reused `Request` | Build and evaluate | Parse XML and evaluate |
|---|---|---|---|---|
| [Policy index](#policy-index) | `team-permit` | 1.1x | 1.0x | 1% slower |
|  | `team-deny` | 1.1x | 1.0x | 1.0x |
|  | `bag-10000` | 1% slower | 1.0x | 1.0x |
|  | `policies-1000` | 101x | 39.6x | 8.0x |
|  | `teams-1000x1000` | 28.0x | 5.2x | 1.7x |
| Request handling | `team-permit` | 1.4x | 1.8x | 5.6x |
|  | `team-deny` | 1.4x | 1.6x | 5.3x |
|  | `bag-10000` | 150x | 4.6x | 13.8x |
|  | `policies-1000` | 1.6x | 1.3x | 1.5x |
|  | `teams-1000x1000` | 1.4x | 1.3x | 2.5x |

"Request handling" is four changes that were measured only as a group: the [hash index for large bags](#hash-index-for-large-bags), [inline short strings](#inline-short-strings), [one lookup per attribute](#one-lookup-per-attribute), and the [single-pass XML parser](#single-pass-xml-parser).

None of the changes targets the benchmark case `slow`, which makes 100 million comparisons in one condition.

## Policy index

Evaluation used to visit every rule and policy. With 1,000 policies for 1,000 documents, 999 of the visits ended in `NotApplicable`.

`build` now creates an inverted index: for each attribute, a hash table from the values that targets and conditions compare with to the rules and policies that compare with them. Evaluation looks up the request's values in it, and evaluates the matches in full and in document order, as `first-applicable` and the `ordered-` algorithms require.

A rule or policy is skipped only if the specification proves its result for this request: `NotApplicable`, or a default decision without obligations that another policy already returns. It's never skipped if it could be `Indeterminate`, for example because a `MustBePresent` attribute is missing, or because an `AttributeProvider` failed or hasn't been called yet. The comments in `guard.rs` cite the section for each case.

This made `policies-1000` 39.6 times as fast and `teams-1000x1000` 5.2 times as fast, including building the request. Loading them takes 8% and 29% longer. The implementation is about 1,000 lines, in `guard.rs` and `policy_index.rs`. `Outcome::steps` counts only what was evaluated, so it dropped from 3,011 to 17 for `policies-1000`.

The index isn't used, or doesn't help, if:

- A `Policy` has fewer than six rules that can be indexed, or a `PolicySet` fewer than six such children.
- The comparison isn't `equal` with a literal `string`, `anyURI`, `integer`, or `boolean`. Other match functions, attribute selectors, variables, dates, times, durations, doubles, binary values, and names aren't indexed.
- One target has more than 1,024 values.
- The first rule or policy already decides the result. The index lookup is then wasted.

Tests in `tests/it/differential.rs`:

- `no_quick_way_changes_an_answer` compares generated policies with and without the index.
- `a_default_decision_counts_only_where_the_target_is_empty` covers default decisions.

The conformance program also runs every OASIS case with the index forced on wherever it's possible, and with it off.

### Large bags in the policy index

A subject with 10,000 groups, evaluated against many small policy sets that each compare with a few groups, caused 10,000 hash lookups per policy set. Two changes avoid that:

- A Bloom filter with one hash function rejects most values before the hash lookup. It can return false positives, but no false negatives. It uses at least 16 bits for each string in the index.
- After an evaluation has scanned a large bag often enough, a policy set with few values looks up its own values in the [bag's hash index](#hash-index-for-large-bags) instead of looking up the bag's values in the policy index.

Both directions compare by the same rules as the `equal` function. The gain wasn't measured separately. It's part of [Measured gains](#measured-gains), as is the [type check after storing a bag](#type-check-after-storing-a-bag).

`a_filter_never_denies_a_text_it_was_given` and `keys_and_filters_are_equal_where_the_type_says_so` in `policy_index.rs` test the filter. `a_long_bag_is_searched_for_the_few_values_of_each_policy` in `tests/it/differential.rs` tests the opposite direction.

## Hash index for large bags

Functions such as `string-is-in` search a bag for a value. Before this change, the hash table for that was rebuilt in each evaluation, and existed only for `string` and `anyURI`. An evaluation with few searches scanned the bag linearly, even if the same `Request` was evaluated again and again. Set functions such as `type-subset` compared every pair of values.

A bag of any data type now gets an open-addressing hash table at the fifth search in one evaluation, or after 16 searches over the lifetime of the `Request`. The `Request` keeps the table for later evaluations, and set functions use it too. The hash only finds candidates. The `equal` function of the data type decides whether they match.

Together with the other request-handling changes, this made a reused `Request` with 10,000 values 150 times as fast. A small reused `Request` got only 1.4 times as fast from the same group, so most of the gain for `bag-10000` comes from this table.

The table for 10,000 values takes 131 KB for the lifetime of the `Request`. Its hash has a random key to prevent hash flooding, which makes it slower than an unkeyed hash. There's no gain for bags with fewer than 32 values, or for a `Request` that's evaluated once with only a few searches. `Request::clone` doesn't copy the table.

Tests in `bag_index/tests.rs`:

- `an_index_finds_what_reading_through_finds`, `what_is_the_same_hashes_the_same`, and `bags_compare_as_reading_through_has_it` compare the table with a linear scan.
- `searches_count_the_same_whatever_was_kept` checks that a table from an earlier evaluation doesn't change the step at which `BudgetExceeded` is returned.

## Single-pass XML parser

`Request::from_xml` used to build a document tree and then convert it, which took far longer than evaluating a small request. `quick.rs` now parses plain requests in one pass without a tree. When it finds anything that it doesn't support, it stops, and the full parser starts again from the beginning.

The single-pass parser never rejects a request, so every error and error message comes from the full parser. It passes any request that exceeds a limit to the full parser too.

An earlier run on the same machine isolates the gain. At that time, the namespace prefix `ns2` forced the full parser:

| Case | Single-pass parser, no prefix | Full parser, `ns2` prefix |
|---|---|---|
| `team-permit` | 1.23 µs | 7.55 µs |
| `bag-10000` | 285 µs | 4,233 µs |

These requests fall back to the full parser:

- Requests with `<Content>`, which take about as long as before
- Requests with a DTD, CDATA, or comments inside `<Request>`
- Requests that declare a namespace on an element inside `<Request>`

A request that falls back near its end is parsed almost twice. Of the 567 documents with a request in the OASIS suite and this project's own cases, 540 don't fall back.

The cost is about 450 lines that must agree with the full parser. `changed_requests_are_read_alike` in `quick/tests.rs` mutates 60,000 requests, and checks that the full parser returns the same `Request` for each one that the single-pass parser accepts. `limits_are_the_same` compares both parsers at the limits. The `decide` [fuzz target](../fuzz/README.md) and the conformance program compare them too.

### Namespace prefixes

Many XML libraries write `<ns2:Request>` instead of `<Request>`. The single-pass parser first accepted only prefixes made of letters. It now accepts any ASCII name, such as `ns2` or `xacml-context`. Prefixes with other characters fall back to the full parser.

Parsing and evaluating `bag-10000` with a prefix went from 4.23 ms, in the earlier run above, to 0.27 ms. `a_prefix_may_be_any_name` in `quick/tests.rs` checks which prefixes are accepted, and `changed_requests_are_read_alike` also mutates prefixed requests.

## One lookup per attribute

Matching a request attribute with the policies' designators took three lookups: by category, by `AttributeId`, and by both with the data type. It now takes one, by `AttributeId`. The category, data type, and issuer are then compared with each designator that has that `AttributeId`, as section 7.3.4 of the [core specification](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html) requires.

The gain is part of "Request handling" in [Gains by optimization](#gains-by-optimization) and wasn't measured separately. Each `Pdp` stores one table. The comparisons are linear in the number of designators with the same `AttributeId`, so there's no gain if policies use one `AttributeId` in very many categories.

`each_slot_has_the_values_that_were_asked_for` in `context/tests.rs` checks 3,000 generated requests against values worked out from the text of the specification.

## Inline short strings

Each string value used to be a heap allocation, so a request with 10,000 values made 10,000 of them. `Text` stores up to 22 bytes inline, and the standard category and attribute identifiers that nearly every request has are never copied. Longer strings are still allocated.

Peak memory for `bag-10000` went from 7.5 to 5.2 MiB with this change. [Benchmarks](speed.md#peak-memory) has the value of the current version. The time wasn't measured separately. The cost is in the public API, which uses [`Text`](https://docs.rs/xacml-rust) instead of `String`.

`a_text_of_any_length_and_kind_is_itself` in `text.rs` compares `Text` with `str` for every length from 0 to 59 bytes, and for strings with several Unicode spellings.

## JSON strings without escapes

A `Value` array used to be split into its elements first. Then each string was parsed again, and each of its characters was checked, because XML can't contain all of them. An array of strings without escapes is now read in one scan, which stops at `"`, `\`, control characters, and the byte `0xEF`, with which U+FFFE and U+FFFF begin. All other values are parsed as before, and the characters of a string are checked one by one only if it contains that byte or a control character.

Median time to parse a JSON request and evaluate it, with both versions in the same run:

| Case | Before | After | Speedup |
|---|---|---|---|
| `team-permit` | 3.93 µs | 2.90 µs | 1.3x |
| `team-deny` | 3.32 µs | 2.60 µs | 1.2x |
| `bag-10000` | 1.68 ms | 616 µs | 2.7x |
| `policies-1000` | 4.07 µs | 3.08 µs | 1.3x |
| `teams-1000x1000` | 171 µs | 72.2 µs | 2.3x |

An array with one escape, number, or Boolean is parsed as before, and the strings in front of it are read twice.

`a_string_is_text` in `tests/it/json.rs` compares arrays with and without escapes, and checks that invalid arrays and characters are rejected. The `json` [fuzz target](../fuzz/README.md) compares JSON requests with the same requests in XML.

## Type check after storing a bag

Building a request used to check the data type of each value before storing it. It now stores the whole list, checks that all the values have the same type, and splits the list by type only if they don't. The resulting bags and their order are the same.

The gain is part of [Measured gains](#measured-gains) and wasn't measured separately. A list with mixed types is stored twice, and a single value gains nothing. `a_list_of_any_types_is_told_apart` and `values_of_two_types_are_two_attributes` in `request.rs` test the split.

## Shared attributes in multiple decisions

A [Multiple Decision Profile](https://docs.oasis-open.org/xacml/3.0/multiple/v1.0/xacml-3.0-multiple-v1.0.html) request can ask for up to 1,000 decisions. Each decision used to copy every `<Attributes>` element that it changed, with all its values. For 1,000 decisions on a request with 20,000 values, that took 632 MB. Finding repeated categories compared each `<Attributes>` element with all the ones before it, which is quadratic.

Each decision now references the original request and stores only the attributes that differ, so the values aren't copied. A hash map finds repeated categories in linear time. The decisions and their order still follow section 5 of the profile.

In exchange, each decision after the first counts steps for the attributes that it reads. A request can therefore return `BudgetExceeded` where it didn't before. Requests for one decision gain nothing.

`a_decision_about_each_node_copies_no_values` and `very_many_groups_are_read_through_once` in `tests/it/stopping.rs` check the memory and time, and `a_thousand_decisions_are_made_and_no_more` in `tests/it/many.rs` checks the limit.

## Randomly keyed hashes

The policy index used an unkeyed hash, so a policy author could choose strings that all collide and make every lookup a linear scan. Each index now has its own random key, and loading a policy with many such strings no longer takes quadratic time.

Neither the gain nor the time to generate the key, once per index, was measured on the benchmark machine. Policies without crafted collisions gain nothing.

The case `names chosen to collide` in `tests/it/costs.rs` loads 20,000 colliding strings and sends 20,000 more in a request.

## Overhead of the limits

xacml-rust has [limits](security.md#protections) on requests and policies that could take gigabytes of memory or many seconds. Their effect on the version that introduced them, measured with the version before it in one run on December 24, 2026:

| Measurement | Change |
|---|---|
| Build a request and evaluate it | 1% to 9% slower |
| Parse an XML request and evaluate it | 14% faster to 19% slower |
| Load `policies-1000` | 20% slower (8.09 to 9.73 ms) |
| Load `teams-1000x1000` | 14% slower (6.63 to 7.58 ms) |

Three checks run for every policy and request, even if you raise the limits:

- Before a document is parsed, a scan of its tags counts attributes and namespaces.
- Each evaluation checks whether the request asks for multiple decisions.
- Each string is checked for characters outside ASCII, because only those strings need [Unicode normalization](security.md#unicode-normalization).

The figures already include three changes that reduced the overhead: smaller error values in results, a tag scan that reads eight bytes at a time, and faster deallocation of short strings.
