# Guide

- [Load policies](#load-policies)
- [Build a request](#build-a-request)
- [Evaluate a request](#evaluate-a-request)
- [Enforce obligations](#enforce-obligations)
- [Evaluate XACML/XML requests](#evaluate-xacmlxml-requests)
- [Evaluate XACML/JSON requests](#evaluate-xacmljson-requests)
- [Resolve attributes with a PIP](#resolve-attributes-with-a-pip)
- [Compare with the current time](#compare-with-the-current-time)
- [Add a function](#add-a-function)
- [Add a data type](#add-a-data-type)
- [Request multiple decisions](#request-multiple-decisions)
- [Set limits](#set-limits)
- [Use the command line](#use-the-command-line)
- [Test the integration](#test-the-integration)
- [Troubleshooting](#troubleshooting)

The examples use this policy, `crates/xacml-rust/tests/data/team.xml`:

```xml
<Policy xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" PolicyId="urn:example:team-policy" Version="1.0"
        RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit">
  <Description>The payments team may read.</Description>
  <Target/>
  <Rule RuleId="read" Effect="Permit">
    <Target>
      <AnyOf><AllOf>
        <Match MatchId="urn:oasis:names:tc:xacml:1.0:function:string-equal">
          <AttributeValue DataType="http://www.w3.org/2001/XMLSchema#string">read</AttributeValue>
          <AttributeDesignator Category="urn:oasis:names:tc:xacml:3.0:attribute-category:action"
              AttributeId="urn:oasis:names:tc:xacml:1.0:action:action-id"
              DataType="http://www.w3.org/2001/XMLSchema#string" MustBePresent="false"/>
        </Match>
      </AllOf></AnyOf>
    </Target>
    <Condition>
      <Apply FunctionId="urn:oasis:names:tc:xacml:1.0:function:string-is-in">
        <AttributeValue DataType="http://www.w3.org/2001/XMLSchema#string">payments</AttributeValue>
        <AttributeDesignator Category="urn:oasis:names:tc:xacml:1.0:subject-category:access-subject"
            AttributeId="urn:example:team" DataType="http://www.w3.org/2001/XMLSchema#string"
            MustBePresent="false"/>
      </Apply>
    </Condition>
  </Rule>
</Policy>
```

## Load policies

### One policy

```rust
use xacml_rust::{LoadError, Pdp};

fn load(policy_xml: String) -> Result<Pdp, LoadError> {
    Pdp::builder().root(policy_xml).build()
}

let policy_xml = std::fs::read_to_string("tests/data/team.xml").unwrap();
assert!(load(policy_xml).is_ok());
```

`build` returns a [`LoadError`](reference.md#load-errors) if any document is invalid.

### Several root policies

Add each `Policy` or `PolicySet` with `root`, and set the policy-combining algorithm with `combine_roots`:

```rust
use xacml_rust::{Combining, Pdp};

let one = std::fs::read_to_string("tests/data/team.xml").unwrap();
let two = one.replace("payments", "support");
let pdp = Pdp::builder().root(one).root(two).combine_roots(Combining::DenyOverrides).build();
assert!(pdp.is_ok());
```

### Policy references

Add the policies that [`<PolicyIdReference>`](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047116) and [`<PolicySetIdReference>`](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047115) name with `reference`:

```rust
use xacml_rust::Pdp;

let set = r#"
<PolicySet xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" PolicySetId="all" Version="1.0"
    PolicyCombiningAlgId="urn:oasis:names:tc:xacml:3.0:policy-combining-algorithm:deny-overrides">
  <Target/>
  <PolicyIdReference>urn:example:team-policy</PolicyIdReference>
</PolicySet>"#;
let team = std::fs::read_to_string("tests/data/team.xml").unwrap();
let pdp = Pdp::builder().root(set).reference(team).build();
assert!(pdp.is_ok());
```

- References don't resolve to `root` policies or to policies nested in a `PolicySet`.
- If several versions match `Version`, `EarliestVersion`, and `LatestVersion`, the newest is used.
- `build` returns a `LoadError` for a reference with no match, a circular reference, or two `reference` policies with the same ID and version. To load policies with broken references, see [`broken_references`](reference.md#settings).

### Policies from a folder

`PolicyFolder` reads root policies from `*.xml` in a folder, and policies for references from `*.xml` in its `references` folder:

```text
policies/
├── all.xml            PolicySet with a PolicyIdReference to urn:example:team-policy
└── references/
    └── team.xml       Policy urn:example:team-policy
```

```rust
use xacml_rust::{Pdp, PolicyFolder};

let pdp = Pdp::builder().policy_provider(PolicyFolder::new("tests/data/policies")).build();
assert!(pdp.is_ok());
```

- References resolve by the ID and version in the documents, not by file name.
- If there are several root policies, set `combine_roots`. They're evaluated in the order of their file names.
- Names that start with a dot are ignored. Any other name that doesn't end in `.xml` is a `LoadError`, because a misspelled file name could otherwise leave out a policy.
- An unreadable file, a file over `document_bytes`, a symbolic link to a file outside the folder, and two references with the same ID and version are also `LoadError`s. The message has the path.

The folder can be a mounted Kubernetes ConfigMap. For policies in `references`, mount a second ConfigMap at the folder `references`. Don't use `items`: a policy that it doesn't list is never loaded, without an error. See [Policies in Kubernetes](deployment.md#policies-in-kubernetes). A load never mixes two versions of a ConfigMap.

> **Warning:** Whoever can write to the folder controls access.

### Policies from a database

Implement `PolicyProvider`. `build` calls `policy` for each policy that a loaded document refers to:

```rust
use xacml_rust::{Limits, LookupError, PolicyProvider, PolicyReference, ProvidedPolicy};

struct Row {
    is_set: bool,
    id: String,
    version: String,
    xml: String,
    is_root: bool,
}

// Replace `rows` with a database connection.
struct Policies {
    rows: Vec<Row>,
}

impl PolicyProvider for Policies {
    // SELECT id, version, xml FROM policies WHERE is_set = $1 AND id = $2
    fn policy(&self, wanted: &PolicyReference) -> Result<Option<ProvidedPolicy>, LookupError> {
        let rows: Vec<&Row> =
            self.rows.iter().filter(|row| row.is_set == wanted.is_set && row.id == wanted.id.as_str()).collect();
        // The newest version that the reference accepts. 1.10 is newer than 1.9.
        let newest = wanted.newest(rows.iter().map(|row| row.version.as_str()))?;
        let found = rows.iter().find(|row| Some(row.version.as_str()) == newest);
        // `with_source` sets the name of the document in a LoadError.
        Ok(found.map(|row| ProvidedPolicy::new(&*row.xml).with_source(format!("{} {}", row.id, row.version))))
    }

    // Optional: root policies, in addition to those added with `root`.
    // SELECT xml FROM policies WHERE is_root
    fn roots(&self, _limits: &Limits) -> Result<Vec<ProvidedPolicy>, LookupError> {
        Ok(self.rows.iter().filter(|row| row.is_root).map(|row| row.xml.as_str().into()).collect())
    }
}
```

| `policy` returns | Result |
|---|---|
| `Ok(Some(policy))` | The policy is loaded, and its references are resolved the same way. |
| `Ok(None)` | The reference is broken, as if the policy wasn't added with `reference`. See [`broken_references`](reference.md#settings). |
| `Err(LookupError)` | `build` returns a `LoadError` of kind `Provider`, also with `BrokenReferences::Indeterminate`. |
| A policy with another ID, or a version that the reference doesn't accept | The same |

- `policy` is called once per build for each combination of element, ID, and version attributes. An evaluation never calls it.
- `policy` isn't called for an ID that was added with `reference`, even if no version of it matches. A provider can't replace such a policy with a newer version.
- `roots` is the first call of each build. To read all policies from the same state of the database, take a snapshot there.
- Set a timeout on database and network calls.

### Reload policies

A `Pdp` is immutable. `ReloadablePdp` builds a new one from the same `PdpBuilder` and replaces the current one:

```rust
use xacml_rust::{Pdp, PolicyFolder, ReloadablePdp, Request};

let folder = PolicyFolder::new("tests/data/policies");
let policies = ReloadablePdp::new(Pdp::builder().policy_provider(folder)).unwrap();

// For each request, in any thread:
let pdp = policies.current();
assert!(pdp.decide(&Request::new()).is_ok());

// After the policies change:
if let Err(error) = policies.reload() {
    eprintln!("reload failed, and the current policies stay in use: {error}");
}
```

- `reload` calls the `PolicyProvider` again for all policies. Documents added with `root` and `reference` stay the same, as do custom functions and data types.
- All policies change at the same time. Decisions in progress finish with the old ones and don't wait.
- A failed reload returns the `LoadError` and changes nothing. Log it, because the PDP continues with the old policies.
- Call `current` for each request. A stored `Arc<Pdp>` keeps the old policies in use and in memory.
- `ReloadablePdp` doesn't watch for changes. Call `reload` on a timer, on a signal, or when your policy store sends a notification.

## Build a request

```rust
use xacml_rust::{Request, Value, category};

let request = Request::new()
    .with(category::SUBJECT, "urn:example:team", ["payments", "support"].map(Value::string))
    .with(category::ACTION, "urn:oasis:names:tc:xacml:1.0:action:action-id", [Value::string("read")]);
```

An `AttributeDesignator` matches on `Category`, `AttributeId`, and `DataType`, and on `Issuer` if it has one ([section 7.3.4](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047177)). `Value::string("5")` doesn't match a designator for `integer`. Use `Value::from(5)`.

`Value::parse` creates a value from its XML text, for example `Value::parse(DataType::Date, "2026-12-24")`.

To set `Issuer` or `IncludeInResult`, build the `Attribute`:

```rust
use xacml_rust::{Attribute, Attributes, Request, Value, category};

let mut team = Attribute::new("urn:example:team", vec![Value::string("payments")]).unwrap();
team.issuer = Some("urn:example:directory".into());
team.include_in_result = true;

let mut subject = Attributes::new(category::SUBJECT);
subject.attributes.push(team);

let mut request = Request::new();
request.groups.push(subject);
```

`<Content>` and `xpathExpression` values are available only in requests parsed from XML or JSON.

> **Warning:** Attributes and issuers in a request aren't verified. Authenticate the subject and get its attributes from a trusted source before you call `decide`.

## Evaluate a request

```rust
use xacml_rust::{Pdp, Request, Value, category};

fn is_granted(pdp: &Pdp, request: &Request) -> bool {
    match pdp.decide(request) {
        // This PEP has no obligation handlers, so a Permit with obligations is a denial.
        Ok(outcome) if outcome.is_unconditional_permit() => true,
        Ok(outcome) => {
            eprintln!("denied: {:?} {}", outcome.decision, outcome.status.message);
            false
        }
        Err(budget_exceeded) => {
            eprintln!("denied: {budget_exceeded}");
            false
        }
    }
}

let policy = std::fs::read_to_string("tests/data/team.xml").unwrap();
let pdp = Pdp::builder().root(policy).build().unwrap();
let from = |team| {
    Request::new()
        .with(category::SUBJECT, "urn:example:team", [Value::string(team)])
        .with(category::ACTION, "urn:oasis:names:tc:xacml:1.0:action:action-id", [Value::string("read")])
};
assert!(is_granted(&pdp, &from("payments")));
assert!(!is_granted(&pdp, &from("sales")));
```

Deny access for `Deny`, `NotApplicable`, `Indeterminate`, and `Err(BudgetExceeded)`, as a [deny-biased PEP](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047171) does.

> **Warning:** `status.message` and [`covered_error.message`](#deny-access-after-any-error) can contain values from the policy, the request, and `LookupError`. Log them, but don't return them to the client.

### Deny access after any error

A combining algorithm can return a decision although a rule or policy failed. For example, `permit-unless-deny` returns `Permit` when a `Deny` rule needs an attribute that's missing. `outcome.covered_error` has the first error that the decision doesn't show. To deny access after such an error, check it too:

```rust
use xacml_rust::Outcome;

fn is_granted(outcome: &Outcome) -> bool {
    if let Some(error) = &outcome.covered_error {
        eprintln!("a rule or policy failed: {} {}", error.code.uri(), error.message);
        return false;
    }
    outcome.is_unconditional_permit()
}
```

It's `Some` if a rule, `Policy`, or `PolicySet` was evaluated to `Indeterminate`, whatever the cause: its target, condition, variables, obligations, or advice, a failed `AttributeProvider`, or a broken policy reference. For an `Indeterminate` decision it's `None`, because `outcome.status` has the error. The decision and the other fields don't depend on it.

If several failed, it's the error of the rule or policy that became `Indeterminate` first, which isn't always the first error inside that rule or policy.

An algorithm that stops early doesn't find the errors in the rules that follow. With these algorithms, the order of the rules decides whether an error is found beside a `Permit`:

| Algorithm | Before it returns `Permit` |
|---|---|
| `deny-overrides`, `permit-unless-deny` | Every rule or policy is evaluated |
| `only-one-applicable` | Every target is evaluated, and the policy that applies |
| `permit-overrides`, `deny-unless-permit`, `first-applicable` | Evaluation stops at the first `Permit`, so an error after it isn't found |

To find every error before a `Permit`, use only algorithms of the first two rows, also in nested policies. `deny-overrides` and `permit-unless-deny` stop at the first `Deny`, so an error after a `Deny` isn't found.

`covered_error` also doesn't report an error inside a target or condition whose result is the same without it, because the rule or policy isn't `Indeterminate` then. The same applies to the target of a policy that fails when no rule of the policy applies. For example:

- **`or`, `and`, `n-of`:** One argument of `or` fails and another is true, one argument of `and` fails and another is false, or the arguments of `n-of` that don't fail already decide its result.
- **Higher-order functions:** `any-of-any` with `string-regexp-match` gets an invalid pattern, and another pattern matches.
- **`AllOf` and `AnyOf`:** One `AllOf` of an `AnyOf` needs a missing attribute and another matches, or one part of a target fails and another part doesn't match.
- **`Match`:** The function fails for one value of the attribute and is true for another.

The [policy index](concepts.md#policy-index) never skips a rule or policy that would be `Indeterminate`, so the report is the same with and without it.

`Response::to_xml` and `Response::to_json` don't write `covered_error`. With `CombinedDecision="true"`, it's the first of all the decisions.

## Enforce obligations

Deny access if a `Permit` has an obligation that the PEP doesn't recognize or can't fulfill ([section 7.18](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047195)):

```rust
use xacml_rust::{Decision, Outcome};

fn enforce(outcome: &Outcome) -> bool {
    if outcome.decision != Decision::Permit {
        return false;
    }
    outcome.obligations.iter().all(|obligation| match obligation.id.as_str() {
        "urn:example:record-access" => {
            for argument in &obligation.assignments {
                println!("{} = {}", argument.id, argument.value);
            }
            true
        }
        _ => false,
    })
}
```

A `Deny` can also have obligations. Fulfill the ones that you recognize, and deny access even if one fails.

Advice is in `outcome.advice`. The PEP can ignore it.

## Evaluate XACML/XML requests

`respond_to_xml` parses and evaluates a [`<Request>`](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047147), and `to_xml` serializes the [`<Response>`](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047152):

```rust
use xacml_rust::{Decision, Pdp};

let policy = std::fs::read_to_string("tests/data/team.xml").unwrap();
let pdp = Pdp::builder().root(policy).build().unwrap();
let request = r#"
<Request xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" ReturnPolicyIdList="false" CombinedDecision="false">
  <Attributes Category="urn:oasis:names:tc:xacml:1.0:subject-category:access-subject">
    <Attribute AttributeId="urn:example:team" IncludeInResult="false">
      <AttributeValue DataType="http://www.w3.org/2001/XMLSchema#string">payments</AttributeValue>
    </Attribute>
  </Attributes>
  <Attributes Category="urn:oasis:names:tc:xacml:3.0:attribute-category:action">
    <Attribute AttributeId="urn:oasis:names:tc:xacml:1.0:action:action-id" IncludeInResult="false">
      <AttributeValue DataType="http://www.w3.org/2001/XMLSchema#string">read</AttributeValue>
    </Attribute>
  </Attributes>
</Request>"#;
let response = pdp.respond_to_xml(request).unwrap();
assert!(response.to_xml().unwrap().contains("<Decision>Permit</Decision>"));
assert!(response.single().unwrap().is_unconditional_permit());

// A parse error is an Indeterminate result, not an Err.
let response = pdp.respond_to_xml("not XML").unwrap();
assert_eq!(response.single().unwrap().decision, Decision::Indeterminate);
```

> **Warning:** The client controls how many decisions the XML asks for. If you expect one, call `response.single()`, which returns `NotOneResult` for any other number. Don't read `results[0]`.

To inspect or change a request before evaluation, parse it with `pdp.request_from_xml(xml)`, and then call `decide` or `respond`.

## Evaluate XACML/JSON requests

Enable the Cargo feature `json`:

```toml
[dependencies]
xacml-rust = { version = "0.1", features = ["json"] }
```

`respond_to_json` parses and evaluates a [`Request` object](https://docs.oasis-open.org/xacml/xacml-json-http/v1.1/os/xacml-json-http-v1.1-os.html#_Toc519685139) of the JSON Profile, and `to_json` serializes the [`Response`](https://docs.oasis-open.org/xacml/xacml-json-http/v1.1/os/xacml-json-http-v1.1-os.html#_Toc5116223):

```rust
use xacml_rust::{Decision, Pdp};

let policy = std::fs::read_to_string("tests/data/team.xml").unwrap();
let pdp = Pdp::builder().root(policy).build().unwrap();
let request = r#"
{"Request": {
  "AccessSubject": [{
    "Attribute": [{"AttributeId": "urn:example:team", "Value": ["payments", "support"]}]
  }],
  "Action": [{
    "Attribute": [{"AttributeId": "urn:oasis:names:tc:xacml:1.0:action:action-id", "Value": "read"}]
  }]
}}"#;
let response = pdp.respond_to_json(request).unwrap();
assert!(response.to_json().unwrap().starts_with(r#"{"Response":[{"Decision":"Permit""#));
assert!(response.single().unwrap().is_unconditional_permit());

// A parse error is an Indeterminate result, not an Err.
let response = pdp.respond_to_json("{").unwrap();
assert_eq!(response.single().unwrap().decision, Decision::Indeterminate);
```

Set `DataType` for every value that isn't a string, Boolean, `integer`, or `double`. Without it, a date is a `string`, and an `AttributeDesignator` for `date` doesn't find it:

```rust
use xacml_rust::{DataType, Limits, Request};

let request = r#"
{"Request": {"Resource": [{
  "Attribute": [
    {"AttributeId": "due", "DataType": "date", "Value": "2026-12-24"},
    {"AttributeId": "amount", "Value": 12.5},
    {"AttributeId": "paid", "Value": false}
  ]
}]}}"#;
let request = Request::from_json(request, &Limits::requests()).unwrap();
let types: Vec<DataType> = request.groups[0].attributes.iter().map(|one| one.data_type()).collect();
assert_eq!(types, [DataType::Date, DataType::Double, DataType::Boolean]);
```

> **Warning:** The client controls how many decisions the JSON asks for, as in XML. If you expect one, call `response.single()`.

[JSON](reference.md#json) in the reference lists the inferred data types and what is rejected.

## Resolve attributes with a PIP

Implement `AttributeProvider` for attributes that aren't in the request ([section 7.3.5](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047178)):

```rust
use xacml_rust::{AttributeProvider, Decision, LookupError, MissingAttribute, Pdp, Request, Value, category};

struct Teams;

impl AttributeProvider for Teams {
    fn values(&self, wanted: &MissingAttribute) -> Result<Vec<Value>, LookupError> {
        match wanted.id.as_str() {
            "urn:example:team" => Ok(vec![Value::string("payments")]),
            _ => Ok(vec![]),
        }
    }
}

let policy = std::fs::read_to_string("tests/data/team.xml").unwrap();
let pdp = Pdp::builder().root(policy).attribute_provider(Teams).build().unwrap();
let request =
    Request::new().with(category::ACTION, "urn:oasis:names:tc:xacml:1.0:action:action-id", [Value::string("read")]);
assert_eq!(pdp.decide(&request).unwrap().decision, Decision::Permit);
```

| `values` returns | Result |
|---|---|
| `Ok` with values | The bag of the attribute |
| `Ok(vec![])` | An empty bag, or `MissingAttribute` if the policy has `MustBePresent="true"` |
| `Ok` with a value of a type other than `wanted.data_type` | `Indeterminate` with `ProcessingError` |
| `Err(LookupError)` | `Indeterminate` with `ProcessingError`. The text of the error is in `status.message`. |

- `values` is called at most once per attribute and decision, and only when the evaluation reaches the attribute. The [policy index](concepts.md#policy-index) can skip more attributes, and an `AttributeSelector` never calls it. The calls therefore don't list everything that a request lacks.
- `values` blocks the evaluating thread, and `budget` doesn't limit its time. Set a timeout on database and network calls.
- `MissingAttribute` has the category, ID, data type, and issuer, but not the request. Resolve attributes that depend on the subject or resource before you call `decide`, and add them to the request.

## Compare with the current time

`current-time`, `current-date`, and `current-dateTime` in the environment category come from the request, then the `AttributeProvider`, then the system clock in UTC ([section 10.2.5](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047231)). All decisions in one call use the same clock value.

If the client can write attributes of the request, use only the system clock. A client could otherwise choose the time that a policy compares:

```rust
use xacml_rust::{CurrentTime, Pdp};

let policy = std::fs::read_to_string("tests/data/team.xml").unwrap();
let pdp = Pdp::builder().root(policy).current_time(CurrentTime::System).build();
assert!(pdp.is_ok());
```

With `CurrentTime::System`:

| Source | Result |
|---|---|
| `AttributeDesignator` without `Issuer` | The system clock. The request and the `AttributeProvider` aren't used. The bag is empty for another data type, such as a `current-time` of type `string`. |
| `AttributeDesignator` with an `Issuer` | The attribute of that issuer in the request, then the `AttributeProvider`. Never the system clock. |
| `AttributeSelector` on `<Content>` | The `<Content>` of the request |
| `outcome.attributes` | Leaves out the three attributes, also with an `Issuer`, so it never has a time that the decision didn't use |

> **Warning:** The `Issuer` in a request isn't verified, and `CurrentTime::System` doesn't change `<Content>`. A policy that reads the time from either still trusts the client.

> **Note:** Write the time zone in policy values: `09:00:00Z`, not `09:00:00`. An ordering function such as `time-greater-than` returns `Indeterminate` if only one of two `time` values has a time zone. [`time-in-range`](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047247) applies the time zone of its first argument instead.

## Add a function

Implement `CustomFunction` for a function that XACML doesn't have ([section A.3.17](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047256)). This policy denies a sign-in with a risk score over 0.8:

```rust
use xacml_rust::{
    Arguments, CustomFunction, DataType, Decision, ExpressionType, ExpressionValue, FunctionError, Pdp, Request,
    Value, category,
};

/// The risk score of a sign-in, from the country and the number of failed attempts.
struct RiskScore;

impl CustomFunction for RiskScore {
    fn identifier(&self) -> &str {
        "urn:example:function:risk-score"
    }

    fn parameters(&self) -> Vec<ExpressionType> {
        vec![DataType::String.into(), DataType::Integer.into()]
    }

    fn result(&self) -> ExpressionType {
        DataType::Double.into()
    }

    fn call(&self, arguments: &Arguments<'_>) -> Result<ExpressionValue, FunctionError> {
        let country = arguments.string(0)?;
        let failures = arguments.integer(1)?.to_i64().filter(|count| *count >= 0).ok_or("invalid number of attempts")?;
        let score = if country == "CA" { 0.1 } else { 0.4 } + 0.2 * failures as f64;
        Ok(score.into())
    }
}

let policy = r#"
<Policy xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" PolicyId="sign-in" Version="1.0"
    RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-overrides">
  <Target/>
  <Rule RuleId="risk" Effect="Deny">
    <Condition>
      <Apply FunctionId="urn:oasis:names:tc:xacml:1.0:function:double-greater-than">
        <Apply FunctionId="urn:example:function:risk-score">
          <Apply FunctionId="urn:oasis:names:tc:xacml:1.0:function:string-one-and-only">
            <AttributeDesignator Category="urn:oasis:names:tc:xacml:3.0:attribute-category:environment"
                AttributeId="country" DataType="http://www.w3.org/2001/XMLSchema#string" MustBePresent="true"/>
          </Apply>
          <Apply FunctionId="urn:oasis:names:tc:xacml:1.0:function:integer-one-and-only">
            <AttributeDesignator Category="urn:oasis:names:tc:xacml:3.0:attribute-category:environment"
                AttributeId="failures" DataType="http://www.w3.org/2001/XMLSchema#integer" MustBePresent="true"/>
          </Apply>
        </Apply>
        <AttributeValue DataType="http://www.w3.org/2001/XMLSchema#double">0.8</AttributeValue>
      </Apply>
    </Condition>
  </Rule>
  <Rule RuleId="otherwise" Effect="Permit"/>
</Policy>"#;

let pdp = Pdp::builder().root(policy).function(RiskScore).build().unwrap();
let decide = |failures: i64| {
    let request = Request::new()
        .with(category::ENVIRONMENT, "country", [Value::string("FR")])
        .with(category::ENVIRONMENT, "failures", [Value::from(failures)]);
    pdp.decide(&request).unwrap()
};
assert_eq!(decide(1).decision, Decision::Permit);
assert_eq!(decide(3).decision, Decision::Deny);

// An error of the function is Indeterminate, with its message.
let outcome = decide(-1);
assert_eq!(outcome.decision, Decision::Indeterminate);
assert_eq!(&*outcome.status.message, "the function urn:example:function:risk-score failed: invalid number of attempts");
```

| Position in a policy | Requirement |
|---|---|
| `<Apply>` | None |
| `<Function>` in a higher-order function, such as `any-of` or `map` | Takes and returns single values |
| `MatchId` of a `<Match>` | Takes two single values, and returns a single `boolean` |

- For a bag, use `ExpressionType::Bag` in `parameters` or `result`, `arguments.bag` to read it, and `ExpressionValue::Bag` to return it.
- `build` checks the arguments in a policy against `parameters`. It returns a `LoadError` of kind `Extension` if the identifier isn't an absolute URI, or is already in use, for example by a XACML function.
- If an argument is `Indeterminate`, `call` isn't called and the result is `Indeterminate`.
- `call` can run any number of times for one decision, or not at all. The result must depend only on the arguments, without side effects. For a lookup in a database, use an [`AttributeProvider`](#resolve-attributes-with-a-pip).
- `call` blocks the evaluating thread, and `budget` doesn't limit its time. `budget` counts each call and the size of its arguments and result.
- A panic in `call` isn't caught. It unwinds through `decide`, which returns no decision. The `Pdp` stays usable.

## Add a data type

Implement `CustomDataType` for the Rust type of the values. This policy permits a client in the same zone:

```rust
use std::fmt;

use xacml_rust::{CustomDataType, Decision, InvalidValue, Pdp, Request, Value, category};

/// A location, such as `us-east-1/b`.
#[derive(PartialEq)]
struct Zone {
    region: String,
    letter: char,
}

impl CustomDataType for Zone {
    const IDENTIFIER: &'static str = "urn:example:data-type:zone";
    const FUNCTION_PREFIX: &'static str = "urn:example:function:zone";

    fn parse(text: &str) -> Result<Self, InvalidValue> {
        let (region, letter) = text.trim().split_once('/').ok_or("a zone has the form region/letter")?;
        let letter = letter.parse().map_err(|_| "the part after the slash must be one letter")?;
        Ok(Zone { region: region.to_owned(), letter })
    }

    fn size(&self) -> usize {
        size_of::<Self>() + self.region.len()
    }
}

impl fmt::Display for Zone {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.region, self.letter)
    }
}

let policy = r#"
<Policy xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" PolicyId="same-zone" Version="1.0"
    RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit">
  <Target/>
  <Rule RuleId="zone" Effect="Permit">
    <Condition>
      <Apply FunctionId="urn:example:function:zone-is-in">
        <AttributeValue DataType="urn:example:data-type:zone">us-east-1/b</AttributeValue>
        <AttributeDesignator Category="urn:oasis:names:tc:xacml:1.0:subject-category:access-subject"
            AttributeId="zone" DataType="urn:example:data-type:zone" MustBePresent="false"/>
      </Apply>
    </Condition>
  </Rule>
</Policy>"#;

let pdp = Pdp::builder().root(policy).data_type::<Zone>().build().unwrap();
let zone = Zone { region: "us-east-1".into(), letter: 'b' };
let request = Request::new().with(category::SUBJECT, "zone", [Value::custom(zone)]);
assert_eq!(pdp.decide(&request).unwrap().decision, Decision::Permit);
```

`FUNCTION_PREFIX` names the functions of the type. `urn:example:function:zone` gives:

| Functions | Section |
|---|---|
| `zone-equal` | [A.3.1](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047240) |
| `zone-one-and-only`, `zone-bag-size`, `zone-is-in`, `zone-bag` | [A.3.10](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047249) |
| `zone-intersection`, `zone-at-least-one-member-of`, `zone-union`, `zone-subset`, `zone-set-equals` | [A.3.11](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047250) |

All other functions of the type, such as an ordering, are [custom functions](#add-a-function). They read an argument with `arguments.custom::<Zone>(0)` and return `Value::custom(zone).into()`.

- `build` returns a `LoadError` if two types have the same identifier, or if `IDENTIFIER` or `FUNCTION_PREFIX` begins with `urn:oasis:names:tc:xacml:`.
- A request built in Rust with a value of a custom type that wasn't added to the `Pdp` is `Indeterminate` with `ProcessingError`. Two Rust types with the same `IDENTIFIER` are two types.
- `PartialEq` is the `equal` function. If it isn't symmetric and transitive, the set functions return wrong results.
- `parse` must accept the text that `Display` writes, because responses contain it. It gets the text with its white space.
- `size` counts toward `budget`. Override it if the value has heap memory.
- `respond_to_xml` and `respond_to_json` accept the type in requests. In JSON, the value is a string, and `DataType` is the identifier. To parse a request without evaluating it, call `pdp.request_from_xml` or `pdp.request_from_json`. `Request::from_xml` and `Request::from_json` accept only the data types of XACML.
- `Value::as_custom::<Zone>()` returns the value from an obligation or `outcome.attributes`.
- A value can only be text. An `<AttributeValue>` with child elements is invalid.

## Request multiple decisions

`respond`, `respond_to_xml`, and `respond_to_json` implement the [Multiple Decision Profile](https://docs.oasis-open.org/xacml/3.0/multiple/v1.0/xacml-3.0-multiple-v1.0.html#_Toc388943325). This request repeats the resource category:

```rust
use xacml_rust::{Attribute, Attributes, Pdp, Request, Value, category};

let policy = std::fs::read_to_string("tests/data/team.xml").unwrap();
let pdp = Pdp::builder().root(policy).build().unwrap();
let mut request = Request::new()
    .with(category::SUBJECT, "urn:example:team", [Value::string("payments")])
    .with(category::ACTION, "urn:oasis:names:tc:xacml:1.0:action:action-id", [Value::string("read")]);
for id in ["invoice-1", "invoice-2"] {
    let id = vec![Value::string(id)];
    let mut resource = Attributes::new(category::RESOURCE);
    resource.attributes.push(Attribute::new("urn:oasis:names:tc:xacml:1.0:resource:resource-id", id).unwrap());
    request.groups.push(resource);
}

let response = pdp.respond(&request).unwrap();
assert_eq!(response.results.len(), 2);
assert!(response.results.iter().all(|outcome| outcome.is_unconditional_permit()));
```

| Request | Decisions |
|---|---|
| [Repeated `<Attributes>` categories](https://docs.oasis-open.org/xacml/3.0/multiple/v1.0/xacml-3.0-multiple-v1.0.html#_Toc388943334) | One per combination. With several repeated categories, the last one varies fastest. |
| [`<MultiRequests>`](https://docs.oasis-open.org/xacml/3.0/multiple/v1.0/xacml-3.0-multiple-v1.0.html#_Toc388943338), or `Request::references` in Rust | One per `<RequestReference>` |
| [`multiple:content-selector`](https://docs.oasis-open.org/xacml/3.0/multiple/v1.0/xacml-3.0-multiple-v1.0.html#_Toc388943330) | One per node of `<Content>` that the XPath selects |
| [`resource:scope`](https://docs.oasis-open.org/xacml/3.0/multiple/v1.0/xacml-3.0-multiple-v1.0.html#_Toc388943326) of `Children` or `Descendants` | One for the resource, and one for each resource that `ResourceHierarchy::below` returns. They must have the data type of the resource. Set the `ResourceHierarchy` with `hierarchy`. |

- `results` is in the order of the request. To identify a result, set `include_in_result` on the resource ID and read `outcome.attributes`.
- An invalid part, such as a `<RequestReference>` to an unknown `xml:id`, makes only its own results `Indeterminate`.
- A call can make up to 1,000 decisions, which share one `budget`. For a request over 1,000, `respond` returns a single `Indeterminate`.
- `decide` returns `Indeterminate` for all of these requests. It accepts a `scope` of `Immediate`.

### See what each decision was about

`respond_with` calls a function with each result and the request that it's for, such as for an audit log. With the `pdp` and `request` of the example above:

```rust
# use xacml_rust::{Attribute, Attributes, Pdp, Request, Value, category};
# let policy = std::fs::read_to_string("tests/data/team.xml").unwrap();
# let pdp = Pdp::builder().root(policy).build().unwrap();
# let mut request = Request::new()
#     .with(category::SUBJECT, "urn:example:team", [Value::string("payments")])
#     .with(category::ACTION, "urn:oasis:names:tc:xacml:1.0:action:action-id", [Value::string("read")]);
# for id in ["invoice-1", "invoice-2"] {
#     let id = vec![Value::string(id)];
#     let mut resource = Attributes::new(category::RESOURCE);
#     resource.attributes.push(Attribute::new("urn:oasis:names:tc:xacml:1.0:resource:resource-id", id).unwrap());
#     request.groups.push(resource);
# }
let mut lines = Vec::new();
let response = pdp.respond_with(&request, |outcome, requests| {
    for (category, attribute) in requests.iter().flat_map(|request| request.attributes()) {
        if category == category::RESOURCE {
            lines.push(format!("{} {:?}", outcome.decision.name(), attribute.values()));
        }
    }
}).unwrap();
assert_eq!(lines.len(), response.results.len());
```

- The function is called once for each result, in their order, after the last decision was made.
- It can't change the response. If it panics, `respond_with` panics too and returns nothing.
- If the call exceeds `budget`, it isn't called.
- With [a combined decision](#combine-the-decisions), it's called once, with all requests that the result is for.

### Combine the decisions

With `CombinedDecision="true"`, or `Request::combined_decision` in Rust, `respond`, `respond_to_xml`, and `respond_to_json` return one result for all decisions ([section 4 of the profile](https://docs.oasis-open.org/xacml/3.0/multiple/v1.0/xacml-3.0-multiple-v1.0.html#_Toc388943342)). The result is `Permit` only if every decision is:

```rust
use xacml_rust::{Attribute, Attributes, Decision, Pdp, Request, Value, category};

let policy = std::fs::read_to_string("tests/data/team.xml").unwrap();
let pdp = Pdp::builder().root(policy).build().unwrap();
let mut request = Request::new()
    .with(category::ACTION, "urn:oasis:names:tc:xacml:1.0:action:action-id", [Value::string("read")]);
for team in ["payments", "sales"] {
    let mut subject = Attributes::new(category::SUBJECT);
    subject.attributes.push(Attribute::new("urn:example:team", vec![Value::string(team)]).unwrap());
    request.groups.push(subject);
}
request.combined_decision = true;

// Permit for payments and Deny for sales.
let combined = pdp.respond(&request).unwrap().single().unwrap();
assert_eq!(combined.decision, Decision::Indeterminate);
```

The first row that applies gives the result:

| Decisions | Combined decision | `status.code` |
|---|---|---|
| Any has obligations or advice | `Indeterminate` | `ProcessingError` |
| All are `Permit`, all are `Deny`, or all are `NotApplicable` | The same | `Ok` |
| All are `Indeterminate` | `Indeterminate` | `ProcessingError` |
| They differ | `Indeterminate` | `ProcessingError` |

- The table also applies to a request for one decision. A `Permit` with an obligation becomes `Indeterminate`.
- An invalid part of the request counts as an `Indeterminate` decision.
- `outcome.attributes` is empty, whatever `IncludeInResult` is.
- `outcome.policies` lists the policies that applied to any of the decisions, if `return_policy_ids` is set. The profile doesn't define this list. It follows [section 5.48](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047153).
- `outcome.steps` is the total of all decisions.

## Set limits

```rust
use xacml_rust::{Limits, Pdp};

let policy = std::fs::read_to_string("tests/data/team.xml").unwrap();
let mut limits = Limits::requests();
limits.document_bytes = 100_000;
let pdp = Pdp::builder().root(policy).request_limits(limits).budget(1_000_000).build();
assert!(pdp.is_ok());
```

- `request_limits` applies to XML and JSON requests, 4 MiB by default. Lower it if clients send the document.
- `limits` applies to policy documents, 16 MiB by default.
- `budget` is the number of [evaluation steps](concepts.md#evaluation-steps) per call, 10,000,000 by default. To choose a value, measure `outcome.steps` with your own requests, and set `budget` well above the maximum. For `respond`, add up the steps of all results and leave a margin, because `outcome.steps` excludes the steps that split the request.

The [reference](reference.md#limits) lists all limits and defaults.

## Use the command line

Install the `xacml-rust` program with the Cargo feature `cli`, and `json` for JSON requests:

```sh
cargo install xacml-rust --features cli,json
```

Or install it from the root of the repository:

```sh
cargo install --locked --path crates/xacml-rust --features cli,json
```

The commands below also run from there.

### Check policies

`check` prints nothing for valid policies, and exits with 0:

```sh
xacml-rust check crates/xacml-rust/tests/data/team.xml
```

For a policy that isn't valid, it prints the first error with the file and line, and exits with 2:

```sh
sed 's/#string">payments/#integer">5/' crates/xacml-rust/tests/data/team.xml > payments.xml
xacml-rust check payments.xml
```

```text
payments.xml:17: Type error: urn:oasis:names:tc:xacml:1.0:function:string-is-in: argument 1 is an integer, not a string
```

If a policy refers to others, check the whole [folder](#policies-from-a-folder), or add the other files with `--reference`:

```sh
xacml-rust check --policies crates/xacml-rust/tests/data/policies
```

### Evaluate a request

Write a `<Request>` to a file:

```sh
cat > request.xml <<'EOF'
<Request xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" ReturnPolicyIdList="false" CombinedDecision="false">
  <Attributes Category="urn:oasis:names:tc:xacml:1.0:subject-category:access-subject">
    <Attribute AttributeId="urn:example:team" IncludeInResult="false">
      <AttributeValue DataType="http://www.w3.org/2001/XMLSchema#string">payments</AttributeValue>
    </Attribute>
  </Attributes>
  <Attributes Category="urn:oasis:names:tc:xacml:3.0:attribute-category:action">
    <Attribute AttributeId="urn:oasis:names:tc:xacml:1.0:action:action-id" IncludeInResult="false">
      <AttributeValue DataType="http://www.w3.org/2001/XMLSchema#string">read</AttributeValue>
    </Attribute>
  </Attributes>
</Request>
EOF
```

`decide` prints the `<Response>`:

```sh
xacml-rust decide --policy crates/xacml-rust/tests/data/team.xml --request request.xml
```

```xml
<?xml version="1.0" encoding="UTF-8"?>
<Response xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17">
  <Result>
    <Decision>Permit</Decision>
    <Status><StatusCode Value="urn:oasis:names:tc:xacml:1.0:status:ok"/></Status>
  </Result>
</Response>
```

In a script, use the exit code. It's 0 only if every decision is `Permit` without obligations:

```sh
if xacml-rust decide --quiet --policy crates/xacml-rust/tests/data/team.xml --request - < request.xml; then
  echo "permitted"
fi
```

With `--json`, `decide` reads and prints the [JSON Profile](#evaluate-xacmljson-requests) format:

```sh
xacml-rust decide --json --policy crates/xacml-rust/tests/data/team.xml --request - <<'EOF'
{"Request": {
  "AccessSubject": [{"Attribute": [{"AttributeId": "urn:example:team", "Value": "payments"}]}],
  "Action": [{"Attribute": [{"AttributeId": "urn:oasis:names:tc:xacml:1.0:action:action-id", "Value": "read"}]}]
}}
EOF
```

`--quiet` prints only the decision. A `Permit` with obligations prints `Permit` and exits with 1.

The [reference](reference.md#command-line) lists the options and exit codes.

## Test the integration

Cover at least these cases:

1. A request that must be permitted returns `Permit`.
1. The same request with another subject or action doesn't return `Permit`.
1. `Request::new()` doesn't return `Permit`.
1. The PEP denies a `Permit` with an unknown obligation.
1. A request doesn't return `Permit` when `AttributeProvider::values` returns an error.

## Troubleshooting

### Unexpected `Deny` or `NotApplicable`

- Print the request with `{:?}`, and compare `Category`, `AttributeId`, `DataType`, and `Issuer` with the policy.
- Set `request.return_policy_ids = true`, and read `outcome.policies` for the policies that applied.
- `deny-unless-permit` turns `Indeterminate` into `Deny` with the status code `Ok`. To see the error, read [`outcome.covered_error`](#deny-access-after-any-error).

### `Indeterminate`

| `status.code` | `status.message` | Fix |
|---|---|---|
| `MissingAttribute` | `a required attribute is missing` | Add the attribute in `status.missing` to the request or the `AttributeProvider`. |
| `MissingAttribute` | `an attribute selector found nothing` | Check that the category has `<Content>`, and that `Path` selects a node in it, including the namespace. |
| `SyntaxError` | `the request was refused: ...` | Fix the XML or JSON at the line in the message, or the attribute that it names. |
| `SyntaxError` | `the request asks for more than one decision` | Call `respond` instead of `decide`. |
| `ProcessingError` | `the request was refused: ...` | The request is over a [limit](reference.md#limits), or uses an unsupported data type or XPath expression. |
| `ProcessingError` | `a time with a zone compared with one without` | Add a time zone, such as `Z`, to the `time` value in the policy. |
| `ProcessingError` | `one-and-only over a bag that does not hold one value` | The attribute is missing or has several values. Use a bag function such as `string-is-in`. |
| `ProcessingError` | `the attribute provider failed: ...` | The rest of the message is the text of the `LookupError`. |
| `ProcessingError` | `the attribute provider gave a value of another type` | Return values of the type `wanted.data_type`. |
| `ProcessingError` | `the function ... failed: ...` | The rest of the message is the text of the `FunctionError`, or says that a `CustomFunction` returned another type than `result`. |
| `ProcessingError` | `no resource hierarchy is configured` | Set a `ResourceHierarchy` with `hierarchy`. |
| `ProcessingError` | `the decisions to combine differ: ...` | Set `CombinedDecision="false"` to get each decision. |
| `ProcessingError` | `a decision has obligations or advice, which a combined decision can't have` | Set `CombinedDecision="false"`. |

### `BudgetExceeded`

Raise `budget` on a test `Pdp`, and compare `outcome.steps` with the limit.

### `LoadError`

| `kind` | Common causes |
|---|---|
| `Xml` | The document isn't well-formed, or has a DTD. |
| `Limit` | The document is over a field of `Limits`, or the policies together are over a [fixed limit](reference.md#limits). |
| `Syntax` | The root element isn't in the XACML 3.0 namespace, for example in a XACML 2.0 policy. An element has an unknown attribute, such as an annotation from a policy editor. An `AttributeSelector` or an XPath function is used without `<XPathVersion>`. There are several `root` policies and no `combine_roots`. |
| `Type` | A function has an argument of the wrong type, or a bag where it takes a single value. Wrap the designator in `string-one-and-only` or the function for its type. |
| `Unsupported` | The function, data type, or combining algorithm identifier is misspelled or [not supported](reference.md#functions). A [regular expression](reference.md#regular-expressions) or [XPath expression](reference.md#xpath) is invalid, or not supported in its version. |
| `Reference` | The referenced policy wasn't added with `reference` or found by the `PolicyProvider`, no version matches, or the reference is circular. For an ID that was added with `reference`, the `PolicyProvider` isn't asked for other versions. |
| `Provider` | The `PolicyProvider` returned an error or another policy than the one it was asked for. For a `PolicyFolder`, the message has the path of the file. |
| `Extension` | A `CustomFunction` or `CustomDataType` has an identifier that's already in use. The data type of a function wasn't added with `data_type`. |
