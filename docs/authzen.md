# AuthZEN

With `--authzen`, [`xacml-rust-server`](server.md) also implements the [OpenID AuthZEN Authorization API 1.0](https://openid.net/specs/authorization-api-1_0.html), on the listener for decisions and with the same policies as `/pdp`.

- [Request a decision](#request-a-decision)
- [Paths](#paths)
- [Request mapping](#request-mapping)
- [Decision mapping](#decision-mapping)
- [Batches](#batches)
- [Limits and authentication](#limits-and-authentication)
- [Conformance](#conformance)

## Request a decision

```sh
target/release/xacml-rust-server --policies policies --authzen
```

With the [Helm chart](deployment.md), set `settings.authzen` to `true`. This request is a `Permit` of [`team.xml`](../crates/xacml-rust/tests/data/team.xml):

```sh
curl http://127.0.0.1:8080/access/v1/evaluation -H 'Content-Type: application/json' -d '{
  "subject": {"type": "user", "id": "alice", "properties": {"urn:example:team": "payments"}},
  "action": {"name": "read"},
  "resource": {"type": "invoice", "id": "7"}
}'
```

```json
{"decision":true}
```

## Paths

| Path | Method | API |
|---|---|---|
| `/access/v1/evaluation` | `POST` | [Access Evaluation](https://openid.net/specs/authorization-api-1_0.html#section-6) |
| `/access/v1/evaluations` | `POST` | [Access Evaluations](https://openid.net/specs/authorization-api-1_0.html#section-7), with all three semantics |
| `/.well-known/authzen-configuration` | `GET` | [Metadata](https://openid.net/specs/authorization-api-1_0.html#section-9), only with `--authzen-identifier` |

- `--authzen-identifier` is the URL that clients use for the server, such as `https://pdp.example.com`. It must be `https`, or `http` with a loopback address.
- If the URL has a path, such as `https://pdp.example.com/shop`, the server expects it in front of the other paths: `/shop/access/v1/evaluation`, and `/.well-known/authzen-configuration/shop` for the metadata.
- The [Search APIs](https://openid.net/specs/authorization-api-1_0.html#section-8) aren't supported. A policy decides about the attributes in a request, and the server has no list of subjects, resources, or actions to try.

## Request mapping

The categories, the names, and the `context` of decisions follow the working group's draft of an [XACML profile](https://hackmd.io/@oidf-wg-authzen/xacml-to-authzen). The draft doesn't define nested values, `null`, or names that occur twice.

| AuthZEN | Category | `AttributeId` |
|---|---|---|
| `subject.type` | `urn:oasis:names:tc:xacml:1.0:subject-category:access-subject` | `type` |
| `subject.id` | The same | `id`, and `urn:oasis:names:tc:xacml:1.0:subject:subject-id` |
| `subject.properties` | The same | The name of each property |
| `action.name` | `urn:oasis:names:tc:xacml:3.0:attribute-category:action` | `name`, and `urn:oasis:names:tc:xacml:1.0:action:action-id` |
| `action.properties` | The same | The name of each property |
| `resource.type` | `urn:oasis:names:tc:xacml:3.0:attribute-category:resource` | `type` |
| `resource.id` | The same | `id`, and `urn:oasis:names:tc:xacml:1.0:resource:resource-id` |
| `resource.properties` | The same | The name of each property |
| `context` | `urn:oasis:names:tc:xacml:3.0:attribute-category:environment` | The name of each member |

To use a policy that has URNs as attribute identifiers, use them as the names of properties, as in the example above.

The data types are those that the [JSON Profile](https://docs.oasis-open.org/xacml/xacml-json-http/v1.1/os/xacml-json-http-v1.1-os.html) infers:

| JSON | XACML |
|---|---|
| String | `string` |
| `true`, `false` | `boolean` |
| Number without a fraction or exponent | `integer` |
| Other number | `double` |
| Array of these | A bag. Values of different data types are in separate bags. |
| Array with an object, an array, or `null` in it | One `string` with the JSON text |
| Object | One `string` with the JSON text. Each member is also an attribute `property.member`, at any depth. |
| `null`, empty array | No attribute |

The JSON text has no white space, and the members of objects are sorted by name. For example, `"address": {"country": "NL", "floors": [1, 2]}` has these attributes:

| `AttributeId` | Data type | Values |
|---|---|---|
| `address` | `string` | `{"country":"NL","floors":[1,2]}` |
| `address.country` | `string` | `NL` |
| `address.floors` | `integer` | `1`, `2` |

- An attribute has one data type for a designator. If a policy compares a property with a `double`, a client that sends `100` instead of `100.0` leaves the bag empty. Use `integer-to-double`, or set `MustBePresent="true"`, so that the result is `Indeterminate`.
- Dates, times, and URIs are strings in JSON. Convert them in the policy, for example with `date-from-string`.
- The server never sets `Issuer`, `IncludeInResult`, or `<Content>`.
- `current-time`, `current-date`, and `current-dateTime` in the `context` are strings, so a policy that reads the current time gets it from the server's clock.

These requests have no XACML form. The decision is `false`, with `Indeterminate` and `processing-error`:

- A property has the name of another attribute in the table, such as `id` in `subject.properties`. It could otherwise add a second subject to the request.
- Two members have the same name, such as `{"a.b": 1, "a": {"b": 2}}`.
- A string has a character that XML doesn't allow, such as U+0000.
- The names of nested members have more than 1 MiB in total.

## Decision mapping

| XACML | `decision` | `context` |
|---|---|---|
| `Permit` | `true` | None |
| `Permit` with obligations | `false`, or `true` with `--authzen-obligations context` | `xacml.decision`, `xacml.obligations` |
| `Deny` | `false` | None, or `xacml.decision` and `xacml.obligations` if there are obligations |
| `NotApplicable` | `false` | `xacml.decision` |
| `Indeterminate` | `false` | `xacml.decision`, `xacml.status` |

Advice is in `xacml.advice`, and doesn't change the decision. Obligations, advice, and the status have the format of the JSON Profile:

```json
{
  "decision": true,
  "context": {
    "xacml.decision": "Permit",
    "xacml.obligations": [
      {"Id": "log", "AttributeAssignment": [
        {"AttributeId": "level", "DataType": "http://www.w3.org/2001/XMLSchema#string", "Value": "high"}
      ]}
    ]
  }
}
```

> **Warning:** Set `--authzen-obligations context` only if every client reads `xacml.obligations`, and denies access if it can't enforce one of them. AuthZEN clients aren't required to read `context`.

If an obligation or advice has a value that AuthZEN's JSON can't represent, the decision is `Indeterminate`: an `integer` outside 64 bits, a `double` that is `NaN` or infinite, or an `xpathExpression`.

## Batches

- A request to `/access/v1/evaluations` can have 1,000 evaluations. The server evaluates them one after the other on one thread, with the same policies even if a reload happens in between.
- All evaluations of a request share `--budget`. The mapping of each evaluation counts too, because the evaluations can share a large `subject`. When no steps are left, the other decisions are `Indeterminate`. The evaluation that uses up the budget can take the whole `--budget` by itself, so a request takes at most twice as many steps.
- All decisions with a `context` share `--response-bytes`. Decisions beyond it are `Indeterminate`.

## Limits and authentication

[Authentication](server.md#authentication), [host names](server.md#host-names), [limits](server.md#limits), and [shutdown](server.md#shutdown) are the same as for `/pdp`. The metadata doesn't require authentication. In addition:

- `nodes` of `--request-limits` limits the number of values in the JSON of a request, and `depth` their nesting, up to 128.
- `Content-Type` must be `application/json`.
- JSON with duplicate member names, integers outside 64 bits, or other content that [section 11.5](https://openid.net/specs/authorization-api-1_0.html#section-11.5) disallows gets status 400.

Errors are JSON objects, except for those about the `Host` header, web pages, and `Transfer-Encoding`:

```json
{"code":"unauthorized","error":"the request has no valid credentials"}
```

Each response has the `X-Request-ID` of its request. Responses with decisions also have a `Decision-Id`. In the [audit log](audit-log.md), a batch has a record for each evaluation, and `details.answer` is the decision that the client got. In the [log](server.md#logs) at `debug`, a batch has a line for each evaluation, all with that ID, and `authzen_decision` is the decision that the client got.

## Conformance

The tests run the conformance suite of [authzen-rust](https://github.com/samuelwd/authzen-rust) against the server: the cases of the working group's [certification scenario](https://github.com/openid/authzen/blob/main/certification/authorization-api-1_0-scenario.md) for evaluations and metadata, and further cases for the requirements of the specification.
