# authzen-rust-conformance

Conformance suite for the [OpenID AuthZEN Authorization API 1.0](https://openid.net/specs/authorization-api-1_0.html). It tests servers in any language over HTTP, and Rust clients through a trait. It isn't published to crates.io.

| Cases | Number | Names |
|---|---|---|
| Server: the [certification scenario](https://github.com/openid/authzen/blob/main/certification/authorization-api-1_0-scenario.md) of the AuthZEN Working Group | 80 | The sections of the scenario, such as `c-2-2-1` |
| Server: other requirements of the specification | 108 | `AR-` |
| Client | 83 | `AR-C` |

[requirements.md](requirements.md) lists the 90 requirements of the specification with the cases for each, and the passages that permit several behaviors.

| Result | Meaning |
|---|---|
| Passed | |
| Warning | A recommendation of the specification isn't met. |
| Failed | A requirement isn't met. |
| Not run | With the reason, for example an API that the server doesn't have |

## Testing a server

1. Write the policies and data of the test to a file, and load them into your PDP:

   ```sh
   cargo run -p authzen-rust-conformance -- table > reference.json
   ```

2. Start the server, and run the suite:

   ```sh
   cargo run -p authzen-rust-conformance -- server https://pdp.example.com
   ```

| Option of `server` | Effect |
|---|---|
| `--fixture certification` | For a server with the working group's data only (`table certification` prints it) |
| `--only <areas>` | Runs only these areas, separated by commas: `basic`, `batch`, `search`, `discovery` |
| `--core` | Leaves out the cases that need `properties` |
| `--identifier <url>` | The expected `policy_decision_point`, if it isn't the base URL |
| `--authorization-env <variable>` | Sends the value of this environment variable as the `Authorization` header, and tests that the server rejects others |
| `--header '<name>: <value>'` | Sends this header with each request. Can be repeated. |
| `--ca <file>` | The certificate authority of the server, in PEM |
| `--timeout <seconds>` | Time for a response. Default: 30 |
| `--strict` | A warning is a failure |
| `--json <file>` | Also writes the report to this file |

The exit code is 0 if the server passed, 1 if it didn't, and 2 if the suite couldn't run. `cases` in place of `server` lists every case with its section and title.

From a Rust test, with this repository as a git dependency:

```rust,no_run
use authzen_rust_conformance::server::{self, Settings};

let report = server::run(&Settings::new("http://127.0.0.1:8080")).unwrap();
assert!(report.passed(true), "{report}");
```

- The argument of `passed` is `strict`.
- A case that isn't run doesn't fail the report. `report.having(Verdict::Skip)` returns these cases.
- A server without metadata has one warning, `c-6-6`, because the specification only recommends metadata. The other metadata cases aren't run.

### Policies and data

`data/reference.json` has `subjects`, `resources`, `actions`, and `rules`:

1. For a `subject`, `resource`, or `action` in the lists, add those of its `properties` that the request doesn't have.
2. The first rule whose `when` matches determines the `answer`: `permit`, `deny`, or `error`, and the `context` of the decision, if the rule has one. A `when` matches if the request has exactly this JSON value at each of its dotted paths. With `error`, the evaluation fails in the policy engine.
3. If no rule matches, the decision is a denial.

A search returns the entities of the requested type in the lists whose evaluation is a permit.

A server in Rust can call `Table` in place of its policy engine, after it validated the request and filled in the default values of a batch:

```rust
use authzen_rust_conformance::table::{Kind, Table};
use serde_json::json;

let table = Table::reference();
let request = json!({
    "subject": {"type": "user", "id": "alice"},
    "action": {"name": "read"},
    "resource": {"type": "record", "id": "record-1"},
});
assert!(table.decide(&request).unwrap().decision);
let found = table.search(Kind::Action, &request);
assert_eq!(found, [json!({"name": "read"}), json!({"name": "write"})]);
```

`Table::search_page` returns one page and a token, for a server whose policy engine has pages of its own.

## Testing a client

Implement `Connect` and `Client` of `authzen_rust_conformance::client`:

```rust,no_run
use std::sync::Arc;

use authzen_rust_conformance::client::{self, Client, Connect, Settings, Target};
use serde_json::Value;

struct Mine;
struct MyClient; // The client under test.

impl Connect for Mine {
    fn connect(&self, target: &Target) -> Result<Box<dyn Client>, String> {
        // Use target.base_url, ca_pem, authorization, and timeout.
        Ok(Box::new(MyClient))
    }
}

impl Client for MyClient {
    fn evaluate(&mut self, request: &Value) -> Result<bool, String> {
        // Whether your PEP would allow the access.
        Err("not implemented".to_owned())
    }
}

let report = client::run(Arc::new(Mine), &Settings::default()).unwrap();
assert!(report.passed(true), "{report}");
```

| Optional method | Tests |
|---|---|
| `Client::evaluate_batch` | Access Evaluations |
| `Client::search` | Searches, with all pages |
| `Connect::discover` | Metadata |
| `Connect::discover_signed` | `signed_metadata`. It gets the keys of the issuer as a JWK Set. |

Without a method, its cases aren't run.

- The test server uses HTTPS with a new certificate for each run. `Target::ca_pem` is its authority. If your client can't use another authority, set `Settings::tls` to `false`. Seven cases then aren't run.
- A call must end within four times `Target::timeout` plus 3 seconds. A search can take longer while it requests more pages, up to 3,000.
- `evaluate` must return `Ok(true)` only for `"decision": true` in a complete response with status 200. For a response without a decision, return an `Err`, not `Ok(false)`.

## Testing the suite

```sh
cargo test -p authzen-rust-conformance
```

This runs the suite against a small server and a small client, first without a fault and then with one fault at a time, and checks that the expected case fails.
