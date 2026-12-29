# Guide

The examples need the features `server` and `client`, axum 0.8, and tokio 1 with `macros`, `net`, `rt-multi-thread`, and `sync`.

- [Implement a PDP](#implement-a-pdp)
- [Serve the PDP](#serve-the-pdp)
- [Implement searches](#implement-searches)
- [Log errors](#log-errors)
- [Create a client](#create-a-client)
- [Evaluate a request](#evaluate-a-request)
- [Evaluate a batch](#evaluate-a-batch)
- [Search](#search)
- [Authenticate the client](#authenticate-the-client)
- [Verify `signed_metadata`](#verify-signed_metadata)
- [Use your own transport](#use-your-own-transport)
- [Test the integration](#test-the-integration)

## Implement a PDP

`Pdp` has two required methods, `authenticate` and `evaluate`:

```rust
use authzen_rust::server::{Call, Error, Pdp};
use authzen_rust::{Decision, EvaluationRequest, http};

struct MyPdp;

impl Pdp for MyPdp {
    type Caller = String;

    async fn authenticate(&self, request: &http::request::Parts) -> Result<String, Error> {
        let key = request.headers.get("x-api-key").and_then(|key| key.to_str().ok());
        self.client_of(key.unwrap_or_default()).ok_or_else(Error::unauthorized)
    }

    async fn evaluate(&self, call: &Call<String>, request: &EvaluationRequest) -> Result<Decision, Error> {
        // `call.caller()` is what `authenticate` returned.
        let permitted = call.caller() == "todo-app" && request.action.name == "can_read";
        Ok(Decision::from(permitted))
    }
}

impl MyPdp {
    fn client_of(&self, _key: &str) -> Option<String> {
        None
    }
}
```

- authzen-rust re-exports each crate whose types are in its API, such as `http`, so your program needs no version of its own.
- `authenticate` runs before the body is read. It also gets the extensions of the request, where your HTTP server can put a client certificate.
- For a PDP without authentication, use `type Caller = ()` and return `Ok(())`.
- To check requests before evaluation, implement `validate`. Its error is the response to the whole request, also in a batch.

### Return a reason

```rust
use authzen_rust::Decision;
use authzen_rust::serde_json::json;

let context = json!({ "reason_user": { "en": "You need approval from your manager" } });
let decision = Decision::deny().with_context(context.as_object().unwrap().clone());
```

Your PDP and PEPs agree on the content of `context` ([section 5.5.1](https://openid.net/specs/authorization-api-1_0.html#section-5.5.1)).

### Return an error

An `Err` from `evaluate` is an HTTP error for a single request. In a batch it's a denial with `context.error` ([section 7.2.1](https://openid.net/specs/authorization-api-1_0.html#section-7.2.1)), and the other evaluations continue. The PEP sees the message, but not the source:

```rust
use authzen_rust::server::Error;

let failure = std::io::Error::other("no connection to db-1.internal");
let error = Error::internal("the policy store isn't available").with_source(failure);
```

### Use an engine that blocks

Implement `BlockingPdp`, and wrap it in `Blocking`:

```rust
use std::time::{Duration, Instant};
use authzen_rust::server::{Blocking, BlockingPdp, Call, Error, PdpService};
use authzen_rust::{Decision, EvaluationRequest, http};

struct Database;

impl BlockingPdp for Database {
    type Caller = ();

    fn authenticate(&self, _: &http::request::Parts) -> Result<(), Error> {
        Ok(())
    }

    fn evaluate(&self, call: &Call<()>, _: &EvaluationRequest) -> Result<Decision, Error> {
        // Give your query this timeout. It ends a little before the deadline,
        // so that the service gets the error of the query, and you can log it.
        let left = call.deadline().saturating_duration_since(Instant::now());
        let _timeout = left.saturating_sub(Duration::from_millis(100));
        Ok(Decision::deny())
    }
}

let service = PdpService::builder(Blocking::new(Database)).build();
assert!(service.is_ok());
```

The methods run on tokio's blocking threads. A thread can't be stopped, so a method that misses its deadline keeps its thread and its place in `max_concurrent_requests` until it returns. A batch never has more threads than `concurrent_evaluations`, so its other evaluations wait for this one.

## Serve the PDP

`PdpService` is a tower `Service`. [`certification-pdp`](https://github.com/samuelwd/authzen-rust/blob/main/crates/certification-pdp/src/main.rs) serves it with hyper alone. With axum:

```rust
use std::time::Duration;
use authzen_rust::server::{BuildError, Limits, Pdp, PdpService};

fn app(pdp: impl Pdp) -> Result<axum::Router, BuildError> {
    let mut limits = Limits::default();
    limits.max_evaluations = 200;
    limits.evaluation_timeout = Duration::from_millis(500);

    let service = PdpService::builder(pdp)
        .identifier("https://pdp.example.com/tenant1")
        .www_authenticate(r#"Bearer realm="https://as.example.com""#)
        .limits(limits)
        .build()?;
    Ok(axum::Router::new().fallback_service(service))
}
```

- `identifier` turns on the [metadata document](https://openid.net/specs/authorization-api-1_0.html#section-9). This one is at `/.well-known/authzen-configuration/tenant1`, and lists the endpoints under `/tenant1`.
- If a proxy removes `/tenant1` from the path, add `.base_path("")`. The metadata document keeps its path.
- If several instances serve the same PDP, give them the same random `page_token_key`, and run the same build on all of them. Otherwise a page token works only on the instance that created it.

Turn on `TCP_NODELAY` for the connections. axum leaves it off, and then the end of a response above 256 KiB can wait for up to 40 ms, until the client acknowledges what is before it:

```rust
use axum::serve::ListenerExt;
use tokio::net::TcpListener;

async fn serve(app: axum::Router) -> std::io::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:8080").await?;
    let listener = listener.tap_io(|connection| {
        let _ = connection.set_nodelay(true);
    });
    axum::serve(listener, app).await
}
```

To limit the rate of a PEP, return `Error::new(ErrorCode::TooManyRequests, "…").with_retry_after(wait)` from `authenticate`. The PEP gets a 429 with `Retry-After`.

### Limit each PEP

`Limits` applies to all PEPs together. To limit the concurrent requests of each, keep a `Semaphore` for each PEP, and put its permit in the `Caller`:

```rust
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use authzen_rust::server::{Call, Error, ErrorCode, Pdp};
use authzen_rust::{Decision, EvaluationRequest, http};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

struct Fair {
    // By API key.
    peps: HashMap<String, (String, Arc<Semaphore>)>,
}

struct Pep {
    name: String,
    _permit: OwnedSemaphorePermit,
}

// Without the permit: page tokens are bound to this hash.
impl Hash for Pep {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.name.hash(state);
    }
}

impl Pdp for Fair {
    type Caller = Pep;

    async fn authenticate(&self, request: &http::request::Parts) -> Result<Pep, Error> {
        let key = request.headers.get("x-api-key").and_then(|key| key.to_str().ok());
        let (name, places) = key.and_then(|key| self.peps.get(key)).ok_or_else(Error::unauthorized)?;
        let busy = |_| Error::new(ErrorCode::TooManyRequests, "too many requests at the same time");
        let _permit = Arc::clone(places).try_acquire_owned().map_err(busy)?;
        Ok(Pep { name: name.clone(), _permit })
    }

    async fn evaluate(&self, _: &Call<Pep>, _: &EvaluationRequest) -> Result<Decision, Error> {
        Ok(Decision::deny())
    }
}
```

The service drops the `Caller` when the response is sent, or `response_timeout` is over, and every thread of a `BlockingPdp` that works for the request has returned.

### Set the limits of the HTTP server

`PdpService` gets a request after its headers are read, and hands its response to the HTTP server in frames of up to 16 KiB. Set these limits in the server or in a proxy in front of it. `axum::serve` has no settings for them. hyper's are methods of `hyper_util::server::conn::auto::Builder`:

| Limit | hyper | nginx |
|---|---|---|
| Time for the headers | `http1().timer(TokioTimer::new()).header_read_timeout(…)`. Panics without the timer. | `client_header_timeout` |
| HTTP/2 streams of a connection | `http2().max_concurrent_streams` | `http2_max_concurrent_streams` |
| Connections, in total and for each client | Count them where you accept them | `worker_connections`, `limit_conn` |
| Time for a write that the client doesn't read | Set a timeout on the TCP stream | `send_timeout` |
| Request body received before it's passed on | None | `proxy_request_buffering on` (default) |

A client that never reads can keep up to 16 KiB for each HTTP/2 stream, and about 400 KiB for each HTTP/1.1 connection, in the buffers of hyper after `response_timeout`. They're free when the connection closes.

## Implement searches

Name the searches in `apis`, and implement their methods. The others return 404 and aren't in the metadata.

```rust
use authzen_rust::server::{Call, Error, Found, Pdp};
use authzen_rust::{Api, Decision, EvaluationRequest, Resource, ResourceSearchRequest, http};

struct Records;

impl Pdp for Records {
    type Caller = ();

    async fn authenticate(&self, _: &http::request::Parts) -> Result<(), Error> {
        Ok(())
    }

    async fn evaluate(&self, _: &Call<()>, _: &EvaluationRequest) -> Result<Decision, Error> {
        Ok(Decision::permit())
    }

    fn apis(&self) -> &[Api] {
        &[Api::Evaluations, Api::ResourceSearch]
    }

    async fn search_resources(
        &self,
        _: &Call<()>,
        request: &ResourceSearchRequest,
    ) -> Result<Found<Resource>, Error> {
        let kind = &request.resource.r#type;
        Ok(Found::all(["101", "102"].map(|id| Resource::new(kind.clone(), id))))
    }
}
```

| Return | If |
|---|---|
| `Found::all(results)` | Your engine finds all results at once. The service sorts them, removes duplicates, and returns the page. It calls the method again for each page. |
| `Found::page(results, next)` | Your engine has pages of its own. `next` is its cursor, which is in `request.page.token` of the next call. On the last page it's `None` or empty. `request.page.limit` is the most results that the page can have. With more, the response is a 500. |
| `Err(Error::not_implemented(…))` | The engine can't find every result. A partial list looks complete to the PEP. |

The PEP can decode your cursor from the page token, but can't change it.

`Found::with_context` sets the `context` of the response, and `Found::with_total` sets `page.total` for `Found::page`. With `Found::all`, the service counts the results.

## Log errors

Every error response has its `server::Error` in the extensions of the `http::Response`, with the source. A batch response has `EvaluationErrors` if an evaluation failed. Read them in a middleware:

```rust
use std::error::Error as _;
use authzen_rust::http;
use authzen_rust::server::{Error, EvaluationErrors};

fn log<B>(response: &http::Response<B>) {
    if let Some(error) = response.extensions().get::<Error>() {
        eprintln!("{} {error} ({:?})", error.code().as_str(), error.source());
    }
    if let Some(errors) = response.extensions().get::<EvaluationErrors>() {
        for (index, error) in errors.iter() {
            eprintln!("evaluations[{index}]: {error} ({:?})", error.source());
        }
    }
}

// The middleware, with axum.
fn logged(app: axum::Router) -> axum::Router {
    app.layer(axum::middleware::map_response(async |response: axum::response::Response| {
        log(&response);
        response
    }))
}
```

`server::Body::to_bytes` returns the JSON of a response, for example to log the decisions. Call it on the response of `PdpService` itself: in an axum middleware the body has axum's type. It's empty after `response_timeout`.

In the methods of your `Pdp`, `Call::request_id` returns the `X-Request-ID` of the request for your log. The PEP chooses it.

## Create a client

| Method | Endpoints |
|---|---|
| `Client::builder(identifier).build()` | The [default paths](https://openid.net/specs/authorization-api-1_0.html#section-10.1) after the identifier. Sends nothing. |
| `Client::builder(identifier).discover().await` | From the metadata document, after [validation](https://openid.net/specs/authorization-api-1_0.html#section-9.2.3) |

Create one `Client` for each PDP and share it. Clones use the same connections.

`discover` reads the metadata once. To follow changes, build a new client after `Client::metadata_max_age`, and keep the old one if `discover` fails.

### Connect without metadata

If `discover` fails because the PDP has no metadata at the URL that belongs to its identifier, use `build`. The client adds the default paths to the URL that you give it, such as `/access/v1/evaluation`:

```rust,no_run
use authzen_rust::client::{Client, Error};

fn example() -> Result<Client, Error> {
    // Sends to https://pdp.example.com/stores/1/access/v1/evaluation.
    Client::builder("https://pdp.example.com/stores/1")
        .bearer_token("example-token")
        .build()
}
```

### Connect to a PDP that doesn't return `X-Request-ID`

The client sends an `X-Request-ID` with each request, and the PDP must return it ([section 10.1.3](https://openid.net/specs/authorization-api-1_0.html#section-10.1.3)). If your PDP doesn't, `evaluate` returns an error. Set `request_id_check`:

```rust,no_run
use authzen_rust::client::{Client, Error, RequestIdCheck};

fn example() -> Result<Client, Error> {
    Client::builder("https://pdp.example.com")
        .request_id_check(RequestIdCheck::IfPresent)
        .build()
}
```

| Error | The response has | Value that accepts it |
|---|---|---|
| `ErrorKind::NoRequestId` | No `X-Request-ID` | `RequestIdCheck::IfPresent` |
| `ErrorKind::OtherRequestId` | Another `X-Request-ID` than the request | `RequestIdCheck::Off` |

With either value, a proxy that mixes up responses can return the answer to another request, such as a permit for another user.

### Use the blocking client

In code that isn't async, such as a `BlockingPdp` or a closure for tokio's `spawn_blocking`, use `blocking::Client`:

```rust,no_run
use authzen_rust::client::{Client, blocking};

fn main() -> Result<(), authzen_rust::client::Error> {
    let client = blocking::Client::discover(Client::builder("https://pdp.example.com"))?;
    Ok(())
}
```

The client and its clones share one thread, which sends the requests and calls the function of `bearer_token_with`. If that function blocks, the calls of all clones wait, until a second after `timeout` at the latest. If it calls the client that it belongs to, the call is an `ErrorKind::Token`.

If your program forks, build the client after the fork. In the new process, a client from before it returns `ErrorKind::Request`.

In an `async fn`, a call blocks the thread and every other task on it until the response arrives or `timeout` ends. If the PDP runs on that thread too, each call ends in `ErrorKind::Timeout`. Use `client::Client` there.

## Evaluate a request

If your PDP doesn't add a `context` to permits, use `is_unconditional_permit`. An empty `context` counts as none. It returns `false` for a permit with any other `context`, for a denial, and for every error.

```rust,no_run
use authzen_rust::EvaluationRequest;
use authzen_rust::client::Client;

async fn is_allowed(client: &Client, request: &EvaluationRequest) -> bool {
    client.is_unconditional_permit(request).await
}
```

### Read a permit with a `context`

If your PDP adds a `context` to permits, use `evaluate`. Allow access only if you know every member and can do what it asks. In this example, the PDP and the PEP agreed on `id` and on the obligation `log`:

```rust,no_run
use authzen_rust::client::Client;
use authzen_rust::serde_json::json;
use authzen_rust::{Action, EvaluationRequest, Resource, Subject};

async fn is_allowed(client: &Client) -> bool {
    let context = json!({ "time": "2026-01-11T10:00:00Z" });
    let request = EvaluationRequest::new(
        Subject::new("user", "alice@example.com").with_property("department", "Sales"),
        Action::new("can_read"),
        Resource::new("account", "123"),
    )
    .with_context(context.as_object().unwrap().clone());

    match client.evaluate(&request).await {
        Ok(decision) if decision.is_permit() => {
            decision.context.iter().flatten().all(|(name, value)| match name.as_str() {
                "id" => true,
                "obligation" if value == "log" => {
                    println!("alice@example.com read account 123");
                    true
                }
                _ => false,
            })
        }
        Ok(_) => false,
        Err(error) => {
            eprintln!("{error}, request {:?}", error.request_id());
            false
        }
    }
}
```

The client sends a random `X-Request-ID` with each request. To send your own, use `client.with_request_id(id)?.evaluate(&request)`. The returned client sends it once, and then random ones. Use a new ID for each request, never one that a user chose.

The client doesn't retry a failed request. Evaluations have no side effects in the specification, so your code can.

## Evaluate a batch

```rust,no_run
use authzen_rust::client::{Client, Error};
use authzen_rust::{Action, Evaluation, EvaluationsRequest, Resource, Semantic, Subject};

async fn example(client: Client) -> Result<(), Error> {
    let documents = ["1", "2", "3"].map(|id| Evaluation::new().with_resource(Resource::new("document", id)));
    let request = EvaluationsRequest::new(documents)
        .with_subject(Subject::new("user", "alice@example.com"))
        .with_action(Action::new("can_read"))
        .with_semantic(Semantic::DenyOnFirstDeny);

    let response = client.evaluate_all(&request).await?;
    if response.all_unconditional_permits() {
        // Every document may be read.
    }
    // `None`: the PDP stopped before this evaluation.
    let third = response.get(2);
    Ok(())
}
```

- `with_subject`, `with_action`, `with_resource`, and `with_context` of `EvaluationsRequest` set the [default values](https://openid.net/specs/authorization-api-1_0.html#section-7.1.1). A value of an `Evaluation` replaces the whole default, including its `properties`.
- With `DenyOnFirstDeny` and `PermitOnFirstPermit`, the response can be shorter than the request. `is_unconditional_permit(index)` is `false` for an evaluation without a decision.
- With `PermitOnFirstPermit`, a PDP can add a reason to the permit that ends the batch. If yours does, and you know its `context`, use `response.decisions().iter().any(Decision::is_permit)`, which reads only `decision`. `any_unconditional_permit` is `false` for a permit with a reason.
- A response that is shorter for another reason is an `Err`. The [reference](reference.md#batch-responses) lists the rules.

## Search

```rust,no_run
use authzen_rust::client::{Client, Error};
use authzen_rust::{Action, EntityType, ResourceSearchRequest, Subject};

async fn example(client: Client) -> Result<(), Error> {
    let request = ResourceSearchRequest::new(
        Subject::new("user", "alice@example.com"),
        Action::new("can_read"),
        EntityType::new("account"),
    );

    // All pages, or an error if there are more than 10,000 results.
    let accounts = client.search_pages(request.clone()).collect(10_000).await?;

    // Page by page.
    let mut pages = client.search_pages(request.with_limit(50));
    while let Some(page) = pages.next().await? {
        println!("{} accounts", page.results.len());
    }
    Ok(())
}
```

`collect` returns every result or an `Err`, never a partial list. `next` can be called again after an `Err`, and requests the same page.

Results can change between two pages. To enforce access, evaluate the request when the user opens the resource ([section 8.1](https://openid.net/specs/authorization-api-1_0.html#section-8.1)).

## Authenticate the client

| Method | Sends |
|---|---|
| `bearer_token(token)` | `Authorization: Bearer <token>` |
| `bearer_token_with(function)` | The same, with a token from your async function for each request. Cache tokens in the function. |
| `header(name, value)` | An API key, for example |
| `client_certificate_pem(pem)` | A client certificate (mutual TLS). `pem` has the private key and the certificate chain. |

A function that can't fail needs an error type for its `Ok`:

```rust
use authzen_rust::client::{Client, ClientBuilder, Error};

fn example(token: fn() -> String) -> ClientBuilder {
    Client::builder("https://pdp.example.com")
        .bearer_token_with(move || async move { Ok::<_, Error>(token()) })
}
```

```rust,no_run
use authzen_rust::client::{Client, Error};

fn example(ca: Vec<u8>, key_and_chain: Vec<u8>) -> Result<(), Error> {
    let client = Client::builder("https://pdp.internal")
        .only_root_certificates_pem(ca)
        .client_certificate_pem(key_and_chain)
        .build()?;
    Ok(())
}
```

## Verify `signed_metadata`

Needs the Cargo feature `signed-metadata`. Get the issuer and its keys from a source other than the PDP. The keys should sign nothing but metadata:

```rust,no_run
use authzen_rust::client::{Client, Error, SignedMetadataKeys};

async fn example(jwks: Vec<u8>) -> Result<(), Error> {
    let keys = SignedMetadataKeys::from_jwks("https://signer.example.com", &jwks)?;
    let client = Client::builder("https://pdp.example.com").signed_metadata_keys(keys).discover().await?;
    Ok(())
}
```

| Client | Metadata with `signed_metadata` | Metadata without it |
|---|---|---|
| Default | `ErrorKind::Metadata` | Accepted |
| `signed_metadata_keys(keys)` | Verified, and the plain values are ignored | `ErrorKind::Metadata` |
| `ignore_signed_metadata()` | The plain values are used | Accepted |

The JWT needs `policy_decision_point`, `access_evaluation_endpoint`, and `exp`. An issuer that sends no `exp` can't withdraw a JWT: an old one stays valid, and whoever can change the metadata can send it to your client. `SignedMetadataKeys::accept_metadata_that_never_expires` accepts this.

The client gets each endpoint from the JWT alone. A search on a PDP that signs no search endpoint returns `ErrorKind::NotOffered`, even if the plain metadata has one.

`from_jwks` installs AWS-LC as the `CryptoProvider` of `jsonwebtoken` 12, which is a setting of the whole process. If your program needs another provider, install it before.

## Use your own transport

The types work without the features `server` and `client`. Use `from_slice` to parse a document, and `authzen_rust::serde_json::to_vec` to write one:

```rust
use authzen_rust::{Decision, EvaluationRequest};

fn handle(body: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let request = EvaluationRequest::from_slice(body)?;
    let decision = Decision::from(request.action.name == "can_read");
    Ok(authzen_rust::serde_json::to_vec(&decision)?)
}

let body = br#"{"subject":{"type":"user","id":"a"},"action":{"name":"can_read"},"resource":{"type":"doc","id":"1"}}"#;
assert_eq!(handle(body).unwrap(), br#"{"decision":true}"#);
```

To read a batch or search response, use `read_response` of the request. It checks the response against the request.

## Test the integration

To test your `Pdp` without HTTP, call its methods with a `Call` of your own:

```rust
use std::time::{Duration, Instant};
use authzen_rust::server::{Call, Error, Pdp};
use authzen_rust::{Action, Decision, EvaluationRequest, Resource, Subject};

async fn decide(pdp: impl Pdp<Caller = String>) -> Result<Decision, Error> {
    let call = Call::new("todo-app".to_string(), Instant::now() + Duration::from_secs(1));
    let request = EvaluationRequest::new(
        Subject::new("user", "alice"),
        Action::new("can_read"),
        Resource::new("account", "123"),
    );
    pdp.evaluate(&call, &request).await
}
```

To run a PDP and a PEP on one machine without TLS, allow `http` on loopback addresses on both sides:

```rust,no_run
use authzen_rust::client::{Client, Error};

fn example() -> Result<(), Error> {
    let client = Client::builder("http://127.0.0.1:8080").allow_http_on_loopback().build()?;
    Ok(())
}
```

`PdpServiceBuilder::allow_http_on_loopback` does the same for `identifier`.

In your PEP, test that access is denied for a denial, a 500, a timeout, and a permit with an unknown `context`.
