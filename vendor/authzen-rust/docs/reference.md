# Reference

Types and methods are in the [API docs](https://docs.rs/authzen-rust).

## Cargo features

| Feature | Adds | Main dependencies |
|---|---|---|
| None | Types, `json`, `Metadata`, `PdpIdentifier` | `serde`, `serde_json` |
| `server` | `server` | `tokio`, `http`, `http-body`, `tower-service`, `hmac`, `sha2` |
| `server-fips` | `server`, in [FIPS mode](fips.md). Replaces `server`. | The same with `openssl` instead of `hmac` and `sha2` |
| `server-fips-aws-lc` | `server`, in [FIPS mode](fips.md#aws-lc) with AWS-LC. Replaces `server`. | The same with `aws-lc-rs` instead of `hmac` and `sha2` |
| `client` | `client` | `reqwest` with rustls, `tokio`, `http` |
| `signed-metadata` | `client::SignedMetadataKeys`. Includes `client`. | `jsonwebtoken` |
| `fips` | Nothing. A build with it and `server`, `client`, or `signed-metadata` fails. Included in `server-fips`. | |
| `fips-aws-lc` | [FIPS mode](fips.md#aws-lc) of `client` and `signed-metadata`. Adds nothing without them. A build with it and `server`, `fips`, or `server-fips` fails. Included in `server-fips-aws-lc`. | `aws-lc-rs` with its feature `fips` |

No feature is enabled by default. `client` and `signed-metadata` need a C compiler for [AWS-LC](https://github.com/aws/aws-lc-rs).

## APIs

| `Api` | Default path | Metadata parameter | `Pdp` | `Client` |
|---|---|---|---|---|
| `Evaluation` | `/access/v1/evaluation` | `access_evaluation_endpoint` | `evaluate` | `evaluate`, `is_unconditional_permit` |
| `Evaluations` | `/access/v1/evaluations` | `access_evaluations_endpoint` | `evaluate`, for each evaluation | `evaluate_all` |
| `SubjectSearch` | `/access/v1/search/subject` | `search_subject_endpoint` | `search_subjects` | `search`, `search_pages` with a `SubjectSearchRequest` |
| `ResourceSearch` | `/access/v1/search/resource` | `search_resource_endpoint` | `search_resources` | The same with a `ResourceSearchRequest` |
| `ActionSearch` | `/access/v1/search/action` | `search_action_endpoint` | `search_actions` | The same with an `ActionSearchRequest` |

`Pdp::apis` returns the APIs to serve. Its default is `Evaluation` and `Evaluations`. `Evaluation` is always served.

## Server settings

Methods of `PdpServiceBuilder`, which `PdpService::builder` returns:

| Method | Sets | Default |
|---|---|---|
| `limits` | [Limits](#server-limits) | `Limits::default()` |
| `identifier` | `policy_decision_point`, the path before each endpoint, and the metadata document | None: no metadata document |
| `allow_http_on_loopback` | Accepts an `http` identifier on a loopback address | `https` only |
| `base_path` | The path before each endpoint, if it isn't that of the identifier | The path of the identifier |
| `capabilities` | `capabilities` in the metadata | None |
| `signed_metadata` | `signed_metadata` in the metadata. You sign the JWT. | None |
| `metadata_max_age` | `Cache-Control: max-age` of the metadata | 1 hour |
| `www_authenticate` | `WWW-Authenticate` of a 401 response | `Bearer` |
| `page_token_key` | The HMAC-SHA256 key for page tokens | Random for each service |

`build` returns a `BuildError` for an invalid identifier, a `base_path` that isn't empty and doesn't begin with `/`, a `www_authenticate` that isn't valid in a header, a limit of 0, a number above `tokio::sync::Semaphore::MAX_PERMITS` for a limit other than `max_body_bytes` and `max_depth`, or `capabilities` or `signed_metadata` without an `identifier`.

## Server limits

Fields of `Limits`:

| Field | Limit on | Default | Over the limit |
|---|---|---|---|
| `max_body_bytes` | Request body | 262,144 (256 KiB) | 413 |
| `max_depth` | Nesting of arrays and objects. Values above 128 are treated as 128. | 64 | 400 |
| `max_values` | JSON values in a body, at every level: objects, arrays, strings, numbers, booleans, and `null` | 10,000 | 400 |
| `max_evaluations` | Items in `evaluations` | 100 | 400 |
| `concurrent_evaluations` | Evaluations of one `execute_all` request at the same time. With `Blocking`, each after the first takes a place in `max_concurrent_requests`, up to half of them for all batches together. | 1 | Evaluated later |
| `page_size` | Results on a page if the request has no `page.limit` | 100 | Next page |
| `max_page_size` | Results on a page | 1,000 | Next page |
| `authentication_timeout` | `Pdp::authenticate` | 5 s | 500 |
| `body_timeout` | Receiving the body, after `authenticate` | 5 s | 408 |
| `evaluation_timeout` | `Pdp::evaluate`, and `Pdp::validate` of a single request | 5 s | 500, or a denial in a batch |
| `evaluations_timeout` | All evaluations of a batch together | 10 s | Denials for the rest. If `Pdp::validate` isn't finished for all of them, 500 for the whole request. |
| `search_timeout` | One search method | 5 s | 500 |
| `response_timeout` | Sending the response. 30 s is enough for 1 MB at 35 kB/s. | 30 s | The connection or HTTP/2 stream fails |
| `max_concurrent_requests` | `POST` requests at the same time, until the response is sent | 256 | 503 |
| `max_concurrent_searches` | Searches at the same time, until the response is sent | 8 | 503 |

## Server responses

Each request goes through these steps, and stops at the first that fails:

| Step | Error |
|---|---|
| Path | 404 |
| Method | 405, with `Allow` |
| `max_concurrent_requests` | 503, with `Retry-After: 1` |
| `Pdp::authenticate` | 401, with `WWW-Authenticate`, or the error that it returns |
| `Content-Type` is `application/json`, and `Content-Encoding` is missing or `identity` | 415 |
| Body | 413, 408 |
| [Strict parsing](#strict-parsing), required members, options | 400 |
| Page token and `page.limit` | 400. In [FIPS mode](fips.md#what-is-refused), 500 if the FIPS module can't be used. |
| `max_concurrent_searches` | 503, with `Retry-After: 1` |
| `Pdp::validate`, `evaluate`, or a search method | 500, or the error that it returns. A search method that returns more results than `page.limit`, or a result of another type or without an ID, is a 500. |

`Error::with_retry_after` of the server sets `Retry-After`. Without it, an error with `ErrorCode::TooManyRequests` or `ErrorCode::Unavailable` has `Retry-After: 1`.

The metadata document is available with `GET` and `HEAD`, without authentication, and doesn't count toward `max_concurrent_requests`.

An error body is a JSON object with the `code` of the `ErrorCode` and the message of the `server::Error`:

```json
{"code":"bad_request","error":"resource.id is required"}
```

| `ErrorCode` | Status | `code` | Constructor of `Error` |
|---|---|---|---|
| `BadRequest` | 400 | `bad_request` | `bad_request` |
| `Unauthorized` | 401 | `unauthorized` | `unauthorized` |
| `Forbidden` | 403 | `forbidden` | `forbidden` |
| `NotFound` | 404 | `not_found` | `new` |
| `MethodNotAllowed` | 405 | `method_not_allowed` | `new` |
| `RequestTimeout` | 408 | `request_timeout` | `new` |
| `ContentTooLarge` | 413 | `content_too_large` | `new` |
| `UnsupportedMediaType` | 415 | `unsupported_media_type` | `new` |
| `TooManyRequests` | 429 | `too_many_requests` | `new` |
| `Internal` | 500 | `internal` | `internal` |
| `NotImplemented` | 501 | `not_implemented` | `not_implemented` |
| `Unavailable` | 503 | `unavailable` | `new` |

A 403 means that the PEP can't use the API. A denied access request is a 200 with `"decision": false`.

`X-Request-ID` is returned unchanged on every response. Decisions, search results, and errors have `Cache-Control: no-store`.

An error of one evaluation in a batch is a denial in a response with status 200:

```json
{"decision":false,"context":{"error":{"status":500,"message":"the PDP didn't answer in time"}}}
```

## Page tokens

`PdpService` keeps no state between pages. A token contains the position and the `page.limit` of the first request, with an HMAC-SHA256 over them, the identifier of the PDP (or `base_path` without one), the API, the caller, and the request. A token returns 400 if:

- Any byte of the token changed.
- It's from a PDP with another identifier, or with another `base_path` if there's no identifier.
- Another `Pdp::Caller` sends it. Callers are compared by their `Hash`, which Rust doesn't keep the same between compiler versions or platforms. Run the same build on all instances that share a `page_token_key`.
- `subject`, `resource`, `action`, `context`, or `page.properties` changed ([section 8.2](https://openid.net/specs/authorization-api-1_0.html#section-8.2)). The order of members doesn't matter.
- `page.limit` changed, or is missing although the first request had one.

Tokens don't expire.

## Client settings

Methods of `ClientBuilder`, which `Client::builder` returns:

| Method | Sets | Default |
|---|---|---|
| `bearer_token`, `bearer_token_with` | `Authorization: Bearer` | None |
| `header` | Another header for each API request. `Accept`, `Content-Type`, `Content-Encoding`, `Host`, `X-Request-ID`, the headers for connections and lengths, a second header with the same name, and `Authorization` together with a bearer token are a `Configuration` error. | None |
| `client_certificate_pem` | The client certificate | None |
| `add_root_certificates_pem` | More trusted certificate authorities | Those of the system |
| `only_root_certificates_pem` | The only trusted certificate authorities | Those of the system |
| `timeout` | Time for a call, including the token function and the response body. A `blocking::Client` whose token function blocks can take 1 s longer. | 10 s |
| `connect_timeout` | Time for a new connection | 5 s |
| `max_response_bytes` | Size of a response | 1,048,576 (1 MiB) |
| `allow_http_on_loopback` | Accepts `http` for `localhost`, `127.0.0.0/8`, and `[::1]` | `https` only |
| `use_system_proxy` | Uses the proxy of the environment or system for `https` URLs. `http` URLs never use one. | No proxy |
| `request_id_check` | Which responses are accepted by their [`X-Request-ID`](guide.md#connect-to-a-pdp-that-doesnt-return-x-request-id) | `RequestIdCheck::Required` |
| `allow_endpoints_at` | Another origin that endpoints in the metadata can have | The origin of the identifier |
| `assume_default_endpoints` | Uses the default path for an API that isn't in the metadata | `ErrorKind::NotOffered` |
| `signed_metadata_keys` | Requires and verifies [`signed_metadata`](guide.md#verify-signed_metadata) | Metadata with `signed_metadata` is rejected |
| `ignore_signed_metadata` | Uses the plain metadata without verification | Metadata with `signed_metadata` is rejected |

Fixed limits: 256 KiB for the metadata document, 64 levels of nesting and 100,000 JSON values in a response or the metadata document, and 1,024 characters in `Error::message`.

`Pages` requests up to 1,000 pages. `with_max_pages` changes this. `collect` returns `ErrorKind::Timeout` after 5 minutes, or the time of `with_max_time`. `timeout` is for each page.

## Client errors

`client::Error::kind` returns an `ErrorKind`. None of them is a decision.

| Kind | Cause |
|---|---|
| `Configuration` | An invalid setting, or in [FIPS mode](fips.md#what-is-refused) a module that can't be used or a key that isn't approved |
| `Request` | A batch without evaluations or with an incomplete one, an invalid request ID, or a `blocking::Client` from before a fork of the process. Nothing was sent. |
| `NotOffered` | The metadata has no endpoint for this API. Nothing was sent. |
| `Token` | The function of `bearer_token_with` failed, or its token has invalid characters. Nothing was sent. With the blocking client, this includes a function that calls the client that it belongs to. |
| `Connect` | No connection, a TLS error, or no connection within `connect_timeout` |
| `Timeout` | No complete response within `timeout`, or not every page within `with_max_time` |
| `Transport` | The connection closed or failed before the end of the response. In the blocking client also a panic of the function of `bearer_token_with`. |
| `Redirect` | A status from 300 to 399 |
| `Status` | Any other status than 200, whatever `X-Request-ID` the response has. `Error::message` has the start of the body, or what arrived of it within `timeout`. |
| `ContentType` | No `application/json`, or several `Content-Type` headers |
| `ResponseTooLarge` | More than `max_response_bytes` |
| `NoRequestId` | A response with status 200 and no `X-Request-ID`. `RequestIdCheck::IfPresent` accepts it. |
| `OtherRequestId` | A response with status 200 and another `X-Request-ID` than that of the request. `RequestIdCheck::Off` accepts it. |
| `Response` | The body is invalid. It contains the `ParseError`. |
| `Metadata` | Another `policy_decision_point`, an endpoint with an invalid URL or another origin, or `signed_metadata` that isn't verified or has no `policy_decision_point`, `access_evaluation_endpoint`, or `exp` |
| `TooManyResults` | More results than the argument of `collect`, or more pages than `with_max_pages` |

After `Transport` or `Timeout`, the PDP may have decided, but there's no answer, which is never a permit. The client resends a request only if a pooled connection closed before any of the request was sent. Your code can ask again, because these requests only read.

`Error::request_id` returns the `X-Request-ID` that was sent.

## Batch responses

`EvaluationsRequest::read_response` and `Client::evaluate_all` compare the response with the request. In these cases it's `ParseErrorCode::Inconsistent`:

| `evaluations_semantic` | The response is |
|---|---|
| Any | Longer than the request |
| `execute_all` | Shorter |
| `deny_on_first_deny` | Shorter, and not zero or more permits followed by one denial |
| `permit_on_first_permit` | Shorter, and not zero or more denials followed by one permit |

`EvaluationsResponse::is_unconditional_permit(index)`, `all_unconditional_permits`, and `any_unconditional_permit` count only permits without a `context`. `get(index)` returns the `Decision`.

A PDP that evaluates everything in spite of a short-circuit semantic is accepted. Decisions have no identifiers, so a response with the decisions in another order can't be detected.

## Strict parsing

`json::parse` and all `from_slice` and `read_response` functions return a `ParseError` with a code, and an offset or path:

| `ParseErrorCode` | Cause |
|---|---|
| `Syntax` | Invalid JSON, a byte order mark, or text after the document |
| `InvalidUnicode` | Invalid UTF-8, an unpaired surrogate, or a noncharacter such as U+FFFF |
| `NumberOutOfRange` | An integer outside 64 bits, a number that is too large for a double or rounds to zero, a fraction with more than 17 significant digits, or a number from 2^53 with a fraction or an exponent that a double can't tell from another, such as `9007199254740993.0` |
| `DuplicateMember` | Two members with the same name, after escape sequences are resolved |
| `TooDeep` | More nesting than `max_depth` |
| `TooManyValues` | More JSON values than `max_values` |
| `Missing` | A required member |
| `WrongType` | Another JSON type, including `null` for a required member |
| `Empty` | An empty string for a `type`, `id`, `name`, or URL |
| `UnknownSemantic` | Another `evaluations_semantic` than the three of the specification |
| `Inconsistent` | A response that doesn't match its request |

`json::parse` has the arguments `max_depth` and `max_values`. The `from_slice` and `read_response` functions use `json::DEFAULT_MAX_DEPTH` (64) and `json::DEFAULT_MAX_VALUES` (100,000). `json::DEEPEST` (128) is the maximum for `max_depth`. `PdpService` uses its [limits](#server-limits).

Other members of the document are ignored ([section 10.1.1](https://openid.net/specs/authorization-api-1_0.html#section-10.1.1)). `properties` and `context` can contain any JSON, including `null`.

`null` for an optional member is the same as no member ([section 11.5](https://openid.net/specs/authorization-api-1_0.html#section-11.5), with the errata). An evaluation in a batch with `null` for a `subject`, `action`, `resource`, or `context` that has a default value is an exception: it's a denial with status 400 in `context.error`, and the other evaluations continue. `EvaluationsRequest::resolve` returns an `Err` for this evaluation.
