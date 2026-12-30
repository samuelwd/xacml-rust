//! Tests of `server-fips` in processes where the FIPS module is missing, isn't the
//! default, or becomes unavailable, or where OpenSSL has other sources of
//! cryptography. OpenSSL reads its configuration once per process, so each case
//! runs in its own process.
//!
//! Run them with `scripts/fips-env.sh`, which writes the OpenSSL configurations.
#![cfg(feature = "server-fips")]

use std::error::Error as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use authzen_rust::server::{Call, Error, ErrorCode, Found, Limits, Pdp, PdpService};
use authzen_rust::{
    Action, ActionSearchRequest, Api, Decision, EvaluationRequest, Resource, ResourceSearchRequest,
    Subject, SubjectSearchRequest,
};
use axum::body::{Body, to_bytes};
use http::Request;
use serde_json::{Value, json};
use tower_service::Service;

/// The folder with the OpenSSL configurations that `scripts/fips-env.sh` wrote.
fn folder() -> PathBuf {
    let folder = std::env::var_os("AUTHZEN_RUST_FIPS");
    let folder = folder.expect("run the tests of the FIPS build with scripts/fips-env.sh");
    PathBuf::from(folder)
}

/// Runs one of the ignored tests below in a new process with this OpenSSL
/// configuration. `says` is the text that the test expects in errors. `preload` is
/// a library to load into the process, or an empty path.
#[track_caller]
fn alone(test: &str, configuration: &str, says: &str, preload: &Path) {
    alone_with(test, configuration, says, preload, &[]);
}

/// Like `alone`, with additional environment variables.
#[track_caller]
fn alone_with(test: &str, configuration: &str, says: &str, preload: &Path, more: &[(&str, &str)]) {
    let out = Command::new(std::env::current_exe().expect("the test knows its file"))
        .args(["--exact", test, "--ignored", "--nocapture"])
        // `join` returns an absolute `configuration` unchanged.
        .env("OPENSSL_CONF", folder().join(configuration))
        .env("LD_PRELOAD", preload)
        .env("SAYS", says)
        .envs(more.iter().copied())
        .output()
        .expect("the test runs itself");
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && said.contains("1 passed"),
        "{configuration}: {said}{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Compiles `tests/module/<name>.c` to a shared library, and returns its path.
fn compile(name: &str) -> PathBuf {
    let library = folder().join(name).with_extension("so");
    let made = Command::new("cc")
        .args(["-shared", "-fPIC", "-o"])
        .arg(&library)
        .arg(format!(
            "{}/tests/module/{name}.c",
            env!("CARGO_MANIFEST_DIR")
        ))
        .status()
        .expect("a C compiler, which this build needs");
    assert!(made.success());
    library
}

/// Calls `getppid`. In a process with `lose.c`, this removes `fips=yes` from the
/// default properties.
fn lose() {
    assert!(std::os::unix::process::parent_id() > 0);
}

/// A PDP whose searches return two entities. It counts the searches, and calls
/// `lose` during a search for the action `lose`.
#[derive(Clone, Default)]
struct Two(Arc<AtomicUsize>);

impl Two {
    fn find<T>(&self, action: Option<&Action>, entities: [T; 2]) -> Result<Found<T>, Error> {
        self.0.fetch_add(1, Ordering::SeqCst);
        if action.is_some_and(|action| action.name == "lose") {
            lose();
        }
        Ok(Found::all(entities))
    }
}

impl Pdp for Two {
    type Caller = String;

    async fn authenticate(&self, _: &http::request::Parts) -> Result<String, Error> {
        Ok("todo-app".to_string())
    }

    fn apis(&self) -> &[Api] {
        Api::ALL
    }

    async fn evaluate(&self, _: &Call<String>, _: &EvaluationRequest) -> Result<Decision, Error> {
        Ok(Decision::permit())
    }

    async fn search_subjects(
        &self,
        _: &Call<String>,
        request: &SubjectSearchRequest,
    ) -> Result<Found<Subject>, Error> {
        let entities = ["1", "2"].map(|id| Subject::new("user", id));
        self.find(Some(&request.action), entities)
    }

    async fn search_resources(
        &self,
        _: &Call<String>,
        request: &ResourceSearchRequest,
    ) -> Result<Found<Resource>, Error> {
        let entities = ["1", "2"].map(|id| Resource::new("record", id));
        self.find(Some(&request.action), entities)
    }

    async fn search_actions(
        &self,
        _: &Call<String>,
        _: &ActionSearchRequest,
    ) -> Result<Found<Action>, Error> {
        self.find(None, ["read", "write"].map(Action::new))
    }
}

type Fixture = PdpService<Two>;

fn service(pdp: Two) -> Fixture {
    let builder = PdpService::builder(pdp).page_token_key([7; 32]);
    builder.build().expect("the module is there")
}

/// Sends the request, and returns the status and body of the response, and the
/// error in its extensions.
async fn post(service: &Fixture, path: &str, body: &Value) -> (u16, Value, Option<Error>) {
    let request = Request::post(path)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = service.clone().call(request).await.unwrap();
    let (parts, body) = response.into_parts();
    let bytes = to_bytes(Body::new(body), 1 << 20).await.unwrap();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (
        parts.status.as_u16(),
        body,
        parts.extensions.get::<Error>().cloned(),
    )
}

/// The path and body of a request for the first page of each search API. `action`
/// is the name of the action in the searches for subjects and resources.
fn searches(action: &str) -> [(&'static str, Value); 3] {
    let (user, record) = (
        json!({ "type": "user", "id": "alice@example.com" }),
        json!({ "type": "record", "id": "1" }),
    );
    let page = json!({ "limit": 1 });
    [
        (
            "/access/v1/search/subject",
            json!({ "subject": { "type": "user" }, "action": { "name": action }, "resource": record, "page": page }),
        ),
        (
            "/access/v1/search/resource",
            json!({ "subject": user, "action": { "name": action }, "resource": { "type": "record" }, "page": page }),
        ),
        (
            "/access/v1/search/action",
            json!({ "subject": user, "resource": record, "page": page }),
        ),
    ]
}

/// Checks the response of a server whose FIPS module is no longer available. The
/// body for the PEP says that the server can't use page tokens. Only the error for
/// the host's log contains the cause.
#[track_caller]
fn check_lost((status, body, error): (u16, Value, Option<Error>)) {
    assert_eq!(status, 500, "{body}");
    assert!(body.get("results").is_none(), "{body}");
    let error = error.expect("an error for the log");
    assert_eq!(error.code(), ErrorCode::Internal);
    assert_eq!(error.message(), "the server can't use page tokens");
    let source = error.source().expect("a source").to_string();
    assert!(
        source.starts_with("the OpenSSL FIPS module can't be used: "),
        "{source}"
    );
    assert!(!body.to_string().contains("OpenSSL"), "{body}");
}

#[test]
fn without_the_module_no_server_is_built() {
    let missing = "no OpenSSL provider named `fips` is loaded and working";
    let property = "`default_properties` isn't `fips=yes`";
    for (configuration, says) in [
        ("/dev/null", missing),
        ("/no/such/file", missing),
        ("default.cnf", missing),
        ("loose.cnf", property),
        ("both.cnf", "isn't"),
    ] {
        alone("nothing_builds", configuration, says, Path::new(""));
    }
}

#[test]
#[ignore = "run by another test, in a process of its own"]
fn nothing_builds() {
    let says = std::env::var("SAYS").expect("run by another test");
    let mut wrong = Limits::default();
    wrong.max_body_bytes = 0;
    // The second round checks that a failed build doesn't change the OpenSSL state
    // so that the next one passes.
    for _ in 0..2 {
        for builder in [
            PdpService::builder(Two::default()),
            PdpService::builder(Two::default()).page_token_key([7; 32]),
            // The error is about the module and not about these invalid settings.
            PdpService::builder(Two::default()).limits(wrong.clone()),
            PdpService::builder(Two::default()).identifier("no URL"),
        ] {
            let error = builder.build().expect_err("it is refused").to_string();
            let begins = "the OpenSSL FIPS module can't be used: ";
            assert!(
                error.starts_with(begins) && error.contains(&says),
                "{error}"
            );
        }
    }
}

/// `beside.cnf` also loads OpenSSL's `default` provider, which isn't used while the
/// default property is `fips=yes`.
#[test]
fn a_process_that_stops_using_the_module_stops_every_search() {
    let library = compile("lose");
    for configuration in ["openssl.cnf", "beside.cnf"] {
        alone("every_search_stops", configuration, "", &library);
        alone("no_token_is_made", configuration, "", &library);
    }
}

#[tokio::test]
#[ignore = "run by another test, in a process of its own"]
async fn every_search_stops() {
    let pdp = Two::default();
    let service = service(pdp.clone());
    let mut requests = Vec::new();
    for (path, first) in searches("read") {
        let (status, body, _) = post(&service, path, &first).await;
        assert_eq!(status, 200, "{body}");
        let mut next = first.clone();
        next["page"]["token"] = body["page"]["next_token"].clone();
        assert_eq!(post(&service, path, &next).await.0, 200);
        let mut forged = first.clone();
        forged["page"]["token"] = json!("AAAA");
        assert_eq!(post(&service, path, &forged).await.0, 400);
        requests.extend([first, next, forged].map(|request| (path, request)));
    }
    let asked = pdp.0.load(Ordering::SeqCst);

    lose();
    for (path, request) in requests {
        check_lost(post(&service, path, &request).await);
    }
    assert_eq!(pdp.0.load(Ordering::SeqCst), asked, "no search began");
    assert!(PdpService::builder(pdp).build().is_err());

    // Evaluations use no page tokens, so they still work without the module.
    let evaluation = json!({
        "subject": { "type": "user", "id": "alice@example.com" },
        "action": { "name": "read" },
        "resource": { "type": "record", "id": "1" },
    });
    let (status, body, _) = post(&service, "/access/v1/evaluation", &evaluation).await;
    assert_eq!((status, &body["decision"]), (200, &json!(true)));
}

/// The module becomes unavailable during the search, so the server can't create the
/// token for the next page. It must return an error, because a page without a token
/// would look like the last one.
#[tokio::test]
#[ignore = "run by another test, in a process of its own"]
async fn no_token_is_made() {
    let pdp = Two::default();
    let service = service(pdp.clone());
    let [(path, request), ..] = searches("lose");
    check_lost(post(&service, path, &request).await);
    assert_eq!(pdp.0.load(Ordering::SeqCst), 1);
}

/// Without `page_token_key`, the random key comes from the module, even if OpenSSL's
/// other random numbers come from the host's own function or another provider.
#[test]
fn a_random_key_is_the_module_s_own() {
    let library = compile("random");
    let method = [("RANDOM_WAY", "method")];
    alone_with("a_method_isn_t_asked", "openssl.cnf", "", &library, &method);
    alone("another_generator_isn_t_asked", "random.cnf", "", &library);
}

/// No server is built if a second provider offers an algorithm that the server uses
/// with `fips=yes`. OpenSSL can prefer the second provider or the module, so both
/// orders are tested. The names `acme` and `zacme` give the same order whether
/// OpenSSL sorts the providers by name or by their place in the list.
#[test]
fn beside_another_approved_provider_no_server_is_built() {
    let module = compile("acme");
    let own = std::fs::read_to_string(folder().join("openssl.cnf")).unwrap();
    let section = format!("[acme_sect]\nmodule = {}\nactivate = 1\n", module.display());
    let list = "fips = fips_sect\n";
    assert!(own.contains(list));
    for (place, both) in [
        ("before", format!("acme = acme_sect\n{list}")),
        ("after", format!("{list}zacme = acme_sect\n")),
    ] {
        let configuration = format!("acme-{place}.cnf");
        let text = own.replace(list, &both) + &section;
        std::fs::write(folder().join(&configuration), text).unwrap();
        let run = |test: &str, says: &str, offers: &str| {
            let more = [("ACME", offers), ("PLACE", place)];
            alone_with(test, &configuration, says, Path::new(""), &more);
        };
        // The provider is accepted if it offers no algorithm that the server uses.
        run("a_server_is_built", "", "nothing");
        for (offers, says) in [
            ("sha256", "SHA-256"),
            ("generate", "Ed25519 also comes from outside the module"),
            ("ed25519", "Ed25519 also comes from outside the module"),
            ("hmac", "HMAC also comes from outside the module"),
        ] {
            run("acme_answers", says, offers);
            run("nothing_builds", says, offers);
        }
    }
}

#[test]
#[ignore = "run by another test, in a process of its own"]
fn a_server_is_built() {
    service(Two::default());
    PdpService::builder(Two::default()).build().unwrap();
}

/// Shows why `build` must return an error: if the provider of `acme.c` comes before
/// the module, OpenSSL uses its algorithms for requests by name only.
#[test]
#[ignore = "run by another test, in a process of its own"]
fn acme_answers() {
    use openssl::md::Md;
    use openssl::md_ctx::MdCtx;
    use openssl::pkey::{KeyType, PKey};
    let mut context = MdCtx::new().unwrap();
    let digest = Md::fetch(None, "SHA256", None).unwrap();
    let mut given = vec![0; 32];
    match std::env::var("ACME").unwrap().as_str() {
        "sha256" => {
            context.digest_init(&digest).unwrap();
            context.digest_final(&mut given).unwrap();
        }
        "hmac" => {
            // Even with a key of the module, OpenSSL can select another provider
            // for the MAC.
            let of = Some(c"provider=fips,fips=yes");
            let key = PKey::private_key_from_raw_bytes_ex(None, KeyType::HMAC, of, &[1; 32]);
            let key = key.unwrap();
            context.digest_sign_init(Some(&digest), &key).unwrap();
            context.digest_sign_final(Some(&mut given)).unwrap();
        }
        _ => given = PKey::generate_ed25519().unwrap().raw_private_key().unwrap(),
    }
    let is_first = std::env::var("PLACE").unwrap() == "before";
    assert_eq!(given == [7; 32], is_first);
}

/// The checks of the module succeed, and then the key generation fails.
#[test]
fn a_key_that_can_t_be_made_is_the_same_error() {
    let library = compile("keygen");
    alone("no_key_is_made", "openssl.cnf", "", &library);
}

#[test]
#[ignore = "run by another test, in a process of its own"]
fn no_key_is_made() {
    let error = PdpService::builder(Two::default()).build().unwrap_err();
    let error = error.to_string();
    let begins = "the OpenSSL FIPS module can't be used: an operation failed (OpenSSL: ";
    assert!(error.starts_with(begins), "{error}");
    assert!(error.ends_with(" fetch failed)"), "{error}");
    service(Two::default());
}

/// Returns the next page token of the first page, from a new server with this
/// `page_token_key`, or with a random key for `None`.
async fn token(key: Option<[u8; 32]>) -> String {
    let mut builder = PdpService::builder(Two::default());
    if let Some(key) = key {
        builder = builder.page_token_key(key);
    }
    let service = builder.build().expect("the module is there");
    let [(path, request), ..] = searches("read");
    let (_, body, _) = post(&service, path, &request).await;
    body["page"]["next_token"].as_str().unwrap().to_string()
}

fn openssl_random() -> [u8; 32] {
    let mut bytes = [0; 32];
    openssl::rand::rand_priv_bytes(&mut bytes).unwrap();
    bytes
}

#[test]
#[ignore = "run by another test, in a process of its own"]
fn a_method_isn_t_asked() {
    assert_eq!(std::os::unix::process::parent_id(), 1);
    assert_eq!(openssl_random(), [7; 32], "OpenSSL's call has other bytes");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (one, two) = (token(None).await, token(None).await);
        assert_ne!(one, two);
        let sevens = token(Some([7; 32])).await;
        assert!(one != sevens && two != sevens);
    });
}

#[test]
#[ignore = "run by another test, in a process of its own"]
fn another_generator_isn_t_asked() {
    // With `random.c`, `getppid` returns 2 if OpenSSL's private generator was used
    // since the last call, 1 if not, and 0 if it belongs to the module.
    let asked = std::os::unix::process::parent_id;
    asked();
    assert_eq!(asked(), 1);
    openssl_random();
    assert_eq!(asked(), 2);
    for _ in 0..3 {
        PdpService::builder(Two::default()).build().unwrap();
        assert_eq!(asked(), 1);
    }
}

/// Puts `count` errors into the thread's OpenSSL error queue, like a host that
/// doesn't read its errors. The queue has 16 slots and keeps the last 15
/// errors.
fn leave_errors(count: usize) {
    for _ in 0..count {
        openssl::x509::X509::from_pem(b"x").unwrap_err().put();
    }
}

#[tokio::test]
async fn errors_that_the_host_left_change_nothing() {
    for count in [1, 20] {
        leave_errors(count);
        PdpService::builder(Two::default()).build().unwrap();
        leave_errors(count);
        let service = service(Two::default());
        for (path, mut request) in searches("read") {
            leave_errors(count);
            let (status, body, _) = post(&service, path, &request).await;
            assert_eq!(status, 200, "{count}: {body}");
            request["page"]["token"] = body["page"]["next_token"].clone();
            leave_errors(count);
            let (status, body, _) = post(&service, path, &request).await;
            assert_eq!(status, 200, "{count}: {body}");
        }
    }
}

/// The checks of the module include requests that OpenSSL must reject. They must
/// give the same result when many threads run them at the same time.
#[test]
fn many_threads_ask_at_once() {
    let service = service(Two::default());
    let rounds = || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            for _ in 0..100 {
                for (path, mut request) in searches("read") {
                    let (_, first, _) = post(&service, path, &request).await;
                    request["page"]["token"] = first["page"]["next_token"].clone();
                    let (status, second, _) = post(&service, path, &request).await;
                    assert_eq!((status, &second["page"]["next_token"]), (200, &json!("")));
                }
            }
        });
    };
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(rounds);
        }
    });
}
