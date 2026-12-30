//! Tests of situations that can't be caused from outside the program.

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::watch;
use xacml_rust::{Arguments, CustomFunction, DataType, ExpressionType, ExpressionValue, FunctionError, Pdp};

use super::*;
use crate::config::{Command, read};
use crate::connections::Connections;
use crate::listen::listen;
use crate::load::Part;

const CORE: &str = "urn:oasis:names:tc:xacml";
const STRING: &str = "http://www.w3.org/2001/XMLSchema#string";
const SUBJECT: &str = "urn:oasis:names:tc:xacml:1.0:subject-category:access-subject";

/// A function that panics for the value `panic`, and returns `true` for all others.
struct Panics;

impl CustomFunction for Panics {
    fn identifier(&self) -> &str {
        "urn:example:panics"
    }

    fn parameters(&self) -> Vec<ExpressionType> {
        vec![DataType::String.into()]
    }

    fn result(&self) -> ExpressionType {
        DataType::Boolean.into()
    }

    fn call(&self, arguments: &Arguments<'_>) -> Result<ExpressionValue, FunctionError> {
        let value = arguments.string(0)?;
        assert_ne!(value, "panic");
        Ok(true.into())
    }
}

fn policy() -> String {
    format!(
        "<Policy xmlns=\"{CORE}:3.0:core:schema:wd-17\" PolicyId=\"p\" Version=\"1.0\" \
         RuleCombiningAlgId=\"{CORE}:3.0:rule-combining-algorithm:deny-overrides\"><Target/>\
         <Rule RuleId=\"r\" Effect=\"Permit\"><Condition><Apply FunctionId=\"urn:example:panics\">\
         <Apply FunctionId=\"{CORE}:1.0:function:string-one-and-only\"><AttributeDesignator Category=\"{SUBJECT}\" \
         AttributeId=\"s\" DataType=\"{STRING}\" MustBePresent=\"true\"/></Apply></Apply></Condition></Rule></Policy>"
    )
}

fn ask(address: SocketAddr, value: &str) -> String {
    let body = format!(
        "{{\"Request\":{{\"AccessSubject\":[{{\"Attribute\":[{{\"AttributeId\":\"s\",\"Value\":\"{value}\"}}]}}]}}}}"
    );
    post(address, "/pdp", "application/xacml+json", &body)
}

/// Like `ask`, with AuthZEN and an evaluation for each value.
fn ask_authzen(address: SocketAddr, values: &[&str]) -> String {
    let subject =
        |value: &&str| format!("{{\"subject\":{{\"type\":\"t\",\"id\":\"i\",\"properties\":{{\"s\":\"{value}\"}}}}}}");
    let evaluations: Vec<_> = values.iter().map(subject).collect();
    let body = format!(
        "{{\"action\":{{\"name\":\"n\"}},\"resource\":{{\"type\":\"t\",\"id\":\"i\"}},\"evaluations\":[{}]}}",
        evaluations.join(",")
    );
    post(address, "/access/v1/evaluations", "application/json", &body)
}

fn post(address: SocketAddr, path: &str, media_type: &str, body: &str) -> String {
    let mut stream = TcpStream::connect(address).unwrap();
    let head = format!("POST {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: {media_type}");
    write!(stream, "{head}\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).unwrap();
    answer
}

/// With a single thread, a panic that ended the thread or kept its turn would block all later
/// requests.
#[tokio::test(flavor = "multi_thread")]
async fn a_function_that_panics_gives_no_decision_and_the_server_goes_on() {
    let file = std::env::temp_dir().join(format!("xacml-rust-server-panics-{}.xml", std::process::id()));
    std::fs::write(&file, policy()).unwrap();
    let arguments = ["--policy", file.to_str().unwrap(), "--threads", "1", "--queue", "0", "--authzen"];
    let Ok(Command::Run(config)) = read(arguments.into_iter().map(Into::into), std::iter::empty()) else {
        panic!("the settings are right")
    };
    let files = Files::load_with(Pdp::builder().function(Panics), &config).unwrap();
    std::fs::remove_file(&file).unwrap();
    let server = Arc::new(Server::new(config, files, None).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (_stop, stopped) = watch::channel(false);
    tokio::spawn(listen(Arc::clone(&server), Side::Decisions, listener, Connections::new(4, None, 2), stopped));
    let asking = tokio::task::spawn_blocking(move || {
        for _ in 0..5 {
            let failed = ask(address, "panic");
            assert!(failed.starts_with("HTTP/1.1 500 "), "{failed}");
            assert!(failed.ends_with("No decision was made.\n") && !failed.contains("Permit"), "{failed}");
            let good = ask(address, "a");
            assert!(good.starts_with("HTTP/1.1 200 ") && good.contains("\"Permit\""), "{good}");
        }
        // The other evaluations of a batch keep their decisions.
        let batch = ask_authzen(address, &["a", "panic", "b"]);
        let (_, body) = batch.split_once("\r\n\r\n").unwrap();
        let start = "{\"evaluations\":[{\"decision\":true},{\"decision\":false,\"context\":{\"error\":{";
        assert!(body.starts_with(start) && body.ends_with("{\"decision\":true}]}"), "{batch}");
    });
    asking.await.unwrap();
    let metrics = server.events.metrics.text();
    assert!(metrics.contains("xacml_decisions_total{decision=\"Permit\"} 7\n"), "{metrics}");
    assert!(metrics.contains("xacml_http_responses_total{code=\"500\"} 5\n"), "{metrics}");
}

fn text(status: u16) -> String {
    format!("HTTP/1.1 {status} ")
}

/// Two reloads at once would need the memory of both.
#[tokio::test(flavor = "multi_thread")]
async fn one_request_to_reload_is_served_at_a_time() {
    let file = std::env::temp_dir().join(format!("xacml-rust-server-reload-{}.xml", std::process::id()));
    std::fs::write(&file, policy()).unwrap();
    let arguments = ["--policy", file.to_str().unwrap()];
    let Ok(Command::Run(config)) = read(arguments.into_iter().map(Into::into), std::iter::empty()) else {
        panic!("the settings are right")
    };
    let files = Files::load_with(Pdp::builder().function(Panics), &config).unwrap();
    let server = Arc::new(Server::new(config, files, None).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (_stop, stopped) = watch::channel(false);
    // With only one place, a second connection displaces the first, unless the first waits for a
    // reload.
    let connections = Connections::new(1, None, 1);
    tokio::spawn(listen(Arc::clone(&server), Side::Admin, listener, Arc::clone(&connections), stopped));
    let reload = move || tokio::task::spawn_blocking(move || post(address, "/reload", "text/plain", ""));
    let running = Arc::clone(&server.reloading).lock_owned().await;
    assert!(reload().await.unwrap().starts_with(&text(409)));
    drop(running);
    // Holding the loads of the part has the same effect as a load that runs.
    let hold = server.loads[0].hold().await;
    let waits = reload();
    // Until the request has the turn to reload, a new connection could displace its connection.
    let is_protected = async {
        while connections.protected() == 0 {
            assert!(!waits.is_finished(), "it didn't wait");
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(Duration::from_secs(60), is_protected).await.expect("a protected connection");
    tokio::task::spawn_blocking(move || {
        let mut second = TcpStream::connect(address).unwrap();
        let _ = second.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n");
        let mut answer = Vec::new();
        let _ = second.read_to_end(&mut answer);
        assert!(answer.is_empty(), "it took the place of the reload");
    })
    .await
    .unwrap();
    drop(hold);
    assert!(waits.await.unwrap().starts_with(&text(200)));
    std::fs::remove_file(&file).unwrap();
}

/// Requests from an authenticated client share a scheduling key across addresses. Requests
/// without an authenticated client share a key when their addresses match.
#[test]
fn turns_go_by_name_and_else_by_address() {
    let (one, other) = (Some("192.0.2.1".parse().unwrap()), Some("192.0.2.2".parse().unwrap()));
    let client = Client::Token("app".into());
    assert_eq!(who(Some(&client), one), who(Some(&client), other));
    assert_ne!(who(None, one), who(None, other));
    assert_ne!(who(Some(&client), one), who(None, one));
}

/// A function that replaces the policy with another one, reloads the policies, and returns `true`.
struct Reloads(OnceLock<Arc<Server>>, PathBuf);

impl CustomFunction for &'static Reloads {
    fn identifier(&self) -> &str {
        "urn:example:panics"
    }

    fn parameters(&self) -> Vec<ExpressionType> {
        vec![DataType::String.into()]
    }

    fn result(&self) -> ExpressionType {
        DataType::Boolean.into()
    }

    fn call(&self, _: &Arguments<'_>) -> Result<ExpressionValue, FunctionError> {
        let server = self.0.get().unwrap();
        std::fs::write(&self.1, policy().replace("Permit", "Deny")).unwrap();
        server.files.reload(Part::Policies, &server.config).unwrap();
        Ok(true.into())
    }
}

/// All evaluations of a batch must use the same policies, even if a reload happens between them.
#[tokio::test(flavor = "multi_thread")]
async fn a_reload_does_not_split_a_batch() {
    let file = std::env::temp_dir().join(format!("xacml-rust-server-batch-{}.xml", std::process::id()));
    std::fs::write(&file, policy()).unwrap();
    let arguments = ["--policy", file.to_str().unwrap(), "--authzen"];
    let Ok(Command::Run(config)) = read(arguments.into_iter().map(Into::into), std::iter::empty()) else {
        panic!("the settings are right")
    };
    let reloads: &Reloads = Box::leak(Box::new(Reloads(OnceLock::new(), file.clone())));
    let files = Files::load_with(Pdp::builder().function(reloads), &config).unwrap();
    let server = Arc::new(Server::new(config, files, None).unwrap());
    assert!(reloads.0.set(Arc::clone(&server)).is_ok());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (_stop, stopped) = watch::channel(false);
    tokio::spawn(listen(server, Side::Decisions, listener, Connections::new(4, None, 2), stopped));
    let ask = move || tokio::task::spawn_blocking(move || ask_authzen(address, &["a", "b", "c"]));
    let decisions = |answer: String| answer.split_once("\r\n\r\n").map(|(_, body)| body.to_owned()).unwrap();
    assert_eq!(decisions(ask().await.unwrap()).matches("\"decision\":true").count(), 3);
    assert_eq!(decisions(ask().await.unwrap()).matches("\"decision\":false").count(), 3);
    std::fs::remove_file(&file).unwrap();
}
