//! Tests bearer tokens.

use std::fs::write;

use crate::support::{Server, XML, exchange, folder, folder_with, is, message, permits, run, with_string};

const FIRST: &str = "first-0123456789abcdef0123456789abcdef";
const SECOND: &str = "second+/0123456789abcdef0123456789abcdef==";

fn decide(server: &Server, authorization: &[&str]) -> crate::support::Answer {
    let mut headers = vec![("Content-Type", XML)];
    headers.extend(authorization.iter().map(|value| ("Authorization", *value)));
    server.post(&headers, with_string("a", false).as_bytes())
}

#[test]
fn only_a_client_with_a_token_is_answered() {
    let file = folder().join("tokens");
    write(&file, format!("# Old and new\n\napp {FIRST}\r\n app\t{SECOND} \n")).expect("a file");
    let name = file.to_str().expect("a name");
    let server = Server::start(&folder_with(&permits()), &["--tokens", name, "--log-level", "debug"]);
    let bearer = |token: &str| format!("Bearer {token}");
    for good in [bearer(FIRST), bearer(SECOND), format!("bearer  {FIRST}")] {
        assert!(is(&decide(&server, &[&good]).body, "Permit", "ok"), "{good}");
    }
    let (first, second) = (bearer(FIRST), bearer(SECOND));
    let longer = format!("{first}0");
    for bad in [
        &[][..],
        &[""],
        &["Bearer"],
        &["Bearer "],
        &[&longer],
        &[&first[..first.len() - 1]],
        &[FIRST],
        &["Bearer app"],
        &["Basic YXBwOmFwcA=="],
        &[&format!("Basic {FIRST}")],
        // With two tokens, the intended one is unclear.
        &[&first, &second],
    ] {
        let answer = decide(&server, bad);
        assert_eq!((answer.status, answer.header("www-authenticate")), (401, Some("Bearer")), "{bad:?}");
        assert!(answer.header("decision-id").is_none() && !answer.body.contains("Decision>"));
    }
    assert_eq!(server.ask(server.address, "GET", "/", &[]).status, 401);
    assert_eq!(server.ask(server.address, "GET", "/", &[("Authorization", &first)]).status, 200);
    assert_eq!(server.ask(server.address, "GET", "/health/ready", &[]).status, 200);
    assert_eq!(server.metric("xacml_http_responses_total{code=\"401\"}"), 12);
    assert_eq!(server.metric("xacml_decisions_total{decision=\"Permit\"}"), 3);
    server.wait_for_log("a client without a valid token was refused");
    assert!(server.log().contains("client=token \"app\""), "{}", server.log());
    // After a reload, the old token is invalid, also on open connections.
    let ask = |token: &str| message("GET", "/", &[("Authorization", token)], b"");
    let mut open = server.connect();
    assert_eq!(exchange(&mut open, &ask(&first)).expect("an answer").status, 200);
    write(&file, format!("app {SECOND}")).expect("a file");
    assert_eq!(server.reload().status, 200);
    assert_eq!(exchange(&mut open, &ask(&first)).expect("an answer").status, 401);
    assert_eq!(decide(&server, &[&second]).status, 200);
    // A file without tokens is an error. It must not turn authentication off.
    for wrong in ["", "# none"] {
        write(&file, wrong).expect("a file");
        assert_eq!(server.reload().status, 500);
        assert_eq!((decide(&server, &[&second]).status, decide(&server, &[]).status), (200, 401));
    }
    for token in [FIRST, SECOND] {
        assert!(!server.log().contains(&token[..12]), "{}", server.log());
    }
}

#[test]
fn the_body_is_not_awaited() {
    let file = folder().join("tokens");
    write(&file, format!("app {FIRST}")).expect("a file");
    let server = Server::start(&folder_with(&permits()), &["--tokens", file.to_str().expect("a name")]);
    let mut message = message("POST", "/pdp", &[("Content-Type", XML)], &[b' '; 1000]);
    message.truncate(message.len() - 1000);
    let answer = exchange(&mut server.connect(), &message).expect("an answer");
    assert_eq!((answer.status, answer.header("connection")), (401, Some("close")));
}

#[test]
fn a_token_file_that_is_wrong_is_not_quoted() {
    let policies = folder_with(&permits());
    let file = folder().join("tokens");
    for (text, reason) in [
        (String::new(), "there's no token"),
        (FIRST.to_owned(), "line 1: a line must have"),
        (format!("app {FIRST} more"), "line 1: a line must have"),
        ("app\nsecret 0123456789".into(), "line 1: a line must have"),
        ("app secret-0123456789".into(), "line 1: the token is shorter"),
        (format!("app {}", &FIRST[..31]), "line 1: the token is shorter"),
        (format!("app {FIRST}\napp {FIRST},"), "line 2: the token has a character"),
        (format!("app {FIRST}\n\nother {FIRST}"), "line 3: the token is there twice"),
    ] {
        write(&file, &text).expect("a file");
        let names = [policies.to_str().expect("a name"), file.to_str().expect("a name")];
        let output = run(&["--policies", names[0], "--tokens", names[1], "--listen", "127.0.0.1:0"], &[]);
        let log = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{log}");
        assert!(log.contains(reason) && !log.contains("0123456789"), "{log}");
    }
}
