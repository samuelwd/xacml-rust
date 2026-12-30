//! Tests files that change while the server runs.

use std::fs::{Permissions, create_dir, remove_file, rename, set_permissions, write};
use std::io::Write as _;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::support::{
    Server, XML, connect, exchange, folder, folder_with, is, message, permits, policy, until, with_string,
};

/// Sets the flag when dropped, so that the threads of a test end even if the test fails.
struct Ends<'t>(&'t AtomicBool);

impl Drop for Ends<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

fn denies() -> String {
    policy("denies", "Deny", "")
}

#[test]
fn the_endpoint_and_the_signal_reload() {
    let folder = folder_with(&permits());
    let server = Server::start(&folder, &[]);
    let body = with_string("a", false);
    assert!(is(&server.decide(&body).body, "Permit", "ok"));
    write(folder.join("root.xml"), denies()).expect("a file");
    assert!(is(&server.decide(&body).body, "Permit", "ok"));
    let answer = server.reload();
    assert_eq!((answer.status, answer.body.as_str()), (200, "policies: loaded 1 root, 0 for references\n"));
    assert!(is(&server.decide(&body).body, "Deny", "ok"));
    write(folder.join("root.xml"), permits()).expect("a file");
    server.signal("HUP");
    until("the new policy", || is(&server.decide(&body).body, "Permit", "ok").then_some(()));
}

/// A web page in a browser on the same machine can send a POST to the loopback address.
#[test]
fn a_web_page_cannot_reload() {
    let server = Server::start(&folder_with(&permits()), &[]);
    assert_eq!(server.ask(server.admin, "POST", "/reload", &[("Origin", "https://example.com")]).status, 403);
}

/// A reload needs no body, so connections that announce a body and don't send it don't
/// block the admin listener.
#[test]
fn requests_without_their_body_do_not_hold_the_admin_listener() {
    let server = Server::start(&folder_with(&permits()), &[]);
    let head = b"POST /reload HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1000\r\n\r\n";
    let held: Vec<_> = (0..64)
        .map(|_| {
            let mut stream = connect(server.admin);
            let _ = stream.write_all(head);
            stream
        })
        .collect();
    for _ in 0..5 {
        assert_eq!(server.ask(server.admin, "GET", "/health/live", &[]).status, 200);
    }
    drop(held);
}

#[test]
fn a_failed_reload_keeps_the_policies_and_is_reported() {
    let folder = folder_with(&permits());
    let server = Server::start(&folder, &[]);
    let ready = |address| server.ask(address, "GET", "/health/ready", &[]);
    assert!(ready(server.admin).body.contains("\"last_reload\":\"ok\""));
    let secret = "secret-attribute";
    let unknown = permits().replace("<Rule ", &format!("<Rule {secret}=\"1\" "));
    for (number, broken) in [Some("<Policy".to_owned()), Some(unknown), None].into_iter().enumerate() {
        match broken {
            Some(text) => write(folder.join("root.xml"), text).expect("a file"),
            None => remove_file(folder.join("root.xml")).expect("the file"),
        }
        let answer = server.reload();
        assert_eq!(answer.status, 500);
        assert!(
            answer.body.starts_with("policies: reload failed, and what was in use stays: ")
                && !answer.body.contains(secret),
            "{}",
            answer.body
        );
        let reason = answer.body.split_once("stays: ").expect("a reason").1.trim();
        server
            .wait_for_log(&format!("ERROR reload failed, and what was in use stays part=\"policies\" reason={reason}"));
        assert!(!server.log().contains(secret));
        // The server still makes decisions, so it's ready.
        let answer = ready(server.admin);
        assert_eq!(answer.status, 200);
        assert!(answer.body.contains("\"last_reload\":\"failed\",\"last_reload_failed_at\":"), "{}", answer.body);
        // Clients of the listener for decisions don't learn that a new policy may not be
        // in effect yet.
        let answer = ready(server.address);
        assert_eq!((answer.status, answer.body.as_str()), (200, "{\"status\":\"ready\"}\n"));
        assert!(is(&server.decide(&with_string("a", false)).body, "Permit", "ok"));
        assert_eq!(server.metric("xacml_failed_loads_total{part=\"policies\"}"), number as u64 + 1);
        assert_eq!(server.metric("xacml_last_load_failed{part=\"policies\"}"), 1);
    }
    write(folder.join("root.xml"), denies()).expect("a file");
    assert_eq!(server.reload().status, 200);
    assert_eq!(server.metric("xacml_last_load_failed{part=\"policies\"}"), 0);
    assert!(ready(server.admin).body.contains("\"last_reload\":\"ok\""));
    assert!(is(&server.decide(&with_string("a", false)).body, "Deny", "ok"));
}

/// Files as in a Kubernetes volume: links through `..data`, which is replaced with a link
/// to another folder.
#[test]
fn a_change_is_noticed_if_the_settings_ask_for_it() {
    let folder = folder();
    let publish = |version: &str, text: &str| {
        create_dir(folder.join(version)).expect("a folder");
        write(folder.join(version).join("root.xml"), text).expect("a file");
        let _ = remove_file(folder.join("..new"));
        symlink(version, folder.join("..new")).expect("a link");
        rename(folder.join("..new"), folder.join("..data")).expect("the link in place");
    };
    publish("..1", &permits());
    symlink("..data/root.xml", folder.join("root.xml")).expect("a link");
    let server = Server::start(&folder, &["--watch-interval", "1"]);
    let still = Server::start(&folder, &[]);
    let decides = |server: &Server, decision: &str| is(&server.decide(&with_string("a", false)).body, decision, "ok");
    assert!(decides(&server, "Permit"));
    publish("..2", &denies());
    until("the new policy", || decides(&server, "Deny").then_some(()));
    publish("..3", "<Policy");
    until("the failure", || (server.metric("xacml_last_load_failed{part=\"policies\"}") == 1).then_some(()));
    assert!(decides(&server, "Deny"));
    publish("..4", &permits());
    until("the next policy", || decides(&server, "Permit").then_some(()));
    // Nothing is loaded without a change, except after a failure.
    assert_eq!(server.metric("xacml_last_load_failed{part=\"policies\"}"), 0);
    assert_eq!(server.log().matches("policies loaded").count(), 3);
    assert_eq!(still.log().matches("policies loaded").count(), 1);
}

/// A removed token becomes invalid without a request to reload.
#[test]
fn a_revoked_token_is_noticed() {
    let (stolen, good) = ("0123456789abcdef0123456789abcdef", "1123456789abcdef0123456789abcdef");
    let tokens = folder().join("tokens");
    write(&tokens, format!("stolen {stolen}\napp {good}")).expect("a file");
    let arguments = ["--tokens", tokens.to_str().expect("a name"), "--watch-interval", "1"];
    let server = Server::start(&folder_with(&permits()), &arguments);
    let status = |token: &str| {
        let authorization = format!("Bearer {token}");
        server.ask(server.address, "GET", "/", &[("Authorization", &authorization)]).status
    };
    assert_eq!((status(stolen), status(good)), (200, 200));
    write(&tokens, format!("app {good}")).expect("a file");
    until("the new tokens", || (status(stolen) == 401).then_some(()));
    assert_eq!(status(good), 200);
    // The other parts haven't changed, so they aren't loaded again.
    assert_eq!(server.log().matches("policies loaded").count(), 1);
}

/// The policy folder and the token file can have different writers, so an error in one
/// must not affect the other.
#[test]
fn a_wrong_policy_does_not_keep_a_revoked_token() {
    let (stolen, good) = ("0123456789abcdef0123456789abcdef", "1123456789abcdef0123456789abcdef");
    let tokens = folder().join("tokens");
    write(&tokens, format!("stolen {stolen}\napp {good}")).expect("a file");
    let policies = folder_with(&permits());
    let server = Server::start(&policies, &["--tokens", tokens.to_str().expect("a name")]);
    let status = |token: &str| {
        let authorization = format!("Bearer {token}");
        let headers = [("Content-Type", XML), ("Authorization", &authorization)];
        server.post(&headers, with_string("a", false).as_bytes()).status
    };
    assert_eq!((status(stolen), status(good)), (200, 200));
    write(&tokens, format!("app {good}")).expect("a file");
    write(policies.join("typo.xmll"), "").expect("a file");
    let answer = server.reload();
    assert_eq!(answer.status, 500);
    assert!(answer.body.starts_with("tokens: loaded 1\npolicies: reload failed"), "{}", answer.body);
    assert_eq!((status(stolen), status(good)), (401, 200));
    let ready = server.ask(server.admin, "GET", "/health/ready", &[]).body;
    let (tokens_state, policies_state) = ready.split_once("\"policies\"").expect("both parts");
    assert!(tokens_state.contains("\"tokens\"") && tokens_state.contains("\"last_reload\":\"ok\""), "{ready}");
    assert!(policies_state.contains("\"last_reload\":\"failed\""), "{ready}");
    let failed = |part: &str| server.metric(&format!("xacml_last_load_failed{{part=\"{part}\"}}"));
    assert_eq!((failed("tokens"), failed("policies")), (0, 1));
    // The reverse case: the policies are valid, and the token file isn't.
    remove_file(policies.join("typo.xmll")).expect("the file");
    write(policies.join("root.xml"), denies()).expect("a file");
    write(&tokens, "app").expect("a file");
    let answer = server.reload();
    assert!(answer.status == 500 && answer.body.contains("policies: loaded"), "{}", answer.body);
    assert_eq!((status(stolen), status(good)), (401, 200));
    assert_eq!((failed("tokens"), failed("policies")), (1, 0));
}

/// Someone who keeps changing one file can't prevent a new `Deny` in another file from taking
/// effect.
#[test]
fn files_that_never_rest_are_loaded_too() {
    let policies = folder_with(&permits());
    let note = folder().join("note");
    write(&note, permits().replace("\"permits\"", "\"note\"")).expect("a file");
    let arguments = ["--watch-interval", "1", "--reference", note.to_str().expect("a name")];
    let server = Server::start(&policies, &arguments);
    let is_over = AtomicBool::new(false);
    let decides = |decision: &str| is(&server.decide(&with_string("a", false)).body, decision, "ok");
    std::thread::scope(|scope| {
        let _ends = Ends(&is_over);
        scope.spawn(|| {
            for round in 0.. {
                if is_over.load(Ordering::Relaxed) {
                    break;
                }
                // Files whose names start with a dot, and the time of the folder, don't
                // count as changes.
                write(policies.join(".note"), "").expect("a file");
                remove_file(policies.join(".note")).expect("the file");
                let text = permits().replace("\"permits\"", "\"note\"") + &" ".repeat(round % 97);
                write(&note, text).expect("a file");
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        });
        write(policies.join("root.xml"), denies()).expect("a file");
        until("the new policy", || decides("Deny").then_some(()));
        server.wait_for_log("the files keep changing");
    });
}

#[test]
fn a_dot_file_is_no_change() {
    let policies = folder_with(&permits());
    let server = Server::start(&policies, &["--watch-interval", "1"]);
    let is_over = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let _ends = Ends(&is_over);
        scope.spawn(|| {
            while !is_over.load(Ordering::Relaxed) {
                write(policies.join(".note"), "").expect("a file");
                remove_file(policies.join(".note")).expect("the file");
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        });
        write(policies.join("root.xml"), denies()).expect("a file");
        until("the new policy", || is(&server.decide(&with_string("a", false)).body, "Deny", "ok").then_some(()));
    });
    // The policy is loaded as soon as two checks in a row find the same state.
    assert!(!server.log().contains("keep changing"), "{}", server.log());
}

/// For example, a network folder can be unavailable for a moment.
#[test]
fn a_failed_load_is_tried_again_without_a_change() {
    let policies = folder_with(&permits());
    let server = Server::start(&policies, &["--watch-interval", "1"]);
    let root = policies.join("root.xml");
    write(&root, denies()).expect("a file");
    // The mode of a file isn't compared, so restoring it doesn't count as a change.
    set_permissions(&root, Permissions::from_mode(0o000)).expect("a mode");
    until("the failure", || server.log().contains("reload failed").then_some(()));
    set_permissions(&root, Permissions::from_mode(0o600)).expect("a mode");
    until("the new policy", || is(&server.decide(&with_string("a", false)).body, "Deny", "ok").then_some(()));
}

/// Each request gets a decision from either the old or the new policies.
#[test]
fn no_request_fails_during_reloads() {
    let folder = folder_with(&permits());
    let server = Server::start(&folder, &[]);
    let is_over = AtomicBool::new(false);
    let message = message("POST", "/pdp", &[("Content-Type", XML)], with_string("a", false).as_bytes());
    let ask = || {
        let mut stream = server.connect();
        let mut seen = [0, 0];
        while !is_over.load(Ordering::Relaxed) {
            let answer = exchange(&mut stream, &message).expect("an answer");
            assert_eq!(answer.status, 200);
            if is(&answer.body, "Permit", "ok") {
                seen[0] += 1;
            } else {
                assert!(is(&answer.body, "Deny", "ok"), "{}", answer.body);
                seen[1] += 1;
            }
        }
        seen
    };
    std::thread::scope(|scope| {
        let ends = Ends(&is_over);
        let clients: Vec<_> = (0..4).map(|_| scope.spawn(ask)).collect();
        for round in 0..60 {
            let text = [permits(), denies(), "<Policy/>".into()][round % 3].clone();
            write(folder.join("root.xml"), text).expect("a file");
            assert_eq!(server.reload().status, if round % 3 == 2 { 500 } else { 200 });
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        drop(ends);
        for client in clients {
            let seen = client.join().expect("no failed request");
            assert!(seen[0] > 0 && seen[1] > 0, "{seen:?}");
        }
    });
}

/// The certificate, key, or CA file is replaced with a named pipe that nobody writes to.
/// A load that opens the pipe like a regular file never ends.
#[test]
fn a_file_that_hangs_does_not_keep_a_revoked_token() {
    let (stolen, good) = ("0123456789abcdef0123456789abcdef", "1123456789abcdef0123456789abcdef");
    let own = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).expect("a certificate");
    for name in ["cert", "key", "ca"] {
        let folder = folder();
        let path = |name: &str| folder.join(name).to_str().expect("a name").to_owned();
        write(path("cert"), own.cert.pem()).expect("a file");
        write(path("ca"), own.cert.pem()).expect("a file");
        write(path("key"), own.signing_key.serialize_pem()).expect("a file");
        write(path("tokens"), format!("stolen {stolen}\napp {good}")).expect("a file");
        let arguments = [("tls-cert", "cert"), ("tls-key", "key"), ("client-ca", "ca"), ("tokens", "tokens")];
        let arguments = arguments.map(|(setting, name)| format!("--{setting}={}", path(name)));
        let server = Server::start(&folder_with(&permits()), &arguments.each_ref().map(String::as_str));
        remove_file(path(name)).expect("the file");
        assert!(Command::new("mkfifo").arg(path(name)).status().expect("it runs").success());
        write(path("tokens"), format!("app {good}")).expect("a file");
        let answer = server.reload();
        assert_eq!(answer.status, 500);
        assert!(answer.body.contains("tokens: loaded 1\n") && answer.body.contains("not a file"), "{}", answer.body);
        assert_eq!(server.metric("xacml_last_load_failed{part=\"tokens\"}"), 0);
        let part = if name == "ca" { "client_ca" } else { "server_certificate" };
        assert_eq!(server.metric(&format!("xacml_last_load_failed{{part=\"{part}\"}}")), 1);
        assert_eq!(server.reload().status, 500, "a reload can follow");
    }
}
