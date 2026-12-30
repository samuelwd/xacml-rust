//! Tests the REST Profile of XACML 3.0 Version 1.1 by section, and compares the
//! server's answers with the library's.

use std::path::Path;

use xacml_rust::testing::request_as_json;
use xacml_rust::{Combining, Limits, Pdp, Request, Response, StatusCode};
use xacml_rust_conformance::{Case, cases, own_cases};

use crate::support::{
    Answer, JSON, Server, XML, connect, exchange, folder_with, is, message, permits, policy, slow_policy,
    with_integers, with_string,
};

const RELATION: &str = "http://docs.oasis-open.org/xacml/ns/relation/pdp";

/// Sections 2.2.1 and 4.2.2.
#[test]
fn the_entry_point_links_to_the_pdp() {
    let server = Server::start(&folder_with(&permits()), &[]);
    for accept in [None, Some("application/xml"), Some("*/*"), Some("application/home+xml, application/json;q=0.5")] {
        let headers: Vec<_> = accept.map(|accept| ("Accept", accept)).into_iter().collect();
        let answer = server.ask(server.address, "GET", "/", &headers);
        assert_eq!((answer.status, answer.header("content-type")), (200, Some("application/home+xml")), "{accept:?}");
        let document = roxmltree::Document::parse(&answer.body).expect("XML");
        assert_eq!(document.root_element().children().filter(|node| node.is_element()).count(), 1);
        assert!(answer.body.contains(&format!("rel=\"{RELATION}\"")) && answer.body.contains("href=\"/pdp\""));
    }
    let answer = server.ask(server.address, "GET", "/", &[("Accept", "application/json")]);
    assert_eq!((answer.status, answer.header("content-type")), (200, Some("application/home+json")));
    assert_eq!(answer.body, format!("{{\"resources\":{{\"{RELATION}\":{{\"href\":\"/pdp\"}}}}}}\n"));
    assert_eq!(server.ask(server.address, "GET", "/", &[("Accept", "text/html")]).status, 406);
    assert_eq!(server.ask(server.address, "HEAD", "/", &[]).status, 200);
}

/// Sections 2.2.2 and 4.2.3: a valid request gets status 200, regardless of the
/// decision.
#[test]
fn a_decision_has_status_200_and_is_not_cached() {
    let server = Server::start(&folder_with(&permits()), &[]);
    let answer = server.decide(&with_string("a", false));
    assert_eq!(answer.status, 200);
    assert!(is(&answer.body, "Permit", "ok"), "{}", answer.body);
    assert_eq!(answer.header("content-type"), Some("application/xacml+xml; version=3.0"));
    assert_eq!(answer.header("cache-control"), Some("no-store"));
    assert_eq!(answer.header("server"), None);
    assert!(!answer.head.contains(env!("CARGO_PKG_VERSION")));
}

/// Section 4.2.3: an invalid request gets status 400. The body is still a XACML
/// response.
#[test]
fn an_invalid_request_has_status_400() {
    let server = Server::start(&folder_with(&permits()), &[]);
    let dtd = format!("<!DOCTYPE Request [<!ENTITY a \"b\">]>{}", with_string("&a;", false));
    let unknown = with_string("a", false).replace("<Attribute ", "<Attribute Unknown=\"1\" ");
    let policy = permits();
    for body in ["", "not XML", "<Request/>", "{\"Request\":{}}", "\u{1}", &dtd, &unknown, &policy] {
        let answer = server.decide(body);
        assert_eq!(answer.status, 400, "{body}");
        assert!(is(&answer.body, "Indeterminate", "syntax-error"), "{}", answer.body);
    }
    // A body that isn't UTF-8, and a valid request in UTF-16.
    let utf16: Vec<u8> = with_string("a", false).encode_utf16().flat_map(u16::to_le_bytes).collect();
    for body in [&b"\xff\xfe"[..], &utf16] {
        let answer = server.post(&[("Content-Type", XML)], body);
        assert_eq!(answer.status, 400);
        assert!(is(&answer.body, "Indeterminate", "syntax-error"), "{}", answer.body);
    }
}

/// The server reads every request as UTF-8. If a request declares another encoding,
/// its sender or a gateway would read different characters than the server.
#[test]
fn another_encoding_is_refused() {
    let server = Server::start(&folder_with(&permits()), &[]);
    let body = with_string("\u{e9}", true);
    for good in ["encoding=\"UTF-8\"", "encoding = 'utf-8' standalone=\"yes\"", ""] {
        for mark in ["", "\u{feff}"] {
            let answer = server.decide(&format!("{mark}<?xml version=\"1.0\" {good}?>{body}"));
            assert!(answer.status == 200 && is(&answer.body, "Permit", "ok"), "{good}: {}", answer.body);
        }
    }
    for bad in ["encoding=\"ISO-8859-1\"", "encoding='UTF-16'", "encoding=\"UTF-7\"", "encoding", "encoding=\"\""] {
        for mark in ["", "\u{feff}"] {
            let answer = server.decide(&format!("{mark}<?xml version=\"1.0\" {bad}?>{body}"));
            assert_eq!(answer.status, 400, "{bad}");
            assert!(is(&answer.body, "Indeterminate", "syntax-error"), "{}", answer.body);
        }
    }
}

/// If a page's host name starts resolving to loopback, requests using the same
/// scheme, host, and port still have the page's origin. Without the server's
/// checks, the page could read decisions or metrics.
#[test]
fn a_web_page_is_not_answered() {
    let send = |address, start: &str, headers: &[&str]| {
        let body = if start.starts_with("POST /pdp") { with_string("a", false) } else { String::new() };
        let lines: String = headers.iter().map(|line| format!("{line}\r\n")).collect();
        let length = body.len();
        let text = format!("{start} HTTP/1.1\r\n{lines}Content-Type: {XML}\r\nContent-Length: {length}\r\n\r\n{body}");
        exchange(&mut connect(address), text.as_bytes()).expect("an answer").status
    };
    let server = Server::start(&folder_with(&permits()), &[]);
    let (host, origin) = ("Host: evil.example:8080", "Origin: http://evil.example:8080");
    for (address, start) in [
        (server.address, "POST /pdp"),
        (server.address, "GET /"),
        (server.address, "GET /health/ready"),
        (server.admin, "GET /metrics"),
        (server.admin, "POST /reload"),
    ] {
        assert_eq!(send(address, start, &[host]), 421, "{start}");
        assert_eq!(send(address, start, &["Host: localhost", origin]), 403, "{start}");
        assert_eq!(send(address, start, &["Host: localhost", "Origin: null"]), 403, "{start}");
        // Browsers send these values for an image, which has no `Origin`, or for a
        // link.
        for site in ["cross-site", "same-site"] {
            let site = format!("Sec-Fetch-Site: {site}");
            assert_eq!(send(address, start, &["Host: 127.0.0.1", &site]), 403, "{start}");
        }
        // The value for an address that the user typed.
        assert_eq!(send(address, start, &["Host: 127.0.0.1", "Sec-Fetch-Site: none"]), 200, "{start}");
        assert_eq!(send(address, start, &["Host: 127.0.0.1:1"]), 200, "{start}");
        // RFC 9112, section 3.2.
        assert_eq!(send(address, start, &[]), 400, "{start}");
        assert_eq!(send(address, start, &["Host: localhost", "Host: localhost"]), 400, "{start}");
    }
    assert_eq!(send(server.address, "POST http://evil.example/pdp", &["Host: localhost"]), 421);
    assert_eq!(server.metric("xacml_http_responses_total{code=\"421\"}"), 6);
    // A name from the settings, such as behind a proxy that passes the header on.
    let server = Server::start(&folder_with(&permits()), &["--allowed-host", "pdp.example"]);
    assert_eq!(send(server.address, "POST /pdp", &["Host: PDP.example:8080"]), 200);
    assert_eq!(send(server.address, "POST /pdp", &[host]), 421);
    // On an address that other machines can reach, any name is accepted unless the
    // settings list names.
    let policies = folder_with(&permits());
    let all = [
        ("XACML_SERVER_POLICIES", policies.to_str().expect("a name")),
        ("XACML_SERVER_LISTEN", "0.0.0.0:0"),
        ("XACML_SERVER_INSECURE_LISTEN", "true"),
        ("XACML_SERVER_ALLOWED_HOST", "pdp.example"),
    ];
    for (settings, status) in [(&all[..3], 200), (&all[..], 421)] {
        let server = Server::start_by_environment(settings);
        let address = ([127, 0, 0, 1], server.address.port()).into();
        assert_eq!(send(address, "POST /pdp", &["Host: other.example"]), status);
    }
}

/// Otherwise, a proxy in front of the server could read a different body than the
/// server.
#[test]
fn chunked_is_the_only_transfer_encoding() {
    let server = Server::start(&folder_with(&permits()), &[]);
    let body = with_string("a", false);
    let chunks = format!("{:x}\r\n{body}\r\n0\r\n\r\n", body.len());
    for (codings, status) in [
        ("chunked", 200),
        ("Chunked", 200),
        ("gzip, chunked", 501),
        ("x\r\nTransfer-Encoding: chunked", 501),
        ("chunked\r\nTransfer-Encoding: chunked", 501),
    ] {
        let head = format!(
            "POST /pdp HTTP/1.1\r\nHost: localhost\r\nContent-Type: {XML}\r\nTransfer-Encoding: {codings}\r\n\r\n"
        );
        let answer = exchange(&mut server.connect(), (head + &chunks).as_bytes()).expect("an answer");
        assert_eq!(answer.status, status, "{codings}");
    }
}

/// An error may quote the request, but only a short part, because a client that
/// doesn't read its response would keep that text in memory.
#[test]
fn errors_are_short() {
    let server = Server::start(&folder_with(&permits()), &[]);
    let (name, text) = ("a".repeat(800_000), "&lt;".repeat(200_000));
    let good = with_string("a", false);
    for bad in [
        good.replace("DataType=\"", &format!("DataType=\"{text}")),
        good.replace(
            "DataType=\"http://www.w3.org/2001/XMLSchema#string\">",
            &format!("DataType=\"http://www.w3.org/2001/XMLSchema#integer\">{text}"),
        ),
        good.replace("<Attribute ", &format!("<{name} ")),
        good.replace("<Attribute ", &format!("<Attribute {name}=\"\" ")),
        good.replace("<Attribute ", &format!("<Attribute {name} ")),
        format!("<{name}/>"),
    ] {
        let answer = server.decide(&bad);
        assert!(answer.body.contains("Indeterminate") && answer.body.len() < 10_000, "{}", answer.body.len());
    }
    for bad in [
        format!("{{\"Request\":{{\"{name}\":1}}}}"),
        format!("{{\"Request\":\"{name}\"}}"),
        format!(
            "{{\"Request\":{{\"Action\":[{{\"Attribute\":[{{\"AttributeId\":\"a\",\"Value\":1,\"DataType\":\"{name}\"}}]}}]}}}}"
        ),
        format!("{{\"Request\":{name}"),
    ] {
        let answer = server.post(&[("Content-Type", "application/xacml+json")], bad.as_bytes());
        assert!(answer.body.contains("Indeterminate") && answer.body.len() < 10_000, "{}", answer.body.len());
    }
}

/// Section 2.3.3.
#[test]
fn media_types_are_negotiated() {
    let server = Server::start(&folder_with(&permits()), &[]);
    let body = with_string("a", false);
    let status = |headers: &[(&str, &str)]| server.post(headers, body.as_bytes()).status;
    for good in [XML, "application/xacml+xml; version=3.0", "Application/XACML+XML;Version=\"3.0\"; charset=UTF-8"] {
        assert_eq!(status(&[("Content-Type", good)]), 200, "{good}");
    }
    let other_version = "application/xacml+xml; version=2.0";
    for bad in [other_version, "application/xacml+xml; charset=utf-16", "text/plain", "*/*", "xml", ""] {
        assert_eq!(status(&[("Content-Type", bad)]), 415, "{bad}");
    }
    assert_eq!(status(&[]), 415);
    assert_eq!(status(&[("Content-Type", XML), ("Content-Type", "text/plain")]), 415);
    assert_eq!(status(&[("Content-Type", XML), ("Content-Encoding", "gzip")]), 415);
    assert_eq!(status(&[("Content-Type", JSON)]), 400);
    let last = "text/html, application/xacml+xml; version=3.0; q=0.1";
    for good in ["*/*", "application/*", XML, last, "*/*;q=0, application/xacml+xml"] {
        assert_eq!(status(&[("Content-Type", XML), ("Accept", good)]), 200, "{good}");
    }
    for bad in ["text/html", other_version, "application/xacml+xml;q=0, application/xacml+json;q=0, */*", "", "*/*;q=x"]
    {
        let answer = server.post(&[("Content-Type", XML), ("Accept", bad)], body.as_bytes());
        assert_eq!(answer.status, 406, "{bad}");
        assert!(!answer.body.contains("Permit"));
    }
}

/// JSON Profile, section 3. Clients can also ask for the response in the other
/// format.
#[test]
fn json_is_a_format_too() {
    let server = Server::start(&folder_with(&permits()), &[]);
    let xml = with_string("a", false);
    let json = request_as_json(&xml, 0).expect("JSON");
    let ask = |format: &str, accept: Option<&str>, body: &str| {
        let mut headers = vec![("Content-Type", format)];
        headers.extend(accept.map(|accept| ("Accept", accept)));
        server.post(&headers, body.as_bytes())
    };
    let is_json = |answer: &Answer| answer.header("content-type") == Some("application/xacml+json; version=3.0");
    for (format, accept, body, expects_json) in [
        (JSON, None, &json, true),
        (JSON, Some("*/*"), &json, true),
        (JSON, Some(XML), &json, false),
        (XML, None, &xml, false),
        (XML, Some("application/*"), &xml, false),
        (XML, Some(JSON), &xml, true),
        (XML, Some("application/xacml+xml;q=0.5, application/xacml+json"), &xml, true),
    ] {
        let answer = ask(format, accept, body);
        assert_eq!((answer.status, is_json(&answer)), (200, expects_json), "{format} {accept:?}");
        if expects_json {
            assert!(answer.body.contains("\"Decision\":\"Permit\""), "{}", answer.body);
        } else {
            assert!(is(&answer.body, "Permit", "ok"), "{}", answer.body);
        }
    }
    for bad in ["", "{", "[]", "{}", &xml, &json[..json.len() - 1], &format!("{json}{json}")] {
        let answer = ask(JSON, None, bad);
        assert_eq!((answer.status, is_json(&answer)), (400, true), "{bad}");
        assert!(answer.body.contains("Indeterminate") && answer.body.contains("status:syntax-error"));
        assert!(!answer.body.contains("Permit"));
    }
    // JSON has no infinity, so this response can't be written in JSON. XML can
    // represent it.
    let infinite = with_string("INF", true).replace("XMLSchema#string", "XMLSchema#double");
    assert!(is(&ask(XML, None, &infinite).body, "Permit", "ok"));
    let answer = ask(XML, Some(JSON), &infinite);
    assert_eq!(answer.status, 200);
    assert!(answer.body.contains("Indeterminate") && answer.body.contains("status:processing-error"));
}

#[test]
fn other_paths_and_methods_are_refused() {
    let server = Server::start(&folder_with(&permits()), &[]);
    for (method, path, status) in [
        ("GET", "/pdp", 405),
        ("PUT", "/pdp", 405),
        ("POST", "/", 405),
        ("POST", "/health/ready", 405),
        ("GET", "/pdp/", 404),
        ("GET", "/policies", 404),
        // Only the admin listener serves `/reload` and `/metrics`.
        ("POST", "/reload", 404),
        ("GET", "/metrics", 404),
    ] {
        assert_eq!(server.ask(server.address, method, path, &[]).status, status, "{method} {path}");
    }
    assert_eq!(server.ask(server.address, "GET", "/pdp", &[]).header("allow"), Some("POST"));
    for (method, path, status) in [("POST", "/pdp", 404), ("GET", "/", 404), ("GET", "/reload", 405)] {
        assert_eq!(server.ask(server.admin, method, path, &[]).status, status, "admin: {method} {path}");
    }
    for address in [server.address, server.admin] {
        assert_eq!(server.ask(address, "GET", "/health/live", &[]).body, "{\"status\":\"live\"}\n");
    }
}

/// `BudgetExceeded` isn't a decision. Core spec B.8 defines `processing-error` for
/// this case.
#[test]
fn what_is_over_a_limit_is_indeterminate() {
    let server = Server::start(&folder_with(&slow_policy()), &["--budget", "1000", "--request-limits", "nodes=2000"]);
    assert!(is(&server.decide(&with_integers(1)).body, "Permit", "ok"));
    // The first request exceeds the budget, and the second exceeds the limit on
    // nodes.
    for count in [200, 2000] {
        let answer = server.decide(&with_integers(count));
        assert_eq!(answer.status, 200);
        assert!(is(&answer.body, "Indeterminate", "processing-error"), "{}", answer.body);
    }

    let server = Server::start(&folder_with(&permits()), &["--response-bytes", "2000"]);
    assert!(is(&server.decide(&with_string("a", true)).body, "Permit", "ok"));
    let answer = server.decide(&with_string(&"a".repeat(3000), true));
    assert_eq!(answer.status, 200);
    assert!(is(&answer.body, "Indeterminate", "processing-error"), "{}", answer.body);
    // The metrics count the `Indeterminate` that replaces an oversized response,
    // along with the earlier `Permit`.
    assert_eq!(server.metric("xacml_decisions_total{decision=\"Permit\"}"), 1);
    assert_eq!(server.metric("xacml_decisions_total{decision=\"Indeterminate\"}"), 1);
    assert_eq!(server.metric("xacml_http_responses_total{code=\"200\"}"), 4);
}

/// Core spec 10.2.5 lets a request contain the current time. The server uses its
/// own clock by default and accepts the client's time with `--current-time request`.
#[test]
fn a_client_does_not_choose_the_time() {
    const DATE: &str = "http://www.w3.org/2001/XMLSchema#date";
    const ENVIRONMENT: &str = "urn:oasis:names:tc:xacml:3.0:attribute-category:environment";
    let functions = "urn:oasis:names:tc:xacml:1.0:function";
    let id = "urn:oasis:names:tc:xacml:1.0:environment:current-date";
    let condition = format!(
        "<Condition><Apply FunctionId=\"{functions}:date-greater-than\">\
         <Apply FunctionId=\"{functions}:date-one-and-only\"><AttributeDesignator Category=\"{ENVIRONMENT}\" \
         AttributeId=\"{id}\" DataType=\"{DATE}\" MustBePresent=\"true\"/></Apply>\
         <AttributeValue DataType=\"{DATE}\">9000-01-01Z</AttributeValue></Apply></Condition>"
    );
    let folder = folder_with(&policy("later", "Permit", &condition));
    let request = with_string("9999-01-01Z", false)
        .replace("urn:oasis:names:tc:xacml:1.0:subject-category:access-subject", ENVIRONMENT)
        .replace("AttributeId=\"s\"", &format!("AttributeId=\"{id}\""))
        .replace("XMLSchema#string", "XMLSchema#date");
    let server = Server::start(&folder, &[]);
    assert!(is(&server.decide(&request).body, "NotApplicable", "ok"));
    let server = Server::start(&folder, &["--current-time", "request"]);
    assert!(is(&server.decide(&request).body, "Permit", "ok"));
}

fn write_case(folder: &Path, case: &Case) {
    std::fs::remove_dir_all(folder).expect("the folder");
    std::fs::create_dir_all(folder.join("references")).expect("a folder");
    for (inner, policies) in [("", &case.roots), ("references", &case.references)] {
        for (number, policy) in policies.iter().enumerate() {
            std::fs::write(folder.join(inner).join(format!("{number:03}.xml")), policy).expect("a file");
        }
    }
}

fn pdp(case: &Case) -> Option<Pdp> {
    let mut builder = Pdp::builder().combine_roots(Combining::OnlyOneApplicable);
    for root in &case.roots {
        builder = builder.root(root);
    }
    for reference in &case.references {
        builder = builder.reference(reference);
    }
    builder.build().ok()
}

/// Loads each case with a reload, and compares the answer with the library's, byte
/// by byte. Always runs this project's own cases, and also the OASIS cases if
/// `XACML_SUITE` is set.
#[test]
fn the_answers_are_those_of_the_library() {
    let mut all = cases(own_cases()).expect("our cases");
    if let Some(suite) = std::env::var_os("XACML_SUITE") {
        let suite = Path::new(&suite);
        all.extend(cases(suite).expect("the suite"));
        all.extend(cases(&suite.join("xacml3.0-deprecated")).expect("the deprecated cases"));
        assert_eq!(all.len(), 8 + 487 + 72);
    }
    let folder = folder_with(&permits());
    let server = Server::start(&folder, &["--combine", "only-one-applicable", "--current-time", "request"]);
    let mut stream = server.connect();
    let mut in_json = 0;
    for case in &all {
        write_case(&folder, case);
        let pdp = pdp(case);
        assert_eq!(server.reload().status, if pdp.is_some() { 200 } else { 500 }, "{}", case.id);
        let Some(pdp) = pdp else { continue };
        let (status, expected) = match Request::from_xml(&case.request, &Limits::requests()) {
            Ok(request) => (200, pdp.respond(&request).expect("a response")),
            Err(error) => {
                let status = if error.code == StatusCode::SyntaxError { 400 } else { 200 };
                (status, Response::indeterminate(error.code, error.message))
            }
        };
        let question = message("POST", "/pdp", &[("Content-Type", XML)], case.request.as_bytes());
        let answer = exchange(&mut stream, &question).expect("an answer");
        assert_eq!((answer.status, answer.body), (status, expected.to_xml().expect("XML")), "{}", case.id);
        // Some requests can't be written in JSON.
        let Some(json) = request_as_json(&case.request, 0) else { continue };
        let expected = pdp.respond_to_json(&json).expect("a response");
        let question = message("POST", "/pdp", &[("Content-Type", JSON)], json.as_bytes());
        let answer = exchange(&mut stream, &question).expect("an answer");
        assert_eq!(answer.body, expected.to_json().expect("JSON"), "{}", case.id);
        in_json += 1;
    }
    assert!(in_json > 4, "{in_json} of {} in JSON", all.len());
}

/// A proxy that allows only some paths would see a different path than the server.
#[test]
fn a_fragment_in_the_target_is_refused() {
    let server = Server::start(&folder_with(&permits()), &[]);
    let body = with_string("a", false);
    let mut stream = server.connect();
    let good = message("POST", "/pdp?a=%23", &[("Content-Type", XML), ("X-Other", "#")], body.as_bytes());
    assert_eq!(exchange(&mut stream, &good).expect("an answer").status, 200);
    for target in ["/pdp#x", "/pdp#", "/health/live#/pdp", "http://localhost/pdp#x"] {
        let bad = message("POST", target, &[("Content-Type", XML)], body.as_bytes());
        let answer = exchange(&mut server.connect(), &bad).expect("an answer");
        assert_eq!((answer.status, answer.body.as_str()), (400, ""), "{target}");
    }
    let bad = message("POST", "/pdp#x", &[("Content-Type", XML)], body.as_bytes());
    assert_eq!(exchange(&mut stream, &bad).expect("an answer").status, 400, "on an open connection");
}
