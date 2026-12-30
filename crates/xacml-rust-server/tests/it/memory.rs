//! Measures the memory of a server whose clients all use as much as they can. The
//! result is for `docs/server.md`, so this isn't run with the other tests:
//!
//! ```sh
//! cargo test --release --locked -p xacml-rust-server memory -- --ignored --nocapture
//! ```

use std::collections::BTreeMap;
use std::io::Write as _;
use std::net::TcpStream;
use std::time::Duration;

use crate::support::{Server, XACML, XML, folder_with, message, read_answer, with_string};

/// The maximum bytes of a request with the default `--request-limits`.
const MOST: usize = 1 << 20;
const CONNECTIONS: usize = 256;
const STRING: &str = "http://www.w3.org/2001/XMLSchema#string";
const NAME: &str = "urn:oasis:names:tc:xacml:1.0:data-type:x500Name";
const V1: &str = "urn:oasis:names:tc:xacml:1.0:function:";
const V3: &str = "urn:oasis:names:tc:xacml:3.0:function:";

fn designator(id: &str) -> String {
    format!(
        "<AttributeDesignator Category=\"urn:oasis:names:tc:xacml:1.0:subject-category:access-subject\" \
         AttributeId=\"{id}\" DataType=\"{STRING}\" MustBePresent=\"false\"/>"
    )
}

/// Returns a policy that keeps many bags in memory at once, and builds names with many
/// parts, until the budget ends.
fn policy() -> String {
    let rule = |id: usize, bag: &str, size: &str| {
        format!(
            "<Rule RuleId=\"{id}\" Effect=\"Deny\"><Condition><Apply FunctionId=\"{V1}integer-equal\">\
             <Apply FunctionId=\"{V1}{size}\">{bag}</Apply>\
             <AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#integer\">-1</AttributeValue>\
             </Apply></Condition></Rule>"
        )
    };
    let (s, n) = (designator("s"), designator("n"));
    let variables: String = (0..500)
        .map(|id| {
            format!(
                "<VariableDefinition VariableId=\"{id}\"><Apply FunctionId=\"{V1}string-union\">{s}{n}</Apply>\
                 </VariableDefinition>"
            )
        })
        .collect();
    let bags: String =
        (0..500).map(|id| rule(id, &format!("<VariableReference VariableId=\"{id}\"/>"), "string-bag-size")).collect();
    let names = format!("<Apply FunctionId=\"{V3}map\"><Function FunctionId=\"{V3}x500Name-from-string\"/>{n}</Apply>");
    format!(
        "<Policy xmlns=\"{XACML}\" PolicyId=\"memory\" Version=\"1.0\" \
         RuleCombiningAlgId=\"urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-overrides\">\
         <Target/>{variables}{}{bags}</Policy>",
        rule(500, &names, "x500Name-bag-size")
    )
}

/// Returns a request that is filled up to the limit.
fn filled(start: &str, piece: impl Fn(usize) -> String, end: &str) -> String {
    let mut text = start.to_owned();
    for number in 0.. {
        let piece = piece(number);
        if text.len() + piece.len() + end.len() > MOST {
            break;
        }
        text += &piece;
    }
    text + end
}

/// Returns requests that take much memory to read, to evaluate, or to answer.
fn requests() -> [(&'static str, String); 4] {
    let empty = with_string("", false);
    let split = |id: &str| {
        let text = empty.replace("AttributeId=\"s\"", &format!("AttributeId=\"{id}\""));
        let (start, end) = text.split_once("<AttributeValue").expect("a value");
        (start.to_owned(), end.split_once("</AttributeValue>").expect("its end").1.to_owned())
    };
    let string = |text: &str| format!("<AttributeValue DataType=\"{STRING}\">{text}</AttributeValue>");
    let ((bags, end), (names, _)) = (split("s"), split("n"));
    // The limit on nodes is 200,000.
    let content = format!("<Content><r xmlns=\"\">{}</r></Content>", "<a/>".repeat(190_000));
    let nodes = bags.replace("<Attribute ", &format!("{content}<Attribute "));
    let name = format!("{nodes}<AttributeValue DataType=\"{NAME}\">BIN=");
    [
        ("nodes", filled(&name, |_| "\u{1d160} ".into(), &format!("</AttributeValue>{end}"))),
        ("bags", filled(&bags, |number| string(&number.to_string()), &end)),
        ("names", filled(&names, |_| string(&"a=,".repeat(1300)[..3899]), &end)),
        ("response", with_string(&"a".repeat(MOST - 1000), true)),
    ]
}

/// Sends all but the last byte of each request concurrently and samples the server's
/// resident memory in MiB. Sends the final bytes, waits five seconds, and counts the
/// responses by status. A read failure counts as status 0.
fn round(server: &Server, kinds: &[(&str, String)]) -> (BTreeMap<u16, usize>, u64) {
    let filler = "a".repeat(60_000);
    let mut held: Vec<TcpStream> = std::thread::scope(|scope| {
        let clients: Vec<_> = (0..CONNECTIONS)
            .map(|number| {
                let (_, body) = &kinds[number % kinds.len()];
                let filler = &filler;
                scope.spawn(move || {
                    let headers = [("Content-Type", XML), ("X-Large", filler.as_str())];
                    let text = message("POST", "/pdp", &headers, body.as_bytes());
                    let mut stream = server.connect();
                    stream.write_all(&text[..text.len() - 1]).expect("all but the last byte");
                    stream
                })
            })
            .collect();
        clients.into_iter().map(|client| client.join().expect("a client")).collect()
    });
    let bodies = server.memory("VmRSS:");
    held.iter_mut().for_each(|stream| stream.write_all(b">").expect("the last byte"));
    std::thread::sleep(Duration::from_secs(5));
    let mut statuses = BTreeMap::new();
    for stream in &mut held {
        let status = read_answer(stream, false).map_or(0, |answer| answer.status);
        *statuses.entry(status).or_insert(0) += 1;
    }
    (statuses, bodies)
}

#[test]
#[ignore = "a measurement, for a release build on a quiet machine"]
fn the_memory_of_the_worst_clients() {
    let requests = requests();
    // Each kind of request by itself, and then all kinds together.
    let all = [&requests[..1], &requests[1..2], &requests[2..3], &requests[3..], &requests[..]];
    for kinds in all {
        let arguments = ["--threads", "4", "--connections-per-address", "256", "--body-timeout", "60"];
        let server = Server::start(&folder_with(&policy()), &arguments);
        let names: Vec<&str> = kinds.iter().map(|(name, _)| *name).collect();
        println!("{names:?}: {} MiB", server.memory("VmRSS:"));
        // Repeats the round, because memory that was freed isn't always reused.
        let rounds = if kinds.len() > 1 { 20 } else { 4 };
        for _ in 0..rounds {
            let (statuses, bodies) = round(&server, kinds);
            let (now, most) = (server.memory("VmRSS:"), server.peak_memory());
            println!("  {bodies} MiB with all bodies, {now} at the end, {most} at most, {statuses:?}");
            // The server must notice that the clients have disconnected. Otherwise, it
            // has no room for the next round.
            std::thread::sleep(Duration::from_secs(2));
        }
    }
}
