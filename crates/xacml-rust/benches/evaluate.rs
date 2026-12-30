//! Times loading and evaluation, without HTTP.
//!
//! `cargo bench -p xacml-rust --bench evaluate -- [case] [seconds] [words]` runs
//! one case, or `all`. The seconds are for each measurement: one by default, and
//! three or more for figures that you want to keep. With words, only the
//! measurements whose names contain them run, such as `JSON`, which also needs
//! `--features json`. Each case runs in its own process, so that its peak memory
//! can be read.
//!
//! The benchmark writes the policy, request, and expected decision of each case
//! to `BENCH_DIR` (`.local/bench` by default).
//! `tools/speed/SpeedDriver.java` reads them to time AuthzForce Core.
//!
//! Two measurements time only the decision. "The same request decided many times"
//! uses one `Request`, which keeps an index of a long attribute after enough
//! searches. "A request decided once" uses a new `Request` for each call, built
//! before the timing starts. `docs/speed.md` explains the method.

use std::fmt::Write;
use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};
use std::{env, fs};

use xacml_rust::{Pdp, Request, Value};

const NAMESPACE: &str = "urn:oasis:names:tc:xacml:3.0:core:schema:wd-17";
const STRING: &str = "http://www.w3.org/2001/XMLSchema#string";
const SUBJECT: &str = "urn:oasis:names:tc:xacml:1.0:subject-category:access-subject";
const RESOURCE: &str = "urn:oasis:names:tc:xacml:3.0:attribute-category:resource";
const ACTION: &str = "urn:oasis:names:tc:xacml:3.0:attribute-category:action";

struct Case {
    name: &'static str,
    policy: String,
    request: String,
    /// The same request in JSON. The cases with a prefix don't have one.
    request_json: Option<String>,
    expected: &'static str,
}

fn designator(category: &str, id: &str) -> String {
    format!(
        r#"<AttributeDesignator Category="{category}" AttributeId="{id}" DataType="{STRING}" MustBePresent="false"/>"#
    )
}

fn value(text: &str) -> String {
    format!(r#"<AttributeValue DataType="{STRING}">{text}</AttributeValue>"#)
}

fn target(category: &str, id: &str, text: &str) -> String {
    format!(
        r#"<Target><AnyOf><AllOf><Match MatchId="urn:oasis:names:tc:xacml:1.0:function:string-equal">{}{}</Match></AllOf></AnyOf></Target>"#,
        value(text),
        designator(category, id)
    )
}

/// Returns a policy with one rule, which permits reading if the condition is true.
fn policy(id: &str, target_xml: &str, condition: &str) -> String {
    format!(
        r#"<Policy xmlns="{NAMESPACE}" PolicyId="{id}" Version="1.0" RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit">{target_xml}<Rule RuleId="read" Effect="Permit">{}<Condition>{condition}</Condition></Rule></Policy>"#,
        target(ACTION, "action-id", "read")
    )
}

fn member_of(team: &str) -> String {
    format!(
        r#"<Apply FunctionId="urn:oasis:names:tc:xacml:1.0:function:string-is-in">{}{}</Apply>"#,
        value(team),
        designator(SUBJECT, "team")
    )
}

fn request(teams: impl Iterator<Item = String>, resource: &str) -> String {
    let attribute = |category: &str, id: &str, values: &str| {
        format!(
            r#"<Attributes Category="{category}"><Attribute AttributeId="{id}" IncludeInResult="false">{values}</Attribute></Attributes>"#
        )
    };
    let teams: String = teams.map(|team| value(&team)).collect();
    format!(
        r#"<Request xmlns="{NAMESPACE}" ReturnPolicyIdList="false" CombinedDecision="false">{}{}{}</Request>"#,
        attribute(SUBJECT, "team", &teams),
        attribute(RESOURCE, "resource-id", &value(resource)),
        attribute(ACTION, "action-id", &value("read"))
    )
}

/// Returns the same request in the format of the JSON Profile, with the categories
/// in an array. Every value has its data type, which AuthzForce needs and
/// xacml-rust doesn't.
fn request_json(teams: impl Iterator<Item = String>, resource: &str) -> String {
    let attribute = |category: &str, id: &str, value: &str| {
        format!(
            r#"{{"CategoryId":"{category}","Attribute":[{{"AttributeId":"{id}","DataType":"{STRING}","Value":{value}}}]}}"#
        )
    };
    let teams = teams.map(|team| format!("\"{team}\"")).collect::<Vec<_>>().join(",");
    format!(
        r#"{{"Request":{{"Category":[{},{},{}]}}}}"#,
        attribute(SUBJECT, "team", &format!("[{teams}]")),
        attribute(RESOURCE, "resource-id", &format!("\"{resource}\"")),
        attribute(ACTION, "action-id", "\"read\"")
    )
}

/// Returns the same request with a namespace prefix on every element, as many XML
/// libraries write it.
fn prefixed(request: &str) -> String {
    request.replace("</", "\0").replace('<', "<ns2:").replace('\0', "</ns2:").replacen("xmlns=", "xmlns:ns2=", 1)
}

fn cases() -> Vec<Case> {
    let teams = |count: usize| (0..count).map(|index| format!("team-{index:06}"));
    let team_policy = policy("team", "<Target/>", &member_of("team-000003"));
    let mut thousand = format!(
        r#"<PolicySet xmlns="{NAMESPACE}" PolicySetId="thousand" Version="1.0" PolicyCombiningAlgId="urn:oasis:names:tc:xacml:3.0:policy-combining-algorithm:deny-overrides"><Target/>"#
    );
    for index in 0..1000 {
        let target = target(RESOURCE, "resource-id", &format!("document-{index:04}"));
        thousand += &policy(&format!("policy-{index}"), &target, &member_of("team-000003"));
    }
    thousand += "</PolicySet>";
    // Each policy requires a different team. The person is in only one of these
    // teams.
    let mut many_teams = format!(
        r#"<PolicySet xmlns="{NAMESPACE}" PolicySetId="teams" Version="1.0" PolicyCombiningAlgId="urn:oasis:names:tc:xacml:3.0:policy-combining-algorithm:permit-overrides"><Target/>"#
    );
    for index in 0..1000 {
        many_teams += &policy(&format!("policy-{index}"), "<Target/>", &member_of(&format!("team-{:06}", 999 + index)));
    }
    many_teams = many_teams.replacen("team-000999", "team-999999", 1).replace("team-001998", "team-000500");
    many_teams += "</PolicySet>";
    // Compares each value with the lowercase form of each value: 100 million
    // comparisons without a match.
    let equal = r#"<Function FunctionId="urn:oasis:names:tc:xacml:1.0:function:string-equal"/>"#;
    let slow = format!(
        r#"<Apply FunctionId="urn:oasis:names:tc:xacml:3.0:function:any-of-any">{equal}{}<Apply FunctionId="urn:oasis:names:tc:xacml:3.0:function:map"><Function FunctionId="urn:oasis:names:tc:xacml:1.0:function:string-normalize-to-lower-case"/>{}</Apply></Apply>"#,
        designator(SUBJECT, "team"),
        designator(SUBJECT, "team")
    );
    let upper = |count: usize| (0..count).map(|index| format!("TEAM-{index:06}"));
    vec![
        Case {
            name: "team-permit",
            policy: team_policy.clone(),
            request: request(teams(5), "document-0500"),
            request_json: Some(request_json(teams(5), "document-0500")),
            expected: "Permit",
        },
        Case {
            name: "team-permit-prefixed",
            policy: team_policy.clone(),
            request: prefixed(&request(teams(5), "document-0500")),
            request_json: None,
            expected: "Permit",
        },
        Case {
            name: "team-deny",
            policy: team_policy.clone(),
            request: request(teams(3), "document-0500"),
            request_json: Some(request_json(teams(3), "document-0500")),
            expected: "Deny",
        },
        Case {
            name: "bag-10000",
            policy: policy("team", "<Target/>", &member_of("team-999999")),
            request: request(teams(10_000), "document-0500"),
            request_json: Some(request_json(teams(10_000), "document-0500")),
            expected: "Deny",
        },
        Case {
            name: "bag-10000-prefixed",
            policy: policy("team", "<Target/>", &member_of("team-999999")),
            request: prefixed(&request(teams(10_000), "document-0500")),
            request_json: None,
            expected: "Deny",
        },
        Case {
            name: "policies-1000",
            policy: thousand,
            request: request(teams(5), "document-0500"),
            request_json: Some(request_json(teams(5), "document-0500")),
            expected: "Permit",
        },
        Case {
            name: "teams-1000x1000",
            policy: many_teams,
            request: request(teams(1000), "document-0500"),
            request_json: Some(request_json(teams(1000), "document-0500")),
            expected: "Permit",
        },
        Case {
            name: "slow",
            policy: policy("slow", "<Target/>", &slow),
            request: request(upper(10_000), "document-0500"),
            request_json: Some(request_json(upper(10_000), "document-0500")),
            expected: "Deny",
        },
    ]
}

/// Returns the peak memory of this process in KiB.
fn peak_memory() -> u64 {
    let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
    let line = status.lines().find_map(|line| line.strip_prefix("VmHWM:"));
    line.and_then(|line| line.split_whitespace().next()?.parse().ok()).unwrap_or(0)
}

struct Times {
    /// Mean time per call in nanoseconds. `measure` times a batch to spread the
    /// clock overhead across calls. `measure_new` averages individual timings.
    mean: f64,
    median: u64,
    p99: u64,
    calls: usize,
}

/// Warms up for half the time, and then measures.
fn measure(time: Duration, mut call: impl FnMut()) -> Times {
    let start = Instant::now();
    let mut warm = 0_u32;
    while start.elapsed() < time / 2 || warm < 2 {
        call();
        warm += 1;
    }
    let batch = (warm / 5).max(2);
    let start = Instant::now();
    (0..batch).for_each(|_| call());
    let mean = start.elapsed().as_nanos() as f64 / f64::from(batch);

    let mut times = Vec::with_capacity(200_000);
    let start = Instant::now();
    while (start.elapsed() < time && times.len() < 200_000) || times.len() < 3 {
        let before = Instant::now();
        call();
        times.push(before.elapsed().as_nanos() as u64);
    }
    times.sort_unstable();
    Times { mean, median: times[times.len() / 2], p99: times[times.len() * 99 / 100], calls: times.len() }
}

/// Like [`measure`], but makes a new input for each call. The time for making it
/// isn't measured.
fn measure_new<T>(time: Duration, make: impl Fn() -> T, call: impl Fn(&T)) -> Times {
    let mut times = Vec::with_capacity(200_000);
    let start = Instant::now();
    while (start.elapsed() < time * 3 / 2 && times.len() < 200_000) || times.len() < 3 {
        let made = make();
        let before = Instant::now();
        call(&made);
        let took = before.elapsed();
        if start.elapsed() > time / 2 {
            times.push(took.as_nanos() as u64);
        }
    }
    times.sort_unstable();
    let mean = times.iter().sum::<u64>() as f64 / times.len() as f64;
    Times { mean, median: times[times.len() / 2], p99: times[times.len() * 99 / 100], calls: times.len() }
}

fn print(case: &str, what: &str, times: &Times) {
    let mut line = format!("rust\t{case}\t{what}\t");
    let Times { mean, median, p99, calls } = times;
    let _ = write!(line, "mean {mean:.0} ns\tmedian {median} ns\tp99 {p99} ns\tcalls {calls}");
    println!("{line}");
}

/// Reusing a request preserves any bag index built by an earlier evaluation.
/// A fresh request starts without an index and can build one during evaluation.
const SAME_REQUEST: &str = "the same request decided many times";

/// The data that a program would have: the category, name, and texts of each
/// attribute. Every value here is a string.
type Texts = Vec<(String, String, Vec<String>)>;

fn texts_of(request: &Request) -> Texts {
    let attributes = request.groups.iter().flat_map(|group| group.attributes.iter().map(move |one| (group, one)));
    let texts = |values: &[Value]| values.iter().map(Value::to_string).collect();
    attributes.map(|(group, one)| (group.category.to_string(), one.id.to_string(), texts(one.values()))).collect()
}

fn build(texts: &Texts) -> Request {
    texts.iter().fold(Request::new(), |request, (category, id, values)| {
        request.with(category, id, values.iter().map(|text| Value::string(text)))
    })
}

fn run(folder: &Path, name: &str, time: Duration, words: &str) {
    let asked = |what: &str| what.contains(words);
    let read = |file: &str| fs::read_to_string(folder.join(name).join(file)).expect("the case was written");
    let (policy, request_xml, expected) = (read("policy.xml"), read("request.xml"), read("expected.txt"));
    let builder = || Pdp::builder().root(&*policy).budget(u64::MAX);
    let start = Instant::now();
    let pdp = builder().build().expect("the policy loads");
    let first = start.elapsed();
    let mut loads: Vec<Duration> = (0..20)
        .map(|_| {
            let start = Instant::now();
            black_box(builder().build().expect("the policy loads"));
            start.elapsed()
        })
        .collect();
    loads.sort();
    println!("rust\t{name}\tload\tfirst {} us\tmedian {} us", first.as_micros(), loads[10].as_micros());

    let request = Request::from_xml(&request_xml, pdp.request_limits()).expect("the request is read");
    let texts = texts_of(&request);
    let outcome = pdp.decide(&request).expect("there is no budget");
    assert_eq!(outcome.decision.name(), expected.trim());
    println!("rust\t{name}\tsteps\t{}", outcome.steps);
    // Printed before the timing, because the list of times would add to the memory.
    println!("rust\t{name}\tpeak memory\t{} KiB", peak_memory());
    let what = "stopped by the default budget";
    if name == "slow" && asked(what) {
        let pdp = Pdp::builder().root(&*policy).build().expect("the policy loads");
        print(name, what, &measure(time, || assert!(black_box(pdp.decide(black_box(&request))).is_err())));
    }
    if asked(SAME_REQUEST) {
        print(name, SAME_REQUEST, &measure(time, || drop(black_box(pdp.decide(black_box(&request))))));
    }
    if name == "slow" {
        return;
    }
    let what = "a request decided once, built beforehand";
    if asked(what) {
        let decide = |request: &Request| drop(black_box(pdp.decide(black_box(request))));
        print(name, what, &measure_new(time, || build(&texts), decide));
    }
    let what = "request built, then evaluated";
    if asked(what) {
        print(name, what, &measure(time, || drop(black_box(pdp.decide(black_box(&build(&texts)))))));
    }
    let what = "request XML read, then evaluated";
    if asked(what) {
        let whole = measure(time, || {
            let request =
                Request::from_xml(black_box(&request_xml), pdp.request_limits()).expect("the request is read");
            drop(black_box(pdp.decide(&request)));
        });
        print(name, what, &whole);
    }
    #[cfg(feature = "json")]
    if let Ok(text) = fs::read_to_string(folder.join(name).join("request.json"))
        && asked("request JSON read, then evaluated")
    {
        let read = || Request::from_json(black_box(&text), pdp.request_limits()).expect("the request is read");
        assert_eq!(pdp.decide(&read()).expect("there is no budget").decision.name(), expected.trim());
        let whole = measure(time, || drop(black_box(pdp.decide(&read()))));
        print(name, "request JSON read, then evaluated", &whole);
    }
}

fn main() {
    // Cargo adds `--bench` to the arguments.
    let arguments: Vec<String> = env::args().skip(1).filter(|argument| !argument.starts_with("--")).collect();
    let wanted = arguments.first().map_or("all", String::as_str);
    let seconds = arguments.get(1).map_or(1.0, |text| text.parse().expect("a number of seconds"));
    let words = arguments.get(2).map_or("", String::as_str);
    let folder = env::var_os("BENCH_DIR")
        .map_or_else(|| PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../../.local/bench")), PathBuf::from);
    if env::var_os("BENCH_CHILD").is_some() {
        return run(&folder, wanted, Duration::from_secs_f64(seconds), words);
    }
    let cases: Vec<Case> = cases().into_iter().filter(|case| wanted == "all" || case.name == wanted).collect();
    assert!(!cases.is_empty(), "there is no case {wanted}");
    for case in cases {
        let own = folder.join(case.name);
        fs::create_dir_all(&own).expect("the folder can be made");
        for (file, text) in
            [("policy.xml", &*case.policy), ("request.xml", &case.request), ("expected.txt", case.expected)]
        {
            fs::write(own.join(file), text).expect("the case can be written");
        }
        if let Some(json) = &case.request_json {
            fs::write(own.join("request.json"), json).expect("the case can be written");
        }
        let status = Command::new(env::current_exe().expect("this program"))
            .args([case.name, &seconds.to_string(), words])
            .env("BENCH_CHILD", "1")
            .env("BENCH_DIR", &folder)
            .status()
            .expect("the case can be started");
        assert!(status.success(), "{} failed", case.name);
    }
}
