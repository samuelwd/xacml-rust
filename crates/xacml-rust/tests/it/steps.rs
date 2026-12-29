//! What a step costs. The budget counts steps in place of time, so no
//! function may take far longer for a step than the others do, whatever texts
//! a request gives it.
use std::collections::BTreeMap;
use std::time::Instant;

use xacml_rust::{DataType, Pdp, Request, Value};

use crate::functions::{ALIKE, alike, argument, rows, uri, values};
use crate::support::{apply, policy, rule, typed};

/// What long texts are made of: ASCII, a letter whose lower case is longer,
/// one whose accents are in the wrong order, and one that Unicode's normal
/// form makes longer.
const PIECES: [&str; 5] = ["a", "A ", "\u{130}", "a\u{301}\u{316}", "\u{1d160}"];
/// How many values a bag has, and how long each is. A build with no
/// optimisation takes ten times as long to make them.
const SIZES: [(usize, usize); 4] = match cfg!(debug_assertions) {
    false => [(1, 200_000), (20, 20_000), (400, 400), (4000, 1)],
    true => [(1, 20_000), (10, 2000), (100, 100), (400, 1)],
};
const BUDGET: u64 = if cfg!(debug_assertions) { 30_000 } else { 1_000_000 };
/// How much longer than usual a step may take. Now the worst is 11 times. With
/// no optimisation, calling a function for each pair of two bags takes long.
const LONGER: f64 = if cfg!(debug_assertions) { 60.0 } else { 25.0 };

/// A value of the type with about so many bytes, unlike the others in its bag.
fn hostile(data: DataType, piece: &str, length: usize, at: usize) -> Option<Value> {
    let long = piece.repeat(length.div_ceil(piece.len()));
    let text = match data {
        DataType::String => format!("{long}{at}"),
        DataType::AnyUri => format!("{}{at}", long.replace(' ', "")),
        // As long as one may be.
        DataType::Integer => format!("{}{at:04}", "7".repeat(length.clamp(1, 4000))),
        DataType::HexBinary => format!("{}{at:08X}", "0A".repeat(length / 2)),
        DataType::Base64Binary => format!("{}{at:08}", "aGk/".repeat(length / 4)),
        DataType::X500Name => {
            format!("{}CN={at}", format!("o={},", piece.trim()).repeat(length.div_ceil(piece.len() + 3)))
        }
        // An address is of ASCII alone.
        DataType::Rfc822Name => {
            let long = if piece.is_ascii() { long.replace(' ', "") } else { "a".repeat(length) };
            format!("{long}@{long}{at}")
        }
        _ => return None,
    };
    Some(Value::parse(data, &text).unwrap_or_else(|error| panic!("{error}")))
}

fn designator(data: DataType, id: &str) -> String {
    format!(r#"<AttributeDesignator Category="c" AttributeId="{id}" DataType="{}" MustBePresent="false"/>"#, data.uri())
}

fn of_type(data: DataType, name: &str, arguments: &[&str]) -> String {
    let version = if matches!(data, DataType::IpAddress | DataType::DnsName) { "2.0" } else { "1.0" };
    apply(&uri(&format!("{version}:{}-{name}", data.short_name())), arguments)
}

/// The call with hostile values in place of its texts, as a condition that
/// needs its result; and the request that has them.
fn call(name: &str, arguments: &[String], answer: &str, piece: &str, size: (usize, usize)) -> (String, Request) {
    let mut request = Request::new();
    let mut written = Vec::new();
    for (index, text) in arguments.iter().enumerate() {
        // The pattern of a match stays: a long text is no pattern.
        let stays = text.starts_with("fn ") || (index == 0 && name.ends_with("regexp-match"));
        let data = if stays { DataType::Boolean } else { values(text).0 };
        let is_bag = text.starts_with("bag ");
        let id = format!("{index}");
        let bag: Option<Vec<Value>> =
            (0..if is_bag { size.0 } else { 1 }).map(|at| hostile(data, piece, size.1, at + index)).collect();
        written.push(match bag {
            None => argument(text),
            Some(bag) => {
                request = request.with("c", id.as_str(), bag);
                let found = designator(data, &id);
                if is_bag { found } else { of_type(data, "one-and-only", &[&found]) }
            }
        });
    }
    let call = apply(&uri(name), &written.iter().map(String::as_str).collect::<Vec<_>>());
    let data = values(answer).0;
    let bag = if answer.starts_with("bag ") { call } else { of_type(data, "bag", &[&call]) };
    let size = of_type(data, "bag-size", &[&bag]);
    (apply("integer-equal", &[&size, &typed("integer", "-1")]), request)
}

/// The nanoseconds that this thread was ready to run and had to wait for a
/// processor, where the system says so: the second number of the file.
fn waited() -> f64 {
    let read = std::fs::read_to_string("/proc/thread-self/schedstat").unwrap_or_default();
    read.split(' ').nth(1).and_then(|text| text.parse().ok()).unwrap_or(0.0)
}

/// A condition that is asked for again and again.
struct Asked {
    pdp: Pdp,
    request: Request,
    budget: u64,
}

impl Asked {
    fn new(condition: &str, request: Request, budget: u64) -> Self {
        let pdp = Pdp::builder()
            .root(policy("p", "deny-overrides", &rule("Deny", condition).repeat(200)))
            .budget(budget)
            .build()
            .unwrap_or_else(|error| panic!("{error}\n{condition}"));
        Asked { pdp, request, budget }
    }

    /// The nanoseconds for a step, over as many evaluations as take so long,
    /// or one; and what they took. An evaluation has some steps more than it
    /// counted, for what each needs.
    fn each_step(&self, long: f64) -> (f64, f64) {
        // The time goes round both readings, so that no wait is only in them.
        let before = Instant::now();
        let waited_before = waited();
        let mut steps = 0;
        while steps == 0 || (before.elapsed().as_nanos() as f64) < long {
            steps += 500 + self.steps();
        }
        let waits = waited() - waited_before;
        let elapsed = before.elapsed().as_nanos() as f64;
        ((elapsed - waits) / steps as f64, elapsed)
    }

    fn steps(&self) -> u64 {
        self.pdp.decide(&self.request).map_or(self.budget, |outcome| outcome.steps)
    }

    /// How many times as long as a step of the usual condition one of this
    /// takes. Other work on the machine can only make a run longer, and does so
    /// to a long one far more than to a short one: so each is the shortest of
    /// ten, and those of the usual condition take as long as these.
    fn times(&self, usual: &Asked) -> f64 {
        let (mut each, mut each_usual) = (f64::INFINITY, f64::INFINITY);
        for _ in 0..10 {
            let (one, long) = self.each_step(0.0);
            each = each.min(one);
            each_usual = each_usual.min(usual.each_step(long).0);
        }
        each / each_usual
    }
}

#[test]
fn no_function_takes_far_longer_for_a_step_than_the_others() {
    let mut calls: BTreeMap<String, (Vec<String>, String)> = BTreeMap::new();
    let owned = |arguments: Vec<&str>| arguments.into_iter().map(str::to_owned).collect::<Vec<_>>();
    for (name, arguments, answer) in rows().filter(|(_, _, answer)| !answer.starts_with("error")) {
        calls.entry(name.to_owned()).or_insert((owned(arguments), answer.to_owned()));
    }
    for (version, kind, [one, same, other]) in ALIKE {
        for (function, arguments, answer) in alike(one, same, other) {
            let bags_alone = matches!(kind, "ipAddress" | "dnsName");
            if answer != "error" && (!bags_alone || matches!(function, "one-and-only" | "bag-size" | "bag")) {
                let arguments = arguments.iter().map(|text| text.replace("TYPE", kind)).collect();
                calls
                    .entry(format!("{version}:{kind}-{function}"))
                    .or_insert((arguments, answer.replace("TYPE", kind)));
            }
        }
    }
    assert!(calls.len() > 200);
    // The usual step: a small condition of many rules.
    let small = apply("integer-equal", &[&typed("integer", "1"), &typed("integer", "2")]);
    let usual = Asked::new(&small, Request::new(), 1 << 40);
    let mut each_usual = (0..50).map(|_| usual.each_step(1e6).0).min_by(f64::total_cmp).unwrap();
    let mut worst: Vec<(f64, String)> = Vec::new();
    let mut measure = |what: String, asked: &Asked| {
        // The lowest so far, so that a busy moment does not make it so long
        // that a slow function passes for a quick one.
        each_usual = each_usual.min(usual.each_step(1e5).0);
        let (each, _) = asked.each_step(0.0);
        let times = if each > 10.0 * each_usual { asked.times(&usual) } else { each / each_usual };
        worst.push((times, format!("{what}, {} steps", asked.steps())));
    };
    for (name, (arguments, answer)) in &calls {
        for piece in PIECES {
            for size in SIZES {
                let (condition, request) = call(name, arguments, answer, piece, size);
                measure(format!("{name} of {size:?} {piece:?}"), &Asked::new(&condition, request, BUDGET));
            }
        }
    }
    // A text that is a number, which no text above is.
    let digits = Request::new().with("c", "0", [Value::string(&"7".repeat(4000))]);
    let text = apply(&uri("1.0:string-one-and-only"), &[&designator(DataType::String, "0")]);
    let number = apply(&uri("3.0:integer-from-string"), &[&text]);
    let condition = apply("integer-equal", &[&number, &typed("integer", "-1")]);
    measure("integer-from-string of 4000 digits".to_owned(), &Asked::new(&condition, digits, BUDGET));
    worst.sort_by(|one, other| other.0.total_cmp(&one.0));
    for (times, what) in worst.iter().take(20).chain(worst.iter().filter(|(_, what)| what.contains("integer"))) {
        println!("{times:.1} times {each_usual:.1} ns: {what}");
    }
    let wrong: Vec<_> = worst.iter().take_while(|(times, _)| *times > LONGER).collect();
    assert!(wrong.is_empty(), "{wrong:#?}");
}
