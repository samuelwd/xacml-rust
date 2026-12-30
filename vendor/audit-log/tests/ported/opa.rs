//! Masks and chunks of Open Policy Agent's decision log,
//! <https://github.com/open-policy-agent/opa>, commit
//! 229de47370d1f7b118a06d6cf7108cccdaef9edf, `v1/plugins/logs/mask_test.go` (its cases
//! are in `tests/fixtures/ported/opa-mask.json`) and `encoder_test.go`. Copyright The OPA
//! Authors, Apache License 2.0.
//!
//! Not ported: the cache of nondeterministic builtins, which only OPA has, and the chunk
//! size that OPA's encoder adapts.

use std::sync::Arc;

use audit_log::{
    AuditLog, Builder, Catalog, Decision, Destination, Effect, Endpoint, Event, Format, Privacy,
    Service, decision_server_events,
};
use serde_json::{Value, json};

use crate::common::{Gate, LONG};
use crate::server::{Http, ok};

fn decision(event: &Value) -> Event {
    let mut decision = Decision::new(Effect::Undefined);
    if let Some(input) = event.get("input") {
        decision = decision.input(Arc::new(input.clone()));
    }
    if let Some(result) = event.get("result") {
        decision = decision.result(Arc::new(result.clone()));
    }
    Event::decision(decision)
}

fn builder() -> Builder {
    AuditLog::builder(Service::new("pdp", "1"))
        .catalog(Catalog::new(decision_server_events()).unwrap())
}

fn all() -> Privacy {
    Privacy::new()
        .allow("/decision/input")
        .unwrap()
        .allow("/decision/result")
        .unwrap()
}

fn masked(rules: Privacy, event: &Value) -> Value {
    let gate = Gate::default();
    let to = Destination::writer(gate.clone()).format(Format::Opa);
    let log = builder().privacy(rules).to(to).start().unwrap();
    log.logger().record(decision(event)).unwrap();
    log.shutdown(LONG);
    let line = gate.records().remove(0);
    let names = ["input", "result", "masked", "erased"];
    names
        .iter()
        .filter_map(|name| Some(((*name).to_owned(), line.get(name)?.clone())))
        .collect()
}

/// `TestMaskRuleMask`, all 51 cases.
#[test]
fn mask_rule_mask() {
    // Differs: a mask here replaces the value with `[masked]`. It never removes the value
    // (as OPA's `remove` does), because that would move the elements of an array, and it
    // never adds a value. In both, a path that doesn't exist changes nothing.
    let cases: Value =
        serde_json::from_str(include_str!("../fixtures/ported/opa-mask.json")).unwrap();
    let cases = cases["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 51);
    let mut found = 0;
    for case in cases {
        let (note, path) = (
            case["note"].as_str().unwrap(),
            case["path"].as_str().unwrap(),
        );
        let mut expected = case["event"].clone();
        expected.as_object_mut().unwrap().remove("erased");
        if let Some(value) = expected.pointer_mut(path) {
            *value = json!("[masked]");
            expected["masked"] = json!([path]);
            found += 1;
            // OPA also found the value.
            let told = if case["erase"] == true {
                "erased"
            } else {
                "masked"
            };
            assert!(
                case["expected"][told]
                    .as_array()
                    .unwrap()
                    .contains(&path.into()),
                "{note}"
            );
        }
        let rules = all().mask(&format!("/decision{path}")).unwrap();
        assert_eq!(masked(rules, &case["event"]), expected, "{note}");
    }
    assert_eq!(found, 19);
}

/// The case "erase input and result nested" of `TestMaskRuleSetMask`.
#[test]
fn mask_rule_set_mask() {
    let event = json!({
        "input": {"a": {"b": "removeme", "y": "stillhere"}},
        "result": {"c": {"d": "removeme", "z": "stillhere"}},
    });
    let rules = all()
        .mask("/decision/input/a/b")
        .unwrap()
        .mask("/decision/result/c/d")
        .unwrap();
    let expected = json!({
        "input": {"a": {"b": "[masked]", "y": "stillhere"}},
        "result": {"c": {"d": "[masked]", "z": "stillhere"}},
        "masked": ["/input/a/b", "/result/c/d"],
    });
    assert_eq!(masked(rules, &event), expected);
}

/// `TestNewMaskRule`, which checks which paths are valid.
#[test]
fn new_mask_rule() {
    // Differs: a path is a JSON Pointer (with `~1` for a slash, where OPA uses `%2F`). It
    // begins at the whole record, not at the input or the result.
    let rule = |path: &str| Privacy::new().mask(path);
    for (note, path) in [
        ("empty", ""),
        ("missing slash", "foo"),
        ("bad escape", "/decision/input/a/~3/b"),
    ] {
        assert!(rule(path).is_err(), "{note}");
    }
    let good = [
        ("standard", "/decision/input/a/b/c"),
        ("escaping", "/decision/input/a/~1~1/b"),
        ("empty component", "/decision/input//foo"),
        ("result", "/decision/result/a"),
        ("root", "/decision/input"),
    ];
    for (note, path) in good {
        assert!(rule(path).is_ok(), "{note}");
    }
    let slashes = all().mask("/decision/input/a/~1~1/b").unwrap();
    let line = masked(slashes, &json!({"input": {"a": {"//": {"b": 1}}}}));
    assert_eq!(line["input"], json!({"a": {"//": {"b": "[masked]"}}}));
    let nameless = all().mask("/decision/input//foo").unwrap();
    assert_eq!(
        masked(nameless, &json!({"input": {"": {"foo": 1}}}))["input"],
        json!({"": {"foo": "[masked]"}})
    );
}

fn uploads(limit: usize, sizes: &[usize]) -> Vec<Vec<Value>> {
    let server = Http::new(None, |_, _| ok(""));
    let to = Destination::opa(Endpoint::new(server.url("http")).gzip(false)).batch(10_000, limit);
    let log = builder().privacy(all()).longest_text(1 << 16);
    let log = log
        .longest_record(1 << 20)
        .to(to.linger(LONG))
        .start()
        .unwrap();
    for (number, size) in sizes.iter().enumerate() {
        log.logger()
            .record(decision(
                &json!({"input": {"number": number, "text": "x".repeat(*size)}}),
            ))
            .unwrap();
    }
    assert_eq!(log.shutdown(LONG).records, 0);
    let uploads: Vec<Vec<Value>> = server
        .seen()
        .iter()
        .map(|request| request.json().as_array().unwrap().clone())
        .collect();
    for (request, events) in server.seen().iter().zip(&uploads) {
        assert!(
            request.body.len() <= limit || events.len() == 1,
            "{} over {limit}",
            request.body.len()
        );
    }
    uploads
}

fn numbers(uploads: &[Vec<Value>]) -> Vec<u64> {
    uploads
        .iter()
        .flatten()
        .map(|event| event["input"]["number"].as_u64().unwrap())
        .collect()
}

/// `TestChunkEncoder` and `TestChunkEncoderSizeLimit`.
#[test]
fn chunk_encoder_size_limit() {
    let one = uploads(1 << 20, &[10, 10, 10]);
    assert_eq!((one.len(), numbers(&one)), (1, vec![0, 1, 2]));
    // Differs: an event over the limit is sent alone. If the receiver refuses it as too
    // large, the record is written to the file for refused records, if there is one.
    let large = uploads(4096, &[10, 9000, 10]);
    assert_eq!(numbers(&large), [0, 1, 2]);
    assert!(
        large
            .iter()
            .any(|events| events.len() == 1 && events[0]["input"]["number"] == 1)
    );
}

/// `TestChunkEncoderScaleDownKeepsEvents`.
#[test]
fn chunk_encoder_scale_down_keeps_events() {
    let sizes: Vec<usize> = (0..300)
        .map(|number| if number % 50 == 49 { 3000 } else { 20 })
        .collect();
    let all = uploads(4096, &sizes);
    assert_eq!(numbers(&all), (0..300).collect::<Vec<_>>());
    assert!(all.len() > 10);
}
