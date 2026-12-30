use std::net::TcpListener;

use super::*;
use crate::config::{self, Command};
use crate::events::Trace;

/// The log can become full after the server has checked that it's ready. The integration
/// tests can't reproduce that moment.
#[test]
fn a_decision_without_room_for_its_record_is_an_error() {
    // The socket listens, but the test never accepts a connection or sends a response.
    let receiver = TcpListener::bind("127.0.0.1:0").expect("a port");
    let settings = json!({"destinations": [{
        "type": "http", "url": format!("http://{}", receiver.local_addr().expect("an address")),
        "on_full": "stop", "queue_records": 10, "batch_records": 1,
    }]});
    let settings = Settings::read(&settings.to_string()).expect("settings");
    let arguments = ["--policies", "/policies"].map(Into::into);
    let Ok(Command::Run(config)) = config::read(arguments.into_iter(), std::iter::empty()) else { panic!("no config") };
    let (audit, _running) = start(settings, &config).expect("a log");
    let asker = Asker { client: None, address: None, trace: Trace::default() };
    let hand_over = || {
        let event = Event::decision(Decision::new(Effect::Permit));
        audit.hand_over(new_id().expect("an ID"), &asker, vec![Record { event, size: 0 }])
    };
    // The log's own queue holds 8192 events, and the destination's holds 10 records, so 20,000
    // events must fill one of them.
    assert!((0..20_000).any(|_| hand_over().is_err()));
    assert!(audit.unlogged.load(Relaxed) > 0);
    assert!(audit.is_failed() && audit.ready().is_err());
}

#[test]
fn the_log_has_five_seconds_at_least_to_end() {
    for (given, expected) in [("1", 5), ("20", 20)] {
        let settings = Settings::stdout("json", Vec::new()).expect("settings");
        let arguments = ["--policies", "/policies", "--shutdown-timeout", given].map(Into::into);
        let Ok(Command::Run(config)) = config::read(arguments.into_iter(), std::iter::empty()) else {
            panic!("no config")
        };
        let (_audit, running) = start(settings, &config).expect("a log");
        assert_eq!(running.end, Duration::from_secs(expected));
    }
}

/// Finding common attributes must take a linear number of comparisons even when the
/// lists are in different orders.
#[test]
fn what_two_requests_share_is_found_in_one_pass() {
    let one = |at: usize| Copied { category: "c".into(), id: format!("{at:05}"), values: vec!["v".into()] };
    let mut common: Vec<_> = (0..4000).map(one).collect();
    let other: Vec<_> = (100..4100).rev().map(one).collect();
    work::DONE.set(0);
    keep_common(&mut common, &other);
    let done = work::DONE.get();
    assert!(done <= 3 * 4000, "{done}");
    assert!(common.len() == 3900 && common[0] == one(100) && common[3899] == one(3999));
}

fn with_attributes(more: Json) -> Audit {
    let mut settings = json!({
        "destinations": [{"type": "stdout", "queue_bytes": 65536}],
        "include": ["/decision/input", "/decision/subject"],
        "attributes": [{"category": category::SUBJECT, "id": "many"}, {"category": category::SUBJECT, "id": "more"}],
    });
    settings.as_object_mut().expect("an object").extend(more.as_object().expect("an object").clone());
    let settings = Settings::read(&settings.to_string()).expect("settings");
    let arguments = ["--policies", "/policies"].map(Into::into);
    let Ok(Command::Run(config)) = config::read(arguments.into_iter(), std::iter::empty()) else { panic!("no config") };
    start(settings, &config).expect("a log").0
}

/// Results share a byte allowance for chosen attributes. Once the allowance runs out,
/// later results must skip those values but still record the subject. Otherwise, four
/// small requests could block other clients for minutes.
#[test]
fn the_work_is_as_much_as_the_request_has() {
    let audit = with_attributes(json!({}));
    assert_eq!(audit.room().0, 8192);
    let ask = |values: usize| {
        let many = (0..values).map(|_| Value::string("v")).collect::<Vec<_>>();
        let with = |request: xacml_rust::Request, id: &str, value: &str| {
            request.with(category::SUBJECT, id, vec![Value::string(value)])
        };
        let request = xacml_rust::Request::new().with(category::SUBJECT, "many", many);
        with(with(request, "more", "v"), SUBJECT_ID, "alice")
    };
    // 300 values fit and are copied once. 100,000 values don't fit, and must not be copied
    // again for each of the 1,000 results.
    for (values, results) in [(300, 1), (100_000, 1000)] {
        let request = ask(values);
        let mut room = audit.room();
        work::DONE.set(0);
        let mut last = About::default();
        for _ in 0..results {
            last = audit.about_request(&request, &mut room);
        }
        let done = work::DONE.get();
        assert!(done <= 2 * 330 + results, "{values} values: {done}");
        // The subject is still recorded.
        assert_eq!(last.subject, Some(("subject".into(), "alice".into())));
        assert_eq!((last.lacks_input, last.input.len()), (values > 300, 2 * usize::from(values == 300)));
    }
}

#[test]
fn a_long_text_is_copied_as_far_as_the_log_keeps_it() {
    let audit = with_attributes(json!({"text_bytes": 100}));
    let long = "\u{e9}".repeat(100_000);
    let bytes: Arc<[u8]> = vec![7; 100_000].into();
    for value in [
        Value::string(long.as_str()),
        Value::HexBinary(Arc::clone(&bytes)),
        Value::Base64Binary(Arc::clone(&bytes)),
        Value::Integer("7".repeat(1000).parse().expect("an integer")),
    ] {
        let text = audit.value(&value);
        // The copy must be longer than the log's limit. Otherwise, the log wouldn't mark
        // the text as cut.
        assert!((101..=104).contains(&text.len()), "{}", text.len());
        assert!(value.to_string().starts_with(&text), "{text}");
        assert!(text.capacity() <= 256, "{}", text.capacity());
    }
    assert_eq!(audit.value(&Value::Base64Binary(Arc::from([1_u8, 2, 3, 4]))), "AQIDBA==");
}
