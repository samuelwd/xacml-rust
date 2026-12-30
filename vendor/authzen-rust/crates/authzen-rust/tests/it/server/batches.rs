//! Tests of batches: the semantics, the defaults, and errors of single
//! evaluations.

use super::*;

#[tokio::test]
async fn the_semantics_end_a_batch() {
    for (semantic, actions, decisions, asked) in [
        (
            "execute_all",
            ["read", "write", "read"],
            vec![true, false, true],
            3,
        ),
        (
            "deny_on_first_deny",
            ["read", "write", "read"],
            vec![true, false],
            2,
        ),
        (
            "permit_on_first_permit",
            ["read", "write", "read"],
            vec![true],
            1,
        ),
        (
            "permit_on_first_permit",
            ["write", "write", "read"],
            vec![false, false, true],
            3,
        ),
        (
            "deny_on_first_deny",
            ["read", "read", "read"],
            vec![true, true, true],
            3,
        ),
        // An error counts as a denial.
        (
            "deny_on_first_deny",
            ["fail", "read", "read"],
            vec![false],
            1,
        ),
        (
            "permit_on_first_permit",
            ["panic", "read", "read"],
            vec![false, true],
            1 + 1,
        ),
    ] {
        let toy = Toy::default();
        // `concurrent_evaluations` affects only `execute_all`. The other
        // semantics evaluate in order, and stop at the decision that ends the
        // batch.
        let mut limits = Limits::default();
        limits.concurrent_evaluations = 4;
        let service = PdpService::builder(toy.clone()).limits(limits);
        let service = service.build().unwrap();
        let (status, body, _) = post(&service, MANY, &ask_all(&actions, semantic)).await;
        assert_eq!(status, 200);
        assert_eq!(
            body.as_object().unwrap().keys().collect::<Vec<_>>(),
            ["evaluations"]
        );
        let found: Vec<_> = body["evaluations"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d["decision"] == true)
            .collect();
        assert_eq!(found, decisions, "{semantic} {actions:?}");
        assert_eq!(toy.asked.load(Ordering::SeqCst), asked);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_error_in_a_batch_is_a_denial_with_the_error() {
    let service = limited(|limits| limits.concurrent_evaluations = 4);
    let actions = ["read", "fail", "panic", "hang", "sleep-and-permit", "read"];
    let (status, body, response) = post(&service, MANY, &ask_all(&actions, "execute_all")).await;
    assert_eq!(status, 200);
    let error = |message: &str| json!({ "decision": false, "context": { "error": { "status": 500, "message": message } } });
    let late = error("the PDP didn't answer in time");
    assert_eq!(
        body["evaluations"],
        json!([
            { "decision": true },
            error("the store is down"),
            error("the PDP failed"),
            late,
            late,
            { "decision": true }
        ])
    );
    let errors = response.extensions().get::<EvaluationErrors>().unwrap();
    let found: Vec<_> = errors.iter().map(|(index, e)| (index, e.code())).collect();
    assert_eq!(
        found,
        [1, 2, 3, 4].map(|index| (index, ErrorCode::Internal))
    );
}

/// Section 11.5 with its errata: the server accepts `null`, but doesn't replace
/// it with the default. It denies that evaluation without asking the PDP.
#[tokio::test]
async fn null_instead_of_a_default_denies_that_evaluation_alone() {
    for (semantic, decisions, asked) in [
        ("execute_all", vec![true, false, true], 2),
        ("deny_on_first_deny", vec![true, false], 1),
        ("permit_on_first_permit", vec![true], 1),
    ] {
        for name in ["subject", "action", "resource", "context"] {
            let toy = Toy::default();
            let service = PdpService::builder(toy.clone()).build().unwrap();
            let mut body = ask("read");
            body["context"] = json!({ "network": "public" });
            body["evaluations"] = json!([{}, { name: null }, {}]);
            body["options"] = json!({ "evaluations_semantic": semantic });
            let (status, body, response) = post(&service, MANY, &body).await;
            assert_eq!(status, 200);
            let found = body["evaluations"].as_array().unwrap();
            let is_permit = |decision: &Value| decision["decision"] == true;
            assert_eq!(found.iter().map(is_permit).collect::<Vec<_>>(), decisions);
            assert_eq!(toy.asked.load(Ordering::SeqCst), asked);
            if let Some(denied) = found.get(1) {
                let message = format!("evaluations[1].{name} has the wrong JSON type");
                let error = json!({ "error": { "status": 400, "message": message } });
                assert_eq!(denied["context"], error);
                let errors = response.extensions().get::<EvaluationErrors>().unwrap();
                let found: Vec<_> = errors.iter().map(|(index, _)| index).collect();
                assert_eq!(found, [1]);
            }
        }
    }
    // A denial for `null` in the first evaluation doesn't end a batch with
    // `permit_on_first_permit`.
    let mut body = ask("read");
    body["evaluations"] = json!([{ "subject": null }, {}]);
    body["options"] = json!({ "evaluations_semantic": "permit_on_first_permit" });
    let (_, body, _) = post(&service(), MANY, &body).await;
    assert_eq!(body["evaluations"][1], json!({ "decision": true }));
}

#[tokio::test]
async fn evaluations_after_the_end_of_a_batch_are_denied_unasked() {
    let toy = Toy::default();
    let mut limits = Limits::default();
    limits.evaluations_timeout = Duration::from_millis(100);
    let service = PdpService::builder(toy.clone())
        .limits(limits)
        .build()
        .unwrap();
    let started = Instant::now();
    let (_, body, _) = post(
        &service,
        MANY,
        &ask_all(&["read", "hang", "read"], "execute_all"),
    )
    .await;
    assert!(started.elapsed() < Duration::from_secs(2));
    let decisions: Vec<_> = body["evaluations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["decision"] == true)
        .collect();
    assert_eq!(decisions, [true, false, false]);
    assert_eq!(toy.asked.load(Ordering::SeqCst), 2);
}

/// The server returns an error without asking the PDP for any decision, so
/// there is no partial response.
#[tokio::test(flavor = "multi_thread")]
async fn a_batch_that_isn_t_validated_in_time_is_an_error() {
    struct Thorough(Toy);
    impl Pdp for Thorough {
        type Caller = String;
        async fn authenticate(&self, request: &http::request::Parts) -> Result<String, Error> {
            self.0.authenticate(request).await
        }
        fn validate(&self, _: &Call<String>, _: &EvaluationRequest) -> Result<(), Error> {
            std::thread::sleep(Duration::from_millis(100));
            Ok(())
        }
        async fn evaluate(
            &self,
            call: &Call<String>,
            request: &EvaluationRequest,
        ) -> Result<Decision, Error> {
            self.0.evaluate(call, request).await
        }
    }
    let toy = Toy::default();
    let mut limits = Limits::default();
    limits.evaluations_timeout = Duration::from_millis(150);
    let service = PdpService::builder(Thorough(toy.clone())).limits(limits);
    let service = service.build().unwrap();
    let (status, body, _) = post(&service, MANY, &ask_all(&["read"; 3], "execute_all")).await;
    let expected = json!({ "code": "internal", "error": "the PDP didn't answer in time" });
    assert_eq!((status, body), (500, expected));
    assert_eq!(toy.asked.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_batch_without_evaluations_is_answered_as_one() {
    let service = service();
    for evaluations in [None, Some(json!([]))] {
        let mut body = ask("read");
        if let Some(evaluations) = evaluations {
            body["evaluations"] = evaluations;
        }
        assert_eq!(
            post(&service, MANY, &body).await.1,
            json!({ "decision": true })
        );
    }
    // The server still checks the options of such a request.
    let mut body = ask("read");
    body["options"] = json!({ "evaluations_semantic": "first_applicable" });
    assert_eq!(post(&service, MANY, &body).await.0, 400);
}
