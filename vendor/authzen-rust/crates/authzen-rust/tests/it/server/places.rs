//! What a PDP that is busy or stuck does to the next request.

use super::*;

#[tokio::test]
async fn the_pdp_can_say_when_to_ask_again() {
    struct Busy(ErrorCode, Option<Duration>);
    impl Pdp for Busy {
        type Caller = ();
        async fn authenticate(&self, _: &http::request::Parts) -> Result<(), Error> {
            let error = Error::new(self.0, "no");
            Err(match self.1 {
                Some(wait) => error.with_retry_after(wait),
                None => error,
            })
        }
        async fn evaluate(&self, _: &Call<()>, _: &EvaluationRequest) -> Result<Decision, Error> {
            Ok(Decision::permit())
        }
    }
    for (code, wait, expected) in [
        (ErrorCode::TooManyRequests, None, Some("1")),
        (ErrorCode::TooManyRequests, Some(30_000), Some("30")),
        (ErrorCode::Unavailable, Some(1_001), Some("2")),
        (ErrorCode::Internal, None, None),
        (ErrorCode::Internal, Some(5_000), Some("5")),
    ] {
        let pdp = Busy(code, wait.map(Duration::from_millis));
        let service = PdpService::builder(pdp).build().unwrap();
        let (_, _, response) = post(&service, ONE, &ask("read")).await;
        let found = response.headers().get("retry-after");
        assert_eq!(found.map(|value| value.to_str().unwrap()), expected);
    }
}

/// A PDP whose `authenticate` waits for the test.
struct StuckDoor(Arc<AtomicBool>);

impl BlockingPdp for StuckDoor {
    type Caller = ();

    fn authenticate(&self, _: &http::request::Parts) -> Result<(), Error> {
        while !self.0.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(5));
        }
        Ok(())
    }

    fn evaluate(&self, _: &Call<()>, _: &EvaluationRequest) -> Result<Decision, Error> {
        Ok(Decision::permit())
    }
}

#[tokio::test]
async fn a_thread_that_still_authenticates_keeps_its_place() {
    let go_on = Arc::new(AtomicBool::new(false));
    let mut limits = Limits::default();
    limits.max_concurrent_requests = 1;
    limits.authentication_timeout = Duration::from_millis(50);
    let service = PdpService::builder(Blocking::new(StuckDoor(go_on.clone())))
        .limits(limits)
        .build()
        .unwrap();
    let first = post(&service, ONE, &ask("read")).await.0;
    let second = post(&service, ONE, &ask("read")).await.0;
    // Before an assertion fails: the runtime waits for the thread.
    go_on.store(true, Ordering::SeqCst);
    assert_eq!((first, second), (500, 503));
    while post(&service, ONE, &ask("read")).await.0 != 200 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Takes the only blocking thread before the evaluation gets it.
struct Queued {
    go_on: Arc<AtomicBool>,
    asked: Arc<AtomicUsize>,
}

impl BlockingPdp for Queued {
    type Caller = ();

    fn authenticate(&self, _: &http::request::Parts) -> Result<(), Error> {
        let go_on = self.go_on.clone();
        tokio::task::spawn_blocking(move || {
            while !go_on.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(5));
            }
        });
        Ok(())
    }

    fn evaluate(&self, _: &Call<()>, _: &EvaluationRequest) -> Result<Decision, Error> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        Ok(Decision::permit())
    }
}

#[test]
fn blocking_work_doesn_t_begin_after_its_deadline() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    let (go_on, asked) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicUsize::new(0)),
    );
    let mut limits = Limits::default();
    limits.evaluation_timeout = Duration::from_millis(50);
    let pdp = Queued {
        go_on: go_on.clone(),
        asked: asked.clone(),
    };
    let service = PdpService::builder(Blocking::new(pdp))
        .limits(limits)
        .build()
        .unwrap();
    runtime.block_on(async {
        let status = post(&service, ONE, &ask("read")).await.0;
        go_on.store(true, Ordering::SeqCst);
        assert_eq!(status, 500);
        // The one thread does its work in order, so the evaluation is over.
        tokio::task::spawn_blocking(|| ()).await.unwrap();
        assert_eq!(asked.load(Ordering::SeqCst), 0);
    });
}

#[tokio::test]
async fn concurrent_requests_are_limited() {
    let hang = ask("hang");
    let service = limited(|limits| {
        limits.max_concurrent_requests = 1;
        limits.evaluation_timeout = Duration::from_millis(300);
    });
    let (hung, refused) = tokio::join!(post(&service, ONE, &hang), async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        post(&service, ONE, &ask("read")).await
    });
    assert_eq!(hung.0, 500);
    // Until then its response isn't sent.
    drop(hung);
    assert_eq!(
        (refused.0, &refused.1["code"]),
        (503, &json!("unavailable"))
    );
    assert_eq!(refused.2.headers()["retry-after"], "1");
    // The place is free when the runtime has dropped the task.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(post(&service, ONE, &ask("read")).await.0, 200);

    let service = limited(|limits| limits.max_concurrent_searches = 1);
    let (a, b) = tokio::join!(
        post(&service, SUBJECTS, &hang),
        post(&service, SUBJECTS, &hang)
    );
    let mut statuses = [a.0, b.0];
    statuses.sort_unstable();
    assert_eq!(statuses, [500, 503]);
    // A token that isn't valid costs no search, not even a place.
    let mut forged = ask("hang");
    forged["page"] = json!({ "token": "AAAA" });
    let (_, status) = tokio::join!(post(&service, SUBJECTS, &hang), async {
        tokio::time::sleep(Duration::from_millis(20)).await;
        post(&service, SUBJECTS, &forged).await.0
    });
    assert_eq!(status, 400);
}

/// A blocking PDP, whose `slow` waits for the test in spite of the deadline.
struct Slow(Arc<AtomicBool>);

impl Slow {
    fn wait(&self) {
        while !self.0.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

impl BlockingPdp for Slow {
    type Caller = ();

    fn authenticate(&self, _: &http::request::Parts) -> Result<(), Error> {
        Ok(())
    }

    fn apis(&self) -> &[Api] {
        Api::ALL
    }

    fn evaluate(&self, _: &Call<()>, request: &EvaluationRequest) -> Result<Decision, Error> {
        match request.action.name.as_str() {
            "read" => Ok(Decision::permit()),
            "panic" => panic!("on purpose"),
            _ => {
                self.wait();
                Ok(Decision::permit())
            }
        }
    }

    fn search_subjects(
        &self,
        _: &Call<()>,
        request: &SubjectSearchRequest,
    ) -> Result<Found<Subject>, Error> {
        if request.action.name == "slow" {
            self.wait();
        }
        Ok(Found::all([Subject::new("user", "alice")]))
    }

    fn search_resources(
        &self,
        _: &Call<()>,
        _: &ResourceSearchRequest,
    ) -> Result<Found<Resource>, Error> {
        Ok(Found::all([Resource::new("record", "1")]))
    }

    fn search_actions(
        &self,
        _: &Call<()>,
        _: &ActionSearchRequest,
    ) -> Result<Found<Action>, Error> {
        Ok(Found::all([Action::new("read")]))
    }
}

#[tokio::test]
async fn blocking_pdps_are_held_to_the_same_rules() {
    let go_on = Arc::new(AtomicBool::new(false));
    let mut limits = Limits::default();
    limits.evaluation_timeout = Duration::from_millis(100);
    limits.max_concurrent_requests = 1;
    let service = PdpService::builder(Blocking::new(Slow(go_on.clone())))
        .limits(limits)
        .build()
        .unwrap();
    assert_eq!(
        post(&service, ONE, &ask("read")).await.1,
        json!({ "decision": true })
    );
    assert_eq!(post(&service, ONE, &ask("panic")).await.0, 500);
    for (path, results) in [
        (SUBJECTS, json!([{ "type": "user", "id": "alice" }])),
        (
            "/access/v1/search/resource",
            json!([{ "type": "record", "id": "1" }]),
        ),
        ("/access/v1/search/action", json!([{ "name": "read" }])),
    ] {
        assert_eq!(
            post(&service, path, &ask("read")).await.1["results"],
            results
        );
    }
    assert_eq!(post(&service, ONE, &ask("slow")).await.0, 500);
    // The thread still runs, and so it still has the only place.
    assert_eq!(post(&service, ONE, &ask("read")).await.0, 503);
    go_on.store(true, Ordering::SeqCst);
    while post(&service, ONE, &ask("read")).await.0 == 503 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(post(&service, ONE, &ask("read")).await.0, 200);
}

#[tokio::test]
async fn a_thread_that_still_searches_keeps_its_place() {
    let go_on = Arc::new(AtomicBool::new(false));
    let mut limits = Limits::default();
    limits.search_timeout = Duration::from_millis(50);
    limits.max_concurrent_searches = 1;
    let service = PdpService::builder(Blocking::new(Slow(go_on.clone())))
        .limits(limits)
        .build()
        .unwrap();
    let first = post(&service, SUBJECTS, &ask("slow")).await.0;
    let second = post(&service, SUBJECTS, &ask("read")).await.0;
    let evaluation = post(&service, ONE, &ask("read")).await.0;
    // Before an assertion fails: the runtime waits for the thread.
    go_on.store(true, Ordering::SeqCst);
    assert_eq!((first, second, evaluation), (500, 503, 200));
    while post(&service, SUBJECTS, &ask("read")).await.0 != 200 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// A blocking PDP that counts its threads. `slow` waits for the test.
#[derive(Default)]
struct Counting {
    go_on: AtomicBool,
    now: AtomicUsize,
    most: AtomicUsize,
}

struct Counted(Arc<Counting>);

impl BlockingPdp for Counted {
    type Caller = ();

    fn authenticate(&self, _: &http::request::Parts) -> Result<(), Error> {
        Ok(())
    }

    fn evaluate(&self, _: &Call<()>, request: &EvaluationRequest) -> Result<Decision, Error> {
        let now = self.0.now.fetch_add(1, Ordering::SeqCst) + 1;
        self.0.most.fetch_max(now, Ordering::SeqCst);
        let slow = request.action.name == "slow";
        std::thread::sleep(Duration::from_millis(5));
        while slow && !self.0.go_on.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(5));
        }
        self.0.now.fetch_sub(1, Ordering::SeqCst);
        Ok(Decision::permit())
    }
}

#[tokio::test]
async fn a_batch_has_no_more_threads_than_places() {
    // The limits on requests and on evaluations at the same time, the most
    // threads, and whether there is a place for another request then.
    for (requests, together, threads, left) in [
        (1, 1, 1, false),
        (4, 1, 1, true),
        (4, 3, 3, true),
        (3, 8, 2, true),
        (4, 8, 3, true),
        (1, 8, 1, false),
    ] {
        let status = if left { 200 } else { 503 };
        let expected = (threads, threads + usize::from(left), status, true, true);
        // A busy machine may start no thread before a short deadline.
        let mut seen = None;
        for timeout in [50, 500, 5_000].map(Duration::from_millis) {
            seen = Some(a_batch_that_is_stuck(requests, together, timeout).await);
            if seen == Some(expected) {
                break;
            }
        }
        assert_eq!(seen, Some(expected), "{requests} {together}");
    }
}

/// Sends a batch whose methods don't return in time, and then one evaluation.
/// Returns the threads that the batch keeps, the most threads there were, the
/// status of the evaluation, whether the whole batch was denied, and whether a
/// batch is decided when the threads have ended.
async fn a_batch_that_is_stuck(
    requests: usize,
    together: usize,
    timeout: Duration,
) -> (usize, usize, u16, bool, bool) {
    let counting = Arc::new(Counting::default());
    let mut limits = Limits::default();
    limits.evaluation_timeout = timeout;
    limits.max_concurrent_requests = requests;
    limits.concurrent_evaluations = together;
    let service = PdpService::builder(Blocking::new(Counted(counting.clone())))
        .limits(limits)
        .build()
        .unwrap();
    let slow = ask_all(&["slow"; 10], "execute_all");
    let (_, body, _) = post(&service, MANY, &slow).await;
    // The methods haven't returned, and keep their threads and places.
    let now = counting.now.load(Ordering::SeqCst);
    let (status, _, _) = post(&service, ONE, &ask("read")).await;
    let most = counting.most.load(Ordering::SeqCst);
    counting.go_on.store(true, Ordering::SeqCst);
    while counting.now.load(Ordering::SeqCst) > 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let denied = |d: &Value| d["decision"] == false && d["context"]["error"]["status"] == 500;
    let denied = body["evaluations"].as_array().unwrap().iter().all(denied);
    // All places are free again: some batch is decided in time.
    let fast = ask_all(&["read"; 10], "execute_all");
    let mut decided = false;
    for _ in 0..50 {
        let (_, body, _) = post(&service, MANY, &fast).await;
        let decisions = body["evaluations"].as_array();
        decided = decisions.is_some_and(|all| all.iter().all(|d| d["decision"] == true));
        if decided {
            break;
        }
    }
    (now, most, status, denied, decided)
}

/// The evaluations of a batch wait in line for a place, and a request that
/// finds none is a 503.
#[tokio::test]
async fn a_batch_leaves_places_for_other_requests() {
    let mut limits = Limits::default();
    limits.max_concurrent_requests = 4;
    limits.concurrent_evaluations = 4;
    let service = PdpService::builder(Blocking::new(Counted(Arc::default())))
        .limits(limits)
        .build()
        .unwrap();
    let many = ask_all(&["read"; 100], "execute_all");
    let batch = tokio::spawn({
        let service = service.clone();
        async move { post(&service, MANY, &many).await.0 }
    });
    let mut asked = 0;
    while !batch.is_finished() {
        assert_eq!(post(&service, ONE, &ask("read")).await.0, 200, "{asked}");
        asked += 1;
    }
    assert_eq!(batch.await.unwrap(), 200);
    assert!(asked > 5, "{asked}");
}

/// One place for each PEP, which the caller has and its `Hash` leaves out. The
/// guide shows it.
struct Fair(Arc<tokio::sync::Semaphore>);

struct Guest {
    name: String,
    _place: tokio::sync::OwnedSemaphorePermit,
}

impl std::hash::Hash for Guest {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.name.hash(state);
    }
}

impl Pdp for Fair {
    type Caller = Guest;

    async fn authenticate(&self, _: &http::request::Parts) -> Result<Guest, Error> {
        let place = Arc::clone(&self.0).try_acquire_owned();
        Ok(Guest {
            name: "app".to_string(),
            _place: place.map_err(|_| Error::new(ErrorCode::TooManyRequests, "one at a time"))?,
        })
    }

    async fn evaluate(&self, _: &Call<Guest>, _: &EvaluationRequest) -> Result<Decision, Error> {
        Ok(Decision::permit())
    }
}

#[tokio::test]
async fn a_caller_is_held_until_the_response_is_sent() {
    let pdp = Fair(Arc::new(tokio::sync::Semaphore::new(1)));
    let service = PdpService::builder(pdp).build().unwrap();
    for (body, status) in [(ask("read"), 200), (json!({}), 400)] {
        let first = post(&service, ONE, &body).await;
        assert_eq!(first.0, status);
        // The response isn't sent yet.
        assert_eq!(post(&service, ONE, &body).await.0, 429);
        drop(first);
        assert_eq!(post(&service, ONE, &body).await.0, status);
    }
}

/// Whoever has no credentials can't keep a place by not reading the 401.
#[tokio::test]
async fn a_refused_caller_holds_no_place() {
    let service = limited(|limits| limits.max_concurrent_requests = 1);
    let mut stranger = request(ONE, ask("read").to_string());
    stranger.headers_mut().remove("authorization");
    let refused = send(&service, stranger).await;
    assert_eq!(refused.0, 401);
    assert_eq!(post(&service, ONE, &ask("read")).await.0, 200);
    drop(refused);
}
