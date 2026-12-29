//! The blocking client, on every kind of thread.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use authzen_rust::Semantic;
use authzen_rust::client::{ErrorKind, blocking};

use crate::client::{PERMIT, ask, ask_three, builder, find, pages, slow_pages};
use crate::wire::{Reply, Wire, ok};

#[test]
fn it_gives_the_same_answers() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let wire = runtime.block_on(Wire::start(|seen| {
        if seen.path().contains("search") {
            pages(seen)
        } else {
            ok(PERMIT)
        }
    }));
    let client = blocking::Client::build(builder(&wire)).unwrap();
    assert!(client.is_unconditional_permit(&ask()));
    assert!(client.evaluate(&ask()).unwrap().is_permit());
    client
        .evaluate_all(&ask_three(Semantic::ExecuteAll))
        .unwrap_err();
    assert_eq!(client.search_pages(find()).collect(3).unwrap().len(), 3);
    let other = client.with_request_id("id-9").unwrap();
    // From several threads at the same time.
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| assert!(other.is_unconditional_permit(&ask())));
        }
    });
    assert!(blocking::Client::discover(builder(&wire)).is_err());
    // On a thread that runs async tasks it blocks, and dropping it there is no
    // panic. The PDP is on another thread.
    let own = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    own.block_on(async move {
        assert!(client.is_unconditional_permit(&ask()));
        let mut all = client.search_pages(find());
        assert_eq!(all.next().unwrap().unwrap().results[0].id, "0");
        drop((client, other, all));
        assert!(blocking::Client::discover(builder(&wire)).is_err());
    });
}

/// A PDP on a runtime of its own, for the blocking client.
fn pdp_elsewhere(
    script: impl Fn(&crate::wire::Seen) -> Reply + Send + Sync + 'static,
) -> (tokio::runtime::Runtime, Wire) {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let wire = runtime.block_on(Wire::start(script));
    (runtime, wire)
}

/// Load balancers and servers close a connection that is idle for too long.
/// Nothing calls the client then, and it has to notice all the same.
#[test]
fn it_notices_that_a_connection_was_closed() {
    let (_runtime, wire) = pdp_elsewhere(|_| match ok(PERMIT) {
        Reply::Bytes(bytes) => Reply::Close(bytes),
        other => other,
    });
    let client = blocking::Client::build(builder(&wire)).unwrap();
    for _ in 0..4 {
        assert!(client.evaluate(&ask()).unwrap().is_permit());
        std::thread::sleep(Duration::from_millis(300));
    }
    let connections: Vec<_> = wire.seen().iter().map(|seen| seen.connection).collect();
    assert_eq!(connections, [0, 1, 2, 3]);
}

#[test]
fn it_works_on_a_blocking_thread_of_a_runtime() {
    let (runtime, wire) = pdp_elsewhere(|_| ok(PERMIT));
    let client = blocking::Client::build(builder(&wire)).unwrap();
    let permitted = runtime.block_on(async {
        let ask = move || client.evaluate(&ask()).unwrap().is_permit();
        tokio::task::spawn_blocking(ask).await.unwrap()
    });
    assert!(permitted);
}

/// The PDP is a task of the thread that waits for it.
#[test]
fn a_blocked_thread_gets_an_error_at_the_timeout() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let wire = Wire::start(|_| ok(PERMIT)).await;
        let builder = builder(&wire).timeout(Duration::from_millis(200));
        let client = blocking::Client::build(builder).unwrap();
        let error = client.evaluate(&ask()).unwrap_err();
        assert_eq!(*error.kind(), ErrorKind::Timeout);
        assert!(!client.is_unconditional_permit(&ask()));
    });
}

#[test]
fn a_token_function_that_misbehaves_ends_one_call() {
    let (_runtime, wire) = pdp_elsewhere(pages);
    let itself: Arc<Mutex<Option<blocking::Client>>> = Arc::default();
    let (calls, own) = (AtomicUsize::new(0), itself.clone());
    let builder = builder(&wire).bearer_token_with(move || {
        let call = calls.fetch_add(1, Ordering::SeqCst);
        let own = own.lock().unwrap().clone();
        async move {
            match (call, own) {
                (0, _) => panic!("on purpose"),
                // It would wait for itself.
                (1, Some(own)) => own.evaluate(&ask()).map(|_| String::new()),
                _ => Ok("tok".to_string()),
            }
        }
    });
    let client = blocking::Client::build(builder).unwrap();
    *itself.lock().unwrap() = Some(client.clone());
    let mut all = client.search_pages(find());
    // No page after a panic, but not the end of the pages either.
    assert_eq!(*all.next().unwrap_err().kind(), ErrorKind::Transport);
    let error = all.next().unwrap_err();
    assert_eq!(*error.kind(), ErrorKind::Token);
    assert!(format!("{error:?}").contains("can't call the client"));
    assert!(wire.seen().is_empty());
    // The same page again, and the others after it.
    let ids: Vec<_> = all.collect(3).unwrap().into_iter().map(|r| r.id).collect();
    assert_eq!(ids, ["0", "1", "2"]);
    // The client is in its own function, and would never end.
    *itself.lock().unwrap() = None;
}

/// The thread of the client is busy, and can't keep the timeout itself.
#[test]
fn a_token_function_that_blocks_doesn_t_hold_a_call() {
    let (_runtime, wire) = pdp_elsewhere(|_| ok(PERMIT));
    let (calls, go_on): (Arc<AtomicUsize>, Arc<AtomicBool>) = Default::default();
    let (counter, wait) = (calls.clone(), go_on.clone());
    let builder = builder(&wire).bearer_token_with(move || {
        counter.fetch_add(1, Ordering::SeqCst);
        while !wait.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(5));
        }
        async { Ok::<_, std::io::Error>("tok".to_string()) }
    });
    let builder = builder.timeout(Duration::from_millis(200));
    let client = blocking::Client::build(builder).unwrap();
    let begun = Instant::now();
    for _ in 0..2 {
        let error = client.evaluate(&ask()).unwrap_err();
        assert_eq!(*error.kind(), ErrorKind::Timeout);
    }
    assert!(begun.elapsed() < Duration::from_secs(10));
    go_on.store(true, Ordering::SeqCst);
    let mut attempts = 1;
    while client.evaluate(&ask()).is_err() {
        attempts += 1;
    }
    // The second call was still in the queue when its caller gave up.
    assert_eq!(calls.load(Ordering::SeqCst), 1 + attempts);
}

#[test]
fn all_pages_together_have_a_time_limit() {
    let (_runtime, wire) = pdp_elsewhere(slow_pages());
    let client = blocking::Client::build(builder(&wire)).unwrap();
    let begun = Instant::now();
    let pages = client.search_pages(find());
    let late = pages.with_max_time(Duration::from_millis(300));
    assert_eq!(*late.collect(10).unwrap_err().kind(), ErrorKind::Timeout);
    assert!(begun.elapsed() < Duration::from_secs(3));
}
