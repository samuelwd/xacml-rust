//! Tests that queues are limited, and that the room of a record becomes free again.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use audit_log::{Delivery, Destination, Event, Item, OnFull, Refused, Transport, Trouble};

use crate::common::{Gate, LONG, builder, event, wait};
use crate::forward::Receiver;

/// Returns how many dropped records the drop reports count in total.
fn told(receiver: &Receiver) -> i64 {
    let others = &receiver.0.lock().unwrap().others;
    let dropped = others
        .iter()
        .filter(|record| record["type"] == "audit_log.records.drop");
    dropped
        .map(|record| record["details"]["records"].as_i64().unwrap())
        .sum()
}

#[test]
fn a_repeated_event_gives_its_place_back() {
    let receiver = Receiver::new(|_| Delivery::Taken);
    let places = 50;
    let stops = receiver
        .destination()
        .queue(places, 1 << 20)
        .on_full(OnFull::Stop);
    let log = builder().to(stops).start().unwrap();
    for _ in 0..places * 4 {
        let event = || Event::new("door.lock.refuse").repeats();
        wait("a place", || log.logger().record(event()).is_ok());
    }
    log.shutdown(LONG);
}

#[test]
fn a_refused_event_leaves_no_place_taken() {
    // The first destination has room, and the second one refuses.
    let (first, second) = (Receiver::new(|_| Delivery::Taken), Gate::default());
    second.set(false, true);
    let stops = |destination: Destination| destination.queue(20, 1 << 20).on_full(OnFull::Stop);
    let log = builder()
        .to(stops(first.destination()))
        .to(stops(Destination::writer(second.clone())))
        .start()
        .unwrap();
    let logger = log.logger();
    logger.record(event(0)).unwrap();
    wait("the second", || logger.ready().is_err());
    for number in 0..100 {
        assert_eq!(logger.record(event(number)), Err(Refused::Unwritable));
    }
    second.set(false, false);
    wait("a place", || logger.record(event(1)).is_ok());
    assert_eq!(log.shutdown(LONG).records, 0);
}

#[test]
fn the_bytes_of_a_record_come_back() {
    // This covers the log's queue and the destination's queue, and the bytes of refused
    // events.
    let receiver = Receiver::new(|_| Delivery::Taken);
    let log = builder()
        .queue(1000, 64 << 10)
        .to(receiver
            .destination()
            .queue(20, 64 << 10)
            .on_full(OnFull::Stop))
        .start()
        .unwrap();
    let give = |number| {
        let event = event(number).detail("note", "x".repeat(2000));
        log.logger().record(event).is_ok()
    };
    // The receiver is blocked, and the events have more bytes than the queues can hold.
    let held = receiver.0.lock().unwrap();
    let mut taken = (0..200).filter(|number| give(*number)).count();
    assert!(taken <= 100, "{taken} were taken");
    drop(held);
    // As many records as there's room for can be given at once.
    for _ in 0..20 {
        wait("room", || log.logger().ready().is_ok());
        // Also waits for records that the log's thread hasn't given to the destination
        // yet.
        wait("the others", || {
            let status = log.status();
            status.waiting == 0 && status.destinations[0].waiting == 0
        });
        let more = (0..10).filter(|number| give(*number)).count();
        assert_eq!(more, 10);
        taken += more;
    }
    for number in 0..200 {
        wait("room", || give(number));
        taken += 1;
    }
    assert_eq!(log.shutdown(LONG).records, 0);
    assert_eq!(receiver.taken().len(), taken);
}

#[test]
fn a_queue_has_no_more_bytes_than_it_may() {
    let gate = Gate::default();
    gate.set(true, false);
    let log = builder()
        .to(Destination::writer(gate.clone()).queue(10_000, 64 << 10))
        .start()
        .unwrap();
    for number in 0..1000 {
        let event = event(number).detail("note", "x".repeat(1000));
        log.logger().record(event).unwrap();
    }
    wait("the records", || log.status().waiting == 0);
    let status = log.status().destinations.remove(0);
    gate.set(false, false);
    // One batch may be in hand in addition to the queue.
    assert!(status.waiting < 200, "{status:?}");
    // Each record was written, is counted in a drop report, or is in `untold`. How many
    // were dropped depends on the timing.
    let left = log.shutdown(LONG);
    assert_eq!(left.records, 0);
    let (dropped, written): (Vec<_>, Vec<_>) = gate
        .records()
        .into_iter()
        .partition(|record| record["type"] == "audit_log.records.drop");
    let told = dropped
        .iter()
        .map(|record| record["details"]["records"].as_u64().unwrap());
    assert_eq!(written.len() as u64 + told.sum::<u64>() + left.untold, 1000);
}

#[test]
fn an_event_that_finds_no_place_is_told_too() {
    let receiver = Receiver::new(|_| Delivery::Taken);
    let log = builder()
        .queue(8, 1 << 20)
        .to(receiver.destination())
        .start()
        .unwrap();
    for number in 0..20_000 {
        log.logger().record(event(number)).unwrap();
    }
    assert!(log.status().dropped > 0, "all found a place");
    let left = log.shutdown(LONG);
    assert_eq!((left.records, left.untold), (0, 0));
    let taken = receiver.taken().len() as i64;
    assert_eq!(taken + told(&receiver), 20_000, "{taken} were taken");
}

#[test]
fn the_waits_between_attempts_grow() {
    let times = Arc::new(Mutex::new(Vec::new()));
    let noted = Arc::clone(&times);
    let receiver = Receiver::new(move |_| {
        noted.lock().unwrap().push(Instant::now());
        Delivery::Again(Trouble::Connect, None)
    });
    let (first, longest) = (Duration::from_millis(5), Duration::from_secs(1));
    let log = builder()
        .to(receiver.destination().retry(first, longest))
        .start()
        .unwrap();
    log.logger().record(event(1)).unwrap();
    wait("the attempts", || times.lock().unwrap().len() > 7);
    // The waits are 5 ms, 10 ms, 20 ms, and so on, each shortened by up to half. A slow
    // machine makes them longer.
    let times = times.lock().unwrap().clone();
    for (number, two) in times.windows(2).take(7).enumerate() {
        let waited = two[1] - two[0];
        assert!(waited >= first * (1 << number) / 2, "{number}: {waited:?}");
    }
    log.shutdown(Duration::ZERO);
}

/// A transport that notes the timeout of each request.
struct Busy(Arc<Mutex<Vec<Duration>>>);

impl Transport for Busy {
    fn send(&mut self, _: &[Item], timeout: Duration) -> Delivery {
        self.0.lock().unwrap().push(timeout);
        std::thread::sleep(Duration::from_millis(20));
        Delivery::Again(Trouble::Busy, None)
    }
}

#[test]
fn a_request_ends_with_the_time_of_a_shutdown() {
    let times = Arc::new(Mutex::new(Vec::new()));
    let quick = Duration::from_millis(5);
    // Nothing is sent before the shutdown, because the batch isn't full.
    let destination = Destination::transport(Busy(Arc::clone(&times)))
        .linger(LONG)
        .retry(quick, quick);
    let log = builder().to(destination).start().unwrap();
    log.logger().record(event(1)).unwrap();
    wait("the record", || log.status().destinations[0].waiting == 1);
    let (start, time) = (Instant::now(), Duration::from_secs(2));
    log.shutdown(time);
    assert!(start.elapsed() < LONG);
    let longest = times.lock().unwrap().iter().max().copied();
    assert!(
        longest.is_some_and(|longest| longest <= time),
        "{longest:?}"
    );
}
