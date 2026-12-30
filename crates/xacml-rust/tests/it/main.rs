//! The crate's integration tests: one binary, each file a module.

mod answers;
mod cli;
mod clock;
mod combined;
mod content;
mod costs;
mod covered;
mod dependencies;
mod differential;
mod examples;
mod extension;
mod folder;
mod foreign;
mod functions;
mod integers;
#[cfg(feature = "json")]
mod json;
mod many;
mod matching;
mod names;
mod observed;
mod paths;
mod provider;
mod reading;
mod refusals;
mod reload;
mod semantics;
mod several;
mod sizes;
mod specification;
mod steps;
mod stopping;
mod support;
mod targets;
mod unicode;
mod xpath;

use std::time::{Duration, Instant};

/// The time that a thread has used, as an ordinary machine would count it.
/// Other work on the machine doesn't count, where the system tells: elsewhere
/// it is the time that has passed. A slow machine gets more, by what a fixed
/// piece of work takes it before and after.
struct Clock {
    used: Option<Duration>,
    passed: Instant,
    pace: f64,
}

impl Clock {
    fn start() -> Clock {
        let pace = Clock::pace();
        Clock { used: Clock::used(), passed: Instant::now(), pace }
    }

    fn elapsed(&self) -> Duration {
        let taken = self.taken();
        taken.div_f64(self.pace.max(Clock::pace()))
    }

    fn taken(&self) -> Duration {
        match (self.used, Clock::used()) {
            (Some(before), Some(now)) => now.saturating_sub(before),
            _ => self.passed.elapsed(),
        }
    }

    /// How many times as long as usual the work takes, from 1 to 10.
    fn pace() -> f64 {
        let usual = if cfg!(debug_assertions) { USUAL_DEBUG } else { USUAL_RELEASE };
        let begun = Clock { used: Clock::used(), passed: Instant::now(), pace: 1.0 };
        let mut texts = std::collections::BTreeMap::new();
        for i in 0..40_000_u64 {
            texts.insert(i.wrapping_mul(0x9e37_79b9_7f4a_7c15), i.to_string());
        }
        let length: usize = texts.values().map(String::len).sum();
        assert_eq!(length, 188_890);
        (begun.taken().as_secs_f64() / usual).clamp(1.0, 10.0)
    }

    fn used() -> Option<Duration> {
        let line = std::fs::read_to_string("/proc/thread-self/schedstat").ok()?;
        let nanos = line.split(' ').next()?.parse().ok()?;
        (nanos > 0).then(|| Duration::from_nanos(nanos))
    }
}

/// The seconds that the work of `Clock::pace` takes on an idle server.
const USUAL_DEBUG: f64 = 0.012;
const USUAL_RELEASE: f64 = 0.004;
