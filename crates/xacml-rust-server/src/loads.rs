//! How the loads of each part go. Each part is loaded by itself and in a time:
//! one that is wrong, or whose storage doesn't answer, holds up no other.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::time::timeout;

use crate::auth::seconds;
use crate::config::Config;
use crate::load::{Failure, FailureKind, Loaded, Part};

/// After this a load counts as failed. It goes on, as nothing can end it, and
/// what it finds is taken when it ends.
pub(crate) const LONGEST: Duration = Duration::from_secs(60);

/// The loads of a part.
pub(crate) struct Loads {
    pub part: Part,
    /// Held by a load, so there's one at a time.
    running: Arc<tokio::sync::Mutex<()>>,
    history: Mutex<History>,
}

/// When a part was loaded, in seconds since 1970.
#[derive(Clone, Copy)]
pub(crate) struct History {
    pub loaded_at: u64,
    /// The last load, if it failed.
    pub failed_at: Option<u64>,
}

fn now() -> u64 {
    seconds().unwrap_or(0)
}

impl Loads {
    /// Those of the parts that the settings have, which have just been loaded.
    pub fn of(config: &Config) -> Vec<Arc<Self>> {
        let history = History { loaded_at: now(), failed_at: None };
        let of_part = |part| Arc::new(Loads { part, running: Arc::default(), history: Mutex::new(history) });
        Part::of(config).map(of_part).collect()
    }

    /// Runs a load, and calls `report` with what came of it. That is called twice
    /// if the load takes too long and ends after all.
    pub async fn run(
        self: Arc<Self>,
        load: impl FnOnce() -> Result<Loaded, Failure> + Send + 'static,
        report: impl Fn(&Result<Loaded, Failure>) + Send + Sync + 'static,
    ) -> Result<Loaded, Failure> {
        let Ok(turn) = timeout(LONGEST, Arc::clone(&self.running).lock_owned()).await else {
            let result = Err(Failure::new(FailureKind::Timeout, "an earlier load hasn't ended"));
            self.record(false);
            report(&result);
            return result;
        };
        let report = Arc::new(report);
        let (loads, at_the_end) = (Arc::clone(&self), Arc::clone(&report));
        let mut running = tokio::spawn(async move {
            // The first error is a panic.
            let result = tokio::task::spawn_blocking(load).await.unwrap_or_else(|_| Err(Failure::internal()));
            loads.record(result.is_ok());
            at_the_end(&result);
            drop(turn);
            result
        });
        match timeout(LONGEST, &mut running).await {
            Ok(result) => result.unwrap_or_else(|_| Err(Failure::internal())),
            Err(_) => {
                let result = Err(Failure::new(
                    FailureKind::Timeout,
                    format!("it hasn't ended after {} seconds", LONGEST.as_secs()),
                ));
                self.record(false);
                report(&result);
                result
            }
        }
    }

    pub fn record(&self, is_loaded: bool) {
        let mut history = self.lock();
        match is_loaded {
            true => *history = History { loaded_at: now(), failed_at: None },
            false => history.failed_at = Some(now()),
        }
    }

    pub fn history(&self) -> History {
        *self.lock()
    }

    /// As if a load ran, until what this gives is dropped.
    #[cfg(test)]
    pub async fn hold(&self) -> tokio::sync::OwnedMutexGuard<()> {
        Arc::clone(&self.running).lock_owned().await
    }

    fn lock(&self) -> MutexGuard<'_, History> {
        self.history.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use std::pin::pin;
    use std::sync::mpsc::{Receiver, channel};

    use tokio::time::advance;

    use super::*;

    const TOKENS: Loaded = Loaded { part: Part::Tokens, count: 1, references: 0, revision: None };

    fn loads() -> Arc<Loads> {
        let history = Mutex::new(History { loaded_at: 0, failed_at: None });
        Arc::new(Loads { part: Part::Tokens, running: Arc::default(), history })
    }

    fn text(result: &Result<Loaded, Failure>) -> String {
        match result {
            Ok(loaded) => loaded.to_string(),
            Err(failure) => failure.to_string(),
        }
    }

    /// The load ends when the channel does.
    async fn load(loads: &Arc<Loads>, wait: Option<Receiver<()>>, reports: &Arc<Mutex<Vec<String>>>) -> String {
        let reports = Arc::clone(reports);
        let work = move || {
            let _ = wait.map(|wait| wait.recv());
            Ok(TOKENS)
        };
        let report = move |result: &Result<Loaded, Failure>| reports.lock().unwrap().push(text(result));
        text(&Arc::clone(loads).run(work, report).await)
    }

    /// Moves the clock until a load has its result. It stands still while a load runs.
    async fn in_time(load: impl Future<Output = String>) -> String {
        let mut load = pin!(load);
        loop {
            tokio::select! {
                biased;
                result = &mut load => return result,
                () = advance(Duration::from_secs(1)) => {}
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_load_that_hangs_is_reported_and_counts_when_it_ends() {
        let (loads, reports) = (loads(), Arc::default());
        let (end, wait) = channel();
        let hangs = in_time(load(&loads, Some(wait), &reports)).await;
        assert!(hangs.contains("hasn't ended after") && loads.history().failed_at.is_some(), "{hangs}");
        // The next one doesn't run beside it, and doesn't wait for ever.
        assert_eq!(in_time(load(&loads, None, &reports)).await, "an earlier load hasn't ended");
        assert_eq!(loads.history().loaded_at, 0);
        drop(end);
        assert_eq!(load(&loads, None, &reports).await, "loaded 1");
        assert!(loads.history().failed_at.is_none() && loads.history().loaded_at > 0);
        let expected = [&hangs, "an earlier load hasn't ended", "loaded 1", "loaded 1"];
        assert_eq!(*reports.lock().unwrap(), expected);
    }

    #[tokio::test]
    async fn a_load_that_panics_has_failed() {
        let loads = loads();
        let result = Arc::clone(&loads).run(|| panic!("planted"), |_| ()).await;
        assert_eq!(result.err().unwrap().to_string(), "internal error");
        assert!(loads.history().failed_at.is_some());
        assert!(loads.running.try_lock().is_ok());
    }
}
