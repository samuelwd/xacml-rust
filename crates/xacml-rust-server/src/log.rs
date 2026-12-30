//! The operational log, on standard error. It never contains a request or an
//! attribute value, and contains the text of a policy only with
//! `--log-policy-errors`.

use std::fmt;
use std::io::{self, Write as _};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use tracing::Level;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Format {
    Text,
    Json,
}

/// Starts the log. Events before this call aren't written.
pub(crate) fn start(format: Format, level: Level) {
    let log = tracing_subscriber::fmt()
        .with_writer(io::stderr)
        .with_max_level(level)
        .with_ansi(false)
        .with_target(false)
        // Otherwise, if standard error can't be written to, the logger would try to
        // report that on standard error, and panic.
        .log_internal_errors(false);
    match format {
        Format::Text => log.init(),
        Format::Json => log.json().flatten_event(true).with_current_span(false).with_span_list(false).init(),
    }
}

/// Writes an error in the settings. The format of the log isn't known yet.
pub(crate) fn plain(error: impl fmt::Display) {
    let _ = writeln!(io::stderr().lock(), "error: {error}");
}

/// A limit for an event that clients can cause as often as they like. The event is
/// logged at most once in ten seconds, with the number of events that were left out.
pub(crate) struct Repeated {
    state: Mutex<(Option<Instant>, u64)>,
}

impl Repeated {
    const EVERY: Duration = Duration::from_secs(10);

    pub const fn new() -> Self {
        Repeated { state: Mutex::new((None, 0)) }
    }

    /// Calls `log` with the number of events that were left out, unless the last
    /// call was less than [`Self::EVERY`] ago.
    pub fn log(&self, log: impl FnOnce(u64)) {
        let mut state = self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.0.is_some_and(|last| last.elapsed() < Self::EVERY) {
            state.1 += 1;
            return;
        }
        let left_out = std::mem::take(&mut state.1);
        state.0 = Some(Instant::now());
        drop(state);
        log(left_out);
    }
}

/// Makes panics log only their location. The panic message can quote a value.
pub(crate) fn quiet_panics() {
    std::panic::set_hook(Box::new(|panic| {
        let place = panic.location().map(ToString::to_string);
        tracing::error!(place, "internal error");
    }));
}
