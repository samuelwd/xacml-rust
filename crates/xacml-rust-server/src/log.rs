//! The operational log, on standard error. None of its lines has a request, an
//! attribute value or, unless `--log-policy-errors` is given, a text of a policy.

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

/// From here on, events are written.
pub(crate) fn start(format: Format, level: Level) {
    let log = tracing_subscriber::fmt()
        .with_writer(io::stderr)
        .with_max_level(level)
        .with_ansi(false)
        .with_target(false)
        // It would write to standard error that this can't be written to, and panic.
        .log_internal_errors(false);
    match format {
        Format::Text => log.init(),
        Format::Json => log.json().flatten_event(true).with_current_span(false).with_span_list(false).init(),
    }
}

/// Writes an error of the command line, when no format is known yet.
pub(crate) fn plain(error: impl fmt::Display) {
    let _ = writeln!(io::stderr().lock(), "error: {error}");
}

/// An event that a client can cause at will, so it's logged at most once in ten
/// seconds, with the number of times that it wasn't.
pub(crate) struct Repeated {
    state: Mutex<(Option<Instant>, u64)>,
}

impl Repeated {
    const EVERY: Duration = Duration::from_secs(10);

    pub const fn new() -> Self {
        Repeated { state: Mutex::new((None, 0)) }
    }

    /// Calls `log` with the number that was left out, if it's time.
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

/// Has a panic write where it was and not its message, which can quote a value.
pub(crate) fn quiet_panics() {
    std::panic::set_hook(Box::new(|panic| {
        let place = panic.location().map(ToString::to_string);
        tracing::error!(place, "internal error");
    }));
}
