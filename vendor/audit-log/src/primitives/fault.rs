//! Makes a later check of the FIPS module on this thread fail, for the tests.

use std::cell::Cell;

use super::Unready;

thread_local! {
    static LEFT: Cell<Option<u32>> = const { Cell::new(None) };
}

/// Makes one check fail after `checks` successful ones. `None` cancels a failure that
/// hasn't happened yet.
pub fn after(checks: Option<u32>) {
    LEFT.set(checks);
}

/// Whether a failure is set and hasn't happened yet.
pub fn is_ahead() -> bool {
    LEFT.get().is_some()
}

/// Counts one check, and returns the error if this check must fail.
pub fn count() -> Result<(), Unready> {
    match LEFT.get() {
        Some(0) => {
            LEFT.set(None);
            Err(Unready("a test lets it fail".into()))
        }
        left => {
            LEFT.set(left.map(|left| left - 1));
            Ok(())
        }
    }
}
