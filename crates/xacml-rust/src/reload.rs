//! A PDP whose policies can be replaced while other threads use it.

use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::thread;

use crate::error::LoadError;
use crate::pdp::{Pdp, PdpBuilder};

/// Maximum number of places. If there are more threads than places, some
/// threads share a place.
const MOST_PLACES: usize = 64;

/// One of the places that threads get the PDP from. Each place has its own
/// `Arc` and its own cache lines, so threads that update their reference counts
/// don't wait for each other.
#[repr(align(128))]
struct Place(RwLock<Arc<Pdp>>);

/// A [`Pdp`] whose policies can be reloaded while other threads evaluate requests.
///
/// It keeps the [`PdpBuilder`], and each [`reload`](ReloadablePdp::reload) builds a
/// new `Pdp` from it, with the same settings, providers, and custom functions and data
/// types. The [`PolicyProvider`](crate::PolicyProvider) is asked for all policies again.
/// Documents added with [`PdpBuilder::root`] and [`PdpBuilder::reference`] stay the
/// same, so return the ones that change from the provider.
///
/// # Examples
///
/// ```
/// use xacml_rust::{Pdp, PolicyFolder, ReloadablePdp, Request};
///
/// # let folder = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/policies");
/// let policies = ReloadablePdp::new(Pdp::builder().policy_provider(PolicyFolder::new(folder)))?;
///
/// let outcome = policies.current().decide(&Request::new())?;
///
/// // After the files change:
/// if let Err(error) = policies.reload() {
///     eprintln!("the policies in use stay: {error}");
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct ReloadablePdp {
    /// Locked during a whole reload. Nothing changes the builder, so it's still
    /// valid if a provider panicked and poisoned the mutex.
    builder: Mutex<PdpBuilder>,
    places: Box<[Place]>,
}

impl ReloadablePdp {
    /// Builds the first [`Pdp`].
    ///
    /// # Errors
    ///
    /// Returns the [`LoadError`] of [`PdpBuilder::build`].
    pub fn new(builder: PdpBuilder) -> Result<Self, LoadError> {
        let pdp = builder.load()?;
        let count = thread::available_parallelism().map_or(1, usize::from).min(MOST_PLACES);
        let places = (0..count).map(|_| Place(RwLock::new(Arc::new(pdp.share())))).collect();
        Ok(ReloadablePdp { builder: Mutex::new(builder), places })
    }

    /// Returns the current [`Pdp`].
    ///
    /// Call it for each request. The returned `Pdp` doesn't change, so use one for
    /// all steps of a request. After a reload, the memory of the old policies is
    /// freed when nothing uses them anymore, so don't store the `Arc`.
    #[inline]
    pub fn current(&self) -> Arc<Pdp> {
        let place = &self.places[own_number() % self.places.len()];
        Arc::clone(&place.0.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Loads the policies again, and replaces the current [`Pdp`] if there's no
    /// error.
    ///
    /// All policies are replaced at the same time. An evaluation that has already
    /// started finishes with the old ones. Each call to
    /// [`current`](ReloadablePdp::current) after `reload` returns has the new ones.
    ///
    /// The call blocks until the new policies are loaded and checked, but doesn't
    /// block evaluations. If several threads call `reload`, they run one after the
    /// other, and each one loads the policies again. Both the old and the new
    /// policies are in memory during a reload.
    ///
    /// # Errors
    ///
    /// Returns the [`LoadError`] of [`PdpBuilder::build`]. The current `Pdp` stays
    /// in use.
    ///
    /// # Deadlocks
    ///
    /// Don't call it from a [`PolicyProvider`](crate::PolicyProvider): it would
    /// wait for itself.
    pub fn reload(&self) -> Result<(), LoadError> {
        let builder = self.builder.lock().unwrap_or_else(PoisonError::into_inner);
        let pdp = builder.load()?;
        let new: Vec<_> = self.places.iter().map(|_| Arc::new(pdp.share())).collect();
        // All places are locked before the first one changes. Otherwise, one
        // thread could get the new policies while another still gets the old
        // ones.
        let held: Vec<_> =
            self.places.iter().map(|place| place.0.write().unwrap_or_else(PoisonError::into_inner)).collect();
        let old: Vec<_> = held.into_iter().zip(new).map(|(mut held, new)| std::mem::replace(&mut *held, new)).collect();
        // Freeing the old policies can take long. No evaluation waits for it
        // here, because the places are already unlocked. Only another `reload`
        // does.
        drop(old);
        drop(builder);
        Ok(())
    }
}

/// Returns the number of the current thread. Threads get consecutive numbers,
/// so they are spread over the places.
#[inline]
fn own_number() -> usize {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    thread_local! {
        static NUMBER: Cell<usize> = const { Cell::new(usize::MAX) };
    }
    NUMBER.with(|number| {
        if number.get() == usize::MAX {
            number.set(NEXT.fetch_add(1, Ordering::Relaxed) % usize::MAX);
        }
        number.get()
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Weak;

    use super::*;
    use crate::model::{AttributeTable, PolicyNode};

    /// Tests that no thread keeps the old policies in memory after it used
    /// them.
    #[test]
    fn the_old_policies_are_freed_by_a_reload() {
        let builder = PdpBuilder::default().root(include_str!("../tests/data/team.xml"));
        let pdp = ReloadablePdp::new(builder).unwrap();
        let held = || {
            let current = pdp.current();
            let PolicyNode::Policy(policy) = &current.root else { panic!("a policy") };
            (Arc::downgrade(policy), Arc::downgrade(&current.table), current)
        };
        let is_freed = |old: &(Weak<_>, Weak<AttributeTable>)| old.0.strong_count() + old.1.strong_count() == 0;
        let (policy, table, first) = held();
        let old = (policy, table);
        thread::scope(|scope| {
            for _ in 0..2 * pdp.places.len() {
                scope.spawn(|| drop(pdp.current()));
            }
        });
        pdp.reload().unwrap();
        assert!(!is_freed(&old), "one use of them goes on");
        drop(first);
        assert!(is_freed(&old));
        // Each place has one reference to the new policies, and there are no
        // others.
        let (_, table, current) = held();
        assert_eq!(table.strong_count(), pdp.places.len());
        drop(current);
    }
}
