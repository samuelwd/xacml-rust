//! Tests policies that are replaced while decisions are made.

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use xacml_rust::{
    AttributeProvider, Decision, Limits, LoadErrorKind, LookupError, MissingAttribute, Pdp, PolicyProvider,
    PolicyReference, ProvidedPolicy, ReloadablePdp, Request, ResourceHierarchy, Scope, Value, category,
};

use crate::support::{policy, rule, set, subject};

/// Provides a root and two policies whose version is the number of the load, so
/// that a mixture of two loads can be detected.
#[derive(Default)]
struct Numbered {
    loads: AtomicU64,
    current: AtomicU64,
    /// Whether a load is running, and whether two loads ever ran at the same time.
    loading: AtomicBool,
    overlapped: AtomicBool,
    fails: AtomicBool,
    panics: AtomicBool,
}

struct Provider(Arc<Numbered>);

fn versioned(xml: &str, version: u64) -> String {
    xml.replace(r#"Version="1.0""#, &format!(r#"Version="{version}""#))
}

impl PolicyProvider for Provider {
    fn roots(&self, _: &Limits) -> Result<Vec<ProvidedPolicy>, LookupError> {
        let state = &self.0;
        if state.loading.swap(true, SeqCst) {
            state.overlapped.store(true, SeqCst);
        }
        let number = state.loads.fetch_add(1, SeqCst) + 1;
        state.current.store(number, SeqCst);
        let refers = "<PolicyIdReference>one</PolicyIdReference><PolicyIdReference>two</PolicyIdReference>";
        Ok(vec![versioned(&set("root", "deny-overrides", refers), number).into()])
    }

    fn policy(&self, wanted: &PolicyReference) -> Result<Option<ProvidedPolicy>, LookupError> {
        let state = &self.0;
        thread::yield_now();
        let number = state.current.load(SeqCst);
        if wanted.id == *"two" {
            state.loading.store(false, SeqCst);
            assert!(!state.panics.load(SeqCst), "a provider that panics");
            if state.fails.load(SeqCst) {
                return Err("no connection".into());
            }
        }
        Ok(Some(versioned(&policy(&wanted.id, "deny-overrides", &rule("Permit", "")), number).into()))
    }
}

/// Returns the version of the policies that applied, which must be the same for all
/// of them.
fn version(pdp: &Pdp) -> u64 {
    let mut request = Request::new();
    request.return_policy_ids = true;
    let outcome = pdp.decide(&request).unwrap();
    assert_eq!((outcome.decision, outcome.policies.len()), (Decision::Permit, 3));
    let first = &outcome.policies[0].version;
    assert!(outcome.policies.iter().all(|name| name.version == *first), "{:?}", outcome.policies);
    first.parse().unwrap()
}

fn numbered() -> (Arc<Numbered>, ReloadablePdp) {
    let state = Arc::new(Numbered::default());
    let pdp = ReloadablePdp::new(Pdp::builder().policy_provider(Provider(Arc::clone(&state)))).unwrap();
    (state, pdp)
}

/// Many threads make decisions. Each decision uses the policies of a single load.
/// No thread goes back to an older load, and none waits for a reload to end.
#[test]
fn threads_go_on_deciding_while_the_policies_change() {
    const RELOADS: u64 = 100;
    let (state, pdp) = numbered();
    // The number of the last load whose `reload` has returned.
    let (done, finished) = (AtomicU64::new(1), AtomicBool::new(false));
    let decisions = AtomicUsize::new(0);
    thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                let mut last = 0;
                while !finished.load(SeqCst) {
                    let least = done.load(SeqCst);
                    let version = version(&pdp.current());
                    assert!(version >= last && version >= least, "{version} after {last} and {least}");
                    last = version;
                    decisions.fetch_add(1, SeqCst);
                }
            });
        }
        for number in 2..=RELOADS {
            let before = decisions.load(SeqCst);
            pdp.reload().unwrap();
            done.store(number, SeqCst);
            while decisions.load(SeqCst) == before {
                thread::yield_now();
            }
        }
        finished.store(true, SeqCst);
    });
    assert_eq!((version(&pdp.current()), state.loads.load(SeqCst)), (RELOADS, RELOADS));
}

/// Concurrent reloads run one after the other, and the last one has the newest
/// policies.
#[test]
fn reloads_at_once_are_in_order() {
    let (state, pdp) = numbered();
    thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                for _ in 0..25 {
                    let before = state.loads.load(SeqCst);
                    pdp.reload().unwrap();
                    assert!(version(&pdp.current()) > before, "it has what was there when it was called");
                }
            });
        }
    });
    assert!(!state.overlapped.load(SeqCst));
    assert_eq!((version(&pdp.current()), state.loads.load(SeqCst)), (201, 201));
}

#[test]
fn a_reload_that_fails_changes_nothing() {
    let (state, pdp) = numbered();
    let before = pdp.current();
    state.fails.store(true, SeqCst);
    let error = pdp.reload().unwrap_err();
    assert_eq!(error.kind, LoadErrorKind::Provider);
    assert!(error.message.contains("no connection"), "{error}");
    assert!(Arc::ptr_eq(&before, &pdp.current()));
    state.fails.store(false, SeqCst);
    // If a provider panics, only that reload fails, and the next one works.
    state.panics.store(true, SeqCst);
    assert!(thread::scope(|scope| scope.spawn(|| pdp.reload()).join().is_err()));
    assert_eq!(version(&pdp.current()), 1);
    state.panics.store(false, SeqCst);
    pdp.reload().unwrap();
    assert_eq!((version(&before), version(&pdp.current())), (1, 4));
    let old = Arc::downgrade(&before);
    drop(before);
    assert!(old.upgrade().is_none(), "nothing keeps the old policies");
}

/// A provider that blocks during a decision until the test lets it continue.
struct Waits(Arc<(Barrier, Barrier)>);

impl AttributeProvider for Waits {
    fn values(&self, _: &MissingAttribute) -> Result<Vec<Value>, LookupError> {
        self.0.0.wait();
        self.0.1.wait();
        Ok(vec![Value::string("a")])
    }
}

struct Children;

impl ResourceHierarchy for Children {
    fn below(&self, _: &Value, _: Scope) -> Result<Vec<Value>, LookupError> {
        Ok(vec![Value::string("child")])
    }
}

/// The effect changes with each load, but the settings stay the same.
#[test]
fn a_decision_ends_with_the_policies_that_it_began_with() {
    struct Changes(Mutex<Vec<&'static str>>);
    impl PolicyProvider for Changes {
        fn roots(&self, _: &Limits) -> Result<Vec<ProvidedPolicy>, LookupError> {
            let effect = self.0.lock().unwrap().pop().ok_or("no more")?;
            let has = crate::support::apply("string-is-in", &[&crate::support::string("a"), &subject("team", true)]);
            Ok(vec![policy("p", "deny-overrides", &rule(effect, &has)).into()])
        }
        fn policy(&self, _: &PolicyReference) -> Result<Option<ProvidedPolicy>, LookupError> {
            Ok(None)
        }
    }
    let barriers = Arc::new((Barrier::new(2), Barrier::new(2)));
    let mut limits = Limits::requests();
    limits.document_bytes = 12345;
    let builder = Pdp::builder()
        .policy_provider(Changes(Mutex::new(vec!["Deny", "Permit"])))
        .attribute_provider(Waits(Arc::clone(&barriers)))
        .hierarchy(Children)
        .request_limits(limits)
        .budget(500);
    let pdp = ReloadablePdp::new(builder).unwrap();
    let decide = || pdp.current().decide(&Request::new()).unwrap().decision;
    thread::scope(|scope| {
        let deciding = scope.spawn(decide);
        barriers.0.wait();
        pdp.reload().unwrap();
        barriers.1.wait();
        assert_eq!(deciding.join().unwrap(), Decision::Permit);
        let deciding = scope.spawn(decide);
        barriers.0.wait();
        barriers.1.wait();
        assert_eq!(deciding.join().unwrap(), Decision::Deny);
    });
    assert_eq!(pdp.current().request_limits().document_bytes, 12345);
    let team = vec![Value::string("b"); 600];
    let long = Request::new().with(category::SUBJECT, "team", team);
    assert_eq!(pdp.current().decide(&long).unwrap_err().limit, 500);
    let whole = Request::new()
        .with(category::SUBJECT, "team", [Value::string("a")])
        .with(category::RESOURCE, "urn:oasis:names:tc:xacml:1.0:resource:resource-id", [Value::string("r")])
        .with(category::RESOURCE, "urn:oasis:names:tc:xacml:2.0:resource:scope", [Value::string("Children")]);
    assert_eq!(pdp.current().respond(&whole).unwrap().results.len(), 2);
}

#[test]
fn it_is_for_many_threads() {
    fn shared<T: Send + Sync>() {}
    shared::<ReloadablePdp>();
}
