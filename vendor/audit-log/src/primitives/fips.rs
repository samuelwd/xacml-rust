//! The feature `fips`: everything cryptographic is asked of the OpenSSL FIPS module that
//! the host has made its process's default, through the `openssl` crate. Nothing here
//! falls back to another implementation, and nothing changes the process's OpenSSL
//! settings.
//!
//! Digests and HMAC keys are asked for with `MODULE`, and a new key is made where another
//! one is held that was asked for in the same way. The `openssl` crate has no such call for
//! the MAC itself: that goes where the process's default sends it. That is why `check`
//! asks, before each operation, whether the default is the module, and whether anything but
//! the module could answer for the kind of key at hand.
//!
//! One thing it can't see: an OpenSSL engine that the host has made the default for an algorithm.
//! OpenSSL then asks the engine, even for a digest that was asked for with `MODULE`.
//!
//! `openssl::rand` isn't used. Its numbers come from what the host set as its generator,
//! which can be outside the module although every check passes: `RAND_set_rand_method`,
//! or `random` and `random_provider` in the configuration.

// SipHash with a key of one's own. The standard library has no other way to it.
use std::ffi::CStr;
use std::hash::Hasher as _;
#[expect(deprecated, reason = "`DefaultHasher` takes no key")]
use std::hash::SipHasher;

use openssl::error::ErrorStack;
use openssl::md::{Md, MdRef};
use openssl::md_ctx::MdCtx;
use openssl::pkey::{KeyType, PKey, Private};
use openssl::pkey_ctx::PkeyCtx;
use zeroize::Zeroizing;

use super::Unready;

/// What an algorithm must have to be asked for by name.
const MODULE: &str = "provider=fips,fips=yes";
const MODULE_C: &CStr = c"provider=fips,fips=yes";

/// Every provider but the module. The process's default properties go with every question,
/// so this finds what could answer in the module's place.
const OTHERS: &str = "provider!=fips";
const OTHERS_C: &CStr = c"provider!=fips";

/// Why the module can't be used, for the host's operator.
pub type Why = String;

/// The kinds of keys that this library uses.
const KEYS: [KeyType; 2] = [KeyType::HMAC, KeyType::ED25519];

/// Whether the module can be used for everything here. A digest of nothing proves that it
/// works.
pub fn ready() -> Result<(), Unready> {
    check(&KEYS)?;
    sha256(&[]).map(|_| ())
}

/// Whether what this process asks OpenSSL for by name alone comes from a FIPS module, and
/// only what is approved there:
///
/// - SHA-256 by name alone must be what the module gives when it is asked itself.
/// - MD5, which no module has, must be refused by name alone. So must X25519, which
///   OpenSSL's module has and does not approve. Both are when `fips=yes` is the default
///   property.
/// - No other provider may have SHA-256 or these kinds of keys and call them approved, and
///   no method that the host has set for such a key may answer in a provider's place.
///   OpenSSL's own does not, so that one may be loaded too. The kinds are enough: OpenSSL
///   makes a MAC only in a provider that has the kind of the key too.
///
/// Returns the module's SHA-256.
fn check(kinds: &[KeyType]) -> Result<Md, Unready> {
    #[cfg(test)]
    fault::count()?;
    // What the host's own calls left on this thread would be read as an answer.
    drop(ErrorStack::get());
    let module = Md::fetch(None, "SHA256", Some(MODULE)).map_err(|errors| {
        let why = "no OpenSSL provider named `fips` is loaded and working";
        Unready(format!("{why} ({})", codes(&errors)))
    })?;
    match Md::fetch(None, "SHA256", None) {
        Ok(default) if std::ptr::eq::<MdRef>(&*module, &*default) => {}
        _ => {
            let why = "the OpenSSL default for SHA-256 isn't the FIPS module's";
            return Err(Unready(why.into()));
        }
    }
    if has_x25519(None) && !has_x25519(Some(MODULE_C)) || !is_refused("MD5", None) {
        let why = "`default_properties` isn't `fips=yes` in the OpenSSL configuration";
        return Err(Unready(why.into()));
    }
    let another = |name| {
        Err(Unready(format!(
            "{name} also comes from outside the module: from another OpenSSL provider, or from a \
             method that the program has set"
        )))
    };
    if !is_refused("SHA256", Some(OTHERS)) {
        return another("SHA-256");
    }
    for &kind in kinds {
        if !is_the_modules(kind) {
            return another(if kind == KeyType::HMAC {
                "HMAC"
            } else {
                "Ed25519"
            });
        }
    }
    Ok(module)
}

/// Whether no other provider has this kind of key. It is asked for with a key that is right
/// for each kind, as this library would ask.
fn is_the_modules(kind: KeyType) -> bool {
    if kind == KeyType::HMAC {
        is_unsupported(PKey::private_key_from_raw_bytes_ex(
            None,
            kind,
            Some(OTHERS_C),
            &BASE,
        ))
    } else {
        is_unsupported(PKey::public_key_from_raw_bytes_ex(
            None,
            kind,
            Some(OTHERS_C),
            &BASE,
        ))
    }
}

/// OpenSSL's codes and its own words for them, which hold nothing of a record.
fn codes(errors: &ErrorStack) -> String {
    let one = |error: &openssl::error::Error| {
        let reason = error.reason().unwrap_or("no reason");
        format!("{:08X} {reason}", error.code())
    };
    let all: Vec<String> = errors.errors().iter().take(4).map(one).collect();
    if all.is_empty() {
        "no OpenSSL error".into()
    } else {
        format!("OpenSSL error {}", all.join(", "))
    }
}

/// Lets one of the next checks on this thread fail.
#[cfg(test)]
pub mod fault {
    use std::cell::Cell;

    use super::Unready;

    thread_local! {
        static LEFT: Cell<Option<u32>> = const { Cell::new(None) };
    }

    /// After so many that go well. `None` ends it.
    pub fn after(checks: Option<u32>) {
        LEFT.set(checks);
    }

    /// Whether it hasn't come yet.
    pub fn is_ahead() -> bool {
        LEFT.get().is_some()
    }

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
}

/// Whether OpenSSL says that no provider has the algorithm. A provider that has it and can't
/// take in a key fails later and for another reason, so it is seen too.
fn is_unsupported<T>(asked: Result<T, ErrorStack>) -> bool {
    asked.is_err_and(|errors| {
        let first = errors.errors().first();
        first.is_some_and(|error| error.reason() == Some("unsupported"))
    })
}

fn has_x25519(properties: Option<&CStr>) -> bool {
    PKey::public_key_from_raw_bytes_ex(None, KeyType::X25519, properties, &[9; 32]).is_ok()
}

fn is_refused(name: &str, properties: Option<&str>) -> bool {
    is_unsupported(Md::fetch(None, name, properties))
}

/// A step of the module's that nothing its caller gives can make fail.
fn stopped(errors: ErrorStack) -> Unready {
    Unready(format!("an operation failed ({})", codes(&errors)))
}

fn cut() -> Unready {
    Unready("an operation gave a part of its result".into())
}

/// Every hash and MAC here has 32 bytes. Anything else is no answer of the module's.
fn whole(length: usize, bytes: [u8; 32]) -> Result<[u8; 32], Unready> {
    if length == bytes.len() {
        Ok(bytes)
    } else {
        Err(cut())
    }
}

/// SHA-256 of these parts, one after another.
pub fn sha256(parts: &[&[u8]]) -> Result<[u8; 32], Unready> {
    let digest = check(&[])?;
    let mut bytes = [0; 32];
    let mut made = || {
        let mut context = MdCtx::new()?;
        context.digest_init(&digest)?;
        for part in parts {
            context.digest_update(part)?;
        }
        context.digest_final(&mut bytes)
    };
    let length = made().map_err(stopped)?;
    whole(length, bytes)
}

/// The encoding of Ed25519's base point, which is a valid public key. As a key for HMAC it is
/// 32 bytes like any.
const BASE: [u8; 32] = {
    let mut base = [0x66; 32];
    base[0] = 0x58;
    base
};

/// 32 random bytes from the module's own generator: a new Ed25519 key, which the module
/// draws there (FIPS 186-5, 7.8.1, and A.2.3). They are cleared when they go.
fn random() -> Result<Zeroizing<Vec<u8>>, Unready> {
    check(&[KeyType::ED25519])?;
    // `PKey::generate_ed25519` would go by the default properties. A context for a key that
    // the module holds stays there.
    let made = || {
        let held =
            PKey::public_key_from_raw_bytes_ex(None, KeyType::ED25519, Some(MODULE_C), &BASE)?;
        let mut context = PkeyCtx::new(&held)?;
        context.keygen_init()?;
        context.keygen()?.raw_private_key()
    };
    let bytes = Zeroizing::new(made().map_err(stopped)?);
    if bytes.len() == 32 {
        Ok(bytes)
    } else {
        Err(cut())
    }
}

/// The shortest key that the module takes: 112 bits (SP 800-131A).
const SHORTEST: usize = 14;

/// A key for HMAC-SHA-256. OpenSSL holds it, and clears it when the last clone goes.
#[derive(Clone)]
pub struct MacKey(PKey<Private>);

impl MacKey {
    /// `None` for a key that the module refuses for its length.
    pub fn new(key: &[u8]) -> Result<Option<Self>, Unready> {
        check(&[KeyType::HMAC])?;
        if key.len() < SHORTEST {
            return Ok(None);
        }
        PKey::private_key_from_raw_bytes_ex(None, KeyType::HMAC, Some(MODULE_C), key)
            .map(|key| Some(MacKey(key)))
            .map_err(stopped)
    }

    pub fn mac(&self, message: &[u8]) -> Result<[u8; 32], Unready> {
        let digest = check(&[KeyType::HMAC])?;
        let mut bytes = [0; 32];
        let mut made = || {
            let mut context = MdCtx::new()?;
            context.digest_sign_init(Some(&digest), &self.0)?;
            context.digest_sign_update(message)?;
            context.digest_sign_final(Some(&mut bytes))
        };
        let length = made().map_err(stopped)?;
        whole(length, bytes)
    }
}

/// Turns a counter into numbers that don't tell how far it is, by SipHash with a random
/// key from the module. That has no security function, so it goes on when the module is
/// gone: a record of that needs an ID too.
#[expect(deprecated, reason = "`DefaultHasher` takes no key")]
pub struct Scatter(SipHasher);

impl Scatter {
    pub fn new() -> Result<Self, Unready> {
        let key = random()?;
        let [first, second] = [0, 8].map(|at| {
            let half = key[at..].first_chunk().copied().unwrap_or_default();
            u64::from_ne_bytes(half)
        });
        #[expect(deprecated, reason = "`DefaultHasher` takes no key")]
        Ok(Scatter(SipHasher::new_with_keys(first, second)))
    }

    pub fn number(&self, count: u64) -> u64 {
        let mut hasher = self.0.clone();
        hasher.write_u64(count);
        hasher.finish()
    }
}
