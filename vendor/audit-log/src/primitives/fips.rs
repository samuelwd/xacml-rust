//! The implementation for the feature `fips`: SHA-256, HMAC-SHA-256, and random numbers
//! from the OpenSSL FIPS module, through the `openssl` crate. The host program must have
//! made the module the default provider of its process. This code never falls back to
//! another implementation, and never changes the process's OpenSSL settings.
//!
//! Digests and HMAC keys are requested from the module by name, with the properties in
//! `MODULE`. A new Ed25519 key is generated from an existing key that the module holds,
//! which keeps the generation in the module. For the HMAC operation, the `openssl` crate
//! has no function that takes properties: OpenSSL selects the provider by the process's
//! defaults. Before each operation, `check` therefore verifies that the module is the
//! default, and that no other provider has the kind of key that the operation uses.
//!
//! `check` doesn't detect an OpenSSL engine that the host program has made the default for
//! an algorithm. OpenSSL then uses the engine, even for a digest requested with `MODULE`.
//!
//! `openssl::rand` isn't used, because the host program can replace its generator with one
//! outside the module, and `check` would still pass. It can do so with
//! `RAND_set_rand_method`, or with `random` and `random_provider` in the configuration.

use std::ffi::CStr;
use std::hash::Hasher as _;
// The only type in the standard library that computes SipHash with a given key.
#[expect(deprecated, reason = "`DefaultHasher` takes no key")]
use std::hash::SipHasher;

use openssl::error::ErrorStack;
use openssl::md::{Md, MdRef};
use openssl::md_ctx::MdCtx;
use openssl::pkey::{KeyType, PKey, Private};
use openssl::pkey_ctx::PkeyCtx;
use zeroize::Zeroizing;

use super::Unready;

/// Requests an algorithm from the FIPS module itself.
const MODULE: &str = "provider=fips,fips=yes";
const MODULE_C: &CStr = c"provider=fips,fips=yes";

/// Matches every provider except the module. OpenSSL also applies the process's default
/// properties, so this finds a provider that could be selected instead of the module.
const OTHERS: &str = "provider!=fips";
const OTHERS_C: &CStr = c"provider!=fips";

/// The reason why the module can't be used, as text for the operator of the host program.
pub type Why = String;

/// The kinds of keys that this library uses.
const KEYS: [KeyType; 2] = [KeyType::HMAC, KeyType::ED25519];

/// Checks that the module can be used for every operation in this file. It also computes
/// the digest of an empty message, to test that the module works.
pub fn ready() -> Result<(), Unready> {
    check(&KEYS)?;
    sha256(&[]).map(|_| ())
}

/// Checks that OpenSSL selects the FIPS module, and only its approved algorithms, when an
/// algorithm is requested without properties. Returns the module's SHA-256.
///
/// - SHA-256 requested without properties must be the same object as the module's SHA-256.
/// - MD5 requested without properties must be refused, because no FIPS module has it. The same
///   applies to X25519, unless the module offers it as approved. OpenSSL's module has it but
///   doesn't mark it as approved. Both are refused if `fips=yes` is a default property of the
///   process.
/// - No other provider may have SHA-256 or one of `kinds` with `fips=yes`, and the host
///   program may not have set a method of its own for one of `kinds`. OpenSSL's `default`
///   provider doesn't state `fips=yes`, so it can be loaded too.
///
/// The HMAC operation of another provider needs no check: OpenSSL computes a MAC only with
/// a provider that also has HMAC keys.
fn check(kinds: &[KeyType]) -> Result<Md, Unready> {
    #[cfg(test)]
    fault::count()?;
    // `is_unsupported` reads the first error in this thread's OpenSSL queue. Errors that
    // the host program left there would be mistaken for the result of a request below.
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

/// Returns whether no other provider that OpenSSL could select has this kind of key. Tests it by
/// creating a key from `BASE`, which is valid for both kinds, with the module excluded.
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

/// Formats at most four OpenSSL errors, each as its code and OpenSSL's reason. Neither
/// contains data from a record.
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

/// Makes a later call of `check` on this thread fail, for the tests.
#[cfg(test)]
pub mod fault {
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

/// Whether a request failed because no matching provider has the algorithm. If a provider has
/// the algorithm but rejects the key, OpenSSL reports another reason, and this returns
/// `false`.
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

/// Converts the error of an operation that no valid input can make fail, so the module itself
/// must have failed.
fn stopped(errors: ErrorStack) -> Unready {
    Unready(format!("an operation failed ({})", codes(&errors)))
}

fn cut() -> Unready {
    Unready("an operation gave a part of its result".into())
}

/// Returns the hash or MAC if OpenSSL wrote all of its 32 bytes, and an error otherwise.
fn whole(length: usize, bytes: [u8; 32]) -> Result<[u8; 32], Unready> {
    if length == bytes.len() {
        Ok(bytes)
    } else {
        Err(cut())
    }
}

/// Returns the SHA-256 of the concatenated parts.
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

/// The encoding of Ed25519's base point, which is a valid Ed25519 public key. Any 32 bytes
/// are a valid HMAC key, so `is_the_modules` uses it for both kinds.
const BASE: [u8; 32] = {
    let mut base = [0x66; 32];
    base[0] = 0x58;
    base
};

/// Returns 32 random bytes from the module's own generator, and overwrites them on drop.
///
/// The bytes are the private key of a new Ed25519 key pair, which the module takes from its
/// generator (FIPS 186-5, 7.8.1 and A.2.3).
fn random() -> Result<Zeroizing<Vec<u8>>, Unready> {
    check(&[KeyType::ED25519])?;
    // `PKey::generate_ed25519` would select a provider by the default properties. A context
    // made from a key that the module holds generates the new key in the module too.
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

/// The length of the shortest HMAC key that is accepted here: 112 bits (SP 800-131A).
const SHORTEST: usize = 14;

/// A key for HMAC-SHA-256. OpenSSL holds the bytes, and overwrites them when the last clone is
/// dropped.
#[derive(Clone)]
pub struct MacKey(PKey<Private>);

impl MacKey {
    /// Returns `Ok(None)` if the key is shorter than `SHORTEST`. If the module can't be used,
    /// returns that error, whatever the key's length.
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

/// Maps a counter to numbers that don't reveal its value, with SipHash and a random key from
/// the module.
///
/// The numbers have no security function, so `number` doesn't check the module. Records
/// therefore still get IDs after the module has failed.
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
