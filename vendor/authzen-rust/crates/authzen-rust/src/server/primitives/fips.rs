//! The feature `server-fips`: SHA-256, HMAC-SHA256, and random numbers from the
//! OpenSSL FIPS module that the host has made its process's default, through the
//! `openssl` crate. Nothing here falls back to another implementation, and
//! nothing changes the process's OpenSSL settings.
//!
//! The digest is asked for with `MODULE`, and a key is made in the provider of
//! another key that was asked for in the same way. For a MAC, OpenSSL looks for
//! a provider by the process's default properties alone, and the `openssl` crate
//! has no call that names one. That is why `module` proves before each operation
//! that the default is the module, and that no other provider could answer.
//!
//! An OpenSSL engine for SHA-256 answers all the same, and nothing here sees it.

use std::ffi::CStr;

use openssl::error::ErrorStack;
use openssl::md::{Md, MdRef};
use openssl::md_ctx::{MdCtx, MdCtxRef};
use openssl::pkey::{KeyType, PKey};
use openssl::pkey_ctx::PkeyCtx;
use zeroize::Zeroizing;

use super::Failed;

/// What an algorithm must have to be asked for by name.
const MODULE: &str = "provider=fips,fips=yes";
const MODULE_C: &CStr = c"provider=fips,fips=yes";

/// The same algorithms by any other provider. The process's default properties go
/// with every question, so this finds what could answer in the module's place.
const OTHERS: &str = "provider!=fips";
const OTHERS_C: &CStr = c"provider!=fips";

fn lost(why: &str) -> Failed {
    Failed(format!("the OpenSSL FIPS module can't be used: {why}"))
}

/// The same with OpenSSL's codes and reasons, which are for the operator. They
/// say nothing of what was asked.
fn lost_by(why: &str, errors: &ErrorStack) -> Failed {
    let reasons = errors.errors().iter().map(|error| {
        let reason = error.reason().unwrap_or("no reason");
        format!("{:08X} {reason}", error.code())
    });
    let reasons = reasons.collect::<Vec<_>>().join(", ");
    lost(&format!("{why} (OpenSSL: {reasons})"))
}

/// A step of the module's that nothing a PEP gives can make fail.
fn stopped(errors: ErrorStack) -> Failed {
    lost_by("an operation failed", &errors)
}

/// Whether the module can be used for everything that the server needs: what
/// `module` asks, and that no other provider has Ed25519.
pub(in crate::server) fn ready() -> Result<(), Failed> {
    module()?;
    let others = PKey::public_key_from_raw_bytes_ex(None, KeyType::ED25519, Some(OTHERS_C), &BASE);
    if is_unsupported(others) {
        Ok(())
    } else {
        Err(another("Ed25519"))
    }
}

/// The module's SHA-256, if what this process asks OpenSSL for by name alone
/// comes from the module, and only what is approved there:
///
/// - SHA-256 by name alone must be what the module gives when it is asked itself.
/// - MD5, which no module has, must be refused by name alone. So must X25519, which
///   OpenSSL's module has and does not approve. Both are when `fips=yes` is the
///   default property.
/// - No other provider may have SHA-256 or HMAC with that property. OpenSSL's
///   own has them without it, so it may be loaded too.
fn module() -> Result<Md, Failed> {
    // `is_unsupported` reads the first error of the thread, which must not be one
    // that the host left there.
    drop(ErrorStack::get());
    let module = Md::fetch(None, "SHA256", Some(MODULE)).map_err(|errors| {
        lost_by(
            "no OpenSSL provider named `fips` is loaded and working",
            &errors,
        )
    })?;
    match Md::fetch(None, "SHA256", None) {
        Ok(default) if std::ptr::eq::<MdRef>(&*module, &*default) => {}
        _ => {
            return Err(lost(
                "the OpenSSL default for SHA-256 isn't the FIPS module's",
            ));
        }
    }
    let md5 = Md::fetch(None, "MD5", None);
    if has_x25519(None) && !has_x25519(Some(MODULE_C)) || !is_unsupported(md5) {
        return Err(lost(
            "`default_properties` isn't `fips=yes` in the OpenSSL configuration",
        ));
    }
    if !is_unsupported(Md::fetch(None, "SHA256", Some(OTHERS))) {
        return Err(another("SHA-256"));
    }
    let hmac = PKey::private_key_from_raw_bytes_ex(None, KeyType::HMAC, Some(OTHERS_C), &BASE);
    if !is_unsupported(hmac) {
        return Err(another("HMAC"));
    }
    Ok(module)
}

fn another(name: &str) -> Failed {
    lost(&format!(
        "{name} also comes from outside the module: from another OpenSSL provider, or from a \
         method that the program has set"
    ))
}

/// The encoding of Ed25519's base point, which is a valid public key. As a key
/// of the other kinds it is 32 bytes like any.
const BASE: [u8; 32] = {
    let mut base = [0x66; 32];
    base[0] = 0x58;
    base
};

fn has_x25519(properties: Option<&CStr>) -> bool {
    PKey::public_key_from_raw_bytes_ex(None, KeyType::X25519, properties, &[9; 32]).is_ok()
}

/// Whether OpenSSL says that no provider has the algorithm. A provider that has
/// it and can't take in a key fails later and for another reason, so it is seen
/// too.
fn is_unsupported<T>(asked: Result<T, ErrorStack>) -> bool {
    asked.is_err_and(|errors| {
        let first = errors.errors().first();
        first.is_some_and(|error| error.reason() == Some("unsupported"))
    })
}

/// A digest or a MAC that has begun. OpenSSL is called once for many small
/// parts, because each call costs as much as a few of them.
struct Begun {
    context: MdCtx,
    waiting: Vec<u8>,
    update: fn(&mut MdCtxRef, &[u8]) -> Result<(), ErrorStack>,
    failure: Option<Failed>,
}

const TOGETHER: usize = 1024;

impl Begun {
    fn update(&mut self, bytes: &[u8]) {
        if self.waiting.len() + bytes.len() > TOGETHER {
            self.pass_on();
        }
        if bytes.len() > TOGETHER {
            self.pass(bytes);
        } else {
            self.waiting.extend_from_slice(bytes);
        }
    }

    fn pass_on(&mut self) {
        let mut waiting = std::mem::take(&mut self.waiting);
        self.pass(&waiting);
        waiting.clear();
        self.waiting = waiting;
    }

    /// After a failure nothing more is asked, and `finish` returns it.
    fn pass(&mut self, bytes: &[u8]) {
        if self.failure.is_none() {
            let passed = (self.update)(&mut self.context, bytes);
            self.failure = passed.err().map(stopped);
        }
    }

    fn finish(
        mut self,
        last: impl FnOnce(&mut MdCtxRef, &mut [u8; 32]) -> Result<usize, ErrorStack>,
    ) -> Result<[u8; 32], Failed> {
        self.pass_on();
        if let Some(failure) = self.failure {
            return Err(failure);
        }
        let mut out = [0; 32];
        match last(&mut self.context, &mut out) {
            Ok(32) => Ok(out),
            Ok(_) => Err(lost("a digest had another length")),
            Err(errors) => Err(stopped(errors)),
        }
    }
}

/// SHA-256 of what `update` gets.
pub(in crate::server) struct Digest(Begun);

impl Digest {
    pub(in crate::server) fn new() -> Result<Digest, Failed> {
        let digest = module()?;
        let mut context = MdCtx::new().map_err(stopped)?;
        context.digest_init(&digest).map_err(stopped)?;
        Ok(Digest(Begun {
            context,
            waiting: Vec::with_capacity(TOGETHER),
            update: |context, bytes| context.digest_update(bytes),
            failure: None,
        }))
    }

    pub(in crate::server) fn update(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }

    pub(in crate::server) fn finish(self) -> Result<[u8; 32], Failed> {
        self.0.finish(|context, out| context.digest_final(out))
    }
}

/// HMAC-SHA256 of what `update` gets.
pub(in crate::server) struct Mac(Begun);

impl Mac {
    /// The module refuses a key of less than 14 bytes. This type has none.
    pub(in crate::server) fn new(key: &[u8; 32]) -> Result<Mac, Failed> {
        let digest = module()?;
        let key = PKey::private_key_from_raw_bytes_ex(None, KeyType::HMAC, Some(MODULE_C), key)
            .map_err(stopped)?;
        let mut context = MdCtx::new().map_err(stopped)?;
        context
            .digest_sign_init(Some(&digest), &key)
            .map_err(stopped)?;
        Ok(Mac(Begun {
            context,
            waiting: Vec::with_capacity(TOGETHER),
            update: |context, bytes| context.digest_sign_update(bytes),
            failure: None,
        }))
    }

    pub(in crate::server) fn update(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }

    pub(in crate::server) fn finish(self) -> Result<[u8; 32], Failed> {
        self.0
            .finish(|context, out| context.digest_sign_final(Some(out)))
    }

    /// Whether `expected` is the MAC. The time taken doesn't say where they
    /// differ.
    pub(in crate::server) fn verify(self, expected: &[u8]) -> Result<bool, Failed> {
        let made = self.finish()?;
        Ok(made.len() == expected.len() && openssl::memcmp::eq(&made, expected))
    }
}

/// 32 random bytes that the module made. An Ed25519 private key is nothing else
/// (RFC 8032, 5.1.5), and the module makes one with its own generator. OpenSSL's
/// call for random bytes isn't used: the host can put a function of its own
/// behind it, or another provider's generator, and `ready` wouldn't notice.
///
/// `PKey::generate_ed25519` would look for a provider by the default properties.
/// A context for a key that the module holds stays with the module.
pub(in crate::server) fn random_key() -> Result<Zeroizing<[u8; 32]>, Failed> {
    ready()?;
    let held = PKey::public_key_from_raw_bytes_ex(None, KeyType::ED25519, Some(MODULE_C), &BASE)
        .map_err(stopped)?;
    let mut context = PkeyCtx::new(&held).map_err(stopped)?;
    context.keygen_init().map_err(stopped)?;
    let made = context.keygen().map_err(stopped)?;
    let bytes = Zeroizing::new(made.raw_private_key().map_err(stopped)?);
    let mut key = Zeroizing::new([0; 32]);
    if bytes.len() != key.len() {
        return Err(lost("a key had another length"));
    }
    key.copy_from_slice(&bytes);
    Ok(key)
}
