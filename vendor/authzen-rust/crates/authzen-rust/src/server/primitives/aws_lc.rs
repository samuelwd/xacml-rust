//! SHA-256, HMAC-SHA256, and random keys from the FIPS module of AWS-LC, for the
//! feature `server-fips-aws-lc`. `ready` is checked before each operation. There is
//! no fallback to another implementation.
//!
//! `aws-lc-rs` reports a failed operation of the module as a panic, which the
//! server answers with status 500. No input can cause such a failure.

use aws_lc_rs::{digest, hmac};
use zeroize::Zeroizing;

use super::Failed;

/// Checks that `aws-lc-rs` uses a module in FIPS mode.
pub(in crate::server) fn ready() -> Result<(), Failed> {
    crate::aws_lc::ready().map_err(Failed)
}

/// Computes the SHA-256 digest of all bytes passed to `update`.
pub(in crate::server) struct Digest(digest::Context);

impl Digest {
    pub(in crate::server) fn new() -> Result<Digest, Failed> {
        ready()?;
        Ok(Digest(digest::Context::new(&digest::SHA256)))
    }

    pub(in crate::server) fn update(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }

    pub(in crate::server) fn finish(self) -> Result<[u8; 32], Failed> {
        bytes(self.0.finish().as_ref())
    }
}

/// Computes the HMAC-SHA256 of all bytes passed to `update`.
pub(in crate::server) struct Mac(hmac::Context);

impl Mac {
    /// HMAC keys of less than 14 bytes aren't approved, and the module doesn't
    /// refuse them. The type of `key` rules them out.
    pub(in crate::server) fn new(key: &[u8; 32]) -> Result<Mac, Failed> {
        ready()?;
        let key = hmac::Key::new(hmac::HMAC_SHA256, key);
        Ok(Mac(hmac::Context::with_key(&key)))
    }

    pub(in crate::server) fn update(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }

    pub(in crate::server) fn finish(self) -> Result<[u8; 32], Failed> {
        bytes(self.0.sign().as_ref())
    }

    /// Returns whether `expected` is the MAC, compared in constant time.
    pub(in crate::server) fn verify(self, expected: &[u8]) -> Result<bool, Failed> {
        let made = self.finish()?;
        Ok(aws_lc_rs::constant_time::verify_slices_are_equal(&made, expected).is_ok())
    }
}

fn bytes(made: &[u8]) -> Result<[u8; 32], Failed> {
    let made = made.try_into();
    made.map_err(|_| Failed("a digest had another length".to_string()))
}

/// Returns 32 random bytes from the module's own random number generator.
pub(in crate::server) fn random_key() -> Result<Zeroizing<[u8; 32]>, Failed> {
    ready()?;
    let mut key = Zeroizing::new([0; 32]);
    aws_lc_rs::rand::fill(&mut *key).map_err(|e| Failed(format!("no random key: {e}")))?;
    Ok(key)
}
