//! SHA-256 and HMAC-SHA256 by the `RustCrypto` crates, and random numbers from
//! the operating system. Only the random numbers can fail.

use hmac::{Hmac, KeyInit, Mac as _};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use super::Failed;

/// Always succeeds. The `RustCrypto` crates need no setup, unlike the FIPS module.
pub(in crate::server) fn ready() -> Result<(), Failed> {
    Ok(())
}

/// Computes the SHA-256 digest of all bytes passed to `update`.
pub(in crate::server) struct Digest(Sha256);

impl Digest {
    pub(in crate::server) fn new() -> Result<Digest, Failed> {
        Ok(Digest(Sha256::new()))
    }

    pub(in crate::server) fn update(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }

    pub(in crate::server) fn finish(self) -> Result<[u8; 32], Failed> {
        Ok(self.0.finalize().into())
    }
}

/// Computes the HMAC-SHA256 of all bytes passed to `update`.
pub(in crate::server) struct Mac(Hmac<Sha256>);

impl Mac {
    pub(in crate::server) fn new(key: &[u8; 32]) -> Result<Mac, Failed> {
        let mac = Hmac::new_from_slice(key).expect("HMAC takes a key of any length");
        Ok(Mac(mac))
    }

    pub(in crate::server) fn update(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }

    pub(in crate::server) fn finish(self) -> Result<[u8; 32], Failed> {
        Ok(self.0.finalize().into_bytes().into())
    }

    /// Returns whether `expected` is the MAC, compared in constant time.
    pub(in crate::server) fn verify(self, expected: &[u8]) -> Result<bool, Failed> {
        Ok(self.0.verify_slice(expected).is_ok())
    }
}

pub(in crate::server) fn random_key() -> Result<Zeroizing<[u8; 32]>, Failed> {
    let mut key = Zeroizing::new([0; 32]);
    getrandom::fill(&mut *key).map_err(|e| Failed(format!("no random key: {e}")))?;
    Ok(key)
}
