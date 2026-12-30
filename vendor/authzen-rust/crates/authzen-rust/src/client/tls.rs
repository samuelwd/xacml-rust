//! The TLS settings of the client's HTTP library.
//!
//! With `fips-aws-lc`, `fips.rs` builds the whole configuration of rustls and hands
//! it to `reqwest`. Otherwise, `reqwest` builds its configuration itself. Both
//! trust the same authorities, and offer the same protocols (HTTP/2, HTTP/1.1).

#[cfg(feature = "fips-aws-lc")]
mod fips;

#[cfg(feature = "fips-aws-lc")]
pub(super) use fips::Tls;

#[cfg(not(feature = "fips-aws-lc"))]
use super::Error;

/// The authorities to trust, and the client certificate.
#[cfg(not(feature = "fips-aws-lc"))]
pub(super) struct Tls {
    roots: Vec<reqwest::Certificate>,
    system_roots: bool,
    identity: Option<reqwest::Identity>,
}

#[cfg(not(feature = "fips-aws-lc"))]
impl Tls {
    /// Reads the PEM of the authorities and of the client certificate.
    /// `system_roots` tells whether to trust the authorities of the system too.
    pub(super) fn new(
        roots: &[Vec<u8>],
        system_roots: bool,
        identity: Option<&[u8]>,
    ) -> Result<Tls, Error> {
        let tls =
            |why: &'static str| move |e: reqwest::Error| Error::configuration(why).with_source(e);
        let mut trusted = Vec::new();
        for pem in roots {
            let found = reqwest::Certificate::from_pem_bundle(pem)
                .map_err(tls("a root certificate isn't valid"))?;
            if found.is_empty() {
                return Err(Error::configuration("the PEM has no root certificate"));
            }
            trusted.extend(found);
        }
        let identity = identity.map(|pem| {
            reqwest::Identity::from_pem(pem).map_err(tls("the client certificate isn't valid"))
        });
        Ok(Tls {
            roots: trusted,
            system_roots,
            identity: identity.transpose()?,
        })
    }

    /// Returns `http` with these settings.
    pub(super) fn apply(&self, http: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
        // Another crate can change the default TLS backend.
        let http = http.tls_backend_rustls();
        let http = if self.system_roots {
            http.tls_certs_merge(self.roots.clone())
        } else {
            http.tls_certs_only(self.roots.clone())
        };
        match &self.identity {
            Some(identity) => http.identity(identity.clone()),
            None => http,
        }
    }
}
