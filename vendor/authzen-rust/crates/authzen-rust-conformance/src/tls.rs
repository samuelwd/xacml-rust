//! A certificate authority for one run, so that a client can be tested over
//! HTTPS, as the specification requires.

use std::sync::Arc;

use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, date_time_ymd};
use rustls::ServerConfig;

/// A certificate authority created for the run, and the server configurations
/// with its certificates.
pub struct Authority {
    pem: String,
    proper: Arc<ServerConfig>,
    elsewhere: Arc<ServerConfig>,
    expired: Arc<ServerConfig>,
}

impl Authority {
    /// Creates the authority and its server certificates with new keys.
    pub fn new() -> Result<Authority, String> {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let key = KeyPair::generate().map_err(text)?;
        let pem = params.self_signed(&key).map_err(text)?.pem();
        let issuer = Issuer::from_params(&params, &key);
        Ok(Authority {
            pem,
            proper: serves(&issuer, &["127.0.0.1", "localhost"], false)?,
            elsewhere: serves(&issuer, &["pdp.example.com"], false)?,
            expired: serves(&issuer, &["127.0.0.1", "localhost"], true)?,
        })
    }

    /// Returns the authority's own certificate in PEM format. The client under
    /// test must trust it.
    pub fn pem(&self) -> &str {
        &self.pem
    }

    /// Returns the configuration for a server at `127.0.0.1` or `localhost`.
    pub fn server(&self) -> Arc<ServerConfig> {
        self.proper.clone()
    }

    /// Returns a configuration with a certificate for a different host,
    /// `pdp.example.com`.
    pub(crate) fn elsewhere(&self) -> Arc<ServerConfig> {
        self.elsewhere.clone()
    }

    /// Returns a configuration with an expired certificate.
    pub(crate) fn expired(&self) -> Arc<ServerConfig> {
        self.expired.clone()
    }
}

fn text(error: rcgen::Error) -> String {
    error.to_string()
}

fn serves(
    issuer: &Issuer<'_, &KeyPair>,
    names: &[&str],
    expired: bool,
) -> Result<Arc<ServerConfig>, String> {
    let names: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
    let mut params = CertificateParams::new(names).map_err(text)?;
    if expired {
        params.not_before = date_time_ymd(2020, 1, 1);
        params.not_after = date_time_ymd(2021, 1, 1);
    }
    let key = KeyPair::generate().map_err(text)?;
    let leaf = params.signed_by(&key, issuer).map_err(text)?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .and_then(|builder| {
            builder
                .with_no_client_auth()
                .with_single_cert(vec![leaf.der().clone()], key.into())
        })
        .map(Arc::new)
        .map_err(|error| error.to_string())
}
