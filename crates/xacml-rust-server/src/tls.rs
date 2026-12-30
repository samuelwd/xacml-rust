//! Reads certificates, and makes the TLS configuration.

use std::path::Path;
use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::danger::ClientCertVerifier;
use rustls::server::{NoServerSessionStorage, WebPkiClientVerifier};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{RootCertStore, ServerConfig};

use crate::config::TlsFiles;
use crate::files;
use crate::load::{Failure, FailureKind};

/// Returns the algorithms for TLS. In a FIPS build, returns an error if
/// rustls doesn't confirm that all of them are those of the FIPS module.
fn provider() -> Result<Arc<CryptoProvider>, Failure> {
    let provider = crate::fips::algorithms();
    match crate::fips::ON && !provider.fips() {
        true => Err(Failure::new(FailureKind::Invalid, "TLS doesn't use the FIPS module")),
        false => Ok(Arc::new(provider)),
    }
}

/// Checks the finished TLS settings. In a FIPS build, returns an error if they allow
/// something that isn't approved, such as TLS 1.2 without the extended master secret.
fn check(is_fips: bool) -> Result<(), Failure> {
    match crate::fips::ON && !is_fips {
        true => Err(Failure::new(FailureKind::Invalid, "the TLS settings aren't those of FIPS mode")),
        false => Ok(()),
    }
}

fn certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>, Failure> {
    let read: Result<Vec<_>, _> = CertificateDer::pem_slice_iter(&files::read_bytes(path, files::LARGEST)?).collect();
    // The parser's error can quote the file, and the file may also contain a
    // private key.
    let found = read.map_err(|_| Failure::of(path, "it isn't valid PEM"))?;
    if found.is_empty() { Err(Failure::of(path, "there's no certificate in it")) } else { Ok(found) }
}

/// Reads the server's certificate and its key.
pub(crate) fn server_certificate(files: &TlsFiles) -> Result<Arc<CertifiedKey>, Failure> {
    // The error for a key file reveals nothing about its content.
    let key = PrivateKeyDer::from_pem_slice(&files::read_bytes(&files.key, files::LARGEST)?)
        .map_err(|_| Failure::of(&files.key, "no private key can be read"))?;
    let provider = provider()?;
    let read = CertifiedKey::from_der(certificates(&files.certificate)?, key, &provider);
    read.map(Arc::new).map_err(|error| Failure::of(&files.certificate, error))
}

/// The CA certificates for checking client certificates.
#[derive(Clone)]
pub(crate) struct ClientCa {
    pub certificates: Vec<CertificateDer<'static>>,
    verifier: Arc<dyn ClientCertVerifier>,
}

impl ClientCa {
    /// Reads the CA certificates. With `or_token`, a client without a certificate
    /// can connect and send a token instead. If a client sends a certificate, it
    /// must be valid either way.
    pub fn read(path: &Path, or_token: bool) -> Result<Self, Failure> {
        let mut certificates = certificates(path)?;
        // Sorted, so that the same certificates in a different order don't count
        // as a change.
        certificates.sort_unstable_by(|one, other| one.as_ref().cmp(other.as_ref()));
        let mut roots = RootCertStore::empty();
        for certificate in &certificates {
            roots.add(certificate.clone()).map_err(|error| Failure::of(path, error))?;
        }
        let provider = provider()?;
        let mut verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider);
        if or_token {
            verifier = verifier.allow_unauthenticated();
        }
        // Without `or_token`, the handshake fails for a client without a
        // certificate from one of these CAs.
        let verifier = verifier.build().map_err(|error| Failure::of(path, error))?;
        Ok(ClientCa { certificates, verifier })
    }
}

/// Returns a configuration for HTTP/1.1.
pub(crate) fn config(certificate: &Arc<CertifiedKey>, ca: Option<&ClientCa>) -> Result<Arc<ServerConfig>, Failure> {
    let builder = ServerConfig::builder_with_provider(provider()?)
        .with_safe_default_protocol_versions()
        .map_err(|error| Failure::new(FailureKind::Invalid, format!("TLS: {error}")))?;
    let builder = match ca {
        None => builder.with_no_client_auth(),
        Some(ca) => builder.with_client_cert_verifier(Arc::clone(&ca.verifier)),
    };
    let mut config = builder.with_cert_resolver(Arc::new(SingleCertAndKey::from(Arc::clone(certificate))));
    if ca.is_some() {
        // Turns off session resumption, because a resumed session wouldn't check
        // the client's certificate again.
        config.session_storage = Arc::new(NoServerSessionStorage {});
    }
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    check(config.fips())?;
    Ok(Arc::new(config))
}
