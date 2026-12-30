//! TLS settings from files that may be replaced while the application runs.

use std::fmt;
use std::fs::File;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, RootCertStore};

use crate::Trouble;
use crate::primitives::{self, UNUSABLE, sha256, unready};

/// The most bytes that a file with a credential, certificate, or key can have.
const LONGEST: u64 = 1 << 20;

pub(super) fn read(path: &Path) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(LONGEST + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > LONGEST {
        Err(io::ErrorKind::FileTooLarge.into())
    } else {
        Ok(bytes)
    }
}

#[derive(Debug, Clone, Default)]
pub(super) struct Tls {
    pub ca: Option<PathBuf>,
    pub identity: Option<(PathBuf, PathBuf)>,
}

/// A certificate followed by those of its issuers, and the private key as PEM.
pub(super) struct Identity {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: Vec<u8>,
}

/// The current content of the files.
pub(super) struct Material {
    pub roots: Option<Vec<CertificateDer<'static>>>,
    pub identity: Option<Identity>,
    /// A hash that changes when a file changes.
    pub fingerprint: [u8; 32],
}

/// Why TLS can't be used with these settings.
#[derive(Debug)]
pub(super) enum Unusable {
    Files,
    /// No file with CA certificates is set, and the system has none.
    NoSystemRoots,
    /// The FIPS module can't be used, or something in the settings isn't approved.
    Fips,
}

impl Unusable {
    pub fn trouble(&self) -> Trouble {
        match self {
            Unusable::Files | Unusable::NoSystemRoots => Trouble::Credential,
            Unusable::Fips => Trouble::Fips,
        }
    }
}

impl From<io::Error> for Unusable {
    fn from(error: io::Error) -> Self {
        unready(&error).map_or(Unusable::Files, |_| Unusable::Fips)
    }
}

impl fmt::Display for Unusable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Unusable::Files => "a certificate or key file can't be read or doesn't fit the others",
            Unusable::NoSystemRoots => {
                "the system has no CA certificates that can be read: name a file with `ca_file`"
            }
            Unusable::Fips => UNUSABLE,
        })
    }
}

fn invalid(_: impl std::error::Error) -> io::Error {
    io::ErrorKind::InvalidData.into()
}

fn certificates(pem: &[u8]) -> io::Result<Vec<CertificateDer<'static>>> {
    let found: Vec<_> = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<_, _>>()
        .map_err(invalid)?;
    if found.is_empty() {
        Err(io::ErrorKind::InvalidData.into())
    } else {
        Ok(found)
    }
}

impl Tls {
    pub fn load(&self) -> io::Result<Material> {
        let mut hashes = Vec::new();
        let mut file = |path: &PathBuf| {
            let bytes = read(path)?;
            hashes.extend(sha256(&[&bytes])?);
            io::Result::Ok(bytes)
        };
        let roots = self
            .ca
            .as_ref()
            .map(|path| certificates(&file(path)?))
            .transpose()?;
        let identity = self.identity.as_ref().map(|(chain, key)| {
            io::Result::Ok(Identity {
                chain: certificates(&file(chain)?)?,
                key: file(key)?,
            })
        });
        let identity = identity.transpose()?;
        Ok(Material {
            roots,
            identity,
            fingerprint: sha256(&[&hashes])?,
        })
    }
}

#[cfg(feature = "syslog-tls")]
impl Tls {
    pub fn config(&self) -> Result<ClientConfig, Unusable> {
        self.load()?.config()
    }
}

impl Material {
    /// Creates the settings for rustls.
    pub fn config(&self) -> Result<ClientConfig, Unusable> {
        self.config_for(true)
    }

    /// Checks that the files belong together, for a connection without TLS. The system's
    /// certificates aren't needed for that.
    pub fn check(&self) -> Result<(), Unusable> {
        self.config_for(false).map(|_| ())
    }

    fn config_for(&self, connects: bool) -> Result<ClientConfig, Unusable> {
        let provider = Arc::new(primitives::tls::provider());
        let builder = ClientConfig::builder_with_provider(Arc::clone(&provider));
        let builder = builder
            .with_safe_default_protocol_versions()
            .map_err(invalid)?;
        let builder = if let Some(roots) = &self.roots {
            let mut store = RootCertStore::empty();
            for root in roots {
                store.add(root.clone()).map_err(invalid)?;
            }
            builder.with_root_certificates(store)
        } else if !connects {
            builder.with_root_certificates(RootCertStore::empty())
        } else {
            // rustls calls every verifier except its own dangerous. This verifier uses the
            // one of the operating system.
            let verifier = rustls_platform_verifier::Verifier::new(provider)
                .map_err(|_| Unusable::NoSystemRoots)?;
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(verifier))
        };
        let config = match &self.identity {
            Some(Identity { chain, key }) => {
                let key = PrivateKeyDer::from_pem_slice(key).map_err(invalid)?;
                builder
                    .with_client_auth_cert(chain.clone(), key)
                    .map_err(invalid)?
            }
            None => builder.with_no_client_auth(),
        };
        primitives::tls::check(&config).map_err(|_| Unusable::Fips)?;
        Ok(config)
    }
}
