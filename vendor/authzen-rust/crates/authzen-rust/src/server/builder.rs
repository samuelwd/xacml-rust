//! The settings of a service, and the function that builds the service.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use http::HeaderValue;
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

use super::page::Pager;
use super::service::{Document, PdpService, Shared};
use super::{Limits, Pdp, primitives};
use crate::{Api, InvalidUrl, Metadata, PdpIdentifier, Scheme};

/// The error for settings that aren't valid or can't be combined.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildError(String);

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BuildError {}

impl From<InvalidUrl> for BuildError {
    fn from(error: InvalidUrl) -> BuildError {
        BuildError(format!("the identifier: {error}"))
    }
}

/// The settings of a [`PdpService`]. [`PdpService::builder`] returns one.
pub struct PdpServiceBuilder<P> {
    pdp: P,
    limits: Limits,
    identifier: Option<String>,
    scheme: Scheme,
    base_path: Option<String>,
    capabilities: Vec<String>,
    signed_metadata: Option<String>,
    metadata_max_age: Duration,
    challenge: String,
    page_token_key: Option<Zeroizing<[u8; 32]>>,
}

impl<P> fmt::Debug for PdpServiceBuilder<P> {
    /// Shows no key, no signed metadata, and nothing about the PDP. Omits an
    /// identifier that `build` would reject, because it could contain a
    /// password.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let identifier = self.identifier.as_deref();
        let identifier = identifier.and_then(|url| PdpIdentifier::new(url, self.scheme).ok());
        f.debug_struct("PdpServiceBuilder")
            .field(
                "identifier",
                &identifier.as_ref().map(PdpIdentifier::as_str),
            )
            .field("base_path", &self.base_path)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl<P: Pdp> PdpService<P> {
    /// Returns a builder for a service that uses `pdp`.
    pub fn builder(pdp: P) -> PdpServiceBuilder<P> {
        PdpServiceBuilder {
            pdp,
            limits: Limits::default(),
            identifier: None,
            scheme: Scheme::HttpsOnly,
            base_path: None,
            capabilities: Vec::new(),
            signed_metadata: None,
            metadata_max_age: Duration::from_secs(3600),
            challenge: "Bearer".to_string(),
            page_token_key: None,
        }
    }
}

impl<P: Pdp> PdpServiceBuilder<P> {
    /// Sets the limits.
    #[must_use]
    pub fn limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// Sets the identifier of the PDP, which is the base URL that PEPs use. The
    /// service publishes its metadata document only if an identifier is set.
    ///
    /// The path of each endpoint starts with the path of the identifier, unless
    /// [`base_path`](Self::base_path) sets a different one.
    #[must_use]
    pub fn identifier(mut self, identifier: impl Into<String>) -> Self {
        self.identifier = Some(identifier.into());
        self
    }

    /// Accepts an identifier with an `http` URL of the loopback interface, for
    /// tests.
    #[must_use]
    pub fn allow_http_on_loopback(mut self) -> Self {
        self.scheme = Scheme::HttpOnLoopback;
        self
    }

    /// Sets the start of each endpoint's path, as this service receives it. Use
    /// this setting if a proxy or router removes a part of the path. For
    /// example, set `""` if it removes the whole path of the identifier. This
    /// setting doesn't change the path of the metadata document.
    #[must_use]
    pub fn base_path(mut self, path: impl Into<String>) -> Self {
        self.base_path = Some(path.into());
        self
    }

    /// Sets `capabilities` in the metadata: URNs from the [AuthZEN registry].
    ///
    /// [AuthZEN registry]: https://openid.net/specs/authorization-api-1_0.html#section-12.3
    #[must_use]
    pub fn capabilities(mut self, urns: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.capabilities = urns.into_iter().map(Into::into).collect();
        self
    }

    /// Sets `signed_metadata` in the metadata: a JWT that you signed. The
    /// service publishes the JWT unchanged.
    #[must_use]
    pub fn signed_metadata(mut self, jwt: impl Into<String>) -> Self {
        self.signed_metadata = Some(jwt.into());
        self
    }

    /// Sets `max-age` in the `Cache-Control` header of the metadata. Default:
    /// 1 hour.
    #[must_use]
    pub fn metadata_max_age(mut self, max_age: Duration) -> Self {
        self.metadata_max_age = max_age;
        self
    }

    /// Sets the `WWW-Authenticate` header of a 401 response, for example
    /// `Bearer realm="https://as.example.com"`. Default: `Bearer`.
    #[must_use]
    pub fn www_authenticate(mut self, challenge: impl Into<String>) -> Self {
        self.challenge = challenge.into();
        self
    }

    /// Sets the key that protects page tokens. Give every instance of a PDP the
    /// same random key, so that a PEP can get the next page from a different
    /// instance. Default: a random key for each service.
    ///
    /// A token is valid for only one [`identifier`](Self::identifier) or,
    /// without an identifier, for only one [`base_path`](Self::base_path). PDPs
    /// that have neither, such as one for each tenant, need different keys.
    ///
    /// Build all instances from the same source for the same platform. A token
    /// is bound to the `Hash` of the [caller](Pdp::Caller), and Rust doesn't
    /// guarantee that two builds of a program hash a value in the same way. If
    /// they don't, each instance rejects the other's tokens.
    #[must_use]
    pub fn page_token_key(mut self, key: [u8; 32]) -> Self {
        self.page_token_key = Some(Zeroizing::new(key));
        self
    }

    /// Checks the settings and builds the service.
    ///
    /// With the feature `server-fips`, `build` first returns an error if the
    /// default properties of OpenSSL don't select the FIPS module. With
    /// `server-fips-aws-lc`, it first returns an error if AWS-LC isn't in FIPS mode.
    pub fn build(self) -> Result<PdpService<P>, BuildError> {
        primitives::ready().map_err(|e| BuildError(e.to_string()))?;
        let fail = |why: &str| Err(BuildError(why.to_string()));
        let limits = self.limits;
        for (name, zero) in [
            ("max_body_bytes", limits.max_body_bytes == 0),
            ("max_depth", limits.max_depth == 0),
            (
                "authentication_timeout",
                limits.authentication_timeout.is_zero(),
            ),
            ("body_timeout", limits.body_timeout.is_zero()),
            ("evaluation_timeout", limits.evaluation_timeout.is_zero()),
            ("evaluations_timeout", limits.evaluations_timeout.is_zero()),
            ("search_timeout", limits.search_timeout.is_zero()),
            ("response_timeout", limits.response_timeout.is_zero()),
        ] {
            if zero {
                return fail(&format!("the limit {name} is 0"));
            }
        }
        for (name, value) in [
            ("max_values", limits.max_values),
            ("max_evaluations", limits.max_evaluations),
            ("concurrent_evaluations", limits.concurrent_evaluations),
            ("page_size", limits.page_size),
            ("max_page_size", limits.max_page_size),
            ("max_concurrent_requests", limits.max_concurrent_requests),
            ("max_concurrent_searches", limits.max_concurrent_searches),
        ] {
            if value == 0 || value > Semaphore::MAX_PERMITS {
                return fail(&format!("the limit {name} is out of range"));
            }
        }
        let mut apis = vec![Api::Evaluation];
        apis.extend(
            self.pdp
                .apis()
                .iter()
                .filter(|api| **api != Api::Evaluation),
        );
        let identifier = self
            .identifier
            .map(|url| PdpIdentifier::new(url, self.scheme))
            .transpose()?;
        let base = match (&self.base_path, &identifier) {
            (Some(path), _) => path.trim_end_matches('/'),
            (None, Some(identifier)) => identifier.path(),
            (None, None) => "",
        };
        if !(base.is_empty() || base.starts_with('/')) {
            return fail("the base path must begin with a slash");
        }
        let name = identifier.as_ref().map_or(base, PdpIdentifier::as_str);
        let name = name.to_string();
        let routes = apis
            .iter()
            .map(|api| (format!("{base}{}", api.default_path()), *api))
            .collect();
        let metadata = match identifier {
            Some(identifier) => {
                let mut metadata = Metadata::new(&identifier, &apis);
                metadata.capabilities = self.capabilities;
                metadata.signed_metadata = self.signed_metadata;
                let cache_control = format!("max-age={}", self.metadata_max_age.as_secs());
                Some(Document {
                    path: identifier.metadata_path(),
                    json: serde_json::to_vec(&metadata)
                        .map_err(|e| BuildError(e.to_string()))?
                        .into(),
                    cache_control: HeaderValue::try_from(cache_control)
                        .map_err(|e| BuildError(e.to_string()))?,
                })
            }
            None if self.signed_metadata.is_some() || !self.capabilities.is_empty() => {
                return fail("metadata needs an identifier");
            }
            None => None,
        };
        let Ok(challenge) = HeaderValue::try_from(self.challenge) else {
            return fail("the challenge isn't valid in a header");
        };
        let key = match self.page_token_key {
            Some(key) => key,
            None => primitives::random_key().map_err(|e| BuildError(e.to_string()))?,
        };
        let requests = Arc::new(Semaphore::new(limits.max_concurrent_requests));
        let threads = Arc::new(Semaphore::new(limits.max_concurrent_requests / 2));
        let searches = Arc::new(Semaphore::new(limits.max_concurrent_searches));
        let (pdp, pager) = (Arc::new(self.pdp), Pager::new(key, &name));
        let shared = Shared {
            pdp,
            limits,
            pager,
            routes,
            metadata,
            challenge,
            requests,
            threads,
            searches,
        };
        Ok(PdpService {
            shared: Arc::new(shared),
        })
    }
}
