//! The settings of a client, and discovery.

use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
#[cfg(feature = "signed-metadata")]
use std::time::{SystemTime, UNIX_EPOCH};

use http::header::{
    ACCEPT, AUTHORIZATION, CACHE_CONTROL, CONNECTION, CONTENT_ENCODING, CONTENT_LENGTH,
    CONTENT_TYPE, HOST, TE, TRAILER, TRANSFER_ENCODING, UPGRADE,
};
use http::{HeaderMap, HeaderName, HeaderValue};
#[cfg(feature = "signed-metadata")]
use serde_json::Value;

use super::{Client, Error, ErrorKind, Inner, X_REQUEST_ID};
use crate::metadata::origin;
use crate::read::{self, Path};
use crate::{Api, Metadata, PdpIdentifier, Scheme, json};

type BoxError = Box<dyn std::error::Error + Send + Sync>;
type TokenFuture = Pin<Box<dyn Future<Output = Result<String, BoxError>> + Send>>;
pub(super) type TokenSource = Arc<dyn Fn() -> TokenFuture + Send + Sync>;

/// The largest metadata document that is read.
const MAX_METADATA_BYTES: usize = 256 * 1024;

/// The longest [`Client::metadata_max_age`]. A program can add it to the time
/// of any clock.
const YEAR: Duration = Duration::from_secs(365 * 24 * 60 * 60);

/// The settings of a [`Client`]. [`Client::builder`] returns one.
///
/// [`build`](Self::build) uses the default paths of the specification.
/// [`discover`](Self::discover) reads the endpoints from the metadata of the
/// PDP.
#[must_use = "call `build` or `discover`"]
pub struct ClientBuilder {
    identifier: String,
    scheme: Scheme,
    token: Option<TokenSource>,
    bearer: Option<String>,
    headers: Vec<(String, String)>,
    client_certificate: Option<Vec<u8>>,
    root_certificates: Vec<Vec<u8>>,
    system_roots: bool,
    system_proxy: bool,
    pub(super) timeout: Duration,
    connect_timeout: Duration,
    max_response_bytes: usize,
    request_id_check: RequestIdCheck,
    endpoint_origins: Vec<String>,
    assume_default_endpoints: bool,
    signed: SignedMetadata,
}

/// Which responses the client accepts, by their `X-Request-ID`.
///
/// A PDP must return the identifier of the request, and should do it with this
/// header ([section 10.1.3]). Without the check, a proxy that mixes up two
/// responses can return the answer to another request, for example a permit for
/// another user.
///
/// ```no_run
/// use authzen_rust::client::{Client, RequestIdCheck};
///
/// # fn example() -> Result<Client, authzen_rust::client::Error> {
/// Client::builder("https://pdp.example.com")
///     // For a PDP that doesn't return the header.
///     .request_id_check(RequestIdCheck::IfPresent)
///     .build()
/// # }
/// ```
///
/// [section 10.1.3]: https://openid.net/specs/authorization-api-1_0.html#section-10.1.3
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum RequestIdCheck {
    /// The response must have the `X-Request-ID` of the request.
    #[default]
    Required,
    /// A response without `X-Request-ID` is accepted, and one with another
    /// value isn't. The response to another request is accepted if it has no
    /// header.
    IfPresent,
    /// The header isn't read. The response to another request is accepted.
    Off,
}

/// What to do with `signed_metadata`.
enum SignedMetadata {
    /// Metadata that has it is refused.
    Refuse,
    Ignore,
    #[cfg(feature = "signed-metadata")]
    Verify(super::SignedMetadataKeys),
}

impl fmt::Debug for ClientBuilder {
    /// Shows no header, token, or certificate, and no identifier that `build`
    /// would refuse, which could have a password.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let identifier = PdpIdentifier::new(&*self.identifier, Scheme::HttpOnLoopback).ok();
        f.debug_struct("ClientBuilder")
            .field(
                "identifier",
                &identifier.as_ref().map(PdpIdentifier::as_str),
            )
            .finish_non_exhaustive()
    }
}

impl ClientBuilder {
    pub(super) fn new(identifier: String) -> ClientBuilder {
        ClientBuilder {
            identifier,
            scheme: Scheme::HttpsOnly,
            token: None,
            bearer: None,
            headers: Vec::new(),
            client_certificate: None,
            root_certificates: Vec::new(),
            system_roots: true,
            system_proxy: false,
            timeout: Duration::from_secs(10),
            connect_timeout: Duration::from_secs(5),
            max_response_bytes: 1024 * 1024,
            request_id_check: RequestIdCheck::Required,
            endpoint_origins: Vec::new(),
            assume_default_endpoints: false,
            signed: SignedMetadata::Refuse,
        }
    }

    /// Sends `Authorization: Bearer` with this token.
    pub fn bearer_token(mut self, token: impl Into<String>) -> Self {
        self.bearer = Some(token.into());
        self.token = None;
        self
    }

    /// Calls `token` before each request, and sends what it returns as the
    /// bearer token. Use it for tokens that expire, and keep them in a cache
    /// of your own. Its time counts toward the [timeout](Self::timeout).
    ///
    /// With the [blocking client](super::blocking::Client), it runs on the
    /// thread of the client and must not call that client.
    pub fn bearer_token_with<F, T, E>(mut self, token: F) -> Self
    where
        F: Fn() -> T + Send + Sync + 'static,
        T: Future<Output = Result<String, E>> + Send + 'static,
        E: Into<BoxError>,
    {
        self.token = Some(Arc::new(move || {
            let token = token();
            Box::pin(async move { token.await.map_err(Into::into) })
        }));
        self.bearer = None;
        self
    }

    /// Sends a header with each request to an API, for example an API key. The
    /// value is treated as a secret. Headers that the client sets itself are
    /// refused.
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// Authenticates with a client certificate (mutual TLS). `pem` has the
    /// private key, the certificate, and any intermediate certificates.
    pub fn client_certificate_pem(mut self, pem: impl Into<Vec<u8>>) -> Self {
        self.client_certificate = Some(pem.into());
        self
    }

    /// Trusts the certificate authorities in `pem`, besides those of the
    /// system.
    pub fn add_root_certificates_pem(mut self, pem: impl Into<Vec<u8>>) -> Self {
        self.root_certificates.push(pem.into());
        self
    }

    /// Trusts only the certificate authorities in `pem`, and those of
    /// [`add_root_certificates_pem`](Self::add_root_certificates_pem).
    pub fn only_root_certificates_pem(mut self, pem: impl Into<Vec<u8>>) -> Self {
        self.root_certificates.push(pem.into());
        self.system_roots = false;
        self
    }

    /// Sets how long a call may take, from the bearer token to the last byte
    /// of the response. Default: 10 seconds.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sets how long a new connection may take, with TLS. One that takes longer
    /// is [`ErrorKind::Connect`]. Default: 5 seconds.
    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Sets the largest response, in bytes. Default: 1,048,576 (1 MiB).
    pub fn max_response_bytes(mut self, max: usize) -> Self {
        self.max_response_bytes = max;
        self
    }

    /// Accepts `http` URLs of the loopback interface (`localhost`,
    /// `127.0.0.0/8`, and `[::1]`), for tests and for a PDP on the same
    /// machine. `http` to any other host is always refused.
    pub fn allow_http_on_loopback(mut self) -> Self {
        self.scheme = Scheme::HttpOnLoopback;
        self
    }

    /// Uses the proxy that the environment or the system names. Without it,
    /// the client connects directly. An `http` URL never uses a proxy.
    pub fn use_system_proxy(mut self) -> Self {
        self.system_proxy = true;
        self
    }

    /// Sets what happens to a response whose `X-Request-ID` is missing or isn't
    /// that of the request. Default: [`RequestIdCheck::Required`].
    pub fn request_id_check(mut self, check: RequestIdCheck) -> Self {
        self.request_id_check = check;
        self
    }

    /// Accepts endpoints of another origin in the metadata, for example
    /// `https://api.example.com`. The client sends your credentials there. By
    /// default every endpoint must have the scheme, host, and port of the
    /// identifier.
    pub fn allow_endpoints_at(mut self, origin: impl Into<String>) -> Self {
        self.endpoint_origins.push(origin.into());
        self
    }

    /// Uses the default path of an API whose endpoint isn't in the metadata,
    /// as the Final text of [section 10.1] describes. By default such an API
    /// is [`ErrorKind::NotOffered`], as [section 9.1.1] and the errata
    /// describe.
    ///
    /// [section 9.1.1]: https://openid.net/specs/authorization-api-1_0.html#section-9.1.1
    /// [section 10.1]: https://openid.net/specs/authorization-api-1_0.html#section-10.1
    pub fn assume_default_endpoints(mut self) -> Self {
        self.assume_default_endpoints = true;
        self
    }

    /// Verifies `signed_metadata` with these keys, and uses only what is
    /// signed. [`discover`](Self::discover) then refuses metadata without it,
    /// and an API whose endpoint isn't signed is [`ErrorKind::NotOffered`].
    #[cfg(feature = "signed-metadata")]
    #[cfg_attr(docsrs, doc(cfg(feature = "signed-metadata")))]
    pub fn signed_metadata_keys(mut self, keys: super::SignedMetadataKeys) -> Self {
        self.signed = SignedMetadata::Verify(keys);
        self
    }

    /// Uses the plain metadata of a PDP that also has `signed_metadata`,
    /// without verifying the signature. The specification permits it
    /// ([section 9.1.3]).
    ///
    /// By default, [`discover`](Self::discover) returns
    /// [`ErrorKind::Metadata`] for such metadata.
    ///
    /// [section 9.1.3]: https://openid.net/specs/authorization-api-1_0.html#section-9.1.3
    pub fn ignore_signed_metadata(mut self) -> Self {
        self.signed = SignedMetadata::Ignore;
        self
    }

    /// Builds a client that uses the default path of each API. It sends
    /// nothing.
    pub fn build(self) -> Result<Client, Error> {
        let (inner, _) = self.prepare()?;
        Ok(Client {
            inner: Arc::new(inner),
            request_id: None,
        })
    }

    /// Reads and checks the metadata of the PDP ([section 9.2]), and builds a
    /// client that uses its endpoints.
    ///
    /// The request for the metadata has no bearer token and none of your
    /// headers. If it fails, there is no client: the default paths aren't
    /// tried. The client never reads the metadata again. To follow a change,
    /// build a new client; [`Client::metadata_max_age`] says when.
    ///
    /// [section 9.2]: https://openid.net/specs/authorization-api-1_0.html#section-9.2
    pub async fn discover(self) -> Result<Client, Error> {
        let (mut inner, signed) = self.prepare()?;
        let url = inner.identifier.metadata_url();
        let request = inner.http(&url).get(url).header(ACCEPT, "application/json");
        let (document, headers) = inner.exchange(request, None, MAX_METADATA_BYTES).await?;
        let (metadata, valid) = read_metadata(&document, &inner.identifier, inner.scheme, &signed)?;
        for &api in Api::ALL {
            let Some(url) = metadata.endpoint(api) else {
                continue;
            };
            if !inner.origins.contains(&origin(url)) {
                return Err(Error::metadata(
                    "an endpoint has another origin than the identifier",
                ));
            }
        }
        // The header isn't signed, and can't make the metadata valid for longer.
        let ages = [max_age(&headers), valid].into_iter().flatten();
        inner.metadata_max_age = ages.min().map(|age| age.min(YEAR));
        inner.metadata = Some(metadata);
        Ok(Client {
            inner: Arc::new(inner),
            request_id: None,
        })
    }

    fn prepare(self) -> Result<(Inner, SignedMetadata), Error> {
        let identifier = PdpIdentifier::new(self.identifier, self.scheme)?;
        let mut origins = vec![origin(identifier.as_str())];
        for url in self.endpoint_origins {
            origins.push(origin(PdpIdentifier::new(url, self.scheme)?.as_str()));
        }

        let mut headers = HeaderMap::new();
        for (name, value) in self.headers {
            let Ok(name) = HeaderName::try_from(name) else {
                return Err(Error::configuration("a header name isn't valid"));
            };
            let own = [
                ACCEPT,
                CONNECTION,
                CONTENT_ENCODING,
                CONTENT_LENGTH,
                CONTENT_TYPE,
                HOST,
                TE,
                TRAILER,
                TRANSFER_ENCODING,
                UPGRADE,
                X_REQUEST_ID,
            ];
            let token = self.bearer.is_some() || self.token.is_some();
            if own.contains(&name)
                || (name == AUTHORIZATION && token)
                || headers.contains_key(&name)
            {
                return Err(Error::configuration(format!(
                    "the header {name} can't be set, or not twice"
                )));
            }
            headers.insert(
                name,
                secret(value).ok_or_else(|| Error::configuration("a header value isn't valid"))?,
            );
        }
        if let Some(token) = self.bearer {
            headers.insert(
                AUTHORIZATION,
                bearer(&token).ok_or_else(|| Error::configuration("the token isn't valid"))?,
            );
        }

        let tls =
            |why: &'static str| move |e: reqwest::Error| Error::configuration(why).with_source(e);
        let mut roots = Vec::new();
        for pem in &self.root_certificates {
            let found = reqwest::Certificate::from_pem_bundle(pem)
                .map_err(tls("a root certificate isn't valid"))?;
            if found.is_empty() {
                return Err(Error::configuration("the PEM has no root certificate"));
            }
            roots.extend(found);
        }
        let identity = self.client_certificate.map(|pem| {
            reqwest::Identity::from_pem(&pem).map_err(tls("the client certificate isn't valid"))
        });
        let identity = identity.transpose()?;
        let connect = |proxy: bool| {
            let mut http = reqwest::Client::builder()
                .user_agent(concat!("authzen-rust/", env!("CARGO_PKG_VERSION")))
                .https_only(self.scheme == Scheme::HttpsOnly)
                .redirect(reqwest::redirect::Policy::none())
                .retry(reqwest::retry::never())
                .referer(false)
                // Another crate can turn these on, and a small response could
                // then fill the memory.
                .no_gzip()
                .no_brotli()
                .no_zstd()
                .no_deflate()
                // Another crate can also change the default.
                .tls_backend_rustls()
                .connect_timeout(self.connect_timeout);
            if !proxy {
                http = http.no_proxy();
            }
            if self.scheme == Scheme::HttpOnLoopback {
                // Without a question to the DNS, which could name another host.
                let loopback = [IpAddr::from([127, 0, 0, 1]), Ipv6Addr::LOCALHOST.into()];
                // Port 0 is the port of the URL.
                let loopback = loopback.map(|ip| SocketAddr::new(ip, 0));
                http = http.resolve_to_addrs("localhost", &loopback);
            }
            http = if self.system_roots {
                http.tls_certs_merge(roots.clone())
            } else {
                http.tls_certs_only(roots.clone())
            };
            if let Some(identity) = &identity {
                http = http.identity(identity.clone());
            }
            http.build().map_err(tls("the TLS settings can't be used"))
        };
        let http = connect(self.system_proxy)?;
        let without_tls = if self.system_proxy && self.scheme == Scheme::HttpOnLoopback {
            connect(false)?
        } else {
            http.clone()
        };
        let inner = Inner {
            http,
            without_tls,
            identifier,
            scheme: self.scheme,
            origins,
            headers,
            token: self.token,
            timeout: self.timeout,
            max_response_bytes: self.max_response_bytes,
            request_id_check: self.request_id_check,
            assume_default_endpoints: self.assume_default_endpoints,
            metadata: None,
            metadata_max_age: None,
        };
        Ok((inner, self.signed))
    }
}

/// A value that isn't shown in `Debug` output, nor put in HPACK's table.
fn secret(value: String) -> Option<HeaderValue> {
    let mut value = HeaderValue::try_from(value).ok()?;
    value.set_sensitive(true);
    Some(value)
}

/// `Bearer` and a token of the characters in RFC 6750, section 2.1.
pub(super) fn bearer(token: &str) -> Option<HeaderValue> {
    let valid = |b: u8| b.is_ascii_alphanumeric() || b"-._~+/=".contains(&b);
    if token.is_empty() || !token.bytes().all(valid) {
        return None;
    }
    secret(format!("Bearer {token}"))
}

/// The metadata: the plain values, or those of `signed_metadata` (section
/// 9.1.3), and how long these are still valid by `exp`.
fn read_metadata(
    document: &[u8],
    identifier: &PdpIdentifier,
    scheme: Scheme,
    signed: &SignedMetadata,
) -> Result<(Metadata, Option<Duration>), Error> {
    let members = read::object(
        json::parse(document, json::DEFAULT_MAX_DEPTH, json::DEFAULT_MAX_VALUES)?,
        Path::Root,
    )?;
    let plain = Metadata::from_members(members)?;
    let (metadata, valid) = match (signed, &plain.signed_metadata) {
        (SignedMetadata::Refuse, None) | (SignedMetadata::Ignore, _) => (plain, None),
        (SignedMetadata::Refuse, Some(_)) => {
            return Err(Error::metadata(
                "it has signed_metadata, and the client has no keys to verify it",
            ));
        }
        #[cfg(feature = "signed-metadata")]
        (SignedMetadata::Verify(_), None) => {
            return Err(Error::metadata(
                "it has no signed_metadata, and the client has keys to verify it",
            ));
        }
        #[cfg(feature = "signed-metadata")]
        (SignedMetadata::Verify(keys), Some(jwt)) => {
            // The claims alone: whoever can change the document could add an
            // endpoint to it, or put any other JWT of the issuer in it. `iss`,
            // `exp`, and the like are ignored like other unknown members.
            let claims = keys.verify(jwt)?;
            let valid = claims.get("exp").and_then(Value::as_f64).map(until);
            let mut signed = Metadata::from_members(claims)
                .map_err(|e| Error::metadata(format!("signed_metadata: {e}")).with_source(e))?;
            if signed.policy_decision_point != plain.policy_decision_point {
                return Err(Error::metadata(
                    "the signed policy_decision_point is another one",
                ));
            }
            signed.signed_metadata = Some(jwt.clone());
            (signed, valid)
        }
    };
    let invalid = |e: crate::ParseError| Error::metadata(e.to_string()).with_source(e);
    metadata.validate(identifier, scheme).map_err(invalid)?;
    Ok((metadata, valid))
}

/// The time until a claim such as `exp`, in whole seconds, and at most a year.
#[cfg(feature = "signed-metadata")]
fn until(time: f64) -> Duration {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    let left = time - now.unwrap_or_default().as_secs_f64();
    Duration::try_from_secs_f64(left.clamp(0.0, YEAR.as_secs_f64()).floor()).unwrap_or_default()
}

/// What [`ClientBuilder::discover`] does with a document, for the fuzz target.
#[cfg(all(fuzzing, feature = "signed-metadata"))]
#[doc(hidden)]
pub fn fuzz_metadata(
    document: &[u8],
    identifier: &PdpIdentifier,
    keys: super::SignedMetadataKeys,
) -> Result<Metadata, Error> {
    let keys = SignedMetadata::Verify(keys);
    read_metadata(document, identifier, Scheme::HttpsOnly, &keys).map(|(metadata, _)| metadata)
}

/// `max-age` of the `Cache-Control` header. `no-store` and `no-cache` are zero.
fn max_age(headers: &HeaderMap) -> Option<Duration> {
    let values = headers
        .get_all(CACHE_CONTROL)
        .iter()
        .filter_map(|value| value.to_str().ok());
    let mut max_age = None;
    for directive in values.flat_map(|value| value.split(',')).map(str::trim) {
        if directive.eq_ignore_ascii_case("no-store") || directive.eq_ignore_ascii_case("no-cache")
        {
            return Some(Duration::ZERO);
        }
        if let Some((name, value)) = directive.split_once('=')
            && name.eq_ignore_ascii_case("max-age")
        {
            max_age = value
                .trim_matches('"')
                .parse()
                .ok()
                .map(Duration::from_secs);
        }
    }
    max_age
}

impl Inner {
    /// The value of the `Authorization` header, if a function gives it.
    pub(super) async fn fresh_token(&self) -> Result<Option<HeaderValue>, Error> {
        let Some(source) = &self.token else {
            return Ok(None);
        };
        let token = source()
            .await
            .map_err(|e| Error::new(ErrorKind::Token).with_source(e))?;
        bearer(&token)
            .map(Some)
            .ok_or_else(|| Error::new(ErrorKind::Token))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn max_age_is_read_from_cache_control() {
        let read = |values: &[&'static str]| {
            let mut headers = HeaderMap::new();
            values.iter().for_each(|value| {
                headers.append(CACHE_CONTROL, HeaderValue::from_static(value));
            });
            max_age(&headers)
        };
        assert_eq!(
            read(&["public, max-age=300"]),
            Some(Duration::from_secs(300))
        );
        assert_eq!(read(&["Max-Age=\"5\""]), Some(Duration::from_secs(5)));
        assert_eq!(read(&["max-age=300", "no-store"]), Some(Duration::ZERO));
        assert_eq!(read(&["max-age=300, No-Cache"]), Some(Duration::ZERO));
        assert_eq!(read(&["max-age=-1"]), None);
        assert_eq!(read(&[]), None);
    }

    #[test]
    fn a_token_can_t_bring_another_header() {
        for token in ["", "a b", "a\r\nX: y", "é", "a,b"] {
            assert!(bearer(token).is_none(), "{token:?}");
        }
        assert!(bearer("mF_9.B5f-4.1JqM").unwrap().is_sensitive());
    }
}
