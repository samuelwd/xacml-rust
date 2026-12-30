//! The HTTP client that several destinations share, and the destination for records as they
//! are.

use std::fmt;
use std::io::{self, Read as _, Write as _};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use flate2::Compression;
use flate2::write::GzEncoder;
use ureq::config::Config;
use ureq::http::{HeaderName, HeaderValue, Uri};
use ureq::tls::{Certificate, ClientCert, PrivateKey, RootCerts, TlsConfig};
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{Connector as _, DefaultConnector, NextTimeout};

use super::address::{Forbidden, may_receive};
use super::hidden::Hidden;
use super::tls::{Tls, Unusable, read};
use crate::primitives;
use crate::{Delivery, Format, Item, Service, Transport, Trouble};

/// Where a receiver is, and how to sign in there.
///
/// The certificate of an `https://` server is always verified, redirects are never followed, and no
/// proxy is taken from the environment. Credentials come from files, which are read for each
/// request, so that a new credential is used at once. No URL or credential appears in an error, a
/// status, or a record. The HTTP library only gets placeholders for the credentials and for the
/// URL's path and query, so its log messages can't contain them.
///
/// ```
/// use audit_log::{Destination, Endpoint};
///
/// let endpoint = Endpoint::new("https://logs.example.com/ingest")
///     .bearer_file("/run/secrets/logs-token")
///     .ca_file("/etc/ssl/private-ca.pem");
/// let destination = Destination::http(endpoint);
/// ```
#[derive(Clone)]
#[must_use = "an endpoint is used once it's in a destination"]
pub struct Endpoint {
    url: String,
    credentials: Vec<Credential>,
    headers: Vec<(String, String)>,
    tls: Tls,
    gzip: Option<bool>,
    plain: bool,
}

#[derive(Clone)]
struct Credential {
    header: String,
    /// The text before the content of the file.
    scheme: &'static str,
    file: PathBuf,
    basic: bool,
}

impl fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The URL of some receivers contains a key.
        f.debug_struct("Endpoint").finish_non_exhaustive()
    }
}

impl Endpoint {
    /// Creates an endpoint from a URL that begins with `https://`. A URL with `http://` is
    /// accepted for this machine (`localhost` or a loopback address), and for other machines
    /// with [`plain_http`](Self::plain_http).
    pub fn new(url: impl Into<String>) -> Self {
        Endpoint {
            url: url.into(),
            credentials: Vec::new(),
            headers: Vec::new(),
            tls: Tls::default(),
            gzip: None,
            plain: false,
        }
    }

    pub(super) fn credential(
        mut self,
        header: &str,
        scheme: &'static str,
        file: impl Into<PathBuf>,
    ) -> Self {
        self.credentials.push(Credential {
            header: header.to_owned(),
            scheme,
            file: file.into(),
            basic: false,
        });
        self
    }

    /// Signs in with `Authorization: Bearer` and the token from a file.
    pub fn bearer_file(self, path: impl Into<PathBuf>) -> Self {
        self.credential("authorization", "Bearer ", path)
    }

    /// Signs in with `Authorization: Basic` and a file that contains `<user>:<password>`.
    pub fn basic_file(mut self, path: impl Into<PathBuf>) -> Self {
        self = self.credential("authorization", "Basic ", path);
        self.credentials
            .iter_mut()
            .rev()
            .take(1)
            .for_each(|credential| credential.basic = true);
        self
    }

    /// Sends the content of a file as a header, for example an API key.
    pub fn header_file(self, name: &str, path: impl Into<PathBuf>) -> Self {
        self.credential(name, "", path)
    }

    /// Sends a header that isn't secret.
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// Trusts the certificates in a PEM file instead of those that the system trusts.
    pub fn ca_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.tls.ca = Some(path.into());
        self
    }

    /// Presents a client certificate. The first PEM file has the certificate, followed by
    /// those of its issuers. The second has the private key.
    pub fn client_certificate(
        mut self,
        certificate: impl Into<PathBuf>,
        key: impl Into<PathBuf>,
    ) -> Self {
        self.tls.identity = Some((certificate.into(), key.into()));
        self
    }

    /// Sets whether requests are compressed with gzip. By default they are, except for
    /// [`Destination::http`](crate::Destination::http) and
    /// [`Destination::http_lines`](crate::Destination::http_lines).
    pub fn gzip(mut self, gzip: bool) -> Self {
        self.gzip = Some(gzip);
        self
    }

    /// Allows `http://` to another machine. Anyone on the network path can then read and
    /// change the records, and read the credentials.
    pub fn plain_http(mut self) -> Self {
        self.plain = true;
        self
    }

    /// Returns whether the URL is one without TLS.
    fn is_plain(&self) -> bool {
        let url = self.url.parse::<Uri>();
        url.is_ok_and(|url| url.scheme_str() == Some("http"))
    }
}

/// The answer to a request.
pub(super) struct Answer {
    pub status: u16,
    pub retry_after: Option<Duration>,
    /// The number of records in the request.
    records: usize,
    /// The answer's content, or `None` if it's too long.
    body: Option<Vec<u8>>,
}

/// Returns the most bytes that are kept of an answer to a request with this many records.
/// Receivers write about a hundred bytes for each record.
fn longest_answer(records: usize) -> usize {
    (64 << 10) + 256 * records
}

/// How many more bytes of an answer are read and discarded, so that the request can end.
const FORGOTTEN: u64 = 16 << 20;

pub(super) struct Client {
    endpoint: Endpoint,
    gzip: bool,
    agent: Option<([u8; 32], ureq::Agent)>,
    hidden: Hidden,
}

/// Resolves a name, and leaves out the addresses that a receiver can't have.
#[derive(Debug, Default)]
struct Receivers(DefaultResolver);

impl Resolver for Receivers {
    fn resolve(
        &self,
        uri: &Uri,
        config: &Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let mut allowed = self.empty();
        for address in &self.0.resolve(uri, config, timeout)? {
            if may_receive(address.ip()) {
                allowed.push(*address);
            }
        }
        if allowed.is_empty() {
            Err(ureq::Error::Other(Box::new(Forbidden)))
        } else {
            Ok(allowed)
        }
    }
}

/// Standard base64, for `Authorization: Basic`.
fn base64(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for three in bytes.chunks(3) {
        let mut bits = [0; 3];
        bits[..three.len()].copy_from_slice(three);
        let bits = u32::from_be_bytes([0, bits[0], bits[1], bits[2]]);
        for digit in 0..4 {
            let last = digit > three.len();
            let index = (bits >> (18 - 6 * digit)) as usize & 63;
            out.push(if last { '=' } else { char::from(DIGITS[index]) });
        }
    }
    out
}

impl Client {
    pub fn new(endpoint: Endpoint, gzip: bool) -> Self {
        Client {
            gzip: endpoint.gzip.unwrap_or(gzip),
            endpoint,
            agent: None,
            hidden: Hidden::default(),
        }
    }

    /// Checks the settings for errors that make every request fail.
    pub fn prepare(&mut self) -> Result<(), String> {
        let uri: Uri = self
            .endpoint
            .url
            .parse()
            .map_err(|_| "its URL isn't valid")?;
        let authority = uri.authority().ok_or("its URL has no host")?;
        if authority.as_str().contains('@') {
            return Err("its URL has credentials in it: use a file".to_owned());
        }
        let host = authority.host().trim_matches(['[', ']']);
        if host.parse().is_ok_and(|ip| !may_receive(ip)) {
            return Err(Forbidden.to_string());
        }
        let here = host == "localhost"
            || host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback());
        match uri.scheme_str() {
            Some("https") => {}
            Some("http") if here || self.endpoint.plain => {}
            Some("http") => return Err("http:// to another machine needs `plain_http`".to_owned()),
            _ => return Err("its URL doesn't begin with https://".to_owned()),
        }
        for (name, value) in &self.endpoint.headers {
            let valid = name.parse::<HeaderName>().is_ok() && HeaderValue::from_str(value).is_ok();
            if !valid {
                return Err(format!("the header {name:?} isn't valid"));
            }
        }
        self.headers()
            .map_err(|_| "a credential file can't be read, is empty, or has more than one line")?;
        self.agent().map_err(|error| error.to_string())?;
        Ok(())
    }

    /// Reads the credential files, and returns the headers with their content.
    fn headers(&self) -> io::Result<Vec<(HeaderName, HeaderValue)>> {
        let invalid = || io::Error::from(io::ErrorKind::InvalidData);
        let credentials = self.endpoint.credentials.iter().map(|credential| {
            let content = read(&credential.file)?;
            let content = content.trim_ascii();
            if content.is_empty() {
                return Err(invalid());
            }
            let mut value = credential.scheme.as_bytes().to_vec();
            if credential.basic {
                value.extend_from_slice(base64(content).as_bytes());
            } else {
                value.extend_from_slice(content);
            }
            let mut value = HeaderValue::from_bytes(&value).map_err(|_| invalid())?;
            value.set_sensitive(true);
            Ok((credential.header.parse().map_err(|_| invalid())?, value))
        });
        credentials.collect()
    }

    /// Returns the HTTP client. Creates a new one if a certificate or key has changed.
    fn agent(&mut self) -> Result<ureq::Agent, Unusable> {
        let material = self.endpoint.tls.load()?;
        if let Some((_, agent)) = self
            .agent
            .as_ref()
            .filter(|(made_of, _)| *made_of == material.fingerprint)
        {
            return Ok(agent.clone());
        }
        // ureq panics if a key doesn't belong to its certificate, so the files are checked
        // first. ureq only loads the system's certificates when it connects with TLS.
        if self.endpoint.is_plain() {
            material.check()?;
        } else {
            material.config()?;
        }
        let roots = match &material.roots {
            Some(roots) => RootCerts::from(
                roots
                    .iter()
                    .map(|root| Certificate::from_der(root).to_owned()),
            ),
            None => RootCerts::PlatformVerifier,
        };
        let identity = material.identity.as_ref().map(|identity| {
            let key =
                PrivateKey::from_pem(&identity.key).map_err(|_| io::ErrorKind::InvalidData)?;
            let chain: Vec<_> = identity
                .chain
                .iter()
                .map(|one| Certificate::from_der(one).to_owned())
                .collect();
            io::Result::Ok(ClientCert::new_with_certs(&chain, key))
        });
        let tls = TlsConfig::builder()
            .root_certs(roots)
            .client_cert(identity.transpose()?)
            // ureq builds its own TLS configuration. A configuration with the same settings has
            // already been checked in `Material`.
            .unversioned_rustls_crypto_provider(Arc::new(primitives::tls::provider()))
            .build();
        let config = ureq::Agent::config_builder()
            .tls_config(tls)
            .proxy(None)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .http_status_as_error(false)
            .user_agent(concat!("audit-log/", env!("CARGO_PKG_VERSION")))
            .build();
        let connector = DefaultConnector::default().chain(self.hidden.clone());
        let agent = ureq::Agent::with_parts(config, connector, Receivers::default());
        self.agent = Some((material.fingerprint, agent.clone()));
        Ok(agent)
    }

    /// Posts a body to the endpoint's URL with `path` appended. `records` is the number of
    /// records that the request is about.
    pub fn post(
        &mut self,
        path: &str,
        content_type: &str,
        body: Vec<u8>,
        records: usize,
        timeout: Duration,
    ) -> Result<Answer, Delivery> {
        let agent = self
            .agent()
            .map_err(|error| Delivery::Again(error.trouble(), None))?;
        let secrets = self
            .headers()
            .map_err(|_| Delivery::Again(Trouble::Credential, None))?;
        self.hidden.clear();
        let url: Uri = join(&self.endpoint.url, path)
            .parse()
            .map_err(|_| Delivery::Again(Trouble::Settings, None))?;
        let (Some(scheme), Some(authority)) = (url.scheme_str(), url.authority()) else {
            return Err(Delivery::Again(Trouble::Settings, None));
        };
        let target = url.path_and_query().map_or("", |target| target.as_str());
        let hide = |bytes: &[u8]| {
            let name = self.hidden.put(bytes);
            name.map_err(|_| Delivery::Again(Trouble::Fips, None))
        };
        let target = hide(target.strip_prefix('/').unwrap_or(target).as_bytes())?;
        let mut request = agent
            .post(format!("{scheme}://{authority}/{target}"))
            .header("content-type", content_type);
        for (name, value) in &self.endpoint.headers {
            request = request.header(name, value);
        }
        for (name, value) in secrets {
            request = request.header(name, hide(value.as_bytes())?);
        }
        let body = if self.gzip {
            request = request.header("content-encoding", "gzip");
            let mut encoder =
                GzEncoder::new(Vec::with_capacity(body.len() / 4), Compression::fast());
            // Writing to memory can't fail.
            encoder
                .write_all(&body)
                .and_then(|()| encoder.finish())
                .unwrap_or_default()
        } else {
            body
        };
        let answer = request
            .config()
            .timeout_global(Some(timeout))
            .build()
            .send(&body[..]);
        let answer = answer.map_err(|error| {
            let trouble = trouble(&error);
            if is_before_the_request(&error) {
                Delivery::Again(trouble, None)
            } else {
                Delivery::Failed(trouble)
            }
        })?;
        let retry_after = answer
            .headers()
            .get("retry-after")
            .and_then(|value| after(value.to_str().ok()?));
        let status = answer.status().as_u16();
        let mut body = Vec::new();
        let mut reader = answer.into_body().into_reader();
        let read = (&mut reader)
            .take(longest_answer(records) as u64)
            .read_to_end(&mut body)
            .and_then(|_| io::copy(&mut reader.take(FORGOTTEN), &mut io::sink()));
        // The complete answer is needed to know which records were taken.
        let more = read.map_err(|_| Delivery::Failed(Trouble::Answer))?;
        Ok(Answer {
            status,
            retry_after,
            records,
            body: (more == 0).then_some(body),
        })
    }
}

/// Appends a path to a URL, before the URL's query.
fn join(url: &str, path: &str) -> String {
    if path.is_empty() {
        return url.to_owned();
    }
    let (url, query) = url.split_at(url.find('?').unwrap_or(url.len()));
    let query = if path.contains('?') {
        query.replacen('?', "&", 1)
    } else {
        query.to_owned()
    };
    format!("{}{path}{query}", url.trim_end_matches('/'))
}

/// Parses the value of `Retry-After`, which is a number of seconds or a date.
fn after(value: &str) -> Option<Duration> {
    if let Ok(seconds) = value.trim().parse() {
        return Some(Duration::from_secs(seconds));
    }
    let date = httpdate::parse_http_date(value).ok()?;
    Some(date.duration_since(SystemTime::now()).unwrap_or_default())
}

/// Returns whether the error happened before the receiver could read a record. Then no record
/// can be the cause.
fn is_before_the_request(error: &ureq::Error) -> bool {
    use io::ErrorKind::{
        AddrNotAvailable, ConnectionRefused, HostUnreachable, NetworkDown, NetworkUnreachable,
    };
    match error {
        ureq::Error::Timeout(timeout) => {
            matches!(timeout, ureq::Timeout::Resolve | ureq::Timeout::Connect)
        }
        ureq::Error::Io(error) => matches!(
            error.kind(),
            AddrNotAvailable
                | ConnectionRefused
                | HostUnreachable
                | NetworkDown
                | NetworkUnreachable
        ),
        ureq::Error::HostNotFound | ureq::Error::ConnectionFailed | ureq::Error::Other(_) => true,
        error => trouble(error) == Trouble::Tls,
    }
}

fn trouble(error: &ureq::Error) -> Trouble {
    match error {
        ureq::Error::Timeout(_) => Trouble::Timeout,
        ureq::Error::Tls(_) | ureq::Error::Rustls(_) | ureq::Error::Pem(_) => Trouble::Tls,
        ureq::Error::Io(error)
            if error
                .get_ref()
                .is_some_and(|inner| inner.is::<rustls::Error>()) =>
        {
            Trouble::Tls
        }
        ureq::Error::Io(error) if error.kind() == io::ErrorKind::TimedOut => Trouble::Timeout,
        ureq::Error::Other(error) if error.is::<Forbidden>() => Trouble::Settings,
        ureq::Error::Protocol(_) | ureq::Error::LargeResponseHeader(..) => Trouble::Answer,
        _ => Trouble::Connect,
    }
}

impl Answer {
    #[cfg(feature = "otlp")]
    pub fn is_empty(&self) -> bool {
        let empty = |body: &Vec<u8>| body.trim_ascii().is_empty();
        self.body.as_ref().is_some_and(empty)
    }

    /// Returns the body as JSON, or `None` if the body is missing, isn't JSON, or seems to have
    /// many more values than an answer about this many records needs. Small values take a hundred
    /// times their length in memory.
    #[cfg(any(feature = "elasticsearch", feature = "otlp", feature = "splunk"))]
    pub fn json(&self) -> Option<serde_json::Value> {
        let body = self.body.as_ref()?;
        let starts = |byte: &&u8| matches!(byte, b'{' | b'[' | b',');
        let values = body.iter().filter(starts).count();
        if values > 1000 + 8 * self.records {
            return None;
        }
        serde_json::from_slice(body).ok()
    }

    /// Returns what the status means, for receivers whose answer has no further details.
    /// Returns `None` if the records were taken.
    pub fn failure(&self) -> Option<Delivery> {
        let again = |trouble| Some(Delivery::Again(trouble, self.retry_after));
        let failed = |trouble| Some(Delivery::Failed(trouble));
        match self.status {
            200..=299 => None,
            400 | 413 | 422 => Some(Delivery::Refused),
            // There were too many requests, the request came too early, or the receiver says
            // when it will be available again.
            425 | 429 => again(Trouble::Busy),
            500..=599 if self.retry_after.is_some() => again(Trouble::Busy),
            // The settings may be wrong, or the receiver may be down. But a filter or a proxy
            // in front of the receiver can also give these answers because of a single
            // record's content.
            300..=399 => failed(Trouble::Redirect),
            401 | 403 | 407 => failed(Trouble::Unauthorized),
            501 | 505 | 506 => failed(Trouble::Settings),
            408 | 500..=599 => failed(Trouble::Busy),
            _ => failed(Trouble::Settings),
        }
    }
}

/// Sends records as they are.
pub(crate) struct Plain {
    client: Client,
    path: &'static str,
    /// Whether the body is one JSON array. Otherwise, it has a line for each record.
    array: bool,
    json: bool,
}

impl Plain {
    pub fn new(endpoint: Endpoint, array: bool) -> Self {
        Plain {
            client: Client::new(endpoint, false),
            path: "",
            array,
            json: true,
        }
    }

    #[cfg(feature = "decision")]
    pub fn opa(endpoint: Endpoint) -> Self {
        Plain {
            client: Client::new(endpoint, true),
            path: "/logs",
            array: true,
            json: true,
        }
    }
}

impl Transport for Plain {
    fn prepare(&mut self, _: &Service, format: Format) -> Result<(), String> {
        if self.array && !format.is_json() {
            return Err("a JSON array needs a format in JSON: use `http_lines`".to_owned());
        }
        self.json = format.is_json();
        self.client.prepare()
    }

    fn send(&mut self, items: &[Item], timeout: Duration) -> Delivery {
        let mut body = Vec::with_capacity(
            items
                .iter()
                .map(|item| item.bytes().len() + 1)
                .sum::<usize>()
                + 2,
        );
        if self.array {
            body.push(b'[');
        }
        for (index, item) in items.iter().enumerate() {
            if self.array && index > 0 {
                body.push(b',');
            }
            body.extend_from_slice(item.bytes());
            if !self.array {
                body.push(b'\n');
            }
        }
        if self.array {
            body.push(b']');
        }
        let content_type = match (self.array, self.json) {
            (true, _) => "application/json",
            (false, true) => "application/x-ndjson",
            (false, false) => "text/plain; charset=utf-8",
        };
        match self
            .client
            .post(self.path, content_type, body, items.len(), timeout)
        {
            Ok(answer) => answer.failure().unwrap_or(Delivery::Taken),
            Err(delivery) => delivery,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(feature = "elasticsearch", feature = "otlp", feature = "splunk"))]
    #[test]
    fn an_answer_has_a_bound_in_memory() {
        let answer = |body: String, records| Answer {
            status: 200,
            retry_after: None,
            records,
            body: Some(body.into_bytes()),
        };
        // Each of these members takes a hundred times its length in memory.
        let small = |members: usize| format!("[{}0]", "{\"\":0},".repeat(members));
        assert!(answer(small(8000), 1).json().is_none());
        // Elasticsearch's answer about one document, with the longest name of an error.
        let error = r#"{"create":{"status":400,"error":{"type":"document_parsing_exception"}}},"#;
        for records in [1, 500, 100_000] {
            let all = format!(r#"{{"errors":true,"items":[{}0]}}"#, error.repeat(records));
            assert!(all.len() < longest_answer(records));
            assert!(answer(all, records).json().is_some(), "{records}");
        }
    }

    #[test]
    fn base64_of_rfc_4648() {
        let known = [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
        ];
        for (text, encoded) in known {
            assert_eq!(base64(text.as_bytes()), encoded);
        }
        assert_eq!(base64(&[0xfb, 0xff, 0xfe]), "+//+");
    }

    #[test]
    fn paths_and_queries() {
        assert_eq!(join("https://a/b/", "/logs"), "https://a/b/logs");
        assert_eq!(join("https://a/b?k=1", "/logs"), "https://a/b/logs?k=1");
        assert_eq!(join("https://a?k=1", "/x?y=2"), "https://a/x?y=2&k=1");
        assert_eq!(join("https://a/b?k=1", ""), "https://a/b?k=1");
    }

    #[test]
    fn retry_after() {
        assert_eq!(after("7"), Some(Duration::from_secs(7)));
        assert_eq!(after("Wed, 21 Oct 2015 07:28:00 GMT"), Some(Duration::ZERO));
        assert_eq!(after("soon"), None);
    }

    #[test]
    fn urls_that_cannot_work() {
        let prepare = |endpoint| Client::new(endpoint, false).prepare();
        for url in [
            "",
            "logs.example.com",
            "ftp://a/",
            "http://logs.example.com",
            "https://user:pw@a/",
            "http://127.evil.example/",
        ] {
            let error = prepare(Endpoint::new(url)).unwrap_err();
            assert!(
                !error.contains("pw") && !error.contains("example"),
                "{error}"
            );
        }
        for url in [
            "http://localhost:1/",
            "http://127.0.0.1/",
            "http://[::1]:80/x",
        ] {
            assert_eq!(prepare(Endpoint::new(url)), Ok(()), "{url}");
        }
        assert_eq!(
            prepare(Endpoint::new("http://logs.example.com").plain_http()),
            Ok(())
        );
        assert!(prepare(Endpoint::new("https://a/").bearer_file("/no/such/file")).is_err());
        assert!(prepare(Endpoint::new("https://a/").header("a b", "c")).is_err());
    }
}
