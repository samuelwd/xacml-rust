//! The metadata of a PDP (section 9): its identifier, the document, and the
//! location of the document.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use serde::Serialize;
use serde_json::{Map, Value};

use crate::json::{self, DEFAULT_MAX_DEPTH, DEFAULT_MAX_VALUES};
use crate::read::{self, Object, Path};
use crate::{Api, ParseError, ParseErrorCode};

const WELL_KNOWN: &str = "/.well-known/authzen-configuration";

/// The URLs that are accepted besides `https` URLs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Scheme {
    /// Only `https`, as the specification requires.
    #[default]
    HttpsOnly,
    /// Also `http` to `localhost`, `127.0.0.0/8`, and `[::1]`, for tests and
    /// for a PDP on the same machine.
    HttpOnLoopback,
}

/// The identifier of a PDP, `policy_decision_point` in its metadata
/// ([section 9.1.1]): an `https` URL without a query or a fragment.
/// [`Scheme::HttpOnLoopback`] also allows `http` for the loopback interface.
///
/// Two identifiers are equal only if their text is identical.
///
/// ```
/// use authzen_rust::PdpIdentifier;
///
/// let pdp: PdpIdentifier = "https://pdp.example.com/tenant1".parse().unwrap();
/// assert_eq!(pdp.metadata_url(), "https://pdp.example.com/.well-known/authzen-configuration/tenant1");
/// ```
///
/// [section 9.1.1]: https://openid.net/specs/authorization-api-1_0.html#section-9.1.1
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PdpIdentifier {
    url: String,
    /// The index in `url` at which the path begins.
    path: usize,
}

/// The reason why a URL isn't accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidUrl(&'static str);

impl fmt::Display for InvalidUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid URL: {}", self.0)
    }
}

impl std::error::Error for InvalidUrl {}

/// Checks a URL, and returns the index at which its path begins. A user name or
/// password is an error, because it would appear in metadata, errors, and logs.
/// Characters and path segments that URL libraries rewrite are errors too.
fn check_url(url: &str, scheme: Scheme) -> Result<usize, InvalidUrl> {
    let err = |why| Err(InvalidUrl(why));
    let (start, secure) = match (url.strip_prefix("https://"), url.strip_prefix("http://")) {
        (Some(_), _) => (8, true),
        (_, Some(_)) => (7, false),
        _ => return err("the scheme must be https"),
    };
    if url.contains('#') {
        return err("a fragment isn't allowed");
    }
    let unreserved = |b: u8| b.is_ascii_alphanumeric() || b"-._~:/?@!$&'()*+,;=%[]".contains(&b);
    if !url.bytes().all(unreserved) {
        return err("a character must be percent-encoded, or a host must be in Punycode");
    }
    let end = url[start..]
        .find(['/', '?'])
        .map_or(url.len(), |at| start + at);
    let authority = &url[start..end];
    if authority.contains('@') {
        return err("a user name or password isn't allowed");
    }
    // A colon before the closing bracket is part of an IPv6 address, not the
    // start of a port.
    let (host, port) = match authority.rfind(':') {
        Some(at) if !authority[at..].contains(']') => {
            (&authority[..at], Some(&authority[at + 1..]))
        }
        _ => (authority, None),
    };
    if port.is_some_and(|port| {
        port.parse::<u16>().is_err() || port.starts_with('+') || port.parse() == Ok(0_u16)
    }) {
        return err("the port isn't valid");
    }
    let v6 = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .map(str::parse::<Ipv6Addr>);
    let named = !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b));
    if !(named || matches!(v6, Some(Ok(_)))) {
        return err("the host isn't valid");
    }
    if !secure {
        let loopback = host == "localhost"
            || host.parse::<Ipv4Addr>().is_ok_and(|ip| ip.is_loopback())
            || matches!(v6, Some(Ok(Ipv6Addr::LOCALHOST)));
        if scheme != Scheme::HttpOnLoopback || !loopback {
            return err("the scheme must be https");
        }
    }
    let path = url[end..].split('?').next().unwrap_or_default();
    let dots = |segment: &str| {
        matches!(
            segment.to_ascii_lowercase().replace("%2e", ".").as_str(),
            "." | ".."
        )
    };
    if path.split('/').any(dots) || path.contains(['[', ']']) {
        return err("the path isn't normalized");
    }
    Ok(end)
}

/// Returns the scheme, host, and port of a URL that passed [`check_url`]. The
/// result is in lowercase and without a default port, so that two origins can
/// be compared as text. Two spellings of the same IPv6 address count as
/// different origins.
#[cfg(feature = "client")]
pub(crate) fn origin(url: &str) -> String {
    let start = url.find("://").map_or(0, |at| at + 3);
    let end = url[start..]
        .find(['/', '?'])
        .map_or(url.len(), |at| start + at);
    let origin = url[..end].to_ascii_lowercase();
    let default = if origin.starts_with("https:") {
        ":443"
    } else {
        ":80"
    };
    origin
        .strip_suffix(default)
        .map(str::to_string)
        .unwrap_or(origin)
}

impl PdpIdentifier {
    /// Checks an identifier. [`str::parse`] does the same check with
    /// [`Scheme::HttpsOnly`].
    pub fn new(url: impl Into<String>, scheme: Scheme) -> Result<PdpIdentifier, InvalidUrl> {
        let url = url.into();
        let path = check_url(&url, scheme)?;
        if url.contains('?') {
            return Err(InvalidUrl("a query isn't allowed"));
        }
        Ok(PdpIdentifier { url, path })
    }

    /// Returns the identifier exactly as it was given.
    pub fn as_str(&self) -> &str {
        &self.url
    }

    /// Returns the path without a slash at the end. The path of
    /// `https://pdp.example.com/` is empty.
    pub fn path(&self) -> &str {
        self.url[self.path..].trim_end_matches('/')
    }

    /// Returns the path of the metadata document ([section 9.2]): the
    /// well-known string, followed by the path of the identifier. If that path
    /// is only `/`, it is omitted.
    ///
    /// [section 9.2]: https://openid.net/specs/authorization-api-1_0.html#section-9.2
    pub fn metadata_path(&self) -> String {
        let path = &self.url[self.path..];
        format!("{WELL_KNOWN}{}", if path == "/" { "" } else { path })
    }

    /// Returns the URL of the metadata document.
    pub fn metadata_url(&self) -> String {
        format!("{}{}", &self.url[..self.path], self.metadata_path())
    }

    /// Returns the URL of an API at its default path ([section 10.1]).
    ///
    /// [section 10.1]: https://openid.net/specs/authorization-api-1_0.html#section-10.1
    pub fn default_endpoint(&self, api: Api) -> String {
        format!(
            "{}{}{}",
            &self.url[..self.path],
            self.path(),
            api.default_path()
        )
    }
}

impl std::str::FromStr for PdpIdentifier {
    type Err = InvalidUrl;

    fn from_str(url: &str) -> Result<PdpIdentifier, InvalidUrl> {
        PdpIdentifier::new(url, Scheme::HttpsOnly)
    }
}

impl fmt::Display for PdpIdentifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.url)
    }
}

impl fmt::Debug for PdpIdentifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PdpIdentifier({:?})", self.url)
    }
}

/// The metadata document ([section 9.1]).
///
/// [`from_slice`](Self::from_slice) checks the form of the document.
/// [`validate`](Self::validate) checks that the document belongs to the PDP
/// that you requested it from. Neither function verifies
/// [`signed_metadata`](Self::signed_metadata). The client does both checks, and
/// rejects a document with `signed_metadata` unless you give it the keys to
/// verify the signature or set it to ignore the member.
///
/// [section 9.1]: https://openid.net/specs/authorization-api-1_0.html#section-9.1
#[derive(Debug, Clone, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Metadata {
    /// The identifier of the PDP.
    pub policy_decision_point: String,
    /// The URL of the Access Evaluation API.
    pub access_evaluation_endpoint: String,
    /// The URL of the Access Evaluations API, if the PDP has it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_evaluations_endpoint: Option<String>,
    /// The URL of the Subject Search API, if the PDP has it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub search_subject_endpoint: Option<String>,
    /// The URL of the Resource Search API, if the PDP has it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub search_resource_endpoint: Option<String>,
    /// The URL of the Action Search API, if the PDP has it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub search_action_endpoint: Option<String>,
    /// The URNs of the PDP's capabilities.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
    /// A JWT with these parameters as claims.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signed_metadata: Option<String>,
}

impl Metadata {
    /// Returns the metadata of a PDP that has these APIs at their default
    /// paths. The Access Evaluation API is always included, because the
    /// specification requires its endpoint.
    pub fn new(identifier: &PdpIdentifier, apis: &[Api]) -> Metadata {
        let endpoint = |api: Api| {
            apis.contains(&api)
                .then(|| identifier.default_endpoint(api))
        };
        Metadata {
            policy_decision_point: identifier.as_str().to_string(),
            access_evaluation_endpoint: identifier.default_endpoint(Api::Evaluation),
            access_evaluations_endpoint: endpoint(Api::Evaluations),
            search_subject_endpoint: endpoint(Api::SubjectSearch),
            search_resource_endpoint: endpoint(Api::ResourceSearch),
            search_action_endpoint: endpoint(Api::ActionSearch),
            capabilities: Vec::new(),
            signed_metadata: None,
        }
    }

    /// Parses a metadata document with [`json::parse`].
    pub fn from_slice(document: &[u8]) -> Result<Metadata, ParseError> {
        let document = read::object(
            json::parse(document, DEFAULT_MAX_DEPTH, DEFAULT_MAX_VALUES)?,
            Path::Root,
        )?;
        Metadata::from_members(document)
    }

    /// Reads the parameters, and ignores unknown ones (section 9.2.2).
    pub(crate) fn from_members(members: Map<String, Value>) -> Result<Metadata, ParseError> {
        let mut object = Object::new(Value::Object(members), Path::Root)?;
        Ok(Metadata {
            policy_decision_point: object.required("policy_decision_point", read::identifier)?,
            access_evaluation_endpoint: object
                .required("access_evaluation_endpoint", read::identifier)?,
            access_evaluations_endpoint: object
                .optional("access_evaluations_endpoint", read::identifier)?,
            search_subject_endpoint: object
                .optional("search_subject_endpoint", read::identifier)?,
            search_resource_endpoint: object
                .optional("search_resource_endpoint", read::identifier)?,
            search_action_endpoint: object.optional("search_action_endpoint", read::identifier)?,
            capabilities: object
                .optional("capabilities", read_strings)?
                .unwrap_or_default(),
            signed_metadata: object.optional("signed_metadata", read::identifier)?,
        })
    }

    /// Returns the URL of an API, or `None` if the PDP doesn't have the API.
    pub fn endpoint(&self, api: Api) -> Option<&str> {
        match api {
            Api::Evaluation => Some(&self.access_evaluation_endpoint),
            Api::Evaluations => self.access_evaluations_endpoint.as_deref(),
            Api::SubjectSearch => self.search_subject_endpoint.as_deref(),
            Api::ResourceSearch => self.search_resource_endpoint.as_deref(),
            Api::ActionSearch => self.search_action_endpoint.as_deref(),
        }
    }

    /// Checks that `policy_decision_point` is exactly the identifier for which
    /// the document was requested ([section 9.2.3]), and that `scheme` allows
    /// the URL of every endpoint. Don't use a document that fails this check.
    ///
    /// [section 9.2.3]: https://openid.net/specs/authorization-api-1_0.html#section-9.2.3
    pub fn validate(&self, identifier: &PdpIdentifier, scheme: Scheme) -> Result<(), ParseError> {
        let error = |name| Err(Path::Member(&Path::Root, name).error(ParseErrorCode::Inconsistent));
        if self.policy_decision_point != identifier.as_str() {
            return error("policy_decision_point");
        }
        for (api, name) in [
            (Api::Evaluation, "access_evaluation_endpoint"),
            (Api::Evaluations, "access_evaluations_endpoint"),
            (Api::SubjectSearch, "search_subject_endpoint"),
            (Api::ResourceSearch, "search_resource_endpoint"),
            (Api::ActionSearch, "search_action_endpoint"),
        ] {
            if self
                .endpoint(api)
                .is_some_and(|url| check_url(url, scheme).is_err())
            {
                return error(name);
            }
        }
        Ok(())
    }
}

fn read_strings(value: Value, path: Path<'_>) -> Result<Vec<String>, ParseError> {
    let items = read::array(value, path)?;
    items
        .into_iter()
        .enumerate()
        .map(|(index, item)| read::string(item, Path::Item(&path, index)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(url: &str) -> PdpIdentifier {
        url.parse().expect(url)
    }

    #[test]
    fn the_well_known_string_goes_between_the_host_and_the_path() {
        for (identifier, metadata, evaluation) in [
            (
                "https://pdp.example.com",
                "https://pdp.example.com/.well-known/authzen-configuration",
                "https://pdp.example.com/access/v1/evaluation",
            ),
            (
                "https://pdp.example.com/",
                "https://pdp.example.com/.well-known/authzen-configuration",
                "https://pdp.example.com/access/v1/evaluation",
            ),
            (
                "https://pdp.example.com:8443/tenant1",
                "https://pdp.example.com:8443/.well-known/authzen-configuration/tenant1",
                "https://pdp.example.com:8443/tenant1/access/v1/evaluation",
            ),
            (
                "https://[2001:db8::1]/a/b/",
                "https://[2001:db8::1]/.well-known/authzen-configuration/a/b/",
                "https://[2001:db8::1]/a/b/access/v1/evaluation",
            ),
        ] {
            let pdp = parse(identifier);
            assert_eq!(pdp.metadata_url(), metadata);
            assert_eq!(pdp.default_endpoint(Api::Evaluation), evaluation);
            assert_eq!(pdp.to_string(), identifier);
        }
    }

    #[test]
    fn identifiers_that_aren_t_plain_https_urls_are_refused() {
        for url in [
            "",
            "pdp.example.com",
            "http://pdp.example.com",
            "HTTPS://pdp.example.com",
            "ftp://pdp.example.com",
            "https://",
            "https:///path",
            "https://?a=1",
            "https://pdp.example.com?a=1",
            "https://pdp.example.com/#f",
            "https://pdp.example.com/#",
            "https://user:pw@pdp.example.com",
            "https://user@pdp.example.com",
            "https://a b",
            "https://a\\b",
            "https://a/\n",
            "https://pdp.example.com:",
            "https://pdp.example.com:0",
            "https://pdp.example.com:65536",
            "https://pdp.example.com:+443",
            "https://[::1",
            "https://[zz]",
            "https://ex%41mple.com",
            "https://bücher.example",
            "https://a/b/../c",
            "https://a/%2E%2e/c",
            "https://a/./c",
        ] {
            assert!(url.parse::<PdpIdentifier>().is_err(), "{url}");
        }
    }

    #[test]
    fn http_is_for_the_loopback_interface_and_only_when_asked_for() {
        for url in [
            "http://localhost:8080",
            "http://127.0.0.1:1/x",
            "http://127.9.9.9",
            "http://[::1]:80",
            "https://a.example",
        ] {
            assert!(
                PdpIdentifier::new(url, Scheme::HttpOnLoopback).is_ok(),
                "{url}"
            );
        }
        for url in [
            "http://pdp.example.com",
            "http://localhost.example.com",
            "http://127.0.0.1.example.com",
            "http://0x7f.1",
            "http://127.1",
            "http://10.0.0.1",
            "http://[::2]",
            "http://localhost@evil.example",
        ] {
            assert!(
                PdpIdentifier::new(url, Scheme::HttpOnLoopback).is_err(),
                "{url}"
            );
        }
        assert!("http://localhost".parse::<PdpIdentifier>().is_err());
    }

    #[test]
    fn the_document_names_only_the_apis_that_are_there() {
        let pdp = parse("https://pdp.example.com");
        let metadata = Metadata::new(&pdp, &[Api::Evaluations, Api::SubjectSearch]);
        assert_eq!(
            serde_json::to_value(&metadata).unwrap(),
            serde_json::json!({
                "policy_decision_point": "https://pdp.example.com",
                "access_evaluation_endpoint": "https://pdp.example.com/access/v1/evaluation",
                "access_evaluations_endpoint": "https://pdp.example.com/access/v1/evaluations",
                "search_subject_endpoint": "https://pdp.example.com/access/v1/search/subject",
            })
        );
        let text = serde_json::to_vec(&metadata).unwrap();
        assert_eq!(Metadata::from_slice(&text).unwrap(), metadata);
    }

    #[test]
    fn a_document_is_valid_only_for_the_identifier_it_names() {
        let pdp = parse("https://pdp.example.com");
        let good = Metadata::new(&pdp, Api::ALL);
        assert!(good.validate(&pdp, Scheme::HttpsOnly).is_ok());
        for other in [
            "https://pdp.example.com/",
            "https://PDP.example.com",
            "https://pdp.example.com:443",
        ] {
            let error = good.validate(&parse(other), Scheme::HttpsOnly).unwrap_err();
            assert_eq!(error.path(), "policy_decision_point");
        }
        for url in [
            "http://pdp.example.com/x",
            "/access/v1/evaluation",
            "javascript:x",
            "https://u:p@pdp.example.com/",
        ] {
            let bad = Metadata {
                search_action_endpoint: Some(url.to_string()),
                ..good.clone()
            };
            let error = bad.validate(&pdp, Scheme::HttpsOnly).unwrap_err();
            assert_eq!(error.path(), "search_action_endpoint", "{url}");
        }
    }

    #[test]
    fn documents_with_a_wrong_or_missing_parameter_are_refused() {
        let text = |members: &str| {
            format!(
                r#"{{"policy_decision_point":"https://a","access_evaluation_endpoint":"https://a/e"{members}}}"#
            )
        };
        assert!(
            Metadata::from_slice(text(r#","unknown":1,"capabilities":["urn:x"]"#).as_bytes())
                .is_ok()
        );
        // `null` is the same as absent.
        let null = r#","search_subject_endpoint":null,"capabilities":null,"signed_metadata":null"#;
        assert_eq!(
            Metadata::from_slice(text(null).as_bytes()),
            Metadata::from_slice(text("").as_bytes())
        );
        for members in [
            r#","capabilities":"urn:x""#,
            r#","capabilities":[1]"#,
            r#","search_subject_endpoint":"""#,
            r#","signed_metadata":{}"#,
            r#","policy_decision_point":"https://b""#,
        ] {
            assert!(
                Metadata::from_slice(text(members).as_bytes()).is_err(),
                "{members}"
            );
        }
        for document in [
            r#"{"policy_decision_point":"https://a"}"#,
            r#"{"access_evaluation_endpoint":"https://a"}"#,
            r#"{"policy_decision_point":null,"access_evaluation_endpoint":"https://a"}"#,
            "[]",
        ] {
            assert!(
                Metadata::from_slice(document.as_bytes()).is_err(),
                "{document}"
            );
        }
    }

    #[cfg(feature = "client")]
    #[test]
    fn origins_compare_without_case_and_default_ports() {
        assert_eq!(
            origin("https://PDP.example.com:443/x?y"),
            "https://pdp.example.com"
        );
        assert_eq!(origin("https://pdp.example.com"), "https://pdp.example.com");
        assert_eq!(origin("http://127.0.0.1:80"), "http://127.0.0.1");
        assert_ne!(
            origin("https://pdp.example.com:8443/x"),
            origin("https://pdp.example.com/x")
        );
    }
}
