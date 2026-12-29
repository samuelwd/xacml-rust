//! The line to the server under test: its addresses, and one request at a time.

use std::{
    io::{Read, Write},
    net::TcpStream,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use serde_json::Value;
use ureq::{
    Agent,
    tls::{Certificate, RootCerts, TlsConfig},
};

use crate::table::Kind;

const JSON: &str = "application/json";
/// The largest answer that is read.
const MOST: u64 = 64 << 20;

/// An API of the HTTPS binding (Section 10.1, Table 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Endpoint {
    Evaluation,
    Evaluations,
    Search(Kind),
}

pub(crate) const ENDPOINTS: [Endpoint; 5] = [
    Endpoint::Evaluation,
    Endpoint::Evaluations,
    Endpoint::Search(Kind::Subject),
    Endpoint::Search(Kind::Resource),
    Endpoint::Search(Kind::Action),
];

impl Endpoint {
    pub(crate) fn path(self) -> &'static str {
        match self {
            Endpoint::Evaluation => "/access/v1/evaluation",
            Endpoint::Evaluations => "/access/v1/evaluations",
            Endpoint::Search(Kind::Subject) => "/access/v1/search/subject",
            Endpoint::Search(Kind::Resource) => "/access/v1/search/resource",
            Endpoint::Search(Kind::Action) => "/access/v1/search/action",
        }
    }

    pub(crate) fn parameter(self) -> &'static str {
        match self {
            Endpoint::Evaluation => "access_evaluation_endpoint",
            Endpoint::Evaluations => "access_evaluations_endpoint",
            Endpoint::Search(Kind::Subject) => "search_subject_endpoint",
            Endpoint::Search(Kind::Resource) => "search_resource_endpoint",
            Endpoint::Search(Kind::Action) => "search_action_endpoint",
        }
    }
}

/// An answer, as it came.
#[derive(Clone, Debug)]
pub(crate) struct Reply {
    pub(crate) status: u16,
    headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
}

impl Reply {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(own, _)| own.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub(crate) fn json(&self) -> Option<Value> {
        serde_json::from_slice(&self.body).ok()
    }

    pub(crate) fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub(crate) fn is_json(&self) -> bool {
        self.header("content-type").is_some_and(|value| {
            value
                .split(';')
                .next()
                .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("application/json"))
        })
    }
}

/// The credentials a request is sent with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Identity {
    /// Those given for the run.
    Own,
    /// None.
    Nobody,
    /// Ones that can't be right.
    Wrong,
}

pub(crate) struct Session {
    agent: Agent,
    timeout: Duration,
    ca_pem: Option<String>,
    base: String,
    /// The PDP's identifier, which its metadata is published for.
    pub(crate) identifier: String,
    headers: Vec<(String, String)>,
    pub(crate) authorization: Option<String>,
    /// The metadata's answer, or why there is none.
    pub(crate) metadata: Result<Reply, String>,
    counter: AtomicU64,
}

/// Where the metadata of `identifier` is: the well-known string goes between
/// the host and the path (Section 9.2).
pub(crate) fn metadata_url(identifier: &str) -> String {
    let start = identifier.find("://").map_or(0, |at| at + 3);
    let host_ends = identifier[start..]
        .find(['/', '?'])
        .map_or(identifier.len(), |at| start + at);
    let (host, path) = identifier.split_at(host_ends);
    let path = if path == "/" { "" } else { path };
    format!("{host}/.well-known/authzen-configuration{path}")
}

impl Session {
    pub(crate) fn open(settings: &super::Settings) -> Result<Session, String> {
        let base = settings.base_url.trim_end_matches('/').to_owned();
        if !base.starts_with("http://") && !base.starts_with("https://") {
            return Err(format!("{base} is no http or https address"));
        }
        let mut session = Session {
            agent: agent(settings.timeout, settings.ca_pem.as_deref(), 0)?,
            timeout: settings.timeout,
            ca_pem: settings.ca_pem.clone(),
            identifier: settings
                .identifier
                .clone()
                .unwrap_or_else(|| settings.base_url.clone()),
            base,
            headers: settings.headers.clone(),
            authorization: settings.authorization.clone(),
            metadata: Err("not asked for yet".to_owned()),
            counter: AtomicU64::new(1),
        };
        session.metadata = session.get(&metadata_url(&session.base));
        if let Err(why) = &session.metadata {
            return Err(format!("no answer from {}: {why}", session.base));
        }
        Ok(session)
    }

    /// The metadata's object, if there is one with status 200.
    pub(crate) fn published(&self) -> Option<Value> {
        let reply = self.metadata.as_ref().ok()?;
        (reply.status == 200).then(|| reply.json())??.into()
    }

    /// The status of a server without metadata, which Section 9 allows: there is
    /// nothing at its address. Any other status but 200 is a fault.
    pub(crate) fn unpublished(&self) -> Option<u16> {
        let status = self.metadata.as_ref().ok()?.status;
        [404, 410].contains(&status).then_some(status)
    }

    /// Where to send a request for `endpoint`: where the metadata says, the
    /// default path if there is no metadata, and nowhere if the metadata
    /// doesn't name it. An address under the PDP's identifier is taken to be
    /// under the base URL, so that a server can be tested behind its proxy.
    pub(crate) fn address(&self, endpoint: Endpoint) -> Option<String> {
        let default = format!("{}{}", self.base, endpoint.path());
        let Some(metadata) = self.published() else {
            return Some(default);
        };
        let given = metadata.get(endpoint.parameter())?.as_str()?;
        let identifier = self.identifier.trim_end_matches('/');
        Some(match given.strip_prefix(identifier) {
            Some(path) if path.starts_with('/') => format!("{}{path}", self.base),
            _ => given.to_owned(),
        })
    }

    pub(crate) fn fresh_id(&self) -> String {
        format!(
            "conformance-{}",
            self.counter.fetch_add(1, Ordering::Relaxed)
        )
    }

    fn get(&self, url: &str) -> Result<Reply, String> {
        read(self.dressed(self.agent.get(url)).call())
    }

    /// The same request by another method: GET without a body, or PUT.
    pub(crate) fn other_method(
        &self,
        endpoint: Endpoint,
        put: Option<&[u8]>,
    ) -> Result<Reply, String> {
        let url = self.known(endpoint)?;
        match put {
            None => self.get(&url),
            Some(body) => {
                let request = self.agent.put(&url).header("content-type", JSON);
                read(self.dressed(request).send(body))
            }
        }
    }

    /// A POST in chunks, without a length.
    pub(crate) fn in_chunks(&self, endpoint: Endpoint, body: &[u8]) -> Result<Reply, String> {
        let url = self.known(endpoint)?;
        let request = self.agent.post(&url).header("content-type", JSON);
        let mut body = body;
        read(
            self.dressed(request)
                .send(ureq::SendBody::from_reader(&mut body)),
        )
    }

    /// POSTs one after the other, on one connection as long as the server
    /// keeps it.
    pub(crate) fn in_a_row(
        &self,
        endpoint: Endpoint,
        bodies: &[&[u8]],
    ) -> Result<Vec<Reply>, String> {
        let url = self.known(endpoint)?;
        let agent = agent(self.timeout, self.ca_pem.as_deref(), 1)?;
        bodies
            .iter()
            .map(|body| {
                let request = agent.post(&url).header("content-type", JSON);
                read(self.dressed(request).send(*body))
            })
            .collect()
    }

    /// Connections that each send the start of a request and then nothing.
    /// `None` if the server's address is not a plain http one.
    pub(crate) fn stalled(&self, endpoint: Endpoint, count: usize) -> Option<Vec<TcpStream>> {
        let url = self.known(endpoint).ok()?;
        let (host, path) = url.strip_prefix("http://")?.split_once('/')?;
        let address = if host.contains(':') {
            host.to_owned()
        } else {
            format!("{host}:80")
        };
        let start = format!(
            "POST /{path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: {JSON}\r\nContent-Length: 500\r\n\r\n{{\"sub"
        );
        (0..count)
            .map(|_| {
                let mut stream = TcpStream::connect(&address).ok()?;
                stream.write_all(start.as_bytes()).ok()?;
                Some(stream)
            })
            .collect()
    }

    fn known(&self, endpoint: Endpoint) -> Result<String, String> {
        self.address(endpoint)
            .ok_or_else(|| "the metadata doesn't name it".to_owned())
    }

    /// With the headers of every request, and the run's own credentials.
    fn dressed<B>(&self, mut request: ureq::RequestBuilder<B>) -> ureq::RequestBuilder<B> {
        for (name, value) in &self.headers {
            request = request.header(name, value);
        }
        match &self.authorization {
            Some(value) => request.header("authorization", value),
            None => request,
        }
    }

    /// A POST of any bytes, with these headers and those of every request.
    pub(crate) fn send(
        &self,
        endpoint: Endpoint,
        identity: Identity,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<Reply, String> {
        let url = self
            .address(endpoint)
            .ok_or("the metadata doesn't name it")?;
        let mut request = self.agent.post(&url);
        for (name, value) in &self.headers {
            request = request.header(name, value);
        }
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        match (identity, &self.authorization) {
            (Identity::Own, Some(value)) => request = request.header("authorization", value),
            (Identity::Wrong, _) => {
                request = request.header("authorization", "Bearer not-a-token-of-this-server");
            }
            _ => {}
        }
        read(request.send(body))
    }
}

fn read(answer: Result<ureq::http::Response<ureq::Body>, ureq::Error>) -> Result<Reply, String> {
    let answer = answer.map_err(|error| error.to_string())?;
    let (parts, body) = answer.into_parts();
    let mut bytes = Vec::new();
    body.into_reader()
        .take(MOST)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("status {}, and then: {error}", parts.status.as_u16()))?;
    Ok(Reply {
        status: parts.status.as_u16(),
        headers: parts
            .headers
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_owned(),
                    String::from_utf8_lossy(value.as_bytes()).into_owned(),
                )
            })
            .collect(),
        body: bytes,
    })
}

fn agent(timeout: Duration, ca_pem: Option<&str>, idle: usize) -> Result<Agent, String> {
    let roots = match ca_pem {
        Some(pem) => {
            let certificate =
                Certificate::from_pem(pem.as_bytes()).map_err(|error| error.to_string())?;
            RootCerts::new_with_certs(&[certificate])
        }
        None => RootCerts::WebPki,
    };
    let tls = TlsConfig::builder()
        .root_certs(roots)
        .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .build();
    Ok(Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(0)
        .max_redirects_will_error(false)
        .proxy(None)
        .max_idle_connections(idle)
        .max_idle_connections_per_host(idle)
        .user_agent("authzen-conformance")
        .timeout_global(Some(timeout))
        .tls_config(tls)
        .build()
        .new_agent())
}

#[cfg(test)]
mod tests {
    use super::metadata_url;

    /// Section 9.2: between the host and the path, with the text's own example.
    #[test]
    fn the_well_known_string_goes_before_the_path() {
        for (identifier, expected) in [
            (
                "https://pdp.example.com",
                "https://pdp.example.com/.well-known/authzen-configuration",
            ),
            (
                "https://pdp.example.com/",
                "https://pdp.example.com/.well-known/authzen-configuration",
            ),
            (
                "https://pdp.example.com/tenant1",
                "https://pdp.example.com/.well-known/authzen-configuration/tenant1",
            ),
            (
                "https://pdp.example.com:8443/a/b",
                "https://pdp.example.com:8443/.well-known/authzen-configuration/a/b",
            ),
        ] {
            assert_eq!(metadata_url(identifier), expected);
        }
    }
}
