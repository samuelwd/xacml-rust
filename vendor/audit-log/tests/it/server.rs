//! Receivers for the tests: TCP, TLS, and HTTP on this machine, and logs that send to them.
//! The TLS and HTTP receivers are only built with the features for them.

#[cfg(feature = "http")]
use std::io::{BufRead as _, BufReader};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
#[cfg(any(feature = "http", feature = "syslog-tls"))]
use std::path::PathBuf;
use std::sync::Arc;
#[cfg(feature = "http")]
use std::sync::Mutex;
use std::time::Duration;

use audit_log::{AuditLog, Destination, Service};
use serde_json::Value;

#[cfg(any(feature = "http", feature = "syslog-tls"))]
use crate::common::Folder;
use crate::common::{LONG, catalog, event};

pub trait Stream: Read + Write + Send {}
impl<T: Read + Write + Send> Stream for T {}

/// The TLS settings of a receiver. Without a TLS feature, the type has no value.
#[cfg(any(feature = "http", feature = "syslog-tls"))]
pub type Tls = Arc<rustls::ServerConfig>;
#[cfg(not(any(feature = "http", feature = "syslog-tls")))]
pub type Tls = std::convert::Infallible;

/// The algorithms and the versions of TLS that a server has.
#[cfg(any(feature = "http", feature = "syslog-tls"))]
pub type Only = (
    rustls::crypto::CryptoProvider,
    &'static [&'static rustls::SupportedProtocolVersion],
);

/// Sets short retry delays, and lingers for 100 ms so that waiting records go in one batch.
pub fn quick(destination: Destination) -> Destination {
    let short = Duration::from_millis(2);
    destination
        .linger(Duration::from_millis(100))
        .retry(short, short * 4)
}

pub fn start(destination: Destination) -> AuditLog {
    start_as_it_is(quick(destination))
}

/// Starts a log that waits up to 30 seconds for a batch of `records` records (1 MiB at
/// most).
pub fn start_batch(destination: Destination, records: usize) -> AuditLog {
    start_as_it_is(quick(destination).batch(records, 1 << 20).linger(LONG))
}

fn start_as_it_is(destination: Destination) -> AuditLog {
    let service = Service::new("doors", "1.2.3")
        .host("node-1")
        .instance("pod-7")
        .label("region", "eu-1");
    AuditLog::builder(service)
        .catalog(catalog())
        .to(destination)
        .start()
        .unwrap()
}

pub fn give(log: &AuditLog, count: i64) {
    for number in 0..count {
        log.logger().record(event(number)).unwrap();
    }
}

pub fn numbers<'v>(records: impl IntoIterator<Item = &'v Value>) -> Vec<i64> {
    records
        .into_iter()
        .map(|record| record["details"]["number"].as_i64().unwrap())
        .collect()
}

/// The certificates of a private authority, stored as files.
#[cfg(any(feature = "http", feature = "syslog-tls"))]
pub struct Certificates {
    folder: Folder,
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
    ca: rcgen::Certificate,
}

#[cfg(any(feature = "http", feature = "syslog-tls"))]
impl Certificates {
    pub fn new() -> Self {
        let folder = Folder::new();
        let mut params = rcgen::CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = rcgen::KeyPair::generate().unwrap();
        let ca = params.self_signed(&key).unwrap();
        std::fs::write(folder.path("ca.pem"), ca.pem()).unwrap();
        Certificates {
            folder,
            issuer: rcgen::Issuer::new(params, key),
            ca,
        }
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.folder.path(name)
    }

    /// Writes `<name>.pem` and `<name>.key`.
    pub fn issue(&self, name: &str, host: &str) {
        self.issue_for(name, host, &rcgen::KeyPair::generate().unwrap());
    }

    /// Writes `<name>.pem` and `<name>.key` for this key.
    pub fn issue_for(&self, name: &str, host: &str, key: &rcgen::KeyPair) {
        let mut params = rcgen::CertificateParams::new(vec![host.to_owned()]).unwrap();
        // The default name is also that of the authority, so OpenSSL would take the certificate
        // for a self-signed one.
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, host);
        let certificate = params.signed_by(key, &self.issuer).unwrap();
        std::fs::write(self.path(&format!("{name}.pem")), certificate.pem()).unwrap();
        std::fs::write(self.path(&format!("{name}.key")), key.serialize_pem()).unwrap();
    }

    /// Returns the settings of a server with a certificate for a host. With `asks`, the
    /// server requires a client certificate.
    pub fn server(&self, host: &str, asks: bool) -> Arc<rustls::ServerConfig> {
        self.serve_with(
            rcgen::CertificateParams::new(vec![host.to_owned()]).unwrap(),
            &rcgen::KeyPair::generate().unwrap(),
            asks,
            (
                rustls::crypto::aws_lc_rs::default_provider(),
                rustls::ALL_VERSIONS,
            ),
        )
    }

    /// Returns the settings of a server for `localhost` with this key, and with only these
    /// algorithms and versions of TLS.
    #[cfg(all(feature = "http", feature = "syslog-tls"))]
    pub fn server_with(&self, key: &rcgen::KeyPair, asks: bool, only: Only) -> Tls {
        let params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]);
        self.serve_with(params.unwrap(), key, asks, only)
    }

    /// Returns the settings of a server with an expired certificate.
    #[allow(dead_code)]
    pub fn expired(&self, host: &str) -> Arc<rustls::ServerConfig> {
        let mut params = rcgen::CertificateParams::new(vec![host.to_owned()]).unwrap();
        (params.not_before, params.not_after) = (
            rcgen::date_time_ymd(2020, 1, 1),
            rcgen::date_time_ymd(2021, 1, 1),
        );
        let key = rcgen::KeyPair::generate().unwrap();
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        self.serve_with(params, &key, false, (provider, rustls::ALL_VERSIONS))
    }

    fn serve_with(
        &self,
        params: rcgen::CertificateParams,
        key: &rcgen::KeyPair,
        asks: bool,
        (provider, versions): Only,
    ) -> Arc<rustls::ServerConfig> {
        let certificate = params.signed_by(key, &self.issuer).unwrap();
        let provider = Arc::new(provider);
        let builder = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider));
        let builder = builder.with_protocol_versions(versions).unwrap();
        let builder = if asks {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(self.ca.der().clone()).unwrap();
            let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(roots),
                provider,
            )
            .build();
            builder.with_client_cert_verifier(verifier.unwrap())
        } else {
            builder.with_no_client_auth()
        };
        let key = rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der()).unwrap();
        Arc::new(
            builder
                .with_single_cert(vec![certificate.der().clone()], key)
                .unwrap(),
        )
    }
}

/// Listens on a free port of 127.0.0.1. Skips a port on which another program listens at `::1`,
/// because senders to `localhost` try `::1` first and would reach that program.
pub fn bind() -> TcpListener {
    loop {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        if TcpStream::connect(("::1", port)).is_err() {
            return listener;
        }
    }
}

/// Listens on a free port, and calls a function for each connection in a new thread.
pub fn listen(
    tls: Option<Tls>,
    serve: impl Fn(Box<dyn Stream>) + Send + Sync + 'static,
) -> SocketAddr {
    let listener = bind();
    let address = listener.local_addr().unwrap();
    let serve = Arc::new(serve);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let stream: TcpStream = stream.unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(20)))
                .unwrap();
            #[allow(
                clippy::clone_on_copy,
                reason = "without TLS there is nothing to clone"
            )]
            let (serve, tls) = (Arc::clone(&serve), tls.clone());
            std::thread::spawn(move || match tls {
                #[cfg(not(any(feature = "http", feature = "syslog-tls")))]
                Some(none) => match none {},
                #[cfg(any(feature = "http", feature = "syslog-tls"))]
                Some(config) => {
                    let connection = rustls::ServerConnection::new(config).unwrap();
                    serve(Box::new(rustls::StreamOwned::new(connection, stream)));
                }
                None => serve(Box::new(stream)),
            });
        }
    });
    address
}

#[cfg(feature = "http")]
#[derive(Debug, Clone)]
pub struct Request {
    pub path: String,
    pub headers: Vec<(String, String)>,
    /// The body as text, decompressed if it was sent with gzip.
    pub body: String,
}

#[cfg(feature = "http")]
impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(found, _)| found == name)
            .map(|(_, value)| value.as_str())
    }

    pub fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap()
    }
}

#[cfg(feature = "http")]
pub enum Reply {
    Status(u16, &'static str, String),
    /// Sends these bytes unchanged, and closes the connection.
    Raw(&'static str),
    /// Closes the connection without an answer.
    Break,
    Hang,
}

#[cfg(feature = "http")]
pub fn ok(body: impl ToString) -> Reply {
    Reply::Status(200, "", body.to_string())
}

/// An HTTP server that stores its requests.
#[cfg(feature = "http")]
#[derive(Clone)]
pub struct Http {
    pub address: SocketAddr,
    seen: Arc<Mutex<Vec<Request>>>,
}

#[cfg(feature = "http")]
impl Http {
    /// Starts a server. `reply` gets the number of the request, from 0, and the request.
    pub fn new(
        tls: Option<Tls>,
        reply: impl FnMut(usize, &Request) -> Reply + Send + 'static,
    ) -> Self {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (notes, reply) = (Arc::clone(&seen), Mutex::new(reply));
        let address = listen(tls, move |stream| {
            let mut stream = BufReader::new(stream);
            while let Some(request) = read(&mut stream) {
                let number = {
                    let mut notes = notes.lock().unwrap();
                    notes.push(request.clone());
                    notes.len() - 1
                };
                let answer = (reply.lock().unwrap())(number, &request);
                let text = match answer {
                    Reply::Status(status, headers, body) => {
                        format!(
                            "HTTP/1.1 {status} X\r\ncontent-length: {}\r\n{headers}\r\n{body}",
                            body.len()
                        )
                    }
                    Reply::Raw(text) => {
                        let _ = stream.get_mut().write_all(text.as_bytes());
                        return;
                    }
                    Reply::Break => return,
                    Reply::Hang => {
                        std::thread::sleep(Duration::from_secs(5));
                        return;
                    }
                };
                if stream
                    .get_mut()
                    .write_all(text.as_bytes())
                    .and_then(|()| stream.get_mut().flush())
                    .is_err()
                {
                    return;
                }
            }
        });
        Http { address, seen }
    }

    pub fn url(&self, scheme: &str) -> String {
        format!("{scheme}://localhost:{}", self.address.port())
    }

    pub fn seen(&self) -> Vec<Request> {
        self.seen.lock().unwrap().clone()
    }
}

#[cfg(feature = "http")]
fn read(stream: &mut BufReader<Box<dyn Stream>>) -> Option<Request> {
    let mut line = String::new();
    stream.read_line(&mut line).ok().filter(|read| *read > 0)?;
    let path = line.split(' ').nth(1)?.to_owned();
    let mut headers = Vec::new();
    loop {
        line.clear();
        stream.read_line(&mut line).ok()?;
        let Some((name, value)) = line.trim_end().split_once(": ") else {
            break;
        };
        headers.push((name.to_ascii_lowercase(), value.to_owned()));
    }
    let find = |name: &str| {
        headers
            .iter()
            .find(|(found, _)| found == name)
            .map(|(_, value)| value.clone())
    };
    let mut body = vec![0; find("content-length").map_or(0, |length| length.parse().unwrap())];
    stream.read_exact(&mut body).ok()?;
    let body = if find("content-encoding").as_deref() == Some("gzip") {
        let mut text = String::new();
        flate2::read::GzDecoder::new(&body[..])
            .read_to_string(&mut text)
            .unwrap();
        text
    } else {
        String::from_utf8(body).unwrap()
    };
    Some(Request {
        path,
        headers,
        body,
    })
}
