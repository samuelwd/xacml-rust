//! Receivers for the tests: HTTP and TLS on this machine.

use std::io::{BufRead as _, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;

use crate::common::Folder;

pub trait Stream: Read + Write + Send {}
impl<T: Read + Write + Send> Stream for T {}

/// Certificates of a private authority, as files.
pub struct Certificates {
    folder: Folder,
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
    ca: rcgen::Certificate,
}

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
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec![host.to_owned()]).unwrap();
        let certificate = params.signed_by(&key, &self.issuer).unwrap();
        std::fs::write(self.path(&format!("{name}.pem")), certificate.pem()).unwrap();
        std::fs::write(self.path(&format!("{name}.key")), key.serialize_pem()).unwrap();
    }

    /// A server with a certificate for a host, which can ask for one of the client.
    pub fn server(&self, host: &str, asks: bool) -> Arc<rustls::ServerConfig> {
        self.serve_with(
            rcgen::CertificateParams::new(vec![host.to_owned()]).unwrap(),
            asks,
        )
    }

    /// A server with a certificate that ran out long ago.
    #[allow(dead_code)]
    pub fn expired(&self, host: &str) -> Arc<rustls::ServerConfig> {
        let mut params = rcgen::CertificateParams::new(vec![host.to_owned()]).unwrap();
        (params.not_before, params.not_after) = (
            rcgen::date_time_ymd(2020, 1, 1),
            rcgen::date_time_ymd(2021, 1, 1),
        );
        self.serve_with(params, false)
    }

    fn serve_with(
        &self,
        params: rcgen::CertificateParams,
        asks: bool,
    ) -> Arc<rustls::ServerConfig> {
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = params.signed_by(&key, &self.issuer).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let builder = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider));
        let builder = builder.with_safe_default_protocol_versions().unwrap();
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

/// Listens, and gives each connection to a function on a thread of its own.
pub fn listen(
    tls: Option<Arc<rustls::ServerConfig>>,
    serve: impl Fn(Box<dyn Stream>) + Send + Sync + 'static,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let serve = Arc::new(serve);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let stream: TcpStream = stream.unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(20)))
                .unwrap();
            let (serve, tls) = (Arc::clone(&serve), tls.clone());
            std::thread::spawn(move || match tls {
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

#[derive(Debug, Clone)]
pub struct Request {
    pub path: String,
    pub headers: Vec<(String, String)>,
    /// Without its gzip.
    pub body: String,
}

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

pub enum Reply {
    Status(u16, &'static str, String),
    /// Bytes as they are, and an end.
    Raw(&'static str),
    /// Closes without an answer.
    Break,
    Hang,
}

pub fn ok(body: impl ToString) -> Reply {
    Reply::Status(200, "", body.to_string())
}

/// An HTTP server that notes its requests.
#[derive(Clone)]
pub struct Http {
    pub address: SocketAddr,
    seen: Arc<Mutex<Vec<Request>>>,
}

impl Http {
    /// `reply` gets the number of the request, from 0, and the request.
    pub fn new(
        tls: Option<Arc<rustls::ServerConfig>>,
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
