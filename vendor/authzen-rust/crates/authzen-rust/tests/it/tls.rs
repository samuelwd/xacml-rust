//! Server and client certificates.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use authzen_rust::client::{Client, ErrorKind};
use authzen_rust::{Action, EvaluationRequest, Resource, Subject};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use tokio_rustls::rustls::server::WebPkiClientVerifier;
use tokio_rustls::rustls::{RootCertStore, ServerConfig};

use crate::wire::{Reply, Seen, Wire, ok, serve};

struct Authority(CertifiedIssuer<'static, KeyPair>);

struct Leaf {
    pem: String,
    der: CertificateDer<'static>,
    key: KeyPair,
}

impl Authority {
    fn new() -> Authority {
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        Authority(CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap())
    }

    fn pem(&self) -> String {
        self.0.pem()
    }

    fn issue(&self, name: &str) -> Leaf {
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec![name.to_string()])
            .unwrap()
            .signed_by(&key, &self.0)
            .unwrap();
        Leaf {
            pem: cert.pem(),
            der: cert.der().clone(),
            key,
        }
    }
}

/// A PDP that permits everything to a PEP with a certificate of `clients`.
async fn start(server: Leaf, clients: Option<&Authority>) -> String {
    start_with(server, clients, |_| ok(r#"{"decision":true}"#)).await
}

async fn start_with(
    server: Leaf,
    clients: Option<&Authority>,
    script: impl Fn(&Seen) -> Reply + Send + Sync + 'static,
) -> String {
    let script: Arc<dyn Fn(&Seen) -> Reply + Send + Sync> = Arc::new(script);
    let acceptor = acceptor(server, clients, &[]);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "https://localhost:{}",
        listener.local_addr().unwrap().port()
    );
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let (acceptor, script) = (acceptor.clone(), script.clone());
            tokio::spawn(async move {
                if let Ok(stream) = acceptor.accept(stream).await {
                    serve(stream, 0, script, Arc::new(Mutex::new(Vec::new()))).await;
                }
            });
        }
    });
    url
}

/// TLS with this certificate, and these protocols (ALPN).
fn acceptor(server: Leaf, clients: Option<&Authority>, protocols: &[&[u8]]) -> TlsAcceptor {
    let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
    let config = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap();
    let config = match clients {
        None => config.with_no_client_auth(),
        Some(authority) => {
            let mut roots = RootCertStore::empty();
            roots.add(authority.0.der().clone()).unwrap();
            let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider);
            config.with_client_cert_verifier(verifier.build().unwrap())
        }
    };
    let key = PrivatePkcs8KeyDer::from(server.key.serialize_der());
    let mut config = config
        .with_single_cert(vec![server.der], key.into())
        .unwrap();
    config.alpn_protocols = protocols.iter().map(|name| name.to_vec()).collect();
    TlsAcceptor::from(Arc::new(config))
}

fn ask() -> EvaluationRequest {
    EvaluationRequest::new(
        Subject::new("user", "alice"),
        Action::new("read"),
        Resource::new("document", "1"),
    )
}

async fn result(builder: authzen_rust::client::ClientBuilder) -> Option<ErrorKind> {
    builder
        .build()
        .unwrap()
        .evaluate(&ask())
        .await
        .err()
        .map(|error| error.kind().clone())
}

#[tokio::test]
async fn the_certificate_of_the_pdp_is_checked() {
    let authority = Authority::new();
    let url = start(authority.issue("localhost"), None).await;
    assert_eq!(
        result(Client::builder(&url).only_root_certificates_pem(authority.pem())).await,
        None
    );
    assert_eq!(
        result(Client::builder(&url).add_root_certificates_pem(authority.pem())).await,
        None
    );
    let another = Authority::new();
    let untrusted = Client::builder(&url).only_root_certificates_pem(another.pem());
    let error = untrusted.build().unwrap().evaluate(&ask()).await;
    let error = error.unwrap_err();
    assert_eq!(*error.kind(), ErrorKind::Connect);
    assert!(format!("{error:?}").contains("certificate"), "{error:?}");
    assert_eq!(
        result(Client::builder(&url)).await,
        Some(ErrorKind::Connect)
    );

    let url = start(authority.issue("pdp.example.com"), None).await;
    let wrong_name = Client::builder(&url).only_root_certificates_pem(authority.pem());
    assert_eq!(result(wrong_name).await, Some(ErrorKind::Connect));
}

#[tokio::test]
async fn a_client_certificate_authenticates_the_pep() {
    let (authority, clients) = (Authority::new(), Authority::new());
    let url = start(authority.issue("localhost"), Some(&clients)).await;
    let builder = || Client::builder(&url).only_root_certificates_pem(authority.pem());
    let pep = |leaf: Leaf| format!("{}{}", leaf.key.serialize_pem(), leaf.pem);
    assert_eq!(
        result(builder().client_certificate_pem(pep(clients.issue("pep")))).await,
        None
    );
    assert!(result(builder()).await.is_some());
    assert!(
        result(builder().client_certificate_pem(pep(authority.issue("pep"))))
            .await
            .is_some()
    );
}

const ROLE: &str = "AUTHZEN_RUST_TEST_ROLE";

/// Runs a test again in a process with these variables, where `ROLE` tells it
/// what to do. They are settings of the whole process.
async fn again(test: &str, role: &str, variables: &[(&str, &str)]) {
    let mut again = tokio::process::Command::new(std::env::current_exe().unwrap());
    for other in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"] {
        again.env_remove(other).env_remove(other.to_lowercase());
    }
    again
        .env_remove("SSL_CERT_DIR")
        .envs(variables.iter().copied());
    let again = again.args(["--exact", test]).env(ROLE, role);
    let output = again.output().await.unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && text.contains("1 passed"),
        "{text}"
    );
}

/// The authorities of the system are what `SSL_CERT_FILE` names, and the
/// certificate of the PDP is from one of them.
#[tokio::test]
async fn only_the_given_authorities_are_trusted_if_you_say_so() {
    let Ok(url) = std::env::var(ROLE) else {
        let system = Authority::new();
        let url = start(system.issue("localhost"), None).await;
        let name = format!("system-{}.pem", std::process::id());
        let file = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
        std::fs::write(&file, system.pem()).unwrap();
        let test = "tls::only_the_given_authorities_are_trusted_if_you_say_so";
        again(test, &url, &[("SSL_CERT_FILE", file.to_str().unwrap())]).await;
        std::fs::remove_file(file).unwrap();
        return;
    };
    let another = Authority::new().pem();
    let builder = || Client::builder(&url);
    assert_eq!(result(builder()).await, None);
    let both = builder().add_root_certificates_pem(another.clone());
    assert_eq!(result(both).await, None);
    let only = builder().only_root_certificates_pem(another);
    assert_eq!(result(only).await, Some(ErrorKind::Connect));
}

/// Without `use_system_proxy`, for `https` and for `http`.
#[tokio::test]
async fn the_proxy_of_the_environment_is_ignored() {
    if std::env::var(ROLE).is_err() {
        let proxy = Wire::start(|_| ok(r#"{"decision":true}"#)).await;
        let test = "tls::the_proxy_of_the_environment_is_ignored";
        let names = ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"];
        again(test, "", &names.map(|name| (name, &*proxy.url))).await;
        assert!(proxy.seen().is_empty());
        return;
    }
    let authority = Authority::new();
    let url = start(authority.issue("localhost"), None).await;
    let https = Client::builder(url).only_root_certificates_pem(authority.pem());
    assert_eq!(result(https).await, None);
    let pdp = Wire::start(|_| ok(r#"{"decision":true}"#)).await;
    let http = Client::builder(&pdp.url).allow_http_on_loopback();
    assert_eq!(result(http).await, None);
    assert_eq!(pdp.seen().len(), 1);
}

/// The scheme of each URL decides about the proxy, not that of the identifier.
#[tokio::test]
async fn an_http_url_never_uses_the_proxy() {
    let Ok(role) = std::env::var(ROLE) else {
        let proxy = Wire::start(|_| ok(r#"{"decision":true}"#)).await;
        for name in ["HTTP_PROXY", "HTTPS_PROXY"] {
            let test = "tls::an_http_url_never_uses_the_proxy";
            again(test, name, &[(name, &proxy.url)]).await;
        }
        // Only the request for a tunnel to the `https` URL came to the proxy.
        let seen = proxy.seen();
        assert!(
            seen.iter()
                .all(|seen| seen.head.starts_with("CONNECT localhost:"))
        );
        assert_eq!(seen.len(), 1);
        return;
    };

    let pdp = Wire::start(|_| ok(r#"{"decision":true}"#)).await;
    let (authority, endpoint) = (Authority::new(), pdp.url.replace("127.0.0.1", "localhost"));
    let origin = endpoint.clone();
    let url = start_with(authority.issue("localhost"), None, move |seen| {
        let base = format!("https://{}", seen.header("host").unwrap());
        ok(&format!(
            r#"{{"policy_decision_point":"{base}","access_evaluation_endpoint":"{endpoint}/x"}}"#
        ))
    })
    .await;
    let client = Client::builder(url)
        .only_root_certificates_pem(authority.pem())
        .allow_http_on_loopback()
        .allow_endpoints_at(origin)
        .use_system_proxy()
        .discover()
        .await;
    if role == "HTTPS_PROXY" {
        // The proxy doesn't open a tunnel.
        assert_eq!(*client.unwrap_err().kind(), ErrorKind::Connect);
    } else {
        assert!(client.unwrap().is_unconditional_permit(&ask()).await);
        assert_eq!(pdp.seen().len(), 1);
    }
}

/// The debug data of a `GOAWAY` frame is in the error of the HTTP library.
#[tokio::test]
async fn the_text_of_a_goaway_frame_isn_t_shown() {
    let authority = Authority::new();
    let acceptor = acceptor(authority.issue("localhost"), None, &[b"h2"]);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "https://localhost:{}",
        listener.local_addr().unwrap().port()
    );
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(stream).await.unwrap();
        let mut buffer = vec![0; 4096];
        assert!(stream.read(&mut buffer).await.unwrap() > 0);
        // An empty SETTINGS frame, and after the request a GOAWAY frame: its
        // length, type, flags, stream, last stream, and ENHANCE_YOUR_CALM.
        stream
            .write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        stream.flush().await.unwrap();
        assert!(stream.read(&mut buffer).await.unwrap() > 0);
        let text = b"hunter2";
        let mut frame = vec![0, 0, 15, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 11];
        frame.extend(text);
        stream.write_all(&frame).await.unwrap();
        stream.flush().await.unwrap();
        while stream.read(&mut buffer).await.unwrap_or(0) > 0 {}
    });
    let builder = Client::builder(url).only_root_certificates_pem(authority.pem());
    let error = builder.build().unwrap().evaluate(&ask()).await.unwrap_err();
    assert_eq!(*error.kind(), ErrorKind::Transport);
    let shown = format!("{error:?} {error}");
    assert!(!shown.contains("hunter2"), "{shown}");
    assert!(shown.contains("error sending request"), "{shown}");
}

/// The server accepts the connection, and never answers the TLS handshake.
#[tokio::test]
async fn a_connection_that_takes_too_long_is_an_error_of_its_own() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}", listener.local_addr().unwrap());
    let begun = Instant::now();
    let builder = Client::builder(url).timeout(Duration::from_secs(20));
    let builder = builder.connect_timeout(Duration::from_millis(100));
    assert_eq!(result(builder).await, Some(ErrorKind::Connect));
    assert!(begun.elapsed() < Duration::from_secs(10));
}
