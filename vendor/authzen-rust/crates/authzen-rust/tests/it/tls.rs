//! Tests of server certificates, client certificates, and proxies.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use authzen_rust::client::{Client, ErrorKind};
use authzen_rust::{Action, EvaluationRequest, Resource, Subject};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::crypto::CryptoProvider;
use tokio_rustls::rustls::crypto::aws_lc_rs::{self as provider, cipher_suite, kx_group};
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use tokio_rustls::rustls::server::WebPkiClientVerifier;
use tokio_rustls::rustls::version::{TLS12, TLS13};
use tokio_rustls::rustls::{ALL_VERSIONS, RootCertStore, ServerConfig, SupportedProtocolVersion};

use crate::wire::{Reply, Seen, Wire, ok, serve};

pub(crate) struct Authority(CertifiedIssuer<'static, KeyPair>);

pub(crate) struct Leaf {
    pub(crate) pem: String,
    der: CertificateDer<'static>,
    pub(crate) key: KeyPair,
}

impl Authority {
    pub(crate) fn new() -> Authority {
        Authority::with_key(KeyPair::generate().unwrap())
    }

    fn with_key(key: KeyPair) -> Authority {
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        Authority(CertifiedIssuer::self_signed(params, key).unwrap())
    }

    pub(crate) fn pem(&self) -> String {
        self.0.pem()
    }

    pub(crate) fn issue(&self, name: &str) -> Leaf {
        self.issue_for(name, KeyPair::generate().unwrap())
    }

    fn issue_for(&self, name: &str, key: KeyPair) -> Leaf {
        let mut params = CertificateParams::new(vec![name.to_string()]).unwrap();
        // OpenSSL treats a certificate as self-signed if its subject and issuer have the
        // same name. By default, rcgen gives both the same one.
        params.distinguished_name.push(DnType::CommonName, name);
        let cert = params.signed_by(&key, &self.0).unwrap();
        Leaf {
            pem: cert.pem(),
            der: cert.der().clone(),
            key,
        }
    }
}

/// Starts a PDP that permits everything. If `clients` is given, a PEP needs a
/// certificate from that authority.
async fn start(server: Leaf, clients: Option<&Authority>) -> String {
    start_with(server, clients, |_| ok(r#"{"decision":true}"#)).await
}

async fn start_with(
    server: Leaf,
    clients: Option<&Authority>,
    script: impl Fn(&Seen) -> Reply + Send + Sync + 'static,
) -> String {
    accept_with(acceptor(server, clients, &[]), script).await
}

async fn accept_with(
    acceptor: TlsAcceptor,
    script: impl Fn(&Seen) -> Reply + Send + Sync + 'static,
) -> String {
    let script: Arc<dyn Fn(&Seen) -> Reply + Send + Sync> = Arc::new(script);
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

/// Returns a TLS acceptor with this certificate and these ALPN protocols.
fn acceptor(server: Leaf, clients: Option<&Authority>, protocols: &[&[u8]]) -> TlsAcceptor {
    let provider = provider::default_provider();
    acceptor_with(provider, ALL_VERSIONS, server, clients, protocols)
}

fn acceptor_with(
    provider: CryptoProvider,
    versions: &[&'static SupportedProtocolVersion],
    server: Leaf,
    clients: Option<&Authority>,
    protocols: &[&[u8]],
) -> TlsAcceptor {
    let provider = Arc::new(provider);
    let config = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(versions)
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

/// Whether the client uses the FIPS module.
const FIPS: bool = cfg!(feature = "fips-aws-lc");

/// Connects to PDPs that offer one version, key exchange, or cipher suite of TLS.
/// With `fips-aws-lc`, the client refuses what the module doesn't approve, and
/// everything else works in both builds.
#[tokio::test]
async fn only_approved_algorithms_are_used_in_fips_mode() {
    let own = provider::default_provider;
    let exchange = |group| CryptoProvider {
        kx_groups: vec![group],
        ..own()
    };
    let suite = |suite| CryptoProvider {
        cipher_suites: vec![suite],
        ..own()
    };
    let chacha = [
        cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        cipher_suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    ];
    for (name, provider, versions, approved) in [
        ("1.2", own(), &[&TLS12][..], true),
        ("1.3", own(), &[&TLS13], true),
        ("P-256", exchange(kx_group::SECP256R1), ALL_VERSIONS, true),
        ("P-384", exchange(kx_group::SECP384R1), ALL_VERSIONS, true),
        (
            "ML-KEM",
            exchange(kx_group::X25519MLKEM768),
            ALL_VERSIONS,
            true,
        ),
        ("X25519, 1.2", exchange(kx_group::X25519), &[&TLS12], false),
        ("X25519, 1.3", exchange(kx_group::X25519), &[&TLS13], false),
        (
            "AES-128, 1.3",
            suite(cipher_suite::TLS13_AES_128_GCM_SHA256),
            &[&TLS13],
            true,
        ),
        ("ChaCha20, 1.3", suite(chacha[0]), &[&TLS13], false),
        ("ChaCha20, 1.2", suite(chacha[1]), &[&TLS12], false),
    ] {
        let authority = Authority::new();
        let leaf = authority.issue("localhost");
        let acceptor = acceptor_with(provider, versions, leaf, None, &[]);
        let url = accept_with(acceptor, |_| ok(r#"{"decision":true}"#)).await;
        let client = Client::builder(&url).only_root_certificates_pem(authority.pem());
        let expected = (FIPS && !approved).then_some(ErrorKind::Connect);
        assert_eq!(result(client).await, expected, "{name}");
    }
}

/// An RSA key of 2,049 bits. The FIPS module computes with it, but approves only
/// keys with an even number of bits.
pub(crate) const ODD_RSA_KEY: &str = include_str!("keys/rsa2049.pem");

#[tokio::test]
async fn only_approved_rsa_keys_are_used_in_fips_mode() {
    let generate = || KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256).unwrap();
    let odd = || KeyPair::from_pem(ODD_RSA_KEY).unwrap();
    // The key of the PDP, the key of the authority, and the key of the PEP.
    for (pdp, issuer, pep, approved) in [
        (generate(), generate(), generate(), true),
        (odd(), generate(), generate(), false),
        (generate(), odd(), generate(), false),
    ] {
        let authority = Authority::with_key(issuer);
        let clients = Authority::new();
        let url = start(authority.issue_for("localhost", pdp), Some(&clients)).await;
        let pep = clients.issue_for("pep", pep);
        let client = Client::builder(&url)
            .only_root_certificates_pem(authority.pem())
            .client_certificate_pem(format!("{}{}", pep.key.serialize_pem(), pep.pem));
        let expected = (FIPS && !approved).then_some(ErrorKind::Connect);
        assert_eq!(result(client).await, expected);
    }

    let pep = Authority::new().issue_for("pep", odd());
    let built = Client::builder("https://pdp.example.com")
        .client_certificate_pem(format!("{}{}", pep.key.serialize_pem(), pep.pem))
        .build();
    let refused = built.err().map(|error| error.to_string());
    let expected = "invalid client setting: \
                    the RSA key of the client certificate isn't approved in FIPS mode";
    assert_eq!(refused.as_deref(), FIPS.then_some(expected));
}

/// A root certificate or client certificate that can't be read is the same error in
/// both builds.
#[test]
fn an_unreadable_certificate_is_an_error() {
    let pep = Authority::new().issue("pep");
    let key = pep.key.serialize_pem();
    let csr = "-----BEGIN CERTIFICATE REQUEST-----\nMAA=\n-----END CERTIFICATE REQUEST-----\n";
    let builder = || Client::builder("https://pdp.example.com");
    let said = |builder: authzen_rust::client::ClientBuilder| {
        let error = builder.build().unwrap_err().to_string();
        error.replace("invalid client setting: ", "")
    };
    let broken = "-----BEGIN CERTIFICATE-----\n*\n-----END CERTIFICATE-----\n";
    let empty = broken.replace('*', "MAA=");
    for (pem, why) in [
        ("", "the PEM has no root certificate"),
        (&*key, "the PEM has no root certificate"),
        (broken, "a root certificate isn't valid"),
        (&*empty, "the TLS settings can't be used"),
    ] {
        assert_eq!(
            said(builder().only_root_certificates_pem(pem)),
            why,
            "{pem}"
        );
        assert_eq!(said(builder().add_root_certificates_pem(pem)), why, "{pem}");
    }
    let another = KeyPair::generate().unwrap().serialize_pem();
    for (pem, why) in [
        (String::new(), "the client certificate isn't valid"),
        (key.clone(), "the client certificate isn't valid"),
        (pep.pem.clone(), "the client certificate isn't valid"),
        (broken.to_string(), "the client certificate isn't valid"),
        (
            format!("{key}{}{csr}", pep.pem),
            "the client certificate isn't valid",
        ),
        (
            format!("{another}{}", pep.pem),
            "the TLS settings can't be used",
        ),
    ] {
        assert_eq!(said(builder().client_certificate_pem(&*pem)), why, "{pem}");
    }
    // The certificate can come before the key, and the last key counts.
    let pem = format!("{}{another}{key}", pep.pem);
    builder().client_certificate_pem(pem).build().unwrap();
}

const ROLE: &str = "AUTHZEN_RUST_TEST_ROLE";

/// Runs a test again in a new process with these environment variables, because
/// they apply to the whole process. The variable `ROLE` tells the test what to
/// do there.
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

/// `SSL_CERT_FILE` sets the authorities that the system trusts. One of them
/// issued the certificate of the PDP.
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

/// Checks that without `use_system_proxy`, neither `https` nor `http` requests
/// use the proxy.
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

/// Whether a request uses the proxy depends on the scheme of its own URL, not
/// on the scheme of the identifier.
#[tokio::test]
async fn an_http_url_never_uses_the_proxy() {
    let Ok(role) = std::env::var(ROLE) else {
        let proxy = Wire::start(|_| ok(r#"{"decision":true}"#)).await;
        for name in ["HTTP_PROXY", "HTTPS_PROXY"] {
            let test = "tls::an_http_url_never_uses_the_proxy";
            again(test, name, &[(name, &proxy.url)]).await;
        }
        // The proxy got only the request for a tunnel to the `https` URL.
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
        // The proxy doesn't open a tunnel, so the connection fails.
        assert_eq!(*client.unwrap_err().kind(), ErrorKind::Connect);
    } else {
        assert!(client.unwrap().is_unconditional_permit(&ask()).await);
        assert_eq!(pdp.seen().len(), 1);
    }
}

/// The error of the HTTP library contains the debug data of the `GOAWAY` frame.
/// The client must not show it.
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
        // Send an empty SETTINGS frame. After the request, send a GOAWAY frame:
        // its length, type, flags, stream, last stream, and the error code
        // ENHANCE_YOUR_CALM.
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

/// The TCP connection opens, but nothing responds to the TLS handshake.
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

/// Serves another process until its standard input closes. Prints the URL and the
/// certificate of the authority.
#[tokio::test]
#[ignore = "started by a_client_of_one_build_reaches_a_server_of_the_other"]
async fn serves_another_process() {
    let authority = Authority::new();
    let url = start(authority.issue("localhost"), None).await;
    println!("{url}\n{}END", authority.pem());
    let closed = || std::io::copy(&mut std::io::stdin(), &mut std::io::sink());
    tokio::task::spawn_blocking(closed).await.unwrap().unwrap();
}

/// `scripts/check-fips.sh` runs this test in a normal build with the test program
/// of the FIPS build in `AUTHZEN_RUST_OTHER_BUILD`, and the reverse.
#[tokio::test]
#[ignore = "run by scripts/check-fips.sh, because it needs the test program of another build"]
async fn a_client_of_one_build_reaches_a_server_of_the_other() {
    let program = std::env::var_os("AUTHZEN_RUST_OTHER_BUILD").expect("the other test program");
    let mut other = tokio::process::Command::new(program)
        .args(["--exact", "tls::serves_another_process"])
        .args(["--ignored", "--nocapture"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let (mut output, mut text) = (other.stdout.take().unwrap(), Vec::new());
    while !text.ends_with(b"END\n") {
        assert!(output.read_buf(&mut text).await.unwrap() > 0, "it stopped");
    }
    let text = String::from_utf8(text).unwrap();
    let start = text.find("https://").unwrap();
    let (url, pem) = text[start..].split_once('\n').unwrap();
    let client = Client::builder(url).only_root_certificates_pem(pem);
    assert_eq!(result(client).await, None);
}
