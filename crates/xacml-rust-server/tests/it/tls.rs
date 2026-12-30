//! Tests TLS and client certificates.

use std::fs::write;
use std::io;
use std::net::TcpStream;
use std::ops::Range;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use rcgen::ExtendedKeyUsagePurpose::{self, ClientAuth, ServerAuth};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{cipher_suite as suite, default_provider, kx_group};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::version::{TLS12, TLS13};
use rustls::{ClientConfig, ClientConnection, HandshakeKind, RootCertStore, StreamOwned, SupportedProtocolVersion};

use crate::support::{
    Answer, Server, XML, connect, exchange, folder, folder_with, is, message, permits, read_answer, run, until,
    with_string,
};

type Authority = CertifiedIssuer<'static, KeyPair>;

/// A certificate and its key, in PEM.
struct Identity {
    certificate: String,
    key: String,
}

fn authority() -> Authority {
    let mut params = CertificateParams::new(Vec::new()).expect("parameters");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    CertifiedIssuer::self_signed(params, KeyPair::generate().expect("a key")).expect("a CA")
}

fn identity(authority: &Authority, usage: ExtendedKeyUsagePurpose, years: Range<i32>) -> Identity {
    let mut params = CertificateParams::new(vec!["127.0.0.1".into()]).expect("parameters");
    params.extended_key_usages = vec![usage];
    params.not_before = rcgen::date_time_ymd(years.start, 1, 1);
    params.not_after = rcgen::date_time_ymd(years.end, 1, 1);
    sign(authority, params)
}

fn sign(authority: &Authority, params: CertificateParams) -> Identity {
    let key = KeyPair::generate().expect("a key");
    let certificate = params.signed_by(&key, authority).expect("a certificate").pem();
    Identity { certificate, key: key.serialize_pem() }
}

const YEARS: Range<i32> = 2020..4000;

/// Writes a server's TLS files, and returns the settings that name them.
fn settings(folder: &Path, server: &Identity, clients: Option<&Authority>) -> Vec<String> {
    let mut arguments = Vec::new();
    let mut add = |setting: &str, text: &str| {
        let path = folder.join(setting);
        write(&path, text).expect("a file");
        arguments.push(format!("--{setting}={}", path.display()));
    };
    add("tls-cert", &server.certificate);
    add("tls-key", &server.key);
    if let Some(clients) = clients {
        add("client-ca", &clients.pem());
    }
    arguments
}

fn start(arguments: &[String]) -> Server {
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    Server::start(&folder_with(&permits()), &arguments)
}

/// Requests a decision as a client that trusts `authority`.
fn decide(server: &Server, authority: &Authority, own: Option<&Identity>) -> io::Result<Answer> {
    decide_with(server, authority, own, &[])
}

fn decide_with(
    server: &Server,
    authority: &Authority,
    own: Option<&Identity>,
    headers: &[(&str, &str)],
) -> io::Result<Answer> {
    let body = with_string("a", false);
    let headers = [headers, &[("Content-Type", XML)]].concat();
    let mut stream = open(server, &client(authority, own));
    exchange(&mut stream, &message("POST", "/pdp", &headers, body.as_bytes()))
}

/// Returns the settings of a client. Connections that share the settings can resume a
/// session.
fn client(authority: &Authority, own: Option<&Identity>) -> Arc<ClientConfig> {
    client_with(authority, own, rustls::DEFAULT_VERSIONS)
}

fn client_with(
    authority: &Authority,
    own: Option<&Identity>,
    versions: &[&'static SupportedProtocolVersion],
) -> Arc<ClientConfig> {
    client_by(default_provider(), authority, own, versions)
}

fn client_by(
    provider: CryptoProvider,
    authority: &Authority,
    own: Option<&Identity>,
    versions: &[&'static SupportedProtocolVersion],
) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(authority.der().clone()).expect("a CA");
    let builder = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .expect("versions")
        .with_root_certificates(roots);
    Arc::new(match own {
        None => builder.with_no_client_auth(),
        Some(own) => {
            let certificate = CertificateDer::from_pem_slice(own.certificate.as_bytes()).expect("a certificate");
            let key = PrivateKeyDer::from_pem_slice(own.key.as_bytes()).expect("a key");
            builder.with_client_auth_cert(vec![certificate], key).expect("an identity")
        }
    })
}

fn open(server: &Server, client: &Arc<ClientConfig>) -> StreamOwned<ClientConnection, TcpStream> {
    let name = "127.0.0.1".try_into().expect("a name");
    let connection = ClientConnection::new(Arc::clone(client), name).expect("a client");
    StreamOwned::new(connection, connect(server.address))
}

fn permitted(answer: io::Result<Answer>) -> bool {
    answer.is_ok_and(|answer| answer.status == 200 && is(&answer.body, "Permit", "ok"))
}

#[test]
fn decisions_over_tls() {
    let authority = authority();
    let server = start(&settings(&folder(), &identity(&authority, ServerAuth, YEARS), None));
    assert!(server.log().contains("https://"));
    assert!(permitted(decide(&server, &authority, None)));
    // Without TLS, the listener for decisions doesn't answer. The admin listener still
    // works without TLS.
    let live = message("GET", "/health/live", &[], b"");
    let plain = {
        let mut stream = server.connect();
        let _ = io::Write::write_all(&mut stream, &live);
        let mut bytes = Vec::new();
        let _ = io::Read::read_to_end(&mut stream, &mut bytes);
        bytes
    };
    assert!(!plain.starts_with(b"HTTP/"));
    assert_eq!(server.ask(server.admin, "GET", "/health/ready", &[]).status, 200);
}

/// The certificate file can also contain the private key, and an editor may have joined
/// its lines.
#[test]
fn an_error_does_not_quote_a_private_key() {
    let own = identity(&authority(), ServerAuth, YEARS);
    let folder = folder();
    let arguments = settings(&folder, &own, None);
    let key: String = own.key.lines().collect();
    write(folder.join("tls-cert"), format!("{}{key}", own.certificate)).expect("a file");
    let policies = folder_with(&permits());
    let mut all = vec!["--policies", policies.to_str().expect("a name")];
    all.extend(arguments.iter().map(String::as_str));
    let output = run(&all, &[]);
    let error = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1));
    assert!(error.contains("tls-cert") && error.contains("PEM") && !error.contains(&key[40..60]), "{error}");
    // The error must not contain the key as a list of bytes either.
    let bytes = format!("{:?}", &key.as_bytes()[40..50]);
    assert!(!error.contains(bytes.trim_matches(['[', ']'])), "{error}");
}

#[test]
fn only_a_client_with_a_certificate_of_the_ca_is_answered() {
    let (servers, clients, others) = (authority(), authority(), authority());
    let server = start(&settings(&folder(), &identity(&servers, ServerAuth, YEARS), Some(&clients)));
    let good = identity(&clients, ClientAuth, YEARS);
    assert!(permitted(decide(&server, &servers, Some(&good))));
    for (name, bad) in [
        ("none", None),
        ("another CA", Some(identity(&others, ClientAuth, YEARS))),
        ("the CA of the server", Some(identity(&servers, ClientAuth, YEARS))),
        ("expired", Some(identity(&clients, ClientAuth, 2020..2021))),
        ("not yet valid", Some(identity(&clients, ClientAuth, 3999..4000))),
        ("for servers", Some(identity(&clients, ServerAuth, YEARS))),
        ("without a use", Some(sign(&clients, CertificateParams::default()))),
    ] {
        assert!(decide(&server, &servers, bad.as_ref()).is_err(), "{name}");
    }
    until("the count", || (server.metric("xacml_failed_tls_handshakes_total") == 7).then_some(()));
    assert_eq!(server.metric("xacml_decisions_total{decision=\"Permit\"}"), 1);
    assert!(permitted(decide(&server, &servers, Some(&good))));
}

/// Either a certificate or a token is enough, but a valid one doesn't make up for an
/// invalid one.
#[test]
fn a_certificate_or_a_token() {
    let (servers, clients, others) = (authority(), authority(), authority());
    let folder = folder();
    let token = "0123456789abcdef0123456789abcdef";
    write(folder.join("tokens"), format!("app {token}")).expect("a file");
    let mut arguments = settings(&folder, &identity(&servers, ServerAuth, YEARS), Some(&clients));
    arguments.extend([format!("--tokens={}", folder.join("tokens").display()), "--log-level=debug".into()]);
    let server = start(&arguments);
    let mut params = CertificateParams::new(Vec::new()).expect("parameters");
    params.extended_key_usages = vec![ClientAuth];
    params.distinguished_name.push(DnType::CommonName, "app \"1\"\nx");
    let (good, bad) = (sign(&clients, params), identity(&others, ClientAuth, YEARS));
    let (right, wrong) = (format!("Bearer {token}"), format!("Bearer {token}0"));
    let ask = |own, token: Option<&str>| {
        let headers: Vec<_> = token.iter().map(|token| ("Authorization", *token)).collect();
        decide_with(&server, &servers, own, &headers)
    };
    assert!(permitted(ask(Some(&good), None)));
    assert!(permitted(ask(None, Some(&right))));
    assert!(permitted(ask(Some(&good), Some(&right))));
    assert_eq!(ask(None, None).expect("an answer").status, 401);
    assert_eq!(ask(Some(&good), Some(&wrong)).expect("an answer").status, 401);
    assert!(ask(Some(&bad), Some(&right)).is_err());
    // With two tokens, the intended one is unclear, so the request is refused even with
    // a valid certificate.
    for second in [&right, &wrong] {
        let headers = [("Authorization", right.as_str()), ("Authorization", second)];
        assert_eq!(decide_with(&server, &servers, Some(&good), &headers).expect("an answer").status, 401);
    }
    server.wait_for_log("client=token \"app\"");
    // The log entry must be on one line, regardless of the certificate's subject.
    let log = server.log();
    let line = log.lines().find(|line| line.contains("client=certificate")).expect("the first");
    assert!(line.contains("CN=") && line.contains("duration_us="), "{line}");
}

/// A connection or a session can last longer than the certificate that opened it.
#[test]
fn a_certificate_that_ends_ends_its_connection() {
    let (servers, clients) = (authority(), authority());
    let server = start(&settings(&folder(), &identity(&servers, ServerAuth, YEARS), Some(&clients)));
    let mut params = CertificateParams::new(Vec::new()).expect("parameters");
    params.extended_key_usages = vec![ClientAuth];
    let end = SystemTime::now() + Duration::from_secs(8);
    params.not_after = end.into();
    let client = client(&servers, Some(&sign(&clients, params)));
    let decision = message("POST", "/pdp", &[("Content-Type", XML)], with_string("a", false).as_bytes());
    let mut kept = open(&server, &client);
    let mut idle = open(&server, &client);
    assert!(permitted(exchange(&mut kept, &decision)));
    assert!(permitted(exchange(&mut idle, &decision)));
    // Waits 2 extra seconds, because the end of a certificate is in whole seconds.
    std::thread::sleep(end.duration_since(SystemTime::now()).expect("time left") + Duration::from_secs(2));
    let answer = exchange(&mut kept, &decision).expect("an answer");
    assert_eq!((answer.status, answer.header("connection")), (401, Some("close")));
    // A path that needs no authentication can't keep the connection open either.
    let answer = exchange(&mut idle, &message("GET", "/health/live", &[], b"")).expect("an answer");
    assert_eq!(answer.status, 401);
    assert!(exchange(&mut open(&server, &client), &decision).is_err());
    server.wait_for_log("its certificate expired, or client-ca changed");
}

#[test]
fn a_new_client_ca_ends_the_connections_of_the_old_one() {
    let (servers, old, new) = (authority(), authority(), authority());
    let folder = folder();
    let certificate = identity(&servers, ServerAuth, YEARS);
    let server = start(&settings(&folder, &certificate, Some(&old)));
    let client = client(&servers, Some(&identity(&old, ClientAuth, YEARS)));
    let decision = message("POST", "/pdp", &[("Content-Type", XML)], with_string("a", false).as_bytes());
    let mut kept = open(&server, &client);
    assert!(permitted(exchange(&mut kept, &decision)));
    // The client CA stays the same, first with the same server certificate and then
    // with a new one.
    for certificate in [&certificate, &identity(&servers, ServerAuth, YEARS)] {
        settings(&folder, certificate, Some(&old));
        assert_eq!(server.reload().status, 200);
        assert!(permitted(exchange(&mut kept, &decision)));
    }
    // An unreadable server private key must not prevent the new client CA from
    // being used.
    settings(&folder, &certificate, Some(&new));
    write(folder.join("tls-key"), "none").expect("a file");
    let answer = server.reload();
    assert_eq!(answer.status, 500);
    assert!(answer.body.contains("server_certificate: reload failed") && answer.body.contains("client_ca: loaded 1"));
    assert_eq!(exchange(&mut kept, &decision).expect("an answer").status, 401);
    assert!(exchange(&mut open(&server, &client), &decision).is_err());
    assert!(permitted(decide(&server, &servers, Some(&identity(&new, ClientAuth, YEARS)))));
}

/// Without client certificates, a resumed session skips no check of the client.
#[test]
fn a_session_is_resumed_only_without_client_certificates() {
    let (servers, clients) = (authority(), authority());
    let certificate = identity(&servers, ServerAuth, YEARS);
    let decision = message("POST", "/pdp", &[("Content-Type", XML)], with_string("a", false).as_bytes());
    let own = identity(&clients, ClientAuth, YEARS);
    for (ca, kind) in [(None, HandshakeKind::Resumed), (Some(&clients), HandshakeKind::Full)] {
        let server = start(&settings(&folder(), &certificate, ca));
        // TLS 1.2 and TLS 1.3 keep sessions in different ways.
        for version in [&TLS12, &TLS13] {
            let client = client_with(&servers, ca.map(|_| &own), &[version]);
            let mut first = open(&server, &client);
            assert!(permitted(exchange(&mut first, &decision)));
            assert_eq!(first.conn.tls13_tickets_received() > 0, ca.is_none() && *version == TLS13);
            let mut second = open(&server, &client);
            assert!(permitted(exchange(&mut second, &decision)));
            assert_eq!(second.conn.handshake_kind(), Some(kind), "{version:?}");
        }
    }
}

#[test]
fn a_reload_takes_new_certificates() {
    let (first, second) = (authority(), authority());
    let folder = folder();
    let server = start(&settings(&folder, &identity(&first, ServerAuth, YEARS), None));
    settings(&folder, &identity(&second, ServerAuth, YEARS), None);
    assert!(!permitted(decide(&server, &second, None)));
    assert_eq!(server.reload().status, 200);
    assert!(permitted(decide(&server, &second, None)));
    assert!(!permitted(decide(&server, &first, None)));
    // A key that doesn't match the certificate, and a file without a key.
    for key in [identity(&second, ServerAuth, YEARS).key, "none".into()] {
        write(folder.join("tls-key"), key).expect("a file");
        assert_eq!(server.reload().status, 500);
        assert!(permitted(decide(&server, &second, None)));
    }
}

#[test]
fn a_slow_handshake_ends_the_connection() {
    let authority = authority();
    let mut arguments = settings(&folder(), &identity(&authority, ServerAuth, YEARS), None);
    arguments.extend(["--header-timeout=1".into(), "--connections=1".into()]);
    let server = start(&arguments);
    let mut stream = server.connect();
    assert!(read_answer(&mut stream, false).is_err());
    until("the count", || (server.metric("xacml_failed_tls_handshakes_total") == 1).then_some(()));
    until("a free place", || permitted(decide(&server, &authority, None)).then_some(()));
}

/// The handshake authenticates the client, so its connection is protected even before
/// the first request.
#[test]
fn a_certificate_keeps_a_connection_without_a_request() {
    let (servers, clients) = (authority(), authority());
    let mut arguments = settings(&folder(), &identity(&servers, ServerAuth, YEARS), Some(&clients));
    arguments.extend(["--connections=4".into(), "--connections-per-address=4".into()]);
    let server = start(&arguments);
    let client = client(&servers, Some(&identity(&clients, ClientAuth, YEARS)));
    let decision = message("POST", "/pdp", &[("Content-Type", XML)], with_string("a", false).as_bytes());
    // The server reads the certificate slightly later than the client sends it, so this
    // is tried until the connection stays.
    until("a connection that stays", || {
        let mut idle = open(&server, &client);
        idle.conn.complete_io(&mut idle.sock).ok()?;
        std::thread::sleep(Duration::from_millis(100));
        let displaced = || server.metric("xacml_refused_connections_total");
        let before = displaced();
        let _strangers: Vec<TcpStream> = (0..8).map(|_| server.connect()).collect();
        // Five of the nine connections must be closed. Before that, the oldest could
        // still be answered in time.
        until("the newer connections", || (displaced() >= before + 5).then_some(()));
        permitted(exchange(&mut idle, &decision)).then_some(())
    });
}

/// A silent client is disconnected at once when a newer connection needs its place or
/// when the server stops, without waiting for the handshake timeout.
#[test]
fn a_silent_handshake_ends_at_once() {
    let authority = authority();
    let mut arguments = settings(&folder(), &identity(&authority, ServerAuth, YEARS), None);
    arguments.extend(["--header-timeout=600", "--shutdown-timeout=600"].map(String::from));
    arguments.extend(["--connections=1".into(), "--connections-per-address=1".into()]);
    let mut server = start(&arguments);
    let mut first = server.connect();
    let _second = server.connect();
    assert!(read_answer(&mut first, false).is_err_and(|error| error.kind() != io::ErrorKind::WouldBlock));
    server.signal("TERM");
    assert!(server.end().success());
}

#[test]
fn the_protocol_is_http_1() {
    let authority = authority();
    let server = start(&settings(&folder(), &identity(&authority, ServerAuth, YEARS), None));
    let connect = |protocol: &[u8]| {
        let mut own = (*client(&authority, None)).clone();
        own.alpn_protocols = vec![protocol.to_vec()];
        let mut stream = open(&server, &Arc::new(own));
        stream.conn.complete_io(&mut stream.sock).ok()?;
        stream.conn.alpn_protocol().map(<[u8]>::to_vec)
    };
    assert_eq!(connect(b"http/1.1").as_deref(), Some(&b"http/1.1"[..]));
    assert_eq!(connect(b"h2"), None);
}

#[test]
fn a_file_without_a_certificate_is_refused() {
    let own = identity(&authority(), ServerAuth, YEARS);
    for (setting, text) in [("tls-cert", ""), ("client-ca", "# none"), ("tls-cert", own.key.as_str())] {
        let folder = folder();
        let mut arguments = settings(&folder, &own, Some(&authority()));
        write(folder.join(setting), text).expect("a file");
        let policies = folder_with(&permits());
        arguments.push(format!("--policies={}", policies.display()));
        let output = run(&arguments.iter().map(String::as_str).collect::<Vec<_>>(), &[]);
        let error = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{error}");
        assert!(error.contains(setting) && error.contains("there's no certificate in it"), "{error}");
    }
}

/// Whoever writes the file may change the order of the certificates.
#[test]
fn the_same_client_ca_certificates_in_another_order_are_no_change() {
    let (servers, one, other) = (authority(), authority(), authority());
    let folder = folder();
    let server = start(&settings(&folder, &identity(&servers, ServerAuth, YEARS), Some(&one)));
    let write_both = |first: &Authority, second: &Authority| {
        write(folder.join("client-ca"), first.pem() + &second.pem()).expect("a file");
        assert_eq!(server.reload().status, 200);
    };
    write_both(&one, &other);
    let decision = message("POST", "/pdp", &[("Content-Type", XML)], with_string("a", false).as_bytes());
    let mut kept = open(&server, &client(&servers, Some(&identity(&one, ClientAuth, YEARS))));
    assert!(permitted(exchange(&mut kept, &decision)));
    write_both(&other, &one);
    assert!(permitted(exchange(&mut kept, &decision)));
}

/// Whether the server is a FIPS build.
const IS_FIPS: bool = cfg!(feature = "fips-aws-lc");

/// Tests clients that offer only one group or one cipher suite. In a FIPS build, the server
/// answers only if the module approves that algorithm.
#[test]
fn what_fips_mode_does_not_approve_is_not_negotiated() {
    let authority = authority();
    let own = identity(&authority, ServerAuth, YEARS);
    let server = start(&settings(&folder(), &own, None));
    let groups = [
        (kx_group::X25519MLKEM768, true),
        (kx_group::SECP256R1, true),
        (kx_group::SECP384R1, true),
        (kx_group::X25519, false),
    ];
    let suites = [
        (suite::TLS13_AES_128_GCM_SHA256, true),
        (suite::TLS13_AES_256_GCM_SHA384, true),
        (suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, true),
        (suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, true),
        (suite::TLS13_CHACHA20_POLY1305_SHA256, false),
        (suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, false),
    ];
    let mut providers = Vec::new();
    for (group, is_approved) in groups {
        let mut provider = default_provider();
        provider.kx_groups = vec![group];
        providers.push((format!("{group:?}"), provider, is_approved));
    }
    for (suite, is_approved) in suites {
        let mut provider = default_provider();
        provider.cipher_suites = vec![suite];
        providers.push((format!("{suite:?}"), provider, is_approved));
    }
    for (name, provider, is_approved) in providers {
        let mut stream = open(&server, &client_by(provider, &authority, None, rustls::DEFAULT_VERSIONS));
        let body = with_string("a", false);
        let asked = message("POST", "/pdp", &[("Content-Type", XML)], body.as_bytes());
        let answer = exchange(&mut stream, &asked);
        assert_eq!(permitted(answer), is_approved || !IS_FIPS, "{name}");
    }
}

/// Returns whether the program `openssl` has the option `-no_ems`, which turns off the
/// extended master secret. OpenSSL 3.0 doesn't have it. Panics in a FIPS build without the
/// option, because the test would then not cover the refusal.
fn can_leave_out_the_extended_master_secret() -> bool {
    let help = std::process::Command::new("openssl").args(["s_client", "-help"]).output();
    let help = help.expect("the program `openssl`");
    let can = [help.stdout, help.stderr].iter().any(|text| String::from_utf8_lossy(text).contains("-no_ems"));
    assert!(can || !IS_FIPS, "this test needs a later version of OpenSSL, such as 3.5");
    can
}

/// Uses `openssl` as the client, because rustls always offers the extended master secret.
#[test]
fn tls_1_2_without_the_extended_master_secret() {
    let authority = authority();
    let own = identity(&authority, ServerAuth, YEARS);
    let server = start(&settings(&folder(), &own, None));
    for (more, is_approved) in [(None, true), (Some("-no_ems"), false)] {
        if more.is_some() && !can_leave_out_the_extended_master_secret() {
            continue;
        }
        let to = server.address.to_string();
        let done = std::process::Command::new("openssl")
            .args(["s_client", "-connect", &to, "-tls1_2"])
            .args(more)
            .stdin(std::process::Stdio::null())
            .output()
            .expect("the program `openssl`, version 3 or later");
        assert_eq!(done.status.success(), is_approved || !IS_FIPS, "{more:?}");
    }
}

/// The log and `/health/ready` of the admin listener mention FIPS in a FIPS build, and don't
/// in other builds.
#[test]
fn a_fips_build_says_so() {
    let server = start(&[]);
    assert_eq!(server.log().contains("FIPS module"), IS_FIPS);
    let health = server.ask(server.admin, "GET", "/health/ready", &[]);
    assert_eq!(health.body.contains("\"fips\":true"), IS_FIPS);
}
