//! Tests of the client in FIPS mode against `openssl s_server`, a TLS server that
//! isn't rustls. Unlike a rustls server, it can turn off the extended master secret
//! of TLS 1.2.
//! The tests need the `openssl` program, version 3.5 or later.

use std::process::Stdio;

use authzen_rust::client::{Client, ErrorKind};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};

use crate::tls::Authority;

/// A running `openssl s_server`, stopped when it is dropped.
struct Server {
    url: String,
    authority: Authority,
    /// The private key and certificate of a PEP. `-Verify` requires them.
    pep: String,
    _process: Child,
}

async fn serve(options: &[&str]) -> Server {
    let authority = Authority::new();
    let leaf = authority.issue("localhost");
    let pep = authority.issue("pep");
    // Another process could take this port before OpenSSL does. The test then fails.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let path = |name: &str| format!("{}/openssl-{port}-{name}", env!("CARGO_TARGET_TMPDIR"));
    let (own, trusted) = (path("own.pem"), path("trusted.pem"));
    std::fs::write(&own, format!("{}{}", leaf.key.serialize_pem(), leaf.pem)).unwrap();
    std::fs::write(&trusted, authority.pem()).unwrap();
    let mut process = Command::new("openssl")
        .args(["s_server", "-www", "-accept", &format!("127.0.0.1:{port}")])
        .args(["-cert", &own, "-key", &own, "-CAfile", &trusted])
        .args(options)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("the openssl program");
    let mut lines = BufReader::new(process.stdout.take().unwrap()).lines();
    while let Some(line) = lines.next_line().await.unwrap() {
        if line == "ACCEPT" {
            // Reads the rest, so that the server never waits for this process.
            tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });
            for file in [own, trusted] {
                std::fs::remove_file(file).unwrap();
            }
            return Server {
                url: format!("https://localhost:{port}"),
                authority,
                pep: format!("{}{}", pep.key.serialize_pem(), pep.pem),
                _process: process,
            };
        }
    }
    panic!("openssl s_server doesn't start with {options:?}");
}

/// Returns whether the client gets a response. `s_server -www` answers every `GET`
/// with an HTML page, which the client refuses as metadata after the handshake.
async fn connects(options: &[&str], pep: bool) -> bool {
    let server = serve(options).await;
    let mut client =
        Client::builder(&server.url).only_root_certificates_pem(server.authority.pem());
    if pep {
        client = client.client_certificate_pem(&*server.pep);
    }
    let error = client.discover().await.unwrap_err();
    match error.kind() {
        ErrorKind::ContentType => true,
        ErrorKind::Connect | ErrorKind::Transport => false,
        _ => panic!("{options:?}: {error:?}"),
    }
}

#[tokio::test]
async fn openssl_connects_with_approved_algorithms_only() {
    for (options, expected) in [
        (&["-tls1_2"][..], true),
        (&["-tls1_3"], true),
        (&["-tls1_2", "-no_ems"], false),
        (&["-tls1_3", "-groups", "P-256"], true),
        (&["-tls1_3", "-groups", "X25519MLKEM768"], true),
        (&["-tls1_3", "-groups", "X25519"], false),
        (&["-tls1_2", "-groups", "X25519"], false),
        (
            &["-tls1_3", "-ciphersuites", "TLS_AES_128_GCM_SHA256"],
            true,
        ),
        (
            &["-tls1_3", "-ciphersuites", "TLS_CHACHA20_POLY1305_SHA256"],
            false,
        ),
        (
            &["-tls1_2", "-cipher", "ECDHE-ECDSA-AES128-GCM-SHA256"],
            true,
        ),
        (
            &["-tls1_2", "-cipher", "ECDHE-ECDSA-CHACHA20-POLY1305"],
            false,
        ),
    ] {
        assert_eq!(connects(options, false).await, expected, "{options:?}");
    }
}

#[tokio::test]
async fn openssl_gets_the_client_certificate() {
    for version in ["-tls1_2", "-tls1_3"] {
        let options = [version, "-Verify", "1", "-verify_return_error"];
        assert!(connects(&options, true).await, "{version}");
        assert!(!connects(&options, false).await, "{version}");
    }
}
