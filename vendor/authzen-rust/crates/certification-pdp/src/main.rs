//! A PDP with the fixture of the AuthZEN certification scenario. It supports
//! each kind of authentication in the plans of the OpenID conformance suite.
//! `conformance/openid/run.sh` runs the suite against it.
//!
//! Use this program only for tests, because it takes its credentials as
//! command-line arguments.

mod fault;
mod fixture;
mod interop;

use std::fs;
use std::sync::Arc;

use authzen_rust::server::{Call, Error, Found, Limits, Pdp, PdpService};
use authzen_rust::{
    Action, ActionSearchRequest, Api, Decision, EvaluationRequest, Resource, ResourceSearchRequest,
    Subject, SubjectSearchRequest,
};
use base64::Engine as _;
use base64::prelude::BASE64_STANDARD;
use http::header::AUTHORIZATION;
use hyper::server::conn::http1;
use hyper::service::{Service, service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::rustls::server::WebPkiClientVerifier;
use tokio_rustls::rustls::{RootCertStore, ServerConfig, crypto};

use fault::Fault;
use interop::Interop;

type AnyError = Box<dyn std::error::Error + Send + Sync>;

const USAGE: &str = "\
usage: certification-pdp [option value]...
  --listen <address>      default: 127.0.0.1:8080
  --identifier <url>      publishes metadata, and sets the base path
  --base-path <path>      the base path, if there is no identifier
  --signing-key <file>    signs the metadata: a P-256 key in PEM (PKCS #8)
  --api-key <key>         requires it, as a Bearer token or in X-API-Key
  --basic <id:secret>     requires it with HTTP Basic, both parts form-encoded
  --cert <file>           the TLS certificate in PEM. Without it: plain HTTP
  --key <file>            the key of --cert
  --client-ca <file>      requires a client certificate of this CA
  --interop <folder>      the policies of the interop scenarios in place of the
                          fixture. The folder has users.json and records.json
  --fault <name>          answers wrongly on purpose, in one of the ways that
                          src/fault.rs lists";

/// Marks the requests of a connection whose client certificate is valid.
#[derive(Clone, Copy)]
struct TrustedCertificate;

enum Credentials {
    None,
    ApiKey(String),
    Basic(String),
    Certificate,
}

enum Policy {
    Certification,
    Interop(Interop),
}

impl Policy {
    fn decide(&self, subject: &Subject, action: &Action, resource: &Resource) -> bool {
        match self {
            Policy::Certification => fixture::decide(subject, action, resource),
            Policy::Interop(interop) => interop.decide(subject, action, resource),
        }
    }
}

struct FixturePdp {
    credentials: Credentials,
    policy: Policy,
}

impl Pdp for FixturePdp {
    type Caller = ();

    async fn authenticate(&self, request: &http::request::Parts) -> Result<(), Error> {
        let header = |name: &str| request.headers.get(name).and_then(|v| v.to_str().ok());
        let authorization = |scheme: &str| {
            let (sent, credentials) = header(AUTHORIZATION.as_str())?.split_once(' ')?;
            sent.eq_ignore_ascii_case(scheme).then_some(credentials)
        };
        let accepted = match &self.credentials {
            Credentials::None => true,
            Credentials::ApiKey(key) => {
                authorization("Bearer").or_else(|| header("x-api-key")) == Some(key)
            }
            Credentials::Basic(pair) => authorization("Basic") == Some(pair),
            Credentials::Certificate => request.extensions.get::<TrustedCertificate>().is_some(),
        };
        accepted.then_some(()).ok_or_else(Error::unauthorized)
    }

    fn apis(&self) -> &[Api] {
        Api::ALL
    }

    async fn evaluate(&self, _: &Call<()>, asked: &EvaluationRequest) -> Result<Decision, Error> {
        let EvaluationRequest {
            subject,
            action,
            resource,
            ..
        } = asked;
        Ok(Decision::from(
            self.policy.decide(subject, action, resource),
        ))
    }

    async fn search_subjects(
        &self,
        _: &Call<()>,
        asked: &SubjectSearchRequest,
    ) -> Result<Found<Subject>, Error> {
        let of = &asked.subject;
        let mut found = match &self.policy {
            Policy::Interop(interop) => interop.subjects(&of.r#type),
            _ => fixture::subjects(&of.r#type, &of.properties),
        };
        found.retain(|subject| self.policy.decide(subject, &asked.action, &asked.resource));
        Ok(Found::all(found))
    }

    async fn search_resources(
        &self,
        _: &Call<()>,
        asked: &ResourceSearchRequest,
    ) -> Result<Found<Resource>, Error> {
        let of = &asked.resource;
        let mut found = match &self.policy {
            Policy::Interop(interop) => interop.resources(&of.r#type),
            _ => fixture::resources(&of.r#type, &of.properties),
        };
        found.retain(|resource| self.policy.decide(&asked.subject, &asked.action, resource));
        Ok(Found::all(found))
    }

    async fn search_actions(
        &self,
        _: &Call<()>,
        asked: &ActionSearchRequest,
    ) -> Result<Found<Action>, Error> {
        let mut found = match &self.policy {
            Policy::Interop(interop) => interop.actions(),
            _ => fixture::actions(),
        };
        found.retain(|action| self.policy.decide(&asked.subject, action, &asked.resource));
        Ok(Found::all(found))
    }
}

#[derive(Default)]
struct Settings {
    listen: Option<String>,
    identifier: Option<String>,
    base_path: Option<String>,
    signing_key: Option<String>,
    api_key: Option<String>,
    basic: Option<String>,
    cert: Option<String>,
    key: Option<String>,
    client_ca: Option<String>,
    interop: Option<String>,
    fault: Option<Fault>,
}

impl Settings {
    fn read(mut arguments: impl Iterator<Item = String>) -> Result<Settings, AnyError> {
        let mut settings = Settings::default();
        while let Some(name) = arguments.next() {
            let value = arguments.next().ok_or(USAGE)?;
            let setting = match name.as_str() {
                "--listen" => &mut settings.listen,
                "--identifier" => &mut settings.identifier,
                "--base-path" => &mut settings.base_path,
                "--signing-key" => &mut settings.signing_key,
                "--api-key" => &mut settings.api_key,
                "--basic" => &mut settings.basic,
                "--cert" => &mut settings.cert,
                "--key" => &mut settings.key,
                "--client-ca" => &mut settings.client_ca,
                "--interop" => &mut settings.interop,
                "--fault" => {
                    settings.fault = Some(value.parse()?);
                    continue;
                }
                _ => return Err(USAGE.into()),
            };
            *setting = Some(value);
        }
        Ok(settings)
    }

    fn credentials(&self) -> Result<Credentials, AnyError> {
        match (&self.api_key, &self.basic, &self.client_ca) {
            (None, None, None) => Ok(Credentials::None),
            (Some(key), None, None) => Ok(Credentials::ApiKey(key.clone())),
            (None, Some(pair), None) => Ok(Credentials::Basic(BASE64_STANDARD.encode(pair))),
            (None, None, Some(_)) if self.cert.is_some() => Ok(Credentials::Certificate),
            _ => Err(USAGE.into()),
        }
    }

    fn policy(&self) -> Result<Policy, AnyError> {
        Ok(match &self.interop {
            None => Policy::Certification,
            Some(folder) => Policy::Interop(Interop::read(folder.as_ref())?),
        })
    }

    fn service(&self) -> Result<PdpService<FixturePdp>, AnyError> {
        let mut limits = Limits::default();
        // A search in this PDP only filters a few entities in memory, so
        // searches need no lower limit than other requests.
        limits.max_concurrent_searches = limits.max_concurrent_requests;
        let mut service = PdpService::builder(FixturePdp {
            credentials: self.credentials()?,
            policy: self.policy()?,
        })
        .limits(limits)
        .www_authenticate(match self.basic {
            Some(_) => "Basic realm=\"certification\"",
            None => "Bearer realm=\"certification\"",
        });
        if let Some(identifier) = &self.identifier {
            service = service.identifier(identifier);
        }
        if let Some(path) = &self.base_path {
            service = service.base_path(path);
        }
        if let (Some(identifier), Some(file)) = (&self.identifier, &self.signing_key) {
            service = service.signed_metadata(self.sign(identifier, &fs::read(file)?)?);
        }
        Ok(service.build()?)
    }

    /// Returns the metadata as a signed JWT ([section 9.1.3]). `iss` is the
    /// identifier.
    ///
    /// [section 9.1.3]: https://openid.net/specs/authorization-api-1_0.html#section-9.1.3
    fn sign(&self, identifier: &str, key: &[u8]) -> Result<String, AnyError> {
        use authzen_rust::{Metadata, PdpIdentifier, Scheme};
        use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
        let parsed = PdpIdentifier::new(identifier, Scheme::HttpsOnly)?;
        let metadata = Metadata::new(&parsed, Api::ALL);
        let mut claims = serde_json::to_value(&metadata)?;
        claims["iss"] = identifier.into();
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some("certification".to_string());
        Ok(encode(&header, &claims, &EncodingKey::from_ec_pem(key)?)?)
    }

    fn tls(&self) -> Result<Option<TlsAcceptor>, AnyError> {
        let (cert, key) = match (&self.cert, &self.key) {
            (Some(cert), Some(key)) => (cert, key),
            (None, None) => return Ok(None),
            _ => return Err(USAGE.into()),
        };
        let provider = Arc::new(crypto::aws_lc_rs::default_provider());
        let config = ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()?;
        let config = match &self.client_ca {
            None => config.with_no_client_auth(),
            Some(file) => {
                let mut roots = RootCertStore::empty();
                roots.add(CertificateDer::from_pem_file(file)?)?;
                // The metadata needs no credentials, so TLS accepts a client
                // without a certificate. The PDP returns the 401 for its other
                // requests.
                config.with_client_cert_verifier(
                    WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                        .allow_unauthenticated()
                        .build()?,
                )
            }
        };
        let chain = CertificateDer::pem_file_iter(cert)?.collect::<Result<_, _>>()?;
        let config = config.with_single_cert(chain, PrivateKeyDer::from_pem_file(key)?)?;
        Ok(Some(TlsAcceptor::from(Arc::new(config))))
    }
}

/// Serves one connection until the client closes it.
async fn serve(
    io: impl AsyncRead + AsyncWrite + Send + Unpin + 'static,
    service: PdpService<FixturePdp>,
    certificate: bool,
    fault: Option<Fault>,
) {
    let service = &TowerToHyperService::new(service);
    let io = TokioIo::new(io);
    let mut http = http1::Builder::new();
    http.timer(TokioTimer::new());
    let marked = move |mut request: http::Request<_>| {
        if certificate {
            request.extensions_mut().insert(TrustedCertificate);
        }
        request
    };
    // An error concerns only this connection. For example, the client closed it
    // or didn't send valid HTTP.
    let _ = match fault {
        None => {
            let answer = |request| service.call(marked(request));
            http.serve_connection(io, service_fn(answer)).await
        }
        Some(fault) => {
            let answer = |request| fault.call(service, marked(request));
            http.serve_connection(io, service_fn(answer)).await
        }
    };
}

#[tokio::main]
async fn main() -> Result<(), AnyError> {
    let settings = Settings::read(std::env::args().skip(1))?;
    let (service, tls, fault) = (settings.service()?, settings.tls()?, settings.fault);
    let address = settings.listen.as_deref().unwrap_or("127.0.0.1:8080");
    let listener = tokio::net::TcpListener::bind(address).await?;
    println!("listening on {address}");
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            // This can happen if the process has too many open files, for
            // example.
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            continue;
        };
        let _ = stream.set_nodelay(true);
        let (service, tls) = (service.clone(), tls.clone());
        tokio::spawn(async move {
            match tls {
                None => serve(stream, service, false, fault).await,
                Some(tls) => {
                    if let Ok(stream) = tls.accept(stream).await {
                        let certificate = stream.get_ref().1.peer_certificates().is_some();
                        serve(stream, service, certificate, fault).await;
                    }
                }
            }
        });
    }
}
