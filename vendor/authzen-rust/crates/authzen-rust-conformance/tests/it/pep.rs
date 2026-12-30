//! A small client for testing the client suite. It is strict, or has one fault.

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use authzen_rust_conformance::{
    client::{Client, Connect, Target},
    table::Kind,
};
use serde_json::{Map, Value, json};
use ureq::{
    Agent,
    tls::{Certificate, RootCerts, TlsConfig},
};

use crate::{jws, strict};

/// The maximum number of bytes to read from a response body.
const MOST: u64 = 4 << 20;
const PAGES: usize = 200;

/// One fault of the client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    MissingPermits,
    TruthyPermits,
    AnyCase,
    ErrorIsDeny,
    AnyStatus,
    AnyType,
    AnyJson,
    FirstJson,
    LastDuplicateWins,
    FollowsRedirects,
    SendsSecretsOn,
    NoLimit,
    NoTimeout,
    NoVerification,
    NoCredentials,
    Gets,
    DropsProperties,
    PadsBatch,
    TopLevelWins,
    ReversesBatch,
    AnyLength,
    IgnoresSemantic,
    LimitForgotten,
    FirstPageOnly,
    PartIsWhole,
    AnyEntity,
    EndlessPages,
    /// Not a fault: simulates a client on a busy machine.
    SlowPages,
    AnyIdentifier,
    AppendsWellKnown,
    DefaultEndpoint,
    HttpEndpoint,
    ReadsForged,
    Panics,
    GivesUpTls,
    PlainFirst,
    AnySignature,
    AnyIssuer,
    AnySignedPdp,
    Nested,
    AnyTime,
    FallsBack,
    PlainWithoutExp,
    ExtraPermit,
    LaterIdIsEmpty,
}

pub struct Factory(pub Option<Fault>);

struct Pep {
    agent: Agent,
    fault: Option<Fault>,
    authorization: String,
    endpoints: [String; 5],
    https: bool,
    sent: AtomicUsize,
}

type Got<T> = Result<T, String>;

impl Factory {
    fn is(&self, fault: Fault) -> bool {
        self.0 == Some(fault)
    }

    fn pep(&self, target: &Target) -> Got<Pep> {
        let mut tls = TlsConfig::builder().disable_verification(self.is(Fault::NoVerification));
        if let Some(pem) = &target.ca_pem {
            let ca = Certificate::from_pem(pem.as_bytes()).map_err(|error| error.to_string())?;
            tls = tls.root_certs(RootCerts::new_with_certs(&[ca]));
        }
        let follow = self.is(Fault::FollowsRedirects) || self.is(Fault::SendsSecretsOn);
        let timeout = if self.is(Fault::NoTimeout) {
            Duration::from_secs(600)
        } else {
            target.timeout
        };
        let agent = Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(if follow { 3 } else { 0 })
            .max_redirects_will_error(false)
            .redirect_auth_headers(if self.is(Fault::SendsSecretsOn) {
                ureq::config::RedirectAuthHeaders::SameHost
            } else {
                ureq::config::RedirectAuthHeaders::Never
            })
            .timeout_global(Some(timeout))
            .tls_config(tls.build())
            .build()
            .new_agent();
        let base = if self.is(Fault::GivesUpTls) {
            target.base_url.replace("https://", "http://")
        } else {
            target.base_url.clone()
        };
        let at = |path: &str| format!("{base}/access/v1/{path}");
        Ok(Pep {
            agent,
            fault: self.0,
            authorization: target.authorization.clone(),
            endpoints: [
                at("evaluation"),
                at("evaluations"),
                at("search/subject"),
                at("search/resource"),
                at("search/action"),
            ],
            https: base.starts_with("https://"),
            sent: AtomicUsize::new(0),
        })
    }
}

impl Connect for Factory {
    fn connect(&self, target: &Target) -> Got<Box<dyn Client>> {
        Ok(Box::new(self.pep(target)?))
    }

    fn discover(&self, target: &Target) -> Option<Got<Box<dyn Client>>> {
        Some(self.pep(target).and_then(|mut pep| {
            pep.read_metadata(target, None)?;
            Ok(Box::new(pep) as Box<dyn Client>)
        }))
    }

    fn discover_signed(&self, target: &Target, keys: &Value) -> Option<Got<Box<dyn Client>>> {
        Some(self.pep(target).and_then(|mut pep| {
            pep.read_metadata(target, Some(keys))?;
            Ok(Box::new(pep) as Box<dyn Client>)
        }))
    }
}

/// Returns the factory that the client suite uses to create this client.
pub fn factory(fault: Option<Fault>) -> Arc<Factory> {
    Arc::new(Factory(fault))
}

impl Pep {
    fn is(&self, fault: Fault) -> bool {
        self.fault == Some(fault)
    }

    fn read_metadata(&mut self, target: &Target, keys: Option<&Value>) -> Got<()> {
        let base = &target.base_url;
        if target.ca_pem.is_some() && !base.starts_with("https://") && !self.is(Fault::HttpEndpoint)
        {
            return Err("the identifier is not https".to_owned());
        }
        let start = base.find("://").map_or(0, |at| at + 3);
        let host = base[start..].find('/').map_or(base.len(), |at| start + at);
        let url = if self.is(Fault::AppendsWellKnown) {
            format!("{base}/.well-known/authzen-configuration")
        } else {
            format!(
                "{}/.well-known/authzen-configuration{}",
                &base[..host],
                &base[host..]
            )
        };
        let mut metadata = self.read(self.agent.get(&url).call())?;
        if metadata["policy_decision_point"] != json!(base) && !self.is(Fault::AnyIdentifier) {
            return Err("metadata of another PDP".to_owned());
        }
        if let Some(keys) = keys
            && !self.is(Fault::PlainFirst)
        {
            match self.signed(&metadata["signed_metadata"], keys, base) {
                Ok(claims) if self.is(Fault::PlainWithoutExp) && !claims.contains_key("exp") => {}
                Ok(claims) => {
                    for (name, value) in claims {
                        metadata[name] = value;
                    }
                }
                Err(_) if self.is(Fault::FallsBack) => {}
                Err(why) => return Err(why),
            }
        }
        if self.is(Fault::ReadsForged) && metadata.get("signed_metadata").is_some() {
            metadata["access_evaluation_endpoint"] = json!(format!("{base}/forged"));
        }
        if self.is(Fault::DefaultEndpoint) {
            return Ok(());
        }
        let endpoint = metadata["access_evaluation_endpoint"]
            .as_str()
            .unwrap_or_default();
        let scheme = if self.https && !self.is(Fault::HttpEndpoint) {
            "https://"
        } else {
            "http"
        };
        if !endpoint.starts_with(scheme) || endpoint.len() < 10 {
            return Err(format!("the endpoint {endpoint:?} is no address"));
        }
        self.endpoints[0] = endpoint.to_owned();
        Ok(())
    }

    fn read(&self, answer: Result<ureq::http::Response<ureq::Body>, ureq::Error>) -> Got<Value> {
        let answer = answer.map_err(|error| error.to_string())?;
        if answer.status() != 200 && !self.is(Fault::AnyStatus) {
            return Err(format!("status {}", answer.status()));
        }
        let kind = answer
            .headers()
            .get("content-type")
            .and_then(|kind| kind.to_str().ok())
            .unwrap_or_default();
        let kind = kind.split(';').next().unwrap_or_default().trim();
        if !kind.eq_ignore_ascii_case("application/json") && !self.is(Fault::AnyType) {
            return Err(format!("Content-Type {kind}"));
        }
        let most = if self.is(Fault::NoLimit) {
            u64::MAX
        } else {
            MOST
        };
        let bytes = answer
            .into_body()
            .into_with_config()
            .limit(most)
            .read_to_vec()
            .map_err(|error| error.to_string())?;
        let value = if self.is(Fault::FirstJson) {
            serde_json::Deserializer::from_slice(&bytes)
                .into_iter()
                .next()
                .and_then(Result::ok)
                .ok_or("no JSON")?
        } else if self.is(Fault::LastDuplicateWins) {
            serde_json::from_slice(&bytes).map_err(|error| error.to_string())?
        } else {
            strict::parse(&bytes)?
        };
        if value.is_object() || self.is(Fault::AnyJson) {
            Ok(value)
        } else {
            Err("no object".to_owned())
        }
    }

    /// Returns the claims of signed metadata if every check passes.
    fn signed(&self, text: &Value, keys: &Value, base: &str) -> Got<Map<String, Value>> {
        let claims = if self.is(Fault::AnySignature) {
            jws::claims(text)?
        } else {
            jws::verified(text, keys)?
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| error.to_string())?
            .as_secs();
        let time = |name: &str| claims.get(name).and_then(Value::as_u64);
        let ended = time("exp").is_some_and(|end| end <= now);
        let early = time("nbf").is_some_and(|start| start > now);
        if (ended || early) && !self.is(Fault::AnyTime) {
            return Err("signed for another time".to_owned());
        }
        if claims.get("iss") != Some(&json!(base)) && !self.is(Fault::AnyIssuer) {
            return Err("signed by another issuer".to_owned());
        }
        let named = claims.get("policy_decision_point");
        if named.is_some_and(|named| *named != json!(base)) && !self.is(Fault::AnySignedPdp) {
            return Err("signed for another PDP".to_owned());
        }
        if claims.contains_key("signed_metadata") && !self.is(Fault::Nested) {
            return Err("signed metadata in signed metadata".to_owned());
        }
        Ok(claims)
    }

    fn post(&self, endpoint: usize, body: &Value) -> Got<Value> {
        let mut body = body.clone();
        if self.is(Fault::DropsProperties)
            && let Some(subject) = body["subject"].as_object_mut()
        {
            subject.remove("properties");
        }
        let url = &self.endpoints[endpoint];
        if self.is(Fault::Gets) {
            return self.read(self.agent.get(url).call());
        }
        let mut request = self
            .agent
            .post(url)
            .header("content-type", "application/json");
        if !self.is(Fault::NoCredentials) {
            request = request.header("authorization", &self.authorization);
        }
        // Section 10.1.3: the PDP must return the identifier. This client
        // rejects a response without the same identifier.
        let number = self.sent.fetch_add(1, Ordering::SeqCst);
        let id = if number > 0 && self.is(Fault::LaterIdIsEmpty) {
            String::new()
        } else {
            format!("pep-{number}")
        };
        let answer = request.header("x-request-id", &id).send(body.to_string());
        let answer = answer.map_err(|error| error.to_string())?;
        let given = answer.headers().get("x-request-id");
        if given.is_none_or(|given| given != id.as_str()) {
            return Err("an answer to another request".to_owned());
        }
        self.read(Ok(answer))
    }

    fn decision(&self, answer: &Value) -> Got<bool> {
        let value = answer
            .get("decision")
            .or_else(|| answer.get("Decision").filter(|_| self.is(Fault::AnyCase)));
        if answer
            .get("context")
            .is_some_and(|context| !context.is_object())
        {
            return Err("the context is no object".to_owned());
        }
        match value {
            Some(Value::Bool(decision)) => Ok(*decision),
            None if self.is(Fault::MissingPermits) => Ok(true),
            Some(Value::String(_) | Value::Number(_)) if self.is(Fault::TruthyPermits) => Ok(true),
            None if self.is(Fault::AnyJson) && answer.is_array() => self.decision(&answer[0]),
            _ => Err("no decision".to_owned()),
        }
    }
}

impl Client for Pep {
    fn evaluate(&mut self, request: &Value) -> Got<bool> {
        assert!(!self.is(Fault::Panics), "as the fault says");
        let got = self
            .post(0, request)
            .and_then(|answer| self.decision(&answer));
        if self.is(Fault::ErrorIsDeny) {
            Ok(got.unwrap_or(false))
        } else {
            got
        }
    }

    fn evaluate_batch(&mut self, request: &Value) -> Option<Got<Vec<bool>>> {
        Some(self.post(1, request).and_then(|answer| {
            if self.is(Fault::TopLevelWins)
                && let Some(top) = answer["decision"].as_bool()
            {
                return Ok(vec![top; 3]);
            }
            let count = request["evaluations"].as_array().map_or(0, Vec::len);
            let items = answer["evaluations"].as_array().ok_or("no evaluations")?;
            let mut decisions = items
                .iter()
                .map(|item| self.decision(item))
                .collect::<Got<Vec<bool>>>()?;
            let last = decisions.last().copied();
            let ended = match request["options"]["evaluations_semantic"].as_str() {
                Some("deny_on_first_deny") => last == Some(false),
                Some("permit_on_first_permit") => last == Some(true),
                _ => false,
            } && !self.is(Fault::IgnoresSemantic);
            if self.is(Fault::PadsBatch) {
                decisions.resize(count, true);
            } else if (decisions.len() > count || (decisions.len() < count && !ended))
                && !self.is(Fault::AnyLength)
            {
                return Err(format!(
                    "{} decisions for {count} evaluations",
                    decisions.len()
                ));
            }
            if self.is(Fault::ExtraPermit) && request.get("options").is_some() {
                decisions.push(true);
            }
            if self.is(Fault::ReversesBatch) {
                decisions.reverse();
            }
            Ok(decisions)
        }))
    }

    fn search(&mut self, kind: Kind, request: &Value) -> Option<Got<Vec<Value>>> {
        let endpoint = match kind {
            Kind::Subject => 2,
            Kind::Resource => 3,
            Kind::Action => 4,
        };
        let mut found: Vec<Value> = Vec::new();
        let mut asked = request.clone();
        let mut last = String::new();
        for turn in 0.. {
            if turn > 0 && self.is(Fault::SlowPages) {
                std::thread::sleep(Duration::from_millis(60));
            }
            let answer = match self.post(endpoint, &asked) {
                Err(_) if turn > 0 && self.is(Fault::PartIsWhole) => return Some(Ok(found)),
                Err(why) => return Some(Err(why)),
                Ok(answer) => answer,
            };
            let Some(results) = answer["results"].as_array() else {
                return Some(Err("no results".to_owned()));
            };
            for entity in results {
                let good = match kind {
                    Kind::Action => entity["name"].is_string(),
                    _ => {
                        entity["id"].is_string() && entity["type"] == request[kind.member()]["type"]
                    }
                };
                if !good && !self.is(Fault::AnyEntity) {
                    return Some(Err("a result that was not asked for".to_owned()));
                }
                found.push(entity.clone());
            }
            let token = match answer.get("page") {
                None => "",
                Some(page) => match page["next_token"].as_str() {
                    Some(token) => token,
                    None => return Some(Err("no next_token".to_owned())),
                },
            };
            if token.is_empty() || self.is(Fault::FirstPageOnly) {
                break;
            }
            if (token == last || turn >= PAGES) && !self.is(Fault::EndlessPages) {
                return Some(Err("no end".to_owned()));
            }
            last = token.to_owned();
            if self.is(Fault::LimitForgotten) {
                asked["page"] = json!({});
            }
            asked["page"]["token"] = json!(token);
        }
        Some(Ok(found))
    }
}
