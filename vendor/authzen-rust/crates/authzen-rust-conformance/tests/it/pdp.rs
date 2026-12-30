//! A small server for testing the server suite. It is correct, or has one
//! fault. `Pdp::decide` and `Pdp::find` also show how a server uses the
//! reference table.

use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use authzen_rust_conformance::{
    table::{Kind, Table},
    wire::{Line, Listener, Request, respond},
};
use serde_json::{Map, Value, json};

use crate::strict;

/// One fault of the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    AlwaysPermits,
    AlwaysDenies,
    StringDecision,
    ContextIsString,
    WrongContentType,
    CreatedStatus,
    MissingIsDeny,
    Unprocessable,
    AcceptsAnyType,
    NullIsMissing,
    NoRequestId,
    NoRequestIdOnRefusal,
    TrimsRequestId,
    AnswersGet,
    RefusesUnknown,
    AnyCase,
    LastDuplicateWins,
    IgnoresTrailing,
    IgnoresProperties,
    IgnoresContext,
    IgnoresType,
    FoldsIdentifiers,
    FailurePermits,
    FailureFailsBatch,
    MergesDefaults,
    KeepsDefaultContext,
    ReversesBatch,
    DropsLast,
    BatchForNone,
    TopLevelDecision,
    IgnoresSemantic,
    IncompleteItemIsDeny,
    StopsTooSoon,
    FiltersById,
    LeaksTypes,
    FindsTooMuch,
    NoResultsMember,
    UnknownIsError,
    NoToken,
    TokenAtEnd,
    NullToken,
    LoopsPages,
    IgnoresLimit,
    AnyToken,
    PageLast,
    WrongIdentifier,
    MetadataFails,
    MetadataIsText,
    HttpEndpoint,
    EmptyCapabilities,
    NullMetadata,
    UnsignedMetadata,
    NoAuthentication,
    ForbiddenStatus,
    NoChallenge,
    RefusesNullProperty,
    RefusesPageMember,
    RefusesChunks,
    GoesOn,
    NoPageAtEnd,
    DiesOfGet,
    NullIsTwo,
    LosesBetweenPages,
    DropsStrangers,
    NameHidesEntity,
    EmptyTypeIsRecord,
    EmptyIdIsRecord2,
    LargeIsDeny,
    CutsLongBatch,
    OwnContextIsDeny,
    UnknownFindsNothing,
    StrangerFindsAll,
    FiltersByAnyId,
    ActionNameInId,
    OddPageFindsNothing,
    ZeroLimitLacksResults,
    SixtyOnePages,
    EmptyChallenge,
    NoEvaluationEndpoint,
    NoSearchEndpoints,
    NoVersion,
    BrokenSignature,
}

pub struct Pdp {
    pub table: Table,
    pub fault: Option<Fault>,
    pub authorization: Option<String>,
    pub metadata: bool,
    pub identifier: Option<String>,
    /// The maximum number of results on a page if the request has no
    /// `page.limit`. `None` means no maximum.
    pub page_size: Option<usize>,
    /// Whether the server denies an evaluation with `null` in place of a
    /// default, instead of returning 400.
    pub denies_null: bool,
    /// Whether every second search response has its results in reverse order,
    /// and each page after the first repeats the last result of the page before
    /// it. A page with one result isn't repeated, because the search would
    /// never end.
    pub untidy: bool,
    searches: AtomicUsize,
}

impl Pdp {
    pub fn new(fault: Option<Fault>) -> Pdp {
        Pdp {
            table: Table::reference(),
            fault,
            authorization: None,
            metadata: true,
            identifier: Some("https://pdp.example.com".to_owned()),
            page_size: (fault == Some(Fault::LosesBetweenPages)).then_some(10),
            denies_null: false,
            untidy: false,
            searches: AtomicUsize::new(0),
        }
    }

    pub fn start(self, tls: Option<Arc<rustls::ServerConfig>>) -> Listener {
        let handler = move |request: &Request, line: &mut dyn Line| self.answer(request, line);
        Listener::start(tls, Arc::new(handler)).expect("a free port")
    }

    fn is(&self, fault: Fault) -> bool {
        self.fault == Some(fault)
    }

    fn answer(&self, request: &Request, line: &mut dyn Line) -> io::Result<()> {
        if self.is(Fault::DropsStrangers)
            && request.header("authorization").is_none()
            && self
                .checked(&self.parse(&request.body).unwrap_or_default())
                .is_err()
        {
            return Err(io::Error::other("no answer"));
        }
        let (mut status, body) = self.route(request);
        let good = status == 200;
        if good && self.is(Fault::CreatedStatus) {
            status = 201;
        }
        let json = body.starts_with(['{', '[']) && !self.is(Fault::WrongContentType);
        let kind = if json {
            "application/json"
        } else {
            "text/plain; charset=utf-8"
        };
        let mut headers = vec![("Content-Type", kind)];
        let hidden = self.is(Fault::NoRequestId) || (!good && self.is(Fault::NoRequestIdOnRefusal));
        if let Some(id) = request.header("x-request-id").filter(|_| !hidden) {
            let cut = if self.is(Fault::TrimsRequestId) {
                id.get(..64).unwrap_or(id)
            } else {
                id
            };
            headers.push(("X-Request-ID", cut));
        }
        if status == 401 && !self.is(Fault::NoChallenge) {
            let challenge = if self.is(Fault::EmptyChallenge) {
                ""
            } else {
                "Bearer"
            };
            headers.push(("WWW-Authenticate", challenge));
        }
        respond(line, status, &headers, body.as_bytes())
    }

    fn route(&self, request: &Request) -> (u16, String) {
        if request.method == "GET" && request.target == "/.well-known/authzen-configuration" {
            if self.is(Fault::MetadataFails) {
                return (500, "Internal error".to_owned());
            }
            if self.is(Fault::MetadataIsText) {
                return (200, "metadata".to_owned());
            }
            return if self.metadata {
                (200, self.published().to_string())
            } else {
                (404, "Not found".to_owned())
            };
        }
        if let Some(expected) = &self.authorization
            && request.header("authorization") != Some(expected)
            && !self.is(Fault::NoAuthentication)
        {
            let status = if self.is(Fault::ForbiddenStatus) {
                403
            } else {
                401
            };
            return (status, "Unauthorized".to_owned());
        }
        if request.method != "POST" && self.is(Fault::DiesOfGet) {
            return (500, "Internal error".to_owned());
        }
        if request.header("transfer-encoding").is_some() && self.is(Fault::RefusesChunks) {
            return (411, "Length required".to_owned());
        }
        if request.method != "POST" {
            return if self.is(Fault::AnswersGet) {
                (200, r#"{"decision":true}"#.to_owned())
            } else {
                (405, "Method not allowed".to_owned())
            };
        }
        let kind = request.header("content-type").unwrap_or_default();
        let kind = kind.split(';').next().unwrap_or_default().trim();
        if !kind.eq_ignore_ascii_case("application/json") && !self.is(Fault::AcceptsAnyType) {
            return (415, "Unsupported media type".to_owned());
        }
        if self.is(Fault::LargeIsDeny) && request.body.len() > 100_000 {
            return (200, r#"{"decision":false}"#.to_owned());
        }
        let done = self.parse(&request.body).and_then(|body| {
            match request.target.trim_start_matches("/access/v1/") {
                "evaluation" => self.one(&body, true),
                "evaluations" => self.many(&body),
                "search/subject" => self.find(Kind::Subject, &body),
                "search/resource" => self.find(Kind::Resource, &body),
                "search/action" => self.find(Kind::Action, &body),
                _ => Err((404, "Not found".to_owned())),
            }
        });
        match done {
            Ok(answer) => (200, answer),
            Err((400, _)) if self.is(Fault::MissingIsDeny) => {
                (200, r#"{"decision":false}"#.to_owned())
            }
            Err((400, why)) if self.is(Fault::Unprocessable) => (422, why),
            Err(refusal) => refusal,
        }
    }

    fn parse(&self, bytes: &[u8]) -> Result<Value, (u16, String)> {
        let mut bytes = bytes.to_vec();
        if self.is(Fault::AnyCase)
            && let Ok(text) = String::from_utf8(bytes.clone())
        {
            let text = text.replace("\"SUBJECT\"", "\"subject\"");
            bytes = text.replace("\"Subject\"", "\"subject\"").into_bytes();
        }
        let loose = self.is(Fault::LastDuplicateWins) || self.is(Fault::AnyCase);
        let value = if loose {
            serde_json::from_slice(&bytes).map_err(|error| error.to_string())
        } else if self.is(Fault::IgnoresTrailing) {
            let mut stream = serde_json::Deserializer::from_slice(&bytes).into_iter::<Value>();
            stream
                .next()
                .and_then(Result::ok)
                .ok_or_else(|| "no JSON".to_owned())
        } else {
            strict::parse(&bytes)
        }
        .map_err(bad)?;
        if !value.is_object() {
            return Err(bad("the body is no object"));
        }
        Ok(value)
    }

    fn entity(&self, request: &Value, member: &str, keys: &[&str]) -> Result<Value, (u16, String)> {
        let entity = request
            .get(member)
            .and_then(Value::as_object)
            .ok_or_else(|| bad(format!("no {member}")))?;
        for key in keys {
            let value = entity.get(*key);
            let nothing =
                self.is(Fault::NullIsMissing) && value.is_some_and(|value| !value.is_string());
            if !value.is_some_and(Value::is_string) && !nothing {
                return Err(bad(format!("no {key} in {member}")));
            }
        }
        let nulls = |all: &Value| {
            all.as_object()
                .is_some_and(|all| all.values().any(Value::is_null))
        };
        if self.is(Fault::RefusesNullProperty) && entity.get("properties").is_some_and(nulls) {
            return Err(bad(format!("null among the properties of {member}")));
        }
        if entity.get("properties").is_some_and(|all| !all.is_object()) {
            return Err(bad(format!("the properties of {member} are no object")));
        }
        Ok(Value::Object(entity.clone()))
    }

    fn checked(&self, request: &Value) -> Result<Value, (u16, String)> {
        let mut out = json!({
            "subject": self.entity(request, "subject", &["type", "id"])?,
            "action": self.entity(request, "action", &["name"])?,
            "resource": self.entity(request, "resource", &["type", "id"])?,
        });
        if let Some(context) = context(request)? {
            out["context"] = context;
        }
        Ok(out)
    }

    /// Returns the decision of the reference table. The server under test calls
    /// the table here.
    fn decide(&self, request: &Value) -> Result<(bool, Option<Map<String, Value>>), ()> {
        let mut request = request.clone();
        if self.is(Fault::IgnoresContext) {
            request["context"] = json!({});
        }
        if self.is(Fault::IgnoresProperties) {
            for member in ["subject", "action", "resource"] {
                if let Some(entity) = request[member].as_object_mut() {
                    entity.remove("properties");
                }
            }
        }
        if self.is(Fault::IgnoresType) && request["subject"]["type"] == "robot" {
            request["subject"]["type"] = json!("user");
        }
        if self.is(Fault::FoldsIdentifiers)
            && let Some(id) = request["subject"]["id"].as_str().map(str::to_lowercase)
        {
            request["subject"]["id"] = json!(id.trim());
        }
        // The unknown member `name` keeps the server from finding the resource and
        // its stored properties.
        if self.is(Fault::NameHidesEntity) && request["resource"].get("name").is_some() {
            request["resource"]["id"] = json!("unlisted");
        }
        if self.is(Fault::EmptyTypeIsRecord) && request["resource"]["type"] == "" {
            request["resource"]["type"] = json!("record");
        }
        if self.is(Fault::EmptyIdIsRecord2) && request["resource"]["id"] == "" {
            request["resource"]["id"] = json!("record-2");
        }
        let verdict = self.table.decide(&request).map_err(drop)?;
        Ok(match self.fault {
            Some(Fault::AlwaysPermits) => (true, None),
            Some(Fault::AlwaysDenies) => (false, None),
            _ => (verdict.decision, verdict.context),
        })
    }

    fn one(&self, request: &Value, alone: bool) -> Result<String, (u16, String)> {
        if alone && self.is(Fault::RefusesUnknown) {
            let known = ["subject", "action", "resource", "context"];
            let all = request.as_object().into_iter().flat_map(Map::keys);
            if let Some(other) = all.into_iter().find(|name| !known.contains(&name.as_str())) {
                return Err(bad(format!("unknown member {other}")));
            }
        }
        let request = self.checked(request)?;
        let failed = |()| (500, "The evaluation failed".to_owned());
        match self.decide(&request) {
            Err(()) if self.is(Fault::FailurePermits) => Ok(self.decision(true, None).to_string()),
            decided => {
                let (decision, context) = decided.map_err(failed)?;
                Ok(self.decision(decision, context).to_string())
            }
        }
    }

    fn decision(&self, decision: bool, context: Option<Map<String, Value>>) -> Value {
        let mut out = json!({ "decision": decision });
        if self.is(Fault::StringDecision) {
            out["decision"] = json!(decision.to_string());
        }
        if let Some(context) = context {
            out["context"] = Value::Object(context);
        }
        if self.is(Fault::ContextIsString) {
            out["context"] = json!("because");
        }
        out
    }

    fn many(&self, request: &Value) -> Result<String, (u16, String)> {
        let items = match request.get("evaluations") {
            None => &Vec::new(),
            Some(items) => items
                .as_array()
                .ok_or_else(|| bad("evaluations are no array"))?,
        };
        let semantic = match request.get("options") {
            None => "execute_all",
            Some(options) => {
                let options = options
                    .as_object()
                    .ok_or_else(|| bad("options are no object"))?;
                match options.get("evaluations_semantic") {
                    None => "execute_all",
                    Some(semantic) => semantic
                        .as_str()
                        .ok_or_else(|| bad("the semantic is no string"))?,
                }
            }
        };
        let known = [
            "execute_all",
            "deny_on_first_deny",
            "permit_on_first_permit",
        ];
        if !known.contains(&semantic) && !self.is(Fault::IgnoresSemantic) {
            return Err(bad("unknown semantic"));
        }
        if items.is_empty() && !self.is(Fault::BatchForNone) {
            return self.one(request, false);
        }
        let mut requests = Vec::new();
        for item in items {
            let Some(members) = item.as_object() else {
                return Err(bad("an evaluation is no object"));
            };
            if members.values().any(Value::is_null) {
                if self.is(Fault::NullIsTwo) {
                    requests.push(None);
                }
                if self.denies_null || self.is(Fault::NullIsTwo) {
                    requests.push(None);
                    continue;
                }
            }
            let whole = self.checked(&self.with_defaults(request, item));
            if whole.is_err() && !self.is(Fault::IncompleteItemIsDeny) {
                return whole.map(|_| String::new());
            }
            let denied = self.is(Fault::OwnContextIsDeny) && members.contains_key("context");
            requests.push(whole.ok().filter(|_| !denied));
        }
        if self.is(Fault::CutsLongBatch) {
            requests.truncate(1000);
        }
        let mut decisions = Vec::new();
        for request in requests {
            let decided = match request.map(|request| self.decide(&request)) {
                Some(Ok(decided)) => decided,
                Some(Err(())) if self.is(Fault::FailureFailsBatch) => {
                    return Err((500, "An evaluation failed".to_owned()));
                }
                Some(Err(())) if self.is(Fault::FailurePermits) => (true, None),
                _ => (false, None),
            };
            decisions.push(self.decision(decided.0, decided.1));
            let ends = match semantic {
                "deny_on_first_deny" => !decided.0,
                "permit_on_first_permit" => decided.0,
                _ => false,
            };
            let ends = ends && !self.is(Fault::GoesOn);
            if ends || (self.is(Fault::StopsTooSoon) && semantic != "execute_all") {
                break;
            }
        }
        if self.is(Fault::ReversesBatch) {
            decisions.reverse();
        }
        if self.is(Fault::DropsLast) && decisions.len() > 2 {
            decisions.pop();
        }
        let mut answer = json!({ "evaluations": decisions });
        if self.is(Fault::TopLevelDecision) {
            answer["decision"] = json!(true);
        }
        Ok(answer.to_string())
    }

    fn with_defaults(&self, request: &Value, item: &Value) -> Value {
        let mut whole = json!({});
        for member in ["subject", "action", "resource", "context"] {
            let kept = self.is(Fault::KeepsDefaultContext) && member == "context";
            let own = item
                .get(member)
                .filter(|_| !kept || request.get(member).is_none());
            if let Some(value) = own.or_else(|| request.get(member)) {
                whole[member] = value.clone();
            }
            if self.is(Fault::MergesDefaults)
                && let Some(all) = request[member].as_object()
                && let Some(into) = whole[member].as_object_mut()
            {
                for (name, value) in all {
                    into.entry(name.clone()).or_insert_with(|| value.clone());
                }
            }
        }
        whole
    }

    /// Runs a search in the reference table. The server under test calls the
    /// table here.
    fn find(&self, kind: Kind, body: &Value) -> Result<String, (u16, String)> {
        let keys = |member: Kind| -> &[&str] {
            if member == kind {
                &["type"]
            } else {
                &["type", "id"]
            }
        };
        let mut request = json!({
            "subject": self.entity(body, "subject", keys(Kind::Subject))?,
            "resource": self.entity(body, "resource", keys(Kind::Resource))?,
        });
        if kind != Kind::Action {
            request["action"] = self.entity(body, "action", &["name"])?;
        }
        if let Some(context) = context(body)? {
            request["context"] = context;
        }
        if let Some(page) = body.get("page") {
            check_page(page)?;
            if self.is(Fault::RefusesPageMember) && page.get("zzz").is_some() {
                return Err(bad("an unknown member of the page"));
            }
            request["page"] = page.clone();
        }
        let nothing = json!({ "results": [] }).to_string();
        if self.is(Fault::UnknownFindsNothing) && body.get("futureField").is_some() {
            return Ok(nothing);
        }
        if let Some(page) = body.get("page") {
            let odd = page["token"] == ""
                || page.get("zzz").is_some()
                || page.get("properties").is_some()
                || (page["token"].is_string() && page.get("limit").is_none());
            if self.is(Fault::OddPageFindsNothing) && odd {
                return Ok(nothing);
            }
            if self.is(Fault::ZeroLimitLacksResults) && page["limit"] == 0 {
                return Ok(json!({"page": {"next_token": "more"}}).to_string());
            }
        }
        // With a limit of 1000, 60 empty pages come before the page with all results.
        if self.is(Fault::SixtyOnePages) && request["page"]["limit"] == 1000 {
            let token = request["page"]["token"].as_str();
            let turn = token.map_or(Ok(0), str::parse::<usize>);
            let turn = turn.map_err(|_| bad("unknown token"))?;
            if turn < 60 {
                let page = json!({"next_token": (turn + 1).to_string()});
                return Ok(json!({"page": page, "results": []}).to_string());
            }
            request["page"] = json!({ "limit": 1000 });
        }
        if self.is(Fault::StrangerFindsAll) && request["subject"]["id"] == "nonexistent-user" {
            request["subject"]["id"] = json!("alice");
        }
        if let Some(size) = self.page_size
            && request["page"]["limit"].is_null()
        {
            request["page"]["limit"] = json!(size);
        }
        let given = request[kind.member()]["id"].clone();
        if kind != Kind::Action
            && let Some(entity) = request[kind.member()].as_object_mut()
        {
            entity.remove("id");
        }
        if self.is(Fault::UnknownIsError) && request["subject"]["type"] == "spaceship" {
            return Err(bad("unknown type"));
        }
        if self.is(Fault::AnyToken)
            && let Some(page) = request["page"].as_object_mut()
            && page.contains_key("token")
        {
            page.remove("token");
        }
        if self.is(Fault::IgnoresLimit)
            && let Some(page) = request["page"].as_object_mut()
            && let Some(limit) = page.get("limit").and_then(Value::as_u64)
        {
            page.insert("limit".to_owned(), json!(limit + 1));
        }
        let page = self
            .table
            .search_page(kind, &request)
            .map_err(|_| bad("unknown token"))?;
        let mut results = page.results;
        let mut next_token = page.next_token;
        if self.untidy {
            if let Some((sum, at)) = next_token.split_once('-')
                && results.len() > 1
                && let Ok(at) = at.parse::<usize>()
            {
                next_token = format!("{sum}-{}", at - 1);
            }
            if self.searches.fetch_add(1, Ordering::SeqCst) % 2 == 1 {
                results.reverse();
            }
        }
        if self.is(Fault::LosesBetweenPages) && request["page"]["token"].is_string() {
            results.pop();
        }
        if self.is(Fault::FiltersById) && given.is_string() {
            results.retain(|entity| entity["id"] == given);
        }
        if self.is(Fault::FiltersByAnyId) && body[kind.member()].get("id").is_some() {
            results.retain(|entity| entity["id"] == given);
        }
        if self.is(Fault::ActionNameInId) && kind == Kind::Action {
            for entity in &mut results {
                *entity = json!({"id": entity["name"], "name": "x"});
            }
        }
        if self.is(Fault::LeaksTypes) {
            results.push(json!({"type": "secret", "id": "x"}));
        }
        if self.is(Fault::FindsTooMuch) && kind == Kind::Subject {
            results.push(json!({"type": request["subject"]["type"], "id": "mallory"}));
        }
        let token = match self.fault {
            Some(Fault::NullToken) => json!(null),
            Some(Fault::TokenAtEnd) if next_token.is_empty() => json!("more"),
            Some(Fault::LoopsPages) if !next_token.is_empty() => request["page"]
                .get("token")
                .cloned()
                .unwrap_or(json!(next_token)),
            _ => json!(next_token),
        };
        let name = if self.is(Fault::NoResultsMember) {
            "entities"
        } else {
            "results"
        };
        let results = json!(results);
        let last = body["page"]["token"].is_string() && token == "";
        if self.is(Fault::NoToken) || (last && self.is(Fault::NoPageAtEnd)) {
            return Ok(json!({ name: results }).to_string());
        }
        let shown = json!({"next_token": token, "count": results.as_array().map(Vec::len), "total": page.total});
        Ok(if self.is(Fault::PageLast) {
            format!(r#"{{"{name}":{results},"page":{shown}}}"#)
        } else {
            format!(r#"{{"page":{shown},"{name}":{results}}}"#)
        })
    }

    fn published(&self) -> Value {
        let base = self.identifier.as_deref().unwrap_or("https://127.0.0.1");
        let mut metadata = json!({
            "policy_decision_point": base,
            "access_evaluation_endpoint": format!("{base}/access/v1/evaluation"),
            "access_evaluations_endpoint": format!("{base}/access/v1/evaluations"),
            "search_subject_endpoint": format!("{base}/access/v1/search/subject"),
            "search_resource_endpoint": format!("{base}/access/v1/search/resource"),
            "search_action_endpoint": format!("{base}/access/v1/search/action"),
        });
        match self.fault {
            Some(Fault::WrongIdentifier) => {
                metadata["policy_decision_point"] = json!(format!("{base}/"));
            }
            Some(Fault::HttpEndpoint) => {
                let open = base.replace("https", "http");
                metadata["search_action_endpoint"] =
                    json!(format!("{open}/access/v1/search/action"));
            }
            Some(Fault::EmptyCapabilities) => metadata["capabilities"] = json!([]),
            Some(Fault::NullMetadata) => metadata["signed_metadata"] = json!(null),
            // The header {"alg":"none"} and the claims {"iss":"x"}.
            Some(Fault::UnsignedMetadata) => {
                metadata["signed_metadata"] = json!("eyJhbGciOiJub25lIn0.eyJpc3MiOiJ4In0.");
            }
            // The header {"alg":"ES256"}, the claims {"iss":"x"}, and a signature
            // that isn't base64url.
            Some(Fault::BrokenSignature) => {
                metadata["signed_metadata"] = json!("eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJ4In0.***");
            }
            Some(Fault::NoVersion) => {
                metadata["access_evaluation_endpoint"] = json!(format!("{base}/access/decide"));
            }
            Some(Fault::NoEvaluationEndpoint) => {
                remove(&mut metadata, &["access_evaluation_endpoint"]);
            }
            Some(Fault::NoSearchEndpoints) => remove(
                &mut metadata,
                &[
                    "search_subject_endpoint",
                    "search_resource_endpoint",
                    "search_action_endpoint",
                ],
            ),
            _ => {}
        }
        metadata
    }
}

fn remove(metadata: &mut Value, names: &[&str]) {
    if let Some(metadata) = metadata.as_object_mut() {
        metadata.retain(|name, _| !names.contains(&name.as_str()));
    }
}

fn bad(why: impl Into<String>) -> (u16, String) {
    (400, why.into())
}

fn context(request: &Value) -> Result<Option<Value>, (u16, String)> {
    match request.get("context") {
        None => Ok(None),
        Some(context) if context.is_object() => Ok(Some(context.clone())),
        Some(_) => Err(bad("the context is no object")),
    }
}

fn check_page(page: &Value) -> Result<(), (u16, String)> {
    let page = page
        .as_object()
        .ok_or_else(|| bad("the page is no object"))?;
    let good = page.get("limit").is_none_or(Value::is_u64)
        && page.get("token").is_none_or(Value::is_string)
        && page.get("properties").is_none_or(Value::is_object);
    if good {
        Ok(())
    } else {
        Err(bad("a wrong page"))
    }
}
