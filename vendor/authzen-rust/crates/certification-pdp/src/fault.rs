//! Deliberate faults. `conformance/openid/run.sh faults` runs the OpenID suite
//! with each of them, which shows which faults the suite finds.

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::service::Service;
use hyper_util::service::TowerToHyperService;
use serde_json::{Value, json};

use authzen_rust::server::{Pdp, PdpService};

#[derive(Clone, Copy, PartialEq)]
pub enum Fault {
    /// Permits everything. The search results are correct.
    PermitAll,
    /// Denies everything. The search results are correct.
    DenyAll,
    /// Decides as if every subject were alice.
    IgnoreSubject,
    /// Ignores the `properties` of the subject, action, and resource.
    IgnoreProperties,
    /// Ignores the default values of a batch.
    IgnoreDefaults,
    /// Runs every batch with `execute_all`.
    IgnoreSemantic,
    /// Returns the decisions of a batch in the opposite order.
    ReverseBatch,
    /// Returns every subject, resource, or action of the fixture from a search,
    /// whatever the policy permits.
    SearchAll,
    /// Ignores the `page` of a search. The first page then contains all results
    /// of the fixture.
    IgnoreLimit,
    /// Returns a denial for an invalid request, instead of a 400.
    DenyInvalid,
    /// Returns no `X-Request-ID`.
    DropRequestId,
    /// Returns the decision as a string.
    DecisionAsString,
}

impl std::str::FromStr for Fault {
    type Err = String;

    fn from_str(name: &str) -> Result<Fault, String> {
        Ok(match name {
            "permit-all" => Fault::PermitAll,
            "deny-all" => Fault::DenyAll,
            "ignore-subject" => Fault::IgnoreSubject,
            "ignore-properties" => Fault::IgnoreProperties,
            "ignore-defaults" => Fault::IgnoreDefaults,
            "ignore-semantic" => Fault::IgnoreSemantic,
            "reverse-batch" => Fault::ReverseBatch,
            "search-all" => Fault::SearchAll,
            "ignore-limit" => Fault::IgnoreLimit,
            "deny-invalid" => Fault::DenyInvalid,
            "drop-request-id" => Fault::DropRequestId,
            "decision-as-string" => Fault::DecisionAsString,
            _ => return Err(format!("no fault has the name {name}")),
        })
    }
}

/// Applies `change` to the request or batch itself, and to each evaluation in
/// it.
fn each(body: &mut Value, change: impl Fn(&mut Value)) {
    change(body);
    if let Some(Value::Array(evaluations)) = body.get_mut("evaluations") {
        evaluations.iter_mut().for_each(change);
    }
}

impl Fault {
    /// Applies the fault to the request. A body that isn't an object stays
    /// unchanged, so that the service rejects it.
    fn change_request(self, body: &mut Value) {
        if !body.is_object() {
            return;
        }
        match self {
            Fault::IgnoreSubject => each(body, |request| {
                if let Some(id @ Value::String(_)) = request.pointer_mut("/subject/id") {
                    *id = json!("alice");
                }
            }),
            Fault::IgnoreProperties => each(body, |request| {
                for entity in ["subject", "action", "resource"] {
                    if let Some(Value::Object(entity)) = request.get_mut(entity)
                        && entity.get("properties").is_some_and(Value::is_object)
                    {
                        entity.remove("properties");
                    }
                }
            }),
            Fault::IgnoreDefaults if body.get("evaluations").is_some() => {
                for entity in ["subject", "action", "resource", "context"] {
                    body[entity] = Value::Null;
                }
            }
            Fault::IgnoreSemantic if body["options"].is_object() => body["options"] = Value::Null,
            Fault::IgnoreLimit if body["page"].is_object() => body["page"] = Value::Null,
            _ => {}
        }
    }

    fn change_response(self, path: &str, status: StatusCode, body: &mut Value) -> StatusCode {
        if self == Fault::DenyInvalid && status == StatusCode::BAD_REQUEST {
            *body = json!({"decision": false});
            return StatusCode::OK;
        }
        if status != StatusCode::OK {
            return status;
        }
        let answer = |to: Value| {
            move |response: &mut Value| {
                if let Some(decision) = response.get_mut("decision") {
                    *decision = to.clone();
                }
            }
        };
        match self {
            Fault::PermitAll => each(body, answer(json!(true))),
            Fault::DenyAll => each(body, answer(json!(false))),
            Fault::DecisionAsString => each(body, |response| {
                if let Some(decision) = response.get_mut("decision") {
                    *decision = json!(decision.to_string());
                }
            }),
            Fault::ReverseBatch => {
                if let Some(Value::Array(evaluations)) = body.get_mut("evaluations") {
                    evaluations.reverse();
                }
            }
            Fault::SearchAll => {
                let entities = |r#type: &str, ids: [&str; 2]| {
                    json!(ids.map(|id| json!({"type": r#type, "id": id})))
                };
                let all = match path.rsplit_once("/search/") {
                    Some((_, "subject")) => entities("user", ["alice", "bob"]),
                    Some((_, "resource")) => entities("record", ["record-1", "record-2"]),
                    Some((_, "action")) => {
                        json!(["read", "write", "delete"].map(|name| json!({"name": name})))
                    }
                    _ => return status,
                };
                body["results"] = all;
            }
            _ => {}
        }
        status
    }

    /// Calls the service, and applies the fault to the request or the response.
    pub async fn call<P: Pdp>(
        self,
        service: &TowerToHyperService<PdpService<P>>,
        request: Request<hyper::body::Incoming>,
    ) -> Result<Response<Full<Bytes>>, hyper::Error> {
        let path = request.uri().path().to_string();
        let (parts, body) = request.into_parts();
        let mut bytes = body.collect().await?.to_bytes();
        // A body that isn't JSON stays unchanged, so that the service rejects
        // it.
        if let Ok(mut body) = serde_json::from_slice(&bytes) {
            let sent: Value = body;
            body = sent.clone();
            self.change_request(&mut body);
            if body != sent {
                bytes = body.to_string().into();
            }
        }
        let request = Request::from_parts(parts, Full::new(bytes));
        let Ok(response) = service.call(request).await;
        let (mut parts, body) = response.into_parts();
        let mut bytes = body.to_bytes();
        if let Ok(mut body) = serde_json::from_slice(&bytes) {
            parts.status = self.change_response(&path, parts.status, &mut body);
            bytes = body.to_string().into();
        }
        if self == Fault::DropRequestId {
            parts.headers.remove("x-request-id");
        }
        Ok(Response::from_parts(parts, Full::new(bytes)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// If a fault had no effect, it would look like a fault that the suite
    /// doesn't find.
    #[test]
    fn each_fault_changes_a_message() {
        let request = json!({
            "subject": {"type": "user", "id": "bob", "properties": {"role": "clerk"}},
            "evaluations": [{"action": {"name": "read", "properties": {"soft": true}}}],
            "options": {"evaluations_semantic": "deny_on_first_deny"},
            "page": {"limit": 1},
        });
        let sent = |fault: Fault| {
            let mut body = request.clone();
            fault.change_request(&mut body);
            body
        };
        assert_eq!(sent(Fault::IgnoreSubject)["subject"]["id"], "alice");
        let body = sent(Fault::IgnoreProperties);
        assert_eq!(body["subject"].get("properties"), None);
        assert_eq!(body["evaluations"][0]["action"].get("properties"), None);
        assert_eq!(sent(Fault::IgnoreDefaults)["subject"], Value::Null);
        assert_eq!(sent(Fault::IgnoreSemantic)["options"], Value::Null);
        assert_eq!(sent(Fault::IgnoreLimit)["page"], Value::Null);

        let returned = |fault: Fault, path: &str, status: u16, mut body: Value| {
            let status = StatusCode::from_u16(status).unwrap();
            let status = fault.change_response(path, status, &mut body);
            (status.as_u16(), body)
        };
        let one = "/access/v1/evaluation";
        let (yes, no) = (json!({"decision": true}), json!({"decision": false}));
        assert_eq!(
            returned(Fault::PermitAll, one, 200, no.clone()),
            (200, yes.clone())
        );
        assert_eq!(
            returned(Fault::DenyAll, one, 200, yes.clone()),
            (200, no.clone())
        );
        assert_eq!(
            returned(Fault::DenyInvalid, one, 400, json!({"error": ""})),
            (200, no.clone())
        );
        assert_eq!(
            returned(Fault::DecisionAsString, one, 200, no.clone()).1,
            json!({"decision": "false"})
        );
        let (batch, reversed) = (json!([yes, no]), json!([no, yes]));
        assert_eq!(
            returned(Fault::ReverseBatch, "", 200, json!({"evaluations": batch})).1,
            json!({"evaluations": reversed})
        );
        let found = returned(
            Fault::SearchAll,
            "/access/v1/search/action",
            200,
            json!({"results": []}),
        );
        assert_eq!(found.1["results"].as_array().unwrap().len(), 3);
    }
}
