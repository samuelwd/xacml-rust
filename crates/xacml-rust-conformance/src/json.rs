//! A case in the JSON Profile's format: its request written in JSON must get
//! the same response, and the response in JSON must say what the XML does.

use serde_json::Value as Json;
use xacml_rust::testing::{compare_with_json, request_as_json};
use xacml_rust::{DataType, Decision, Limits, Outcome, Pdp, Request, Response, StatusCode, Value};

use crate::answer::{Answer, Single};
use crate::suite::Case;

/// Ways to write the request: all plain, all short, and some of each.
const WAYS: [u64; 6] = [0, 0xff, 0x55, 0xaa, 0x0f, 0xf0];

/// `response` is that of the XML request, and `found` what its XML says.
pub(crate) fn check(case: &Case, pdp: &Pdp, response: &Response, found: &Answer) -> Result<(), String> {
    match response.to_json() {
        Ok(json) => {
            let same = Answer::read_json(&json)?;
            if same != *found {
                return Err(format!("the response in JSON is {same:#?}, and in XML {found:#?}"));
            }
        }
        // The only one that the JSON Profile has no way to write (3.3.4).
        Err(_) if has_unsupported_double(response) => {}
        Err(error) => return Err(error.to_string()),
    }
    let is_read = Request::from_xml(&case.request, pdp.request_limits()).is_ok();
    for way in WAYS {
        let Some(json) = compare_with_json(&case.request, pdp.request_limits(), way)? else {
            return if is_read { Err("the request can't be written in JSON".into()) } else { Ok(()) };
        };
        let in_json = pdp.respond_to_json(&json).map_err(|stopped| stopped.to_string())?;
        let codes = |response: &Response| {
            response.results.iter().map(|one| (one.decision, one.status.code)).collect::<Vec<_>>()
        };
        let is_same = match (is_read, Request::from_json(&json, pdp.request_limits()).is_ok()) {
            // To the last step and message.
            (true, true) => format!("{:?}", in_json.results) == format!("{:?}", response.results),
            // Of a double that the JSON Profile has not (3.3.4), which
            // `compare_with_json` made sure of.
            (true, false) => codes(&in_json) == [(Decision::Indeterminate, StatusCode::SyntaxError)],
            // Only the message may be another.
            (false, _) => codes(&in_json) == codes(response),
        };
        if !is_same {
            return Err(format!("in JSON the answer is {in_json:#?}, and in XML {response:#?}\n{json}"));
        }
    }
    Ok(())
}

fn has_unsupported_double(response: &Response) -> bool {
    let sent = |result: &Outcome| {
        let attributes = result.attributes.iter().flat_map(|group| &group.attributes);
        let attributes = attributes.flat_map(|one| one.values().to_vec());
        let duties = result.obligations.iter().chain(&result.advice).flat_map(|duty| &duty.assignments);
        attributes.chain(duties.map(|one| one.value.clone())).collect::<Vec<_>>()
    };
    let is_unsupported = |value: &Value| match value {
        Value::Double(number) => !number.is_finite() || (*number == 0.0 && number.is_sign_negative()),
        _ => false,
    };
    response.results.iter().flat_map(sent).any(|value| is_unsupported(&value))
}

/// Whether the request of a case has an equal in JSON, which is accepted if it
/// is.
pub(crate) fn has_equal(case: &Case) -> bool {
    let limits = Limits::requests();
    request_as_json(&case.request, 0).is_some_and(|json| {
        Request::from_json(&json, &limits).is_ok() == Request::from_xml(&case.request, &limits).is_ok()
    })
}

impl Answer {
    /// Reads a response in the JSON Profile's format.
    ///
    /// # Errors
    ///
    /// Returns a message if the text isn't such a response.
    pub fn read_json(json: &str) -> Result<Self, String> {
        let document: Json = serde_json::from_str(json).map_err(|error| format!("the response is no JSON: {error}"))?;
        let results = document.get("Response").and_then(Json::as_array).ok_or("no \"Response\" array")?;
        Ok(Answer::of(results.iter().map(single).collect::<Result<_, _>>()?))
    }
}

/// A member that is a string, or `-` as for an attribute that XML lacks.
fn text<'a>(object: &'a Json, name: &str) -> &'a str {
    object.get(name).and_then(Json::as_str).unwrap_or("-")
}

fn list<'a>(object: &'a Json, name: &str) -> impl Iterator<Item = &'a Json> {
    object.get(name).and_then(Json::as_array).into_iter().flatten()
}

fn value(value: &Json, uri: &str) -> Result<String, String> {
    let data_type = DataType::from_uri(uri).ok_or_else(|| format!("the data type {uri}"))?;
    let text = match (value, data_type) {
        (Json::Object(_), DataType::XPathExpression) => {
            return Ok(format!("xpath({}):{}", text(value, "XPathCategory"), text(value, "XPath")));
        }
        (Json::Number(number), DataType::Integer | DataType::Double) => number.to_string(),
        (Json::Bool(truth), DataType::Boolean) => truth.to_string(),
        (Json::String(_), DataType::Integer | DataType::Double | DataType::Boolean | DataType::XPathExpression) => {
            return Err(format!("{value} for the type {uri}"));
        }
        (Json::String(text), _) => text.clone(),
        _ => return Err(format!("{value} for the type {uri}")),
    };
    let canonical = Value::parse(data_type, &text).map_err(|error| error.to_string())?;
    Ok(format!("{data_type:?}:{canonical}"))
}

fn duties(result: &Json, name: &str) -> Result<Vec<String>, String> {
    let mut found = Vec::new();
    for duty in list(result, name) {
        let mut assignments = Vec::new();
        for one in list(duty, "AttributeAssignment") {
            let names = ["AttributeId", "Category", "Issuer"].map(|name| text(one, name)).join(" ");
            let value = value(one.get("Value").ok_or("an assignment with no value")?, text(one, "DataType"))?;
            assignments.push(format!("{names} = {value}"));
        }
        assignments.sort();
        found.push(format!("{} {{{}}}", text(duty, "Id"), assignments.join(", ")));
    }
    found.sort();
    Ok(found)
}

fn single(result: &Json) -> Result<Single, String> {
    let mut attributes = Vec::new();
    for group in list(result, "Category") {
        for given in list(group, "Attribute") {
            let (category, id, issuer) = (text(group, "CategoryId"), text(given, "AttributeId"), text(given, "Issuer"));
            for one in list(given, "Value") {
                attributes.push(format!("{category} {id} {issuer} = {}", value(one, text(given, "DataType"))?));
            }
        }
    }
    attributes.sort();
    let mut policies = Vec::new();
    for name in ["PolicyIdReference", "PolicySetIdReference"] {
        for policy in result.get("PolicyIdentifierList").into_iter().flat_map(|policies| list(policies, name)) {
            policies.push(format!("{name} {} {}", text(policy, "Id"), text(policy, "Version")));
        }
    }
    policies.sort();
    let status = result.pointer("/Status/StatusCode").ok_or("a result with no status code")?;
    Ok(Single {
        decision: text(result, "Decision").to_owned(),
        status: text(status, "Value").to_owned(),
        attributes,
        obligations: duties(result, "Obligations")?,
        advice: duties(result, "AssociatedAdvice")?,
        policies,
    })
}
