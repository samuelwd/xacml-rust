//! Converts AuthZEN requests to XACML requests, and XACML results to AuthZEN decisions.
//!
//! `docs/authzen.md` describes the mapping. It follows the working group's draft of an
//! [XACML profile](https://hackmd.io/@oidf-wg-authzen/xacml-to-authzen), and defines what
//! the draft leaves open. This module doesn't depend on HTTP.

use std::collections::HashSet;
use std::fmt;

use authzen_rust::{Context, Decision, EvaluationRequest, Properties};
use serde_json::{Number, Value as Json, json};
use xacml_rust::{AttributeAssignment, Decision as XacmlDecision, Duty, Integer, Outcome, Request, Value, category};

pub(crate) const SUBJECT_ID: &str = "urn:oasis:names:tc:xacml:1.0:subject:subject-id";
pub(crate) const RESOURCE_ID: &str = "urn:oasis:names:tc:xacml:1.0:resource:resource-id";
pub(crate) const ACTION_ID: &str = "urn:oasis:names:tc:xacml:1.0:action:action-id";

/// The maximum bytes of the names of all nested members of a request. Each name includes
/// the names of the objects around it, so a short request can produce very long names.
const MOST_NAMES: usize = 1 << 20;

/// How a `Permit` with obligations is answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Obligations {
    /// As a deny, because a PEP may not read the context.
    Deny,
    /// As a permit, with the obligations in the context.
    InContext,
}

/// The reason that a request can't be written in XACML.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NotMapped(String);

impl fmt::Display for NotMapped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Returns the XACML request for one evaluation.
///
/// Adds the work to `steps`, also after an error. One unit is about as much work as an
/// evaluation step. The work must be counted because the evaluations of a batch can share a
/// large entity, which is mapped again for each of them.
pub(crate) fn request(asked: &EvaluationRequest, steps: &mut u64) -> Result<Request, NotMapped> {
    let (subject, action, resource) = (&*asked.subject, &*asked.action, &*asked.resource);
    let mut mapping = Mapping { request: Request::new(), names_left: MOST_NAMES, steps };
    let own = [("type", &subject.r#type), ("id", &subject.id), (SUBJECT_ID, &subject.id)];
    mapping.entity("subject", category::SUBJECT, &own, &subject.properties)?;
    let own = [("name", &action.name), (ACTION_ID, &action.name)];
    mapping.entity("action", category::ACTION, &own, &action.properties)?;
    let own = [("type", &resource.r#type), ("id", &resource.id), (RESOURCE_ID, &resource.id)];
    mapping.entity("resource", category::RESOURCE, &own, &resource.properties)?;
    if let Some(context) = &asked.context {
        mapping.entity("context", category::ENVIRONMENT, &[], context)?;
    }
    Ok(mapping.request)
}

struct Mapping<'s> {
    request: Request,
    names_left: usize,
    steps: &'s mut u64,
}

/// One of the four parts of a request. Each part is a category in XACML.
struct Entity {
    name: &'static str,
    category: &'static str,
    /// The names of the attributes so far. Each attribute must come from a single member.
    taken: HashSet<String>,
}

impl Mapping<'_> {
    /// Maps an entity. `own` has the members that aren't properties. A property must not
    /// add a value to one of them. Otherwise, a PEP that passes on properties would let
    /// others choose the subject.
    fn entity(
        &mut self,
        name: &'static str,
        category: &'static str,
        own: &[(&str, &String)],
        properties: &Properties,
    ) -> Result<(), NotMapped> {
        let mut entity = Entity { name, category, taken: HashSet::with_capacity(own.len() + properties.len()) };
        for (id, text) in own {
            let value = self.string(&entity, text)?;
            self.add(&mut entity, (*id).to_owned(), vec![value])?;
        }
        for (id, value) in properties {
            if value.is_object() {
                let whole = self.canonical(&entity, value)?;
                self.add(&mut entity, id.clone(), vec![whole])?;
            }
            self.property(&mut entity, id.clone(), value)?;
        }
        Ok(())
    }

    /// Maps a property and its nested members. The nesting is at most
    /// [`authzen_rust::json::DEEPEST`], so the recursion is bounded.
    fn property(&mut self, entity: &mut Entity, id: String, value: &Json) -> Result<(), NotMapped> {
        let values = match value {
            Json::Object(members) => {
                for (member, value) in members {
                    let length = id.len() + 1 + member.len();
                    self.names_left = self.names_left.checked_sub(length).ok_or_else(|| {
                        NotMapped(format!("{}: the names of nested members are too long in total", entity.name))
                    })?;
                    self.property(entity, format!("{id}.{member}"), value)?;
                }
                return Ok(());
            }
            Json::Array(items) if items.iter().all(is_plain) => {
                items.iter().map(|item| self.plain(entity, item)).collect::<Result<Vec<_>, _>>()?
            }
            Json::Array(_) => vec![self.canonical(entity, value)?],
            Json::Null => Vec::new(),
            plain => vec![self.plain(entity, plain)?],
        };
        self.add(entity, id, values)
    }

    fn plain(&mut self, entity: &Entity, value: &Json) -> Result<Value, NotMapped> {
        match value {
            Json::Bool(value) => Ok(Value::Boolean(*value)),
            Json::Number(number) => {
                let integer = number.as_i64().map(Integer::from).or_else(|| number.as_u64().map(Integer::from));
                let double = || number.as_f64().filter(|double| double.is_finite()).map(Value::Double);
                let wrong = || NotMapped(format!("{}: a number is out of range", entity.name));
                integer.map(Value::Integer).or_else(double).ok_or_else(wrong)
            }
            Json::String(text) => self.string(entity, text),
            // Callers handle these values before, so this error shows a mistake in a new
            // caller.
            Json::Null | Json::Array(_) | Json::Object(_) => {
                Err(NotMapped(format!("{}: a value has no data type", entity.name)))
            }
        }
    }

    fn canonical(&mut self, entity: &Entity, value: &Json) -> Result<Value, NotMapped> {
        let text = canonical(value);
        // Counts more steps for each byte than for a string, because a list of many short
        // values takes much longer to convert.
        *self.steps += text.len() as u64 / 4;
        self.string(entity, &text)
    }

    fn string(&mut self, entity: &Entity, text: &str) -> Result<Value, NotMapped> {
        *self.steps += text.len() as u64 / 16;
        check(entity, text)?;
        Ok(Value::string(text))
    }

    fn add(&mut self, entity: &mut Entity, id: String, values: Vec<Value>) -> Result<(), NotMapped> {
        *self.steps += 8 * (1 + values.len() as u64) + id.len() as u64 / 16;
        check(entity, &id)?;
        if !entity.taken.insert(id.clone()) {
            // The error quotes only the start of the name, because a name can be as long as
            // the request.
            let start: String = id.chars().take(100).collect();
            return Err(NotMapped(format!("{}: two members are the attribute {start:?}", entity.name)));
        }
        let request = std::mem::take(&mut self.request);
        self.request = request.with(entity.category, id, values);
        Ok(())
    }
}

fn is_plain(value: &Json) -> bool {
    matches!(value, Json::Bool(_) | Json::Number(_) | Json::String(_))
}

/// Refuses characters that XML can't represent, because an XACML string can't contain them.
fn check(entity: &Entity, text: &str) -> Result<(), NotMapped> {
    let is_xml = |one: char| matches!(one, '\t' | '\n' | '\r' | ' '..='\u{FFFD}' | '\u{10000}'..);
    match text.chars().find(|one| !is_xml(*one)) {
        None => Ok(()),
        Some(wrong) => {
            Err(NotMapped(format!("{}: the character {wrong:?} can't be in a string of XACML", entity.name)))
        }
    }
}

/// Returns the JSON text without white space between tokens, and with the members of objects sorted
/// by name, so that the order of members makes no difference.
fn canonical(value: &Json) -> String {
    fn write(value: &Json, out: &mut String) {
        match value {
            Json::Object(members) => {
                let mut members: Vec<_> = members.iter().collect();
                members.sort_unstable_by_key(|(name, _)| *name);
                out.push('{');
                for (at, (name, value)) in members.into_iter().enumerate() {
                    if at > 0 {
                        out.push(',');
                    }
                    *out += &Json::from(name.as_str()).to_string();
                    out.push(':');
                    write(value, out);
                }
                out.push('}');
            }
            Json::Array(items) => {
                out.push('[');
                for (at, item) in items.iter().enumerate() {
                    if at > 0 {
                        out.push(',');
                    }
                    write(item, out);
                }
                out.push(']');
            }
            plain => *out += &plain.to_string(),
        }
    }
    let mut out = String::new();
    write(value, &mut out);
    out
}

/// The error for an obligation or advice that JSON can't represent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NotWritten;

/// Returns the AuthZEN decision for a result. The decision is `true` only for a `Permit`
/// without obligations, or for a `Permit` with obligations if `obligations` is
/// [`Obligations::InContext`].
///
/// Returns `NotWritten` if an obligation or advice can't be represented. The caller
/// must deny access because the PEP would receive incomplete information.
pub(crate) fn decision(outcome: &Outcome, obligations: Obligations) -> Result<Decision, NotWritten> {
    let is_permit = outcome.decision == XacmlDecision::Permit
        && (outcome.obligations.is_empty() || obligations == Obligations::InContext);
    let mut context = Context::new();
    if !outcome.obligations.is_empty() {
        context.insert("xacml.obligations".into(), duties(&outcome.obligations)?);
    }
    if !outcome.advice.is_empty() {
        context.insert("xacml.advice".into(), duties(&outcome.advice)?);
    }
    match outcome.decision {
        XacmlDecision::Permit | XacmlDecision::Deny if context.is_empty() => return Ok(Decision::from(is_permit)),
        XacmlDecision::Permit | XacmlDecision::Deny | XacmlDecision::NotApplicable => {}
        XacmlDecision::Indeterminate => {
            let status = json!({
                "StatusCode": {"Value": outcome.status.code.uri()},
                "StatusMessage": outcome.status.message.as_str(),
            });
            context.insert("xacml.status".into(), status);
        }
    }
    context.insert("xacml.decision".into(), outcome.decision.name().into());
    Ok(Decision::from(is_permit).with_context(context))
}

/// Writes obligations or advice in the format of the JSON Profile (sections 5.2.5 and
/// 5.2.6).
fn duties(duties: &[Duty]) -> Result<Json, NotWritten> {
    let assignment = |assignment: &AttributeAssignment| {
        let mut object = json!({
            "AttributeId": assignment.id.as_str(),
            "DataType": assignment.value.data_type().uri(),
            "Value": value(&assignment.value)?,
        });
        for (name, text) in [("Category", &assignment.category), ("Issuer", &assignment.issuer)] {
            if let Some(text) = text {
                object[name] = text.as_str().into();
            }
        }
        Ok(object)
    };
    let duty = |duty: &Duty| {
        let mut object = json!({"Id": duty.id.as_str()});
        if !duty.assignments.is_empty() {
            object["AttributeAssignment"] = duty.assignments.iter().map(assignment).collect::<Result<_, _>>()?;
        }
        Ok(object)
    };
    duties.iter().map(duty).collect()
}

/// Writes a value so that the PEP can read the same value back. AuthZEN's JSON has only
/// integers of 64 bits.
fn value(value: &Value) -> Result<Json, NotWritten> {
    match value {
        Value::Boolean(value) => Ok((*value).into()),
        Value::Integer(value) => {
            let large = || value.to_string().parse::<u64>().ok().map(Json::from);
            value.to_i64().map(Json::from).or_else(large).ok_or(NotWritten)
        }
        Value::Double(value) => Number::from_f64(*value).map(Json::Number).ok_or(NotWritten),
        // The text of an XPath alone doesn't include its category and namespaces.
        Value::XPathExpression(_) => Err(NotWritten),
        other => Ok(other.to_string().into()),
    }
}

#[cfg(test)]
mod tests;
