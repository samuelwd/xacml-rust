//! The Access Evaluations API (section 7).

use std::sync::Arc;

use serde::ser::SerializeMap;
use serde::{Serialize, Serializer};
use serde_json::{Map, Value};

use crate::json::{self, DEFAULT_MAX_DEPTH, DEFAULT_MAX_VALUES};
use crate::read::{self, Object, Path};
use crate::{
    Action, Context, Decision, EvaluationRequest, ParseError, ParseErrorCode, Resource, Subject,
};

/// `options.evaluations_semantic` ([section 7.1.2.1]).
///
/// [section 7.1.2.1]: https://openid.net/specs/authorization-api-1_0.html#section-7.1.2.1
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Semantic {
    /// The PDP returns a decision for every evaluation.
    #[default]
    ExecuteAll,
    /// The response can end at the first denial or failure, like `&&`.
    DenyOnFirstDeny,
    /// The response can end at the first permit, like `||`.
    PermitOnFirstPermit,
}

impl Semantic {
    /// Returns the value in JSON, for example `execute_all`.
    pub fn as_str(self) -> &'static str {
        match self {
            Semantic::ExecuteAll => "execute_all",
            Semantic::DenyOnFirstDeny => "deny_on_first_deny",
            Semantic::PermitOnFirstPermit => "permit_on_first_permit",
        }
    }

    /// Returns whether `decision` ends the batch, so that later evaluations are skipped.
    pub(crate) fn ends_at(self, decision: &Decision) -> bool {
        match self {
            Semantic::ExecuteAll => false,
            Semantic::DenyOnFirstDeny => !decision.decision,
            Semantic::PermitOnFirstPermit => decision.decision,
        }
    }

    fn read(value: Value, path: Path<'_>) -> Result<Semantic, ParseError> {
        let name = read::string(value, path)?;
        [
            Semantic::ExecuteAll,
            Semantic::DenyOnFirstDeny,
            Semantic::PermitOnFirstPermit,
        ]
        .into_iter()
        .find(|semantic| semantic.as_str() == name)
        .ok_or_else(|| path.error(ParseErrorCode::UnknownSemantic))
    }
}

/// The `options` of an Access Evaluations request ([section 7.1.2]).
///
/// [section 7.1.2]: https://openid.net/specs/authorization-api-1_0.html#section-7.1.2
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Options {
    /// The semantic of the batch. `None` means [`Semantic::ExecuteAll`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evaluations_semantic: Option<Semantic>,
    /// Options that are specific to your PDP. This crate's server ignores them. A member with the
    /// name `evaluations_semantic` isn't written. Use the field above for the semantic.
    #[serde(flatten, serialize_with = "without_semantic")]
    pub other: Map<String, Value>,
}

/// Serializes the other options without `evaluations_semantic`. A second member with that name
/// would make the request invalid.
fn without_semantic<S: Serializer>(
    other: &Map<String, Value>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let named = |(name, _): &(&String, &Value)| *name != "evaluations_semantic";
    serializer.collect_map(other.iter().filter(named))
}

impl Options {
    fn is_empty(&self) -> bool {
        self.evaluations_semantic.is_none() && self.other.is_empty()
    }

    fn read(value: Value, path: Path<'_>) -> Result<Options, ParseError> {
        let mut object = Object::new(value, path)?;
        Ok(Options {
            evaluations_semantic: object.optional("evaluations_semantic", Semantic::read)?,
            other: object.rest(),
        })
    }
}

/// One item of `evaluations`. For a part that is `None`, the default of the request is used.
///
/// A part that was `null` in the JSON is `None` too, but the default isn't used for it: see
/// [`EvaluationsRequest::resolve`].
#[derive(Debug, Clone, Default, PartialEq)]
#[non_exhaustive]
pub struct Evaluation {
    /// Replaces the whole default subject.
    pub subject: Option<Arc<Subject>>,
    /// Replaces the whole default action.
    pub action: Option<Arc<Action>>,
    /// Replaces the whole default resource.
    pub resource: Option<Arc<Resource>>,
    /// Replaces the whole default context.
    pub context: Option<Arc<Context>>,
    /// The parts that were `null` in the JSON. A part that has since been set doesn't count as
    /// `null`.
    nulls: Nulls,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Nulls {
    subject: bool,
    action: bool,
    resource: bool,
    context: bool,
}

impl Serialize for Evaluation {
    /// Writes a `null` for each part that was `null` and hasn't been set since. If the part were
    /// omitted, the receiver would use the default.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        fn part<M: SerializeMap>(
            map: &mut M,
            name: &str,
            part: &Option<Arc<impl Serialize>>,
            null: bool,
        ) -> Result<(), M::Error> {
            if part.is_some() || null {
                map.serialize_entry(name, part)?;
            }
            Ok(())
        }
        let mut map = serializer.serialize_map(None)?;
        part(&mut map, "subject", &self.subject, self.nulls.subject)?;
        part(&mut map, "action", &self.action, self.nulls.action)?;
        part(&mut map, "resource", &self.resource, self.nulls.resource)?;
        part(&mut map, "context", &self.context, self.nulls.context)?;
        map.end()
    }
}

/// Adds the methods that set the four parts, both for an item and for the defaults.
macro_rules! parts {
    ($name:ident) => {
        impl $name {
            /// Sets the subject.
            #[must_use]
            pub fn with_subject(mut self, subject: impl Into<Arc<Subject>>) -> $name {
                self.subject = Some(subject.into());
                self
            }

            /// Sets the action.
            #[must_use]
            pub fn with_action(mut self, action: impl Into<Arc<Action>>) -> $name {
                self.action = Some(action.into());
                self
            }

            /// Sets the resource.
            #[must_use]
            pub fn with_resource(mut self, resource: impl Into<Arc<Resource>>) -> $name {
                self.resource = Some(resource.into());
                self
            }

            /// Sets the context.
            #[must_use]
            pub fn with_context(mut self, context: impl Into<Arc<Context>>) -> $name {
                self.context = Some(context.into());
                self
            }
        }
    };
}

parts!(Evaluation);
parts!(EvaluationsRequest);

impl Evaluation {
    /// Returns an item that uses every default.
    pub fn new() -> Evaluation {
        Evaluation::default()
    }

    fn read(value: Value, path: Path<'_>) -> Result<Evaluation, ParseError> {
        Evaluation::take(&mut Object::new(value, path)?)
    }

    fn take(object: &mut Object<'_>) -> Result<Evaluation, ParseError> {
        let nulls = Nulls {
            subject: object.is_null("subject"),
            action: object.is_null("action"),
            resource: object.is_null("resource"),
            context: object.is_null("context"),
        };
        Ok(Evaluation {
            nulls,
            subject: object.optional("subject", Subject::read)?.map(Arc::new),
            action: object.optional("action", Action::read)?.map(Arc::new),
            resource: object.optional("resource", Resource::read)?.map(Arc::new),
            context: object.optional("context", read::object)?.map(Arc::new),
        })
    }
}

impl From<EvaluationRequest> for Evaluation {
    fn from(request: EvaluationRequest) -> Evaluation {
        let EvaluationRequest {
            subject,
            action,
            resource,
            context,
        } = request;
        Evaluation {
            subject: Some(subject),
            action: Some(action),
            resource: Some(resource),
            context,
            nulls: Nulls::default(),
        }
    }
}

/// An Access Evaluations request ([section 7.1]).
///
/// ```
/// use authzen_rust::{Action, Evaluation, EvaluationsRequest, Resource, Semantic, Subject};
///
/// let documents = ["1", "2", "3"];
/// let request = EvaluationsRequest::new(
///     documents.map(|id| Evaluation::new().with_resource(Resource::new("document", id))),
/// )
/// .with_subject(Subject::new("user", "alice"))
/// .with_action(Action::new("read"))
/// .with_semantic(Semantic::DenyOnFirstDeny);
/// assert_eq!(request.resolve().unwrap().len(), 3);
/// ```
///
/// [section 7.1]: https://openid.net/specs/authorization-api-1_0.html#section-7.1
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[non_exhaustive]
pub struct EvaluationsRequest {
    /// The default subject.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<Arc<Subject>>,
    /// The default action.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<Arc<Action>>,
    /// The default resource.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource: Option<Arc<Resource>>,
    /// The default context.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<Arc<Context>>,
    /// The options.
    #[serde(skip_serializing_if = "Options::is_empty")]
    pub options: Options,
    /// The evaluations. If the list is empty, the defaults are a single Access Evaluation.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub evaluations: Vec<Evaluation>,
}

impl EvaluationsRequest {
    /// Returns a request with these evaluations and no defaults.
    pub fn new(evaluations: impl IntoIterator<Item = impl Into<Evaluation>>) -> EvaluationsRequest {
        let evaluations = evaluations.into_iter().map(Into::into).collect();
        EvaluationsRequest {
            evaluations,
            ..EvaluationsRequest::default()
        }
    }

    /// Sets `options.evaluations_semantic`.
    #[must_use]
    pub fn with_semantic(mut self, semantic: Semantic) -> EvaluationsRequest {
        self.options.evaluations_semantic = Some(semantic);
        self
    }

    /// Returns the semantic, or [`Semantic::ExecuteAll`] if the request doesn't set one.
    pub fn semantic(&self) -> Semantic {
        self.options.evaluations_semantic.unwrap_or_default()
    }

    /// Parses the body of a request with [`json::parse`].
    ///
    /// This function doesn't check that every evaluation is complete. [`resolve`](Self::resolve)
    /// does.
    pub fn from_slice(body: &[u8]) -> Result<EvaluationsRequest, ParseError> {
        EvaluationsRequest::from_value(json::parse(body, DEFAULT_MAX_DEPTH, DEFAULT_MAX_VALUES)?)
    }

    /// Reads a request from a document that is already parsed. See
    /// [`from_slice`](Self::from_slice).
    pub fn from_value(body: Value) -> Result<EvaluationsRequest, ParseError> {
        let mut body = Object::new(body, Path::Root)?;
        let Evaluation {
            subject,
            action,
            resource,
            context,
            nulls: _,
        } = Evaluation::take(&mut body)?;
        Ok(EvaluationsRequest {
            subject,
            action,
            resource,
            context,
            options: body.optional("options", Options::read)?.unwrap_or_default(),
            evaluations: body
                .optional("evaluations", read_evaluations)?
                .unwrap_or_default(),
        })
    }

    /// Returns every evaluation with its defaults filled in ([section 7.1.1]), in order. If the
    /// request has no evaluations, returns one evaluation that consists of the defaults.
    ///
    /// If an evaluation has no subject, action, or resource, and there is no default for it, the
    /// whole request is an error.
    ///
    /// If a part of an evaluation is `null` and the request has a default for it, only that
    /// evaluation is an error in the list, because it isn't clear whether the PEP means the default
    /// or no value. Count that evaluation as a denial, and continue as the semantic requires.
    ///
    /// ```
    /// use authzen_rust::EvaluationsRequest;
    ///
    /// let body = br#"{
    ///     "subject": {"type": "user", "id": "alice"},
    ///     "action": {"name": "read"},
    ///     "context": {"network": "public"},
    ///     "evaluations": [
    ///         {"resource": {"type": "document", "id": "1"}},
    ///         {"resource": {"type": "document", "id": "2"}, "context": null}
    ///     ]
    /// }"#;
    /// let evaluations = EvaluationsRequest::from_slice(body).unwrap().resolve().unwrap();
    /// assert!(evaluations[0].is_ok());
    /// assert_eq!(evaluations[1].as_ref().unwrap_err().path(), "evaluations[1].context");
    /// ```
    ///
    /// [section 7.1.1]: https://openid.net/specs/authorization-api-1_0.html#section-7.1.1
    pub fn resolve(&self) -> Result<Vec<Result<EvaluationRequest, ParseError>>, ParseError> {
        let list = Path::Member(&Path::Root, "evaluations");
        if self.evaluations.is_empty() {
            return Ok(vec![self.resolve_one(&Evaluation::new(), Path::Root)?]);
        }
        let resolve = |(index, item)| self.resolve_one(item, Path::Item(&list, index));
        self.evaluations.iter().enumerate().map(resolve).collect()
    }

    fn resolve_one(
        &self,
        item: &Evaluation,
        path: Path<'_>,
    ) -> Result<Result<EvaluationRequest, ParseError>, ParseError> {
        fn pick<T>(
            own: &Option<Arc<T>>,
            default: &Option<Arc<T>>,
            path: Path<'_>,
            name: &'static str,
        ) -> Result<Arc<T>, ParseError> {
            let found = own.as_ref().or(default.as_ref()).cloned();
            found.ok_or_else(|| Path::Member(&path, name).error(ParseErrorCode::Missing))
        }
        // Finds the errors of the whole request first, whether or not a part is `null`.
        let request = EvaluationRequest {
            subject: pick(&item.subject, &self.subject, path, "subject")?,
            action: pick(&item.action, &self.action, path, "action")?,
            resource: pick(&item.resource, &self.resource, path, "resource")?,
            context: item.context.as_ref().or(self.context.as_ref()).cloned(),
        };
        let nulls = &item.nulls;
        let unclear = [
            ("subject", nulls.subject && item.subject.is_none()),
            ("action", nulls.action && item.action.is_none()),
            ("resource", nulls.resource && item.resource.is_none()),
            (
                "context",
                nulls.context && item.context.is_none() && self.context.is_some(),
            ),
        ];
        Ok(match unclear.iter().find(|(_, unclear)| *unclear) {
            Some((name, _)) => Err(Path::Member(&path, name).error(ParseErrorCode::WrongType)),
            None => Ok(request),
        })
    }

    /// Reads the response to this request ([section 7.2]).
    ///
    /// The response contains no identifiers, only an order, so its length must be one that the
    /// semantic allows. The response is an error if:
    ///
    /// - `evaluations` is missing, or longer than the request's
    /// - `evaluations` is shorter with [`Semantic::ExecuteAll`]
    /// - `evaluations` is shorter with [`Semantic::DenyOnFirstDeny`] and isn't a list of permits
    ///   that ends with the first denial
    /// - `evaluations` is shorter with [`Semantic::PermitOnFirstPermit`] and isn't a list of
    ///   denials that ends with the first permit
    ///
    /// A PDP may also return every decision with a short-circuit semantic.
    ///
    /// Use this function if you send requests with your own transport. The client calls it for you.
    ///
    /// [section 7.2]: https://openid.net/specs/authorization-api-1_0.html#section-7.2
    pub fn read_response(&self, body: &[u8]) -> Result<EvaluationsResponse, ParseError> {
        let mut body = Object::new(
            json::parse(body, DEFAULT_MAX_DEPTH, DEFAULT_MAX_VALUES)?,
            Path::Root,
        )?;
        let decisions = body.required("evaluations", |value, path| {
            let items = read::array(value, path)?;
            if items.len() > self.evaluations.len() {
                return Err(path.error(ParseErrorCode::Inconsistent));
            }
            let read = |(index, item)| Decision::read(item, Path::Item(&path, index));
            let decisions = items
                .into_iter()
                .enumerate()
                .map(read)
                .collect::<Result<Vec<_>, _>>()?;
            if decisions.len() < self.evaluations.len() {
                let first_end = decisions
                    .iter()
                    .position(|decision| self.semantic().ends_at(decision));
                if first_end.is_none_or(|index| index + 1 != decisions.len()) {
                    return Err(path.error(ParseErrorCode::Inconsistent));
                }
            }
            Ok(decisions)
        })?;
        Ok(EvaluationsResponse {
            decisions,
            requested: self.evaluations.len(),
        })
    }
}

fn read_evaluations(value: Value, path: Path<'_>) -> Result<Vec<Evaluation>, ParseError> {
    let items = read::array(value, path)?;
    items
        .into_iter()
        .enumerate()
        .map(|(index, item)| Evaluation::read(item, Path::Item(&path, index)))
        .collect()
}

/// The decisions of an Access Evaluations response, matched to the request.
///
/// With a short-circuit semantic, the PDP can omit the evaluations after the one that ended the
/// batch. These evaluations have no decision: [`get`](Self::get) returns `None` for them, and the
/// methods that return a `bool` don't count them as permitted.
#[derive(Debug, Clone, PartialEq)]
#[must_use = "a decision has no effect until the caller enforces it"]
pub struct EvaluationsResponse {
    decisions: Vec<Decision>,
    requested: usize,
}

impl EvaluationsResponse {
    /// Returns the decision for the evaluation at `index` in the request. Returns `None` if the PDP
    /// didn't return a decision for it, or if there is no such evaluation.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<&Decision> {
        self.decisions.get(index)
    }

    /// Returns the decisions that the PDP returned, in the order of the request. There can be fewer
    /// than [`requested`](Self::requested).
    #[must_use]
    pub fn decisions(&self) -> &[Decision] {
        &self.decisions
    }

    /// Returns the number of evaluations in the request.
    #[must_use]
    pub fn requested(&self) -> usize {
        self.requested
    }

    /// Returns whether the evaluation at `index` has a [permit without
    /// context](Decision::is_unconditional_permit).
    #[must_use]
    pub fn is_unconditional_permit(&self, index: usize) -> bool {
        self.get(index)
            .is_some_and(Decision::is_unconditional_permit)
    }

    /// Returns whether every evaluation in the request has a [permit without
    /// context](Decision::is_unconditional_permit). Returns `false` if the request has no
    /// evaluations.
    #[must_use]
    pub fn all_unconditional_permits(&self) -> bool {
        self.requested > 0 && (0..self.requested).all(|index| self.is_unconditional_permit(index))
    }

    /// Returns whether at least one evaluation has a [permit without
    /// context](Decision::is_unconditional_permit).
    #[must_use]
    pub fn any_unconditional_permit(&self) -> bool {
        self.decisions.iter().any(Decision::is_unconditional_permit)
    }
}
