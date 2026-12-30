//! The information model (section 5) and the Access Evaluation API (section 6).

use std::sync::Arc;

use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::ParseError;
use crate::json::{self, DEFAULT_MAX_DEPTH, DEFAULT_MAX_VALUES};
use crate::read::{self, Object, Path};

/// The `properties` of a subject, resource, or action.
pub type Properties = Map<String, Value>;

/// The `context` of a request, a decision, or a search response.
pub type Context = Map<String, Value>;

/// Adds the `with_property` and `with_properties` methods.
macro_rules! properties {
    ($name:ident) => {
        impl $name {
            /// Sets one property.
            #[must_use]
            pub fn with_property(
                mut self,
                name: impl Into<String>,
                value: impl Into<Value>,
            ) -> $name {
                self.properties.insert(name.into(), value.into());
                self
            }

            /// Replaces all properties.
            #[must_use]
            pub fn with_properties(mut self, properties: Properties) -> $name {
                self.properties = properties;
                self
            }
        }
    };
}

/// The principal that a request is about ([section 5.1]).
///
/// [section 5.1]: https://openid.net/specs/authorization-api-1_0.html#section-5.1
#[derive(Debug, Clone, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Subject {
    /// The type of the subject, for example `user`.
    pub r#type: String,
    /// The identifier, unique within the type.
    pub id: String,
    /// More attributes. The JSON omits the member if there are none.
    #[serde(skip_serializing_if = "Map::is_empty")]
    pub properties: Properties,
}

/// The target of an access request ([section 5.2]).
///
/// [section 5.2]: https://openid.net/specs/authorization-api-1_0.html#section-5.2
#[derive(Debug, Clone, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Resource {
    /// The type of the resource, for example `document`.
    pub r#type: String,
    /// The identifier, unique within the type.
    pub id: String,
    /// More attributes. The JSON omits the member if there are none.
    #[serde(skip_serializing_if = "Map::is_empty")]
    pub properties: Properties,
}

/// The operation that the subject wants to perform ([section 5.3]).
///
/// [section 5.3]: https://openid.net/specs/authorization-api-1_0.html#section-5.3
#[derive(Debug, Clone, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Action {
    /// The name of the action, for example `read`.
    pub name: String,
    /// More attributes. The JSON omits the member if there are none.
    #[serde(skip_serializing_if = "Map::is_empty")]
    pub properties: Properties,
}

properties!(Subject);
properties!(Resource);
properties!(Action);

impl Subject {
    /// Returns a subject without properties.
    pub fn new(r#type: impl Into<String>, id: impl Into<String>) -> Subject {
        Subject {
            r#type: r#type.into(),
            id: id.into(),
            properties: Map::new(),
        }
    }

    pub(crate) fn read(value: Value, path: Path<'_>) -> Result<Subject, ParseError> {
        let mut object = Object::new(value, path)?;
        Ok(Subject {
            r#type: object.required("type", read::identifier)?,
            id: object.required("id", read::identifier)?,
            properties: object
                .optional("properties", read::object)?
                .unwrap_or_default(),
        })
    }
}

impl Resource {
    /// Returns a resource without properties.
    pub fn new(r#type: impl Into<String>, id: impl Into<String>) -> Resource {
        Resource {
            r#type: r#type.into(),
            id: id.into(),
            properties: Map::new(),
        }
    }

    pub(crate) fn read(value: Value, path: Path<'_>) -> Result<Resource, ParseError> {
        let mut object = Object::new(value, path)?;
        Ok(Resource {
            r#type: object.required("type", read::identifier)?,
            id: object.required("id", read::identifier)?,
            properties: object
                .optional("properties", read::object)?
                .unwrap_or_default(),
        })
    }
}

impl Action {
    /// Returns an action without properties.
    pub fn new(name: impl Into<String>) -> Action {
        Action {
            name: name.into(),
            properties: Map::new(),
        }
    }

    pub(crate) fn read(value: Value, path: Path<'_>) -> Result<Action, ParseError> {
        let mut object = Object::new(value, path)?;
        Ok(Action {
            name: object.required("name", read::identifier)?,
            properties: object
                .optional("properties", read::object)?
                .unwrap_or_default(),
        })
    }
}

/// An Access Evaluation request ([section 6.1]).
///
/// Each part is in an [`Arc`] because the evaluations of a batch share their
/// defaults. If each evaluation had its own copy, a small request with many
/// evaluations could fill the memory.
///
/// ```
/// use authzen_rust::{Action, EvaluationRequest, Resource, Subject};
///
/// let request = EvaluationRequest::new(
///     Subject::new("user", "alice").with_property("department", "Sales"),
///     Action::new("read"),
///     Resource::new("document", "123"),
/// );
/// assert_eq!(request.subject.id, "alice");
/// ```
///
/// [section 6.1]: https://openid.net/specs/authorization-api-1_0.html#section-6.1
#[derive(Debug, Clone, PartialEq, Serialize)]
#[non_exhaustive]
pub struct EvaluationRequest {
    /// The principal.
    pub subject: Arc<Subject>,
    /// The operation that the subject wants to perform.
    pub action: Arc<Action>,
    /// The target of the action.
    pub resource: Arc<Resource>,
    /// The environment of the request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<Arc<Context>>,
}

impl EvaluationRequest {
    /// Returns a request without context.
    pub fn new(
        subject: impl Into<Arc<Subject>>,
        action: impl Into<Arc<Action>>,
        resource: impl Into<Arc<Resource>>,
    ) -> EvaluationRequest {
        EvaluationRequest {
            subject: subject.into(),
            action: action.into(),
            resource: resource.into(),
            context: None,
        }
    }

    /// Sets the context.
    #[must_use]
    pub fn with_context(mut self, context: impl Into<Arc<Context>>) -> EvaluationRequest {
        self.context = Some(context.into());
        self
    }

    /// Parses the body of a request with [`json::parse`].
    pub fn from_slice(body: &[u8]) -> Result<EvaluationRequest, ParseError> {
        EvaluationRequest::from_value(json::parse(body, DEFAULT_MAX_DEPTH, DEFAULT_MAX_VALUES)?)
    }

    /// Reads a request from a document that is already parsed.
    pub fn from_value(body: Value) -> Result<EvaluationRequest, ParseError> {
        let mut body = Object::new(body, Path::Root)?;
        Ok(EvaluationRequest {
            subject: body.required("subject", Subject::read)?.into(),
            action: body.required("action", Action::read)?.into(),
            resource: body.required("resource", Resource::read)?.into(),
            context: body.optional("context", read::object)?.map(Arc::new),
        })
    }
}

/// The response to an access request ([section 5.5]).
///
/// [section 5.5]: https://openid.net/specs/authorization-api-1_0.html#section-5.5
#[derive(Debug, Clone, PartialEq, Serialize)]
#[non_exhaustive]
#[must_use = "a decision has no effect until the caller enforces it"]
pub struct Decision {
    /// `true` permits the request, and `false` denies it.
    pub decision: bool,
    /// More information about the decision, such as reasons and obligations.
    /// The PDP and the PEP agree on its content.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<Context>,
}

impl From<bool> for Decision {
    /// Converts `true` to a [permit](Decision::permit), and `false` to a
    /// [denial](Decision::deny).
    fn from(permitted: bool) -> Decision {
        if permitted {
            Decision::permit()
        } else {
            Decision::deny()
        }
    }
}

impl Decision {
    /// Returns a permit without context.
    pub fn permit() -> Decision {
        Decision {
            decision: true,
            context: None,
        }
    }

    /// Returns a denial without context.
    pub fn deny() -> Decision {
        Decision {
            decision: false,
            context: None,
        }
    }

    /// Sets the context.
    pub fn with_context(mut self, context: Context) -> Decision {
        self.context = Some(context);
        self
    }

    /// Returns a denial with `context.error`, as in the example of [section
    /// 7.2.1].
    ///
    /// [section 7.2.1]: https://openid.net/specs/authorization-api-1_0.html#section-7.2.1
    pub fn error(status: u16, message: &str) -> Decision {
        let mut context = Map::new();
        context.insert(
            "error".to_string(),
            json!({ "status": status, "message": message }),
        );
        Decision::deny().with_context(context)
    }

    /// Returns whether the request is permitted, with or without context. If
    /// there is a [`context`](Self::context), read it, because it can contain
    /// obligations.
    #[must_use]
    pub fn is_permit(&self) -> bool {
        self.decision
    }

    /// Returns whether the request is permitted and the decision has no
    /// context, or an empty one.
    #[must_use]
    pub fn is_unconditional_permit(&self) -> bool {
        self.decision && self.context.as_ref().is_none_or(Map::is_empty)
    }

    /// Parses the body of a response with [`json::parse`].
    pub fn from_slice(body: &[u8]) -> Result<Decision, ParseError> {
        Decision::from_value(json::parse(body, DEFAULT_MAX_DEPTH, DEFAULT_MAX_VALUES)?)
    }

    /// Reads a response from a document that is already parsed.
    pub fn from_value(body: Value) -> Result<Decision, ParseError> {
        Decision::read(body, Path::Root)
    }

    pub(crate) fn read(value: Value, path: Path<'_>) -> Result<Decision, ParseError> {
        let mut object = Object::new(value, path)?;
        Ok(Decision {
            decision: object.required("decision", read::boolean)?,
            context: object.optional("context", read::object)?,
        })
    }
}
