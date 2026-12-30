//! The Search APIs (section 8).

use std::sync::Arc;

use serde::Serialize;
use serde_json::{Map, Value};

use crate::json::{self, DEFAULT_MAX_DEPTH, DEFAULT_MAX_VALUES};
use crate::read::{self, Object, Path};
use crate::{Action, Context, ParseError, ParseErrorCode, Properties, Resource, Subject};

/// The entity that a search looks for: a type, without an ID.
///
/// If the request contains an `id` for this entity, the server ignores it
/// ([section 8.4.1] and [section 8.5.1]).
///
/// [section 8.4.1]: https://openid.net/specs/authorization-api-1_0.html#section-8.4.1
/// [section 8.5.1]: https://openid.net/specs/authorization-api-1_0.html#section-8.5.1
#[derive(Debug, Clone, PartialEq, Serialize)]
#[non_exhaustive]
pub struct EntityType {
    /// The type to look for.
    pub r#type: String,
    /// More attributes. The JSON omits the member if there are none.
    #[serde(skip_serializing_if = "Map::is_empty")]
    pub properties: Properties,
}

impl EntityType {
    /// Returns a type without properties.
    pub fn new(r#type: impl Into<String>) -> EntityType {
        EntityType {
            r#type: r#type.into(),
            properties: Map::new(),
        }
    }

    /// Sets one property.
    #[must_use]
    pub fn with_property(mut self, name: impl Into<String>, value: impl Into<Value>) -> EntityType {
        self.properties.insert(name.into(), value.into());
        self
    }

    fn read(value: Value, path: Path<'_>) -> Result<EntityType, ParseError> {
        let mut object = Object::new(value, path)?;
        Ok(EntityType {
            r#type: object.required("type", read::identifier)?,
            properties: object
                .optional("properties", read::object)?
                .unwrap_or_default(),
        })
    }
}

/// The `page` of a search request ([section 8.2.1]).
///
/// [section 8.2.1]: https://openid.net/specs/authorization-api-1_0.html#section-8.2.1
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[non_exhaustive]
pub struct PageRequest {
    /// The `next_token` of the previous page. `None` for the first page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// The maximum number of results that the PDP may return in one response.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u64>,
    /// Attributes that are specific to your PDP, for example for sorting.
    #[serde(skip_serializing_if = "Map::is_empty")]
    pub properties: Properties,
}

impl PageRequest {
    fn is_default(&self) -> bool {
        self == &PageRequest::default()
    }

    /// Treats an empty token as a request for the first page. So a PEP that
    /// repeats a request with the `next_token` of the last page starts again.
    fn read(value: Value, path: Path<'_>) -> Result<PageRequest, ParseError> {
        let mut object = Object::new(value, path)?;
        Ok(PageRequest {
            token: object
                .optional("token", read::string)?
                .filter(|token| !token.is_empty()),
            limit: object.optional("limit", read::count)?,
            properties: object
                .optional("properties", read::object)?
                .unwrap_or_default(),
        })
    }
}

/// The `page` of a search response ([section 8.2.2]).
///
/// [section 8.2.2]: https://openid.net/specs/authorization-api-1_0.html#section-8.2.2
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[non_exhaustive]
pub struct PageResponse {
    /// The token of the next page, or an empty string if this is the last.
    pub next_token: String,
    /// The number of results in this response.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub count: Option<u64>,
    /// The number of results on all pages, at the time of the request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total: Option<u64>,
    /// Attributes that are specific to the PDP.
    #[serde(skip_serializing_if = "Map::is_empty")]
    pub properties: Properties,
}

impl PageResponse {
    fn read(value: Value, path: Path<'_>) -> Result<PageResponse, ParseError> {
        let mut object = Object::new(value, path)?;
        Ok(PageResponse {
            next_token: object.required("next_token", read::string)?,
            count: object.optional("count", read::count)?,
            total: object.optional("total", read::count)?,
            properties: object
                .optional("properties", read::object)?
                .unwrap_or_default(),
        })
    }
}

/// A search response ([section 8.3]). `T` is [`Subject`], [`Resource`], or
/// [`Action`].
///
/// [section 8.3]: https://openid.net/specs/authorization-api-1_0.html#section-8.3
#[derive(Debug, Clone, PartialEq, Serialize)]
#[non_exhaustive]
pub struct SearchResponse<T> {
    /// Information about this page. `None` if the response has no `page`, which
    /// means that it contains all results. This is the first member in the
    /// JSON, as the specification recommends.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page: Option<PageResponse>,
    /// More information about the search.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<Context>,
    /// The entities found.
    pub results: Vec<T>,
}

impl<T> SearchResponse<T> {
    /// Returns the token of the next page, or `None` if this is the last page.
    pub fn next_token(&self) -> Option<&str> {
        self.page
            .as_ref()
            .map(|page| page.next_token.as_str())
            .filter(|token| !token.is_empty())
    }

    /// Parses a response. `check` returns `false` for an entity that isn't of
    /// the requested type, which is an error.
    fn read(
        body: &[u8],
        read_item: fn(Value, Path<'_>) -> Result<T, ParseError>,
        check: impl Fn(&T) -> bool,
    ) -> Result<SearchResponse<T>, ParseError> {
        let mut body = Object::new(
            json::parse(body, DEFAULT_MAX_DEPTH, DEFAULT_MAX_VALUES)?,
            Path::Root,
        )?;
        let page = body.optional("page", PageResponse::read)?;
        let context = body.optional("context", read::object)?;
        let results = body.required("results", |value, path| {
            let items = read::array(value, path)?;
            let read = |(index, value)| {
                let path = Path::Item(&path, index);
                let item = read_item(value, path)?;
                if check(&item) {
                    Ok(item)
                } else {
                    Err(path.error(ParseErrorCode::Inconsistent))
                }
            };
            items
                .into_iter()
                .enumerate()
                .map(read)
                .collect::<Result<Vec<_>, _>>()
        })?;
        if page
            .as_ref()
            .and_then(|page| page.count)
            .is_some_and(|count| count != results.len() as u64)
        {
            let page = Path::Member(body.path(), "page");
            return Err(Path::Member(&page, "count").error(ParseErrorCode::Inconsistent));
        }
        Ok(SearchResponse {
            page,
            context,
            results,
        })
    }
}

mod sealed {
    pub trait Sealed {}
}

/// The three search requests: [`SubjectSearchRequest`],
/// [`ResourceSearchRequest`], and [`ActionSearchRequest`].
pub trait SearchRequest: sealed::Sealed + Serialize + Clone + Send + Sync + 'static {
    /// The type of entity that the search finds.
    type Item: Clone + std::fmt::Debug + PartialEq + Serialize + Send + 'static;

    /// The API that the request is for.
    const API: Api;

    /// Reads the response to this request. A result that isn't of the requested
    /// type is an error, and so is a `page.count` that differs from the number
    /// of results.
    ///
    /// Use this function if you send requests with your own transport. The
    /// client calls it for you.
    fn read_response(&self, body: &[u8]) -> Result<SearchResponse<Self::Item>, ParseError>;

    /// Returns the `page` of the request.
    fn page(&self) -> &PageRequest;

    /// Returns the `page` of the request for modification.
    fn page_mut(&mut self) -> &mut PageRequest;
}

/// The APIs of the specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Api {
    /// Access Evaluation (section 6).
    Evaluation,
    /// Access Evaluations (section 7).
    Evaluations,
    /// Subject Search (section 8.4).
    SubjectSearch,
    /// Resource Search (section 8.5).
    ResourceSearch,
    /// Action Search (section 8.6).
    ActionSearch,
}

impl Api {
    /// Every API.
    pub const ALL: &'static [Api] = &[
        Api::Evaluation,
        Api::Evaluations,
        Api::SubjectSearch,
        Api::ResourceSearch,
        Api::ActionSearch,
    ];

    /// Returns the default path ([section 10.1]).
    ///
    /// [section 10.1]: https://openid.net/specs/authorization-api-1_0.html#section-10.1
    pub fn default_path(self) -> &'static str {
        match self {
            Api::Evaluation => "/access/v1/evaluation",
            Api::Evaluations => "/access/v1/evaluations",
            Api::SubjectSearch => "/access/v1/search/subject",
            Api::ResourceSearch => "/access/v1/search/resource",
            Api::ActionSearch => "/access/v1/search/action",
        }
    }
}

/// A Subject Search request ([section 8.4.1]): which subjects of a type can
/// perform this action on this resource?
///
/// [section 8.4.1]: https://openid.net/specs/authorization-api-1_0.html#section-8.4.1
#[derive(Debug, Clone, PartialEq, Serialize)]
#[non_exhaustive]
pub struct SubjectSearchRequest {
    /// The type of the subjects to find.
    pub subject: EntityType,
    /// The action.
    pub action: Arc<Action>,
    /// The resource.
    pub resource: Arc<Resource>,
    /// The environment of the request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<Arc<Context>>,
    /// The page to return.
    #[serde(skip_serializing_if = "PageRequest::is_default")]
    pub page: PageRequest,
}

/// A Resource Search request ([section 8.5.1]): on which resources of a type
/// can this subject perform this action?
///
/// [section 8.5.1]: https://openid.net/specs/authorization-api-1_0.html#section-8.5.1
#[derive(Debug, Clone, PartialEq, Serialize)]
#[non_exhaustive]
pub struct ResourceSearchRequest {
    /// The subject.
    pub subject: Arc<Subject>,
    /// The action.
    pub action: Arc<Action>,
    /// The type of the resources to find.
    pub resource: EntityType,
    /// The environment of the request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<Arc<Context>>,
    /// The page to return.
    #[serde(skip_serializing_if = "PageRequest::is_default")]
    pub page: PageRequest,
}

/// An Action Search request ([section 8.6.1]): which actions can this subject
/// perform on this resource?
///
/// [section 8.6.1]: https://openid.net/specs/authorization-api-1_0.html#section-8.6.1
#[derive(Debug, Clone, PartialEq, Serialize)]
#[non_exhaustive]
pub struct ActionSearchRequest {
    /// The subject.
    pub subject: Arc<Subject>,
    /// The resource.
    pub resource: Arc<Resource>,
    /// The environment of the request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<Arc<Context>>,
    /// The page to return.
    #[serde(skip_serializing_if = "PageRequest::is_default")]
    pub page: PageRequest,
}

/// Implements the methods and the trait that the three requests have in common.
macro_rules! search {
    ($name:ident, $api:ident, $item:ident, $check:expr, { $($part:ident: $read:expr),* }) => {
        impl $name {
            /// Sets the context.
            #[must_use]
            pub fn with_context(mut self, context: impl Into<Arc<Context>>) -> $name {
                self.context = Some(context.into());
                self
            }

            /// Sets `page.limit`, the maximum number of results in one
            /// response.
            #[must_use]
            pub fn with_limit(mut self, limit: u64) -> $name {
                self.page.limit = Some(limit);
                self
            }

            /// Parses the body of a request with [`json::parse`].
            pub fn from_slice(body: &[u8]) -> Result<$name, ParseError> {
                $name::from_value(json::parse(body, DEFAULT_MAX_DEPTH, DEFAULT_MAX_VALUES)?)
            }

            /// Reads a request from a document that is already parsed.
            pub fn from_value(body: Value) -> Result<$name, ParseError> {
                let mut body = Object::new(body, Path::Root)?;
                Ok($name {
                    $($part: body.required(stringify!($part), $read)?.into(),)*
                    context: body.optional("context", read::object)?.map(Arc::new),
                    page: body.optional("page", PageRequest::read)?.unwrap_or_default(),
                })
            }
        }

        impl sealed::Sealed for $name {}

        impl SearchRequest for $name {
            type Item = $item;
            const API: Api = Api::$api;

            fn read_response(&self, body: &[u8]) -> Result<SearchResponse<$item>, ParseError> {
                let check: fn(&$name, &$item) -> bool = $check;
                SearchResponse::read(body, $item::read, |item| check(self, item))
            }

            fn page(&self) -> &PageRequest {
                &self.page
            }

            fn page_mut(&mut self) -> &mut PageRequest {
                &mut self.page
            }
        }
    };
}

search!(SubjectSearchRequest, SubjectSearch, Subject, |request, found| found.r#type == request.subject.r#type, {
    subject: EntityType::read, action: Action::read, resource: Resource::read
});
search!(ResourceSearchRequest, ResourceSearch, Resource, |request, found| found.r#type == request.resource.r#type, {
    subject: Subject::read, action: Action::read, resource: EntityType::read
});
search!(ActionSearchRequest, ActionSearch, Action, |_, _| true, {
    subject: Subject::read, resource: Resource::read
});

impl SubjectSearchRequest {
    /// Returns a request for the subjects of a type.
    pub fn new(
        subject: EntityType,
        action: impl Into<Arc<Action>>,
        resource: impl Into<Arc<Resource>>,
    ) -> SubjectSearchRequest {
        let (action, resource) = (action.into(), resource.into());
        SubjectSearchRequest {
            subject,
            action,
            resource,
            context: None,
            page: PageRequest::default(),
        }
    }
}

impl ResourceSearchRequest {
    /// Returns a request for the resources of a type.
    pub fn new(
        subject: impl Into<Arc<Subject>>,
        action: impl Into<Arc<Action>>,
        resource: EntityType,
    ) -> ResourceSearchRequest {
        let (subject, action) = (subject.into(), action.into());
        ResourceSearchRequest {
            subject,
            action,
            resource,
            context: None,
            page: PageRequest::default(),
        }
    }
}

impl ActionSearchRequest {
    /// Returns a request for the actions that a subject can perform on a
    /// resource.
    pub fn new(
        subject: impl Into<Arc<Subject>>,
        resource: impl Into<Arc<Resource>>,
    ) -> ActionSearchRequest {
        let (subject, resource) = (subject.into(), resource.into());
        ActionSearchRequest {
            subject,
            resource,
            context: None,
            page: PageRequest::default(),
        }
    }
}
