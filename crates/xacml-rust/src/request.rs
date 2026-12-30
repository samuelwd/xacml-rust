//! A decision request, which is built in Rust or parsed from XML (core spec
//! 5.42 to 5.46).

use std::fmt;
use std::mem::discriminant;
use std::sync::Arc;

use roxmltree::Node;

use crate::bag_index::Searched;
use crate::content::Content;
use crate::datatype::DataType;
use crate::error::{LoadError, LoadErrorKind, Status, StatusCode};
use crate::expression::literal;
use crate::extension::CustomType;
use crate::quick;
use crate::text::Text;
use crate::value::Value;
use crate::xml::{
    Limits, Namespaces, any_attributes, attribute, data_type, defaults, elements, fail, name, no_children,
    only_attributes, parse, required, required_boolean, syntax, xml_id,
};
use crate::xpath::Version;

/// Identifiers of the standard attribute categories (section B.2).
pub mod category {
    /// The access subject.
    pub const SUBJECT: &str = "urn:oasis:names:tc:xacml:1.0:subject-category:access-subject";
    /// The resource.
    pub const RESOURCE: &str = "urn:oasis:names:tc:xacml:3.0:attribute-category:resource";
    /// The action.
    pub const ACTION: &str = "urn:oasis:names:tc:xacml:3.0:attribute-category:action";
    /// The environment.
    pub const ENVIRONMENT: &str = "urn:oasis:names:tc:xacml:3.0:attribute-category:environment";
}

/// An attribute with one or more values of the same data type.
///
/// An `<Attribute>` element whose values have two data types is parsed as two
/// attributes (section 7.3.3).
#[derive(Clone)]
pub struct Attribute {
    /// The `AttributeId`.
    pub id: Text,
    /// The `Issuer`. It isn't verified.
    pub issuer: Option<Text>,
    /// Whether the attribute is copied to
    /// [`Outcome::attributes`](crate::Outcome::attributes) (`IncludeInResult`).
    pub include_in_result: bool,
    data_type: DataType,
    /// The values must not change once the attribute is complete, because
    /// `searched` can hold their positions.
    values: Values,
    searched: Searched,
}

/// The values of an attribute. Most attributes have a single value, which needs
/// no list. If there are more, all of them are in the list.
#[derive(Clone)]
struct Values {
    one: Option<Value>,
    list: Vec<Value>,
}

impl Values {
    /// Returns the list, to add values to it.
    fn list(&mut self) -> &mut Vec<Value> {
        self.list.extend(self.one.take());
        &mut self.list
    }
}

// Leaves out how the values are stored, and the index for searches.
impl fmt::Debug for Attribute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Attribute")
            .field("id", &self.id)
            .field("issuer", &self.issuer)
            .field("include_in_result", &self.include_in_result)
            .field("data_type", &self.data_type)
            .field("values", &self.values())
            .finish()
    }
}

impl PartialEq for Attribute {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
            && self.issuer == other.issuer
            && self.include_in_result == other.include_in_result
            && self.data_type == other.data_type
            && self.values() == other.values()
    }
}

impl Attribute {
    /// Creates an attribute without an issuer.
    ///
    /// Returns `None` if `values` is empty or has more than one data type.
    pub fn new(id: impl Into<Text>, values: Vec<Value>) -> Option<Self> {
        let data_type = values.first()?.data_type();
        if values.iter().any(|value| value.data_type() != data_type) {
            return None;
        }
        Some(Attribute {
            id: id.into(),
            issuer: None,
            include_in_result: false,
            data_type,
            values: Values { one: None, list: values },
            searched: Searched::default(),
        })
    }

    /// Returns the data type of the values.
    pub fn data_type(&self) -> DataType {
        self.data_type
    }

    /// Returns the values. There is at least one.
    pub fn values(&self) -> &[Value] {
        self.values.one.as_ref().map_or(&self.values.list, std::slice::from_ref)
    }

    pub(crate) fn searched(&self) -> &Searched {
        &self.searched
    }
}

/// The attributes of one category (`<Attributes>`).
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct Attributes {
    /// The category identifier, such as [`category::SUBJECT`].
    pub category: Text,
    /// The `xml:id`, which [`Request::references`] refers to.
    pub reference: Option<Text>,
    /// The `<Content>` element, which `AttributeSelector` reads.
    pub content: Option<Arc<Content>>,
    /// The attributes.
    pub attributes: Vec<Attribute>,
}

impl Attributes {
    /// Creates an `Attributes` for a category, without attributes.
    pub fn new(category: impl Into<Text>) -> Self {
        Attributes { category: category.into(), ..Attributes::default() }
    }
}

/// A decision request.
///
/// Build one with [`Request::with`], or parse one from XML with
/// [`Request::from_xml`]. Attribute values aren't verified, so authenticate them
/// before you call the PDP.
///
/// Attributes with many values are indexed when they are searched, and the
/// `Request` keeps the index. If you evaluate the same request again, reuse the
/// `Request` instead of cloning it. A clone has no index.
///
/// # Examples
///
/// ```
/// use xacml_rust::{Request, Value, category};
///
/// let request = Request::new()
///     .with(category::SUBJECT, "role", ["editor", "author"].map(Value::string))
///     .with(category::ACTION, "action-id", [Value::string("write")]);
/// assert_eq!(request.groups.len(), 2);
/// ```
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct Request {
    /// The attributes, by category.
    pub groups: Vec<Attributes>,
    /// Whether to fill in [`Outcome::policies`](crate::Outcome::policies)
    /// (`ReturnPolicyIdList`).
    pub return_policy_ids: bool,
    /// Whether to combine all decisions into one (`CombinedDecision`), as defined
    /// in [section 4 of the Multiple Decision Profile](https://docs.oasis-open.org/xacml/3.0/multiple/v1.0/xacml-3.0-multiple-v1.0.html#_Toc388943342).
    ///
    /// See [`Pdp::respond`](crate::Pdp::respond) for the result.
    pub combined_decision: bool,
    /// The `<MultiRequests>`. Each entry has the [`Attributes::reference`]
    /// values for one decision.
    pub references: Vec<Vec<Text>>,
}

impl Request {
    /// Creates a request without attributes.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds an attribute to a category.
    ///
    /// Values of different data types become separate attributes with the same
    /// ID (section 7.3.3). If `values` is empty, no attribute is added.
    #[must_use]
    pub fn with(
        mut self,
        category: impl Into<Text>,
        id: impl Into<Text>,
        values: impl IntoIterator<Item = Value>,
    ) -> Self {
        let category = category.into();
        let position = self.groups.iter().position(|group| group.category == category);
        let position = position.unwrap_or_else(|| {
            self.groups.push(Attributes::new(category));
            self.groups.len() - 1
        });
        let named = Named { id: id.into(), issuer: None, include_in_result: false };
        named.add(values, &mut self.groups[position].attributes);
        self
    }

    /// Parses a `<Request>` document.
    ///
    /// For `limits`, pass [`Pdp::request_limits`](crate::Pdp::request_limits) or
    /// [`Limits::requests`]. A value of a [`CustomDataType`](crate::CustomDataType)
    /// is an error. To parse one, use
    /// [`Pdp::request_from_xml`](crate::Pdp::request_from_xml).
    ///
    /// # Errors
    ///
    /// Returns the [`Status`] for an `Indeterminate` result if the document isn't
    /// a valid request, has a DTD, or exceeds a limit.
    pub fn from_xml(text: &str, limits: &Limits) -> Result<Self, Status> {
        Self::read(text, limits, &[])
    }

    /// Parses a document. Its values can also have the data types in `types`.
    pub(crate) fn read(text: &str, limits: &Limits, types: &[CustomType]) -> Result<Self, Status> {
        match quick::read(text, limits, types) {
            Some(request) => Ok(request),
            None => Self::read_whole(text, limits, types),
        }
    }

    /// Parses a `<Request>` document without the fast path, for tests.
    #[cfg(feature = "testing")]
    pub fn from_xml_whole(text: &str, limits: &Limits) -> Result<Self, Status> {
        Self::read_whole(text, limits, &[])
    }

    pub(crate) fn read_whole(text: &str, limits: &Limits, types: &[CustomType]) -> Result<Self, Status> {
        read(text, limits, types).map_err(refused)
    }
}

/// Returns the status for a request that can't be read.
pub(crate) fn refused(error: LoadError) -> Status {
    let code = match error.kind {
        LoadErrorKind::Unsupported | LoadErrorKind::Limit => StatusCode::ProcessingError,
        _ => StatusCode::SyntaxError,
    };
    Status::new(code, format!("the request was refused: {error}"))
}

/// The properties of an `<Attribute>` except its values.
pub(crate) struct Named {
    pub id: Text,
    pub issuer: Option<Text>,
    pub include_in_result: bool,
}

impl Named {
    /// Like [`Named::add`], but leaves `values` empty so that it can be reused
    /// for the next attribute.
    pub fn add_all(self, values: &mut Vec<Value>, out: &mut Vec<Attribute>) {
        if values.len() < 2 || !are_of_one_type(values) {
            return self.add_each(values.drain(..), out);
        }
        // A long list is kept without copying it. A shorter one is copied.
        let mut own = Vec::new();
        if values.len() > 64 {
            std::mem::swap(&mut own, values);
        } else {
            own.reserve_exact(values.len());
            own.append(values);
        }
        self.add_list(own, out);
    }

    /// Adds one attribute for each data type among the values, in the order of
    /// the values.
    pub fn add(self, values: impl IntoIterator<Item = Value>, out: &mut Vec<Attribute>) {
        let mut values = values.into_iter();
        let (Some(first), second) = (values.next(), values.next()) else { return };
        let Some(second) = second else { return self.add_each([first], out) };
        // The values nearly always have the same type. It's fastest to write
        // all of them to their final place first, and to compare the types
        // afterwards.
        let mut list = Vec::with_capacity(2 + values.size_hint().0.min(1 << 16));
        list.extend([first, second]);
        list.extend(values);
        if are_of_one_type(&list) { self.add_list(list, out) } else { self.add_each(list, out) }
    }

    /// Adds an attribute with two or more values, which all have the same type.
    fn add_list(self, list: Vec<Value>, out: &mut Vec<Attribute>) {
        let Named { id, issuer, include_in_result } = self;
        let data_type = list[0].data_type();
        let values = Values { one: None, list };
        out.push(Attribute { id, issuer, include_in_result, data_type, values, searched: Searched::default() });
    }

    fn add_each(self, values: impl IntoIterator<Item = Value>, out: &mut Vec<Attribute>) {
        let first = out.len();
        for value in values {
            let same = |attribute: &&mut Attribute| attribute.data_type == value.data_type();
            match out[first..].iter_mut().find(same) {
                Some(attribute) => attribute.values.list().push(value),
                None => out.push(Attribute {
                    id: self.id.clone(),
                    issuer: self.issuer.clone(),
                    include_in_result: self.include_in_result,
                    data_type: value.data_type(),
                    values: Values { one: Some(value), list: Vec::new() },
                    searched: Searched::default(),
                }),
            }
        }
    }
}

fn are_of_one_type(values: &[Value]) -> bool {
    values.first().is_none_or(|first| match first {
        Value::Custom(_) => values.iter().all(|value| value.data_type() == first.data_type()),
        _ => values.iter().all(|value| discriminant(value) == discriminant(first)),
    })
}

/// Reads any request document by building a tree. [`quick`] reads most
/// documents without one.
pub(crate) fn read(text: &str, limits: &Limits, types: &[CustomType]) -> Result<Request, LoadError> {
    let document = parse(text, limits)?;
    let root = document.root_element();
    if name(root)? != "Request" {
        return Err(syntax(root, "not a <Request>"));
    }
    only_attributes(root, &["ReturnPolicyIdList", "CombinedDecision"])?;
    let mut request = Request {
        return_policy_ids: required_boolean(root, "ReturnPolicyIdList")?,
        combined_decision: required_boolean(root, "CombinedDecision")?,
        ..Request::default()
    };
    let mut namespaces = Namespaces::new(*limits);
    let children = elements(root)?;
    let last = children.len().saturating_sub(1);
    let mut xpath = None;
    for (at, child) in children.into_iter().enumerate() {
        match name(child)? {
            // The XPath version for the expressions in the request (core spec
            // 5.43).
            "RequestDefaults" if at == 0 => xpath = defaults(child)?,
            "Attributes" => request.groups.push(read_attributes(child, xpath, &mut namespaces, types)?),
            "MultiRequests" if at == last => {
                only_attributes(child, &[])?;
                for reference in elements(child)? {
                    request.references.push(read_reference(reference)?);
                }
                if request.references.is_empty() {
                    return Err(syntax(child, "a <MultiRequests> with no request"));
                }
            }
            other => return Err(syntax(child, format!("<{other}> does not belong here in a request"))),
        }
    }
    if request.groups.is_empty() {
        return Err(syntax(root, "a <Request> with no <Attributes>"));
    }
    Ok(request)
}

fn read_reference(node: Node<'_, '_>) -> Result<Vec<Text>, LoadError> {
    if name(node)? != "RequestReference" {
        return Err(syntax(node, "a <RequestReference> is expected"));
    }
    only_attributes(node, &[])?;
    elements(node)?
        .into_iter()
        .map(|child| match name(child)? {
            "AttributesReference" => {
                only_attributes(child, &["ReferenceId"])?;
                no_children(child)?;
                required(child, "ReferenceId").map(Text::from)
            }
            _ => Err(syntax(child, "an <AttributesReference> is expected")),
        })
        .collect()
}

pub(crate) fn read_attributes<'a>(
    node: Node<'a, '_>,
    xpath: Option<Version>,
    namespaces: &mut Namespaces<'a>,
    types: &[CustomType],
) -> Result<Attributes, LoadError> {
    only_attributes(node, &["Category", "xml:id"])?;
    let mut group = Attributes::new(required(node, "Category")?);
    group.reference = xml_id(node).map(Text::from);
    for child in elements(node)? {
        match name(child)? {
            "Content" if group.content.is_none() && group.attributes.is_empty() => {
                group.content = Some(Arc::new(Content::read(child)?));
            }
            "Attribute" => read_attribute(child, xpath, namespaces, types, &mut group.attributes)?,
            other => return Err(syntax(child, format!("<{other}> does not belong here"))),
        }
    }
    Ok(group)
}

fn read_attribute<'a>(
    node: Node<'a, '_>,
    xpath: Option<Version>,
    namespaces: &mut Namespaces<'a>,
    types: &[CustomType],
    out: &mut Vec<Attribute>,
) -> Result<(), LoadError> {
    only_attributes(node, &["AttributeId", "Issuer", "IncludeInResult"])?;
    let named = Named {
        id: required(node, "AttributeId")?.into(),
        issuer: attribute(node, "Issuer").map(Text::from),
        include_in_result: required_boolean(node, "IncludeInResult")?,
    };
    let mut values = Vec::new();
    for child in elements(node)? {
        if name(child)? != "AttributeValue" {
            return Err(syntax(child, "an <AttributeValue> is expected"));
        }
        any_attributes(child)?;
        let value = literal(child, data_type(child, types)?, xpath, namespaces);
        // A value with an invalid format is a syntax error for every data type
        // (B.8). An XPath expression that this engine doesn't support isn't a
        // syntax error.
        values.push(value.map_err(|error| fail(child, error.kind, error.message))?);
    }
    if values.is_empty() {
        return Err(syntax(node, "an <Attribute> with no value"));
    }
    named.add(values, out);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::generate::Random;

    #[test]
    fn values_of_two_types_are_two_attributes() {
        let request = Request::new().with("c", "a", [Value::string("x"), Value::from(1), Value::string("y")]);
        let [strings, integers] = &request.groups[0].attributes[..] else { panic!("two attributes are expected") };
        assert_eq!(strings.values(), ["x", "y"].map(Value::string));
        assert_eq!(integers.values(), [Value::from(1)]);
        assert_eq!(Attribute::new("a", vec![1.into(), "x".into()]), None);
        assert_eq!(Attribute::new("a", vec![]), None);
    }

    /// Tests long and short lists with random mixes of four data types. Each
    /// attribute must have the values of one type in their original order, and
    /// the attributes must be in the order of their first values. Both
    /// functions that add a list must do this.
    #[test]
    fn a_list_of_any_types_is_told_apart() {
        let mut random = Random(7);
        for round in 0..2000 {
            // Often, all values have the same type except for one or two at any
            // position.
            let count = random.below(random.0 as usize % 100 + 1);
            let mixed = 1 + random.below(4) * random.below(30);
            let values: Vec<Value> = (0..count)
                .map(|at| match random.below(mixed) {
                    1 => Value::uri(&at.to_string()),
                    2 => Value::Boolean(at % 2 == 0),
                    3 => Value::from(at as i64),
                    _ => Value::string(&at.to_string()),
                })
                .collect();
            let mut expected: Vec<(DataType, Vec<Value>)> = Vec::new();
            for value in &values {
                match expected.iter_mut().find(|(kind, _)| *kind == value.data_type()) {
                    Some((_, list)) => list.push(value.clone()),
                    None => expected.push((value.data_type(), vec![value.clone()])),
                }
            }
            let named = || Named { id: "a".into(), issuer: Some("i".into()), include_in_result: true };
            // An attribute that is already there must keep its values.
            let mut ways = [(); 2].map(|()| vec![Attribute::new("a", vec!["before".into()]).unwrap()]);
            named().add(values.iter().cloned(), &mut ways[0]);
            let mut taken = values.clone();
            named().add_all(&mut taken, &mut ways[1]);
            assert!(taken.is_empty(), "round {round}");
            for found in ways {
                assert_eq!(found[0].values(), [Value::string("before")]);
                assert!(found[1..].iter().all(|one| one.id == "a" && one.issuer.is_some() && one.include_in_result));
                let found: Vec<_> = found[1..].iter().map(|one| (one.data_type(), one.values().to_vec())).collect();
                assert_eq!(found, expected, "round {round}: {values:?}");
            }
        }
    }
}
