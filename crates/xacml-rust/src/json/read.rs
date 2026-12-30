//! The objects of a request in JSON, with the members that the profile defines
//! for each. Unknown members, repeated members, and `null` are errors.

use std::borrow::Cow;
use std::fmt;
use std::marker::PhantomData;
use std::ops::Deref;

use serde_core::de::{Deserialize, Deserializer, Error, MapAccess, Visitor};
use serde_json::value::RawValue;

use super::{CATEGORIES, ShortName};
use crate::error::quoted;
use crate::quick::plain;
use crate::xml::is_xml;

/// A string with only characters that XML allows, because every string of XACML
/// is a string of XML Schema. A request with any other character couldn't be
/// written in XML.
pub(super) struct Str<'t>(Cow<'t, str>);

impl<'t> Str<'t> {
    /// Reads the string at the start of a JSON text if it needs no conversion,
    /// and returns it with the rest of the text. Returns `None` for any other
    /// string, such as one with an escape. `serde_json` then reads that string.
    pub fn plain(json: &'t str) -> Option<(Self, &'t str)> {
        let text = json.strip_prefix('"')?;
        let (text, rest) = text.split_at_checked(plain(text.as_bytes(), [b'"', b'\\', NO_CHARACTER]))?;
        Some((Str(Cow::Borrowed(text)), rest.strip_prefix('"')?))
    }
}

impl Deref for Str<'_> {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl<'t> Deserialize<'t> for Str<'t> {
    fn deserialize<D: Deserializer<'t>>(from: D) -> Result<Self, D::Error> {
        struct Reads;

        impl<'t> Visitor<'t> for Reads {
            type Value = Str<'t>;

            fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
                out.write_str("a string")
            }

            fn visit_borrowed_str<E: Error>(self, text: &'t str) -> Result<Str<'t>, E> {
                checked(Cow::Borrowed(text))
            }

            fn visit_str<E: Error>(self, text: &str) -> Result<Str<'t>, E> {
                checked(Cow::Owned(text.to_owned()))
            }
        }

        from.deserialize_str(Reads)
    }
}

/// The first byte of U+FFFE and U+FFFF in UTF-8. Besides control characters,
/// these are the only characters of a Rust string that XML doesn't allow (XML
/// 1.0, 2.2).
const NO_CHARACTER: u8 = 0xEF;

#[inline]
fn checked<E: Error>(text: Cow<'_, str>) -> Result<Str<'_>, E> {
    if plain(text.as_bytes(), [NO_CHARACTER]) == text.len() {
        return Ok(Str(text));
    }
    match text.chars().find(|character| !is_xml(*character)) {
        Some(wrong) => Err(E::custom(format!("the character {wrong:?}, which a string of XACML cannot hold"))),
        None => Ok(Str(text)),
    }
}

/// An object that the profile defines.
pub(super) trait Object<'t>: Default {
    /// The name of the object in error messages.
    const WHAT: &'static str;
    /// The names of the members, at most 32.
    const MEMBERS: &'static [&'static str];

    /// Reads the value of the member with this index in `MEMBERS`.
    fn member<M: MapAccess<'t>>(&mut self, at: usize, members: &mut M) -> Result<(), M::Error>;
}

/// Wraps an object to implement `Deserialize` for it.
#[derive(Default)]
pub(super) struct Read<T>(pub T);

impl<'t, T: Object<'t>> Deserialize<'t> for Read<T> {
    fn deserialize<D: Deserializer<'t>>(from: D) -> Result<Self, D::Error> {
        struct Reads<T>(PhantomData<T>);

        impl<'t, T: Object<'t>> Visitor<'t> for Reads<T> {
            type Value = Read<T>;

            fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
                out.write_str(T::WHAT)
            }

            fn visit_map<M: MapAccess<'t>>(self, mut members: M) -> Result<Read<T>, M::Error> {
                let mut object = T::default();
                let mut seen = 0_u32;
                while let Some(name) = members.next_key::<Str<'t>>()? {
                    let Some(at) = T::MEMBERS.iter().position(|member| *member == &*name) else {
                        return Err(M::Error::custom(format!("{} has the unknown member {}", T::WHAT, quoted(&name))));
                    };
                    if seen & (1 << at) != 0 {
                        return Err(M::Error::custom(format!("{} has the member {:?} twice", T::WHAT, &*name)));
                    }
                    seen |= 1 << at;
                    object.member(at, &mut members)?;
                }
                Ok(Read(object))
            }
        }

        from.deserialize_map(Reads(PhantomData))
    }
}

type List<T> = Vec<Read<T>>;

/// The document (4.2).
#[derive(Default)]
pub(super) struct DocumentObject<'t> {
    pub request: Option<Read<RequestObject<'t>>>,
}

impl<'t> Object<'t> for DocumentObject<'t> {
    const WHAT: &'static str = "a document";
    const MEMBERS: &'static [&'static str] = &["Request"];

    fn member<M: MapAccess<'t>>(&mut self, _: usize, members: &mut M) -> Result<(), M::Error> {
        self.request = Some(members.next_value()?);
        Ok(())
    }
}

/// A Request object (4.2.1).
#[derive(Default)]
pub(super) struct RequestObject<'t> {
    pub return_policy_ids: bool,
    pub combined_decision: bool,
    pub xpath_version: Option<Str<'t>>,
    pub multi_requests: Option<Read<MultiRequestsObject<'t>>>,
    /// The categories in the order of the document. Each has the short name and
    /// the identifier of the member that contains it, or `None` for `Category`.
    pub groups: Vec<(Option<ShortName>, Read<CategoryObject<'t>>)>,
}

impl<'t> Object<'t> for RequestObject<'t> {
    const WHAT: &'static str = "a Request object";
    /// The names after the first five are those of [`CATEGORIES`].
    const MEMBERS: &'static [&'static str] = &{
        let mut members = [""; 5 + CATEGORIES.len()];
        let first = ["ReturnPolicyIdList", "CombinedDecision", "XPathVersion", "MultiRequests", "Category"];
        let mut at = 0;
        while at < members.len() {
            members[at] = if at < 5 { first[at] } else { CATEGORIES[at - 5].0 };
            at += 1;
        }
        members
    };

    fn member<M: MapAccess<'t>>(&mut self, at: usize, members: &mut M) -> Result<(), M::Error> {
        match at {
            0 => self.return_policy_ids = members.next_value()?,
            1 => self.combined_decision = members.next_value()?,
            2 => self.xpath_version = Some(members.next_value()?),
            3 => self.multi_requests = Some(members.next_value()?),
            _ => {
                let short = at.checked_sub(5).map(|at| CATEGORIES[at]);
                let groups: List<CategoryObject<'t>> = members.next_value()?;
                self.groups.extend(groups.into_iter().map(|group| (short, group)));
            }
        }
        Ok(())
    }
}

/// A Category object (4.2.2).
#[derive(Default)]
pub(super) struct CategoryObject<'t> {
    pub id: Option<Str<'t>>,
    pub reference: Option<Str<'t>>,
    pub content: Option<Str<'t>>,
    pub attributes: Option<List<AttributeObject<'t>>>,
}

impl<'t> Object<'t> for CategoryObject<'t> {
    const WHAT: &'static str = "a Category object";
    const MEMBERS: &'static [&'static str] = &["CategoryId", "Id", "Content", "Attribute"];

    fn member<M: MapAccess<'t>>(&mut self, at: usize, members: &mut M) -> Result<(), M::Error> {
        match at {
            0 => self.id = Some(members.next_value()?),
            1 => self.reference = Some(members.next_value()?),
            2 => self.content = Some(members.next_value()?),
            _ => self.attributes = Some(members.next_value()?),
        }
        Ok(())
    }
}

/// An Attribute object (4.2.4).
#[derive(Default)]
pub(super) struct AttributeObject<'t> {
    pub id: Option<Str<'t>>,
    pub value: Option<&'t RawValue>,
    pub issuer: Option<Str<'t>>,
    pub data_type: Option<Str<'t>>,
    pub include_in_result: bool,
}

impl<'t> Object<'t> for AttributeObject<'t> {
    const WHAT: &'static str = "an Attribute object";
    const MEMBERS: &'static [&'static str] = &["AttributeId", "Value", "Issuer", "DataType", "IncludeInResult"];

    fn member<M: MapAccess<'t>>(&mut self, at: usize, members: &mut M) -> Result<(), M::Error> {
        match at {
            0 => self.id = Some(members.next_value()?),
            1 => self.value = Some(members.next_value()?),
            2 => self.issuer = Some(members.next_value()?),
            3 => self.data_type = Some(members.next_value()?),
            _ => self.include_in_result = members.next_value()?,
        }
        Ok(())
    }
}

/// A MultiRequests object (4.2.5).
#[derive(Default)]
pub(super) struct MultiRequestsObject<'t> {
    pub references: Option<List<ReferenceObject<'t>>>,
}

impl<'t> Object<'t> for MultiRequestsObject<'t> {
    const WHAT: &'static str = "a MultiRequests object";
    const MEMBERS: &'static [&'static str] = &["RequestReference"];

    fn member<M: MapAccess<'t>>(&mut self, _: usize, members: &mut M) -> Result<(), M::Error> {
        self.references = Some(members.next_value()?);
        Ok(())
    }
}

/// A RequestReference object (4.2.6).
#[derive(Default)]
pub(super) struct ReferenceObject<'t> {
    pub names: Option<Vec<Str<'t>>>,
}

impl<'t> Object<'t> for ReferenceObject<'t> {
    const WHAT: &'static str = "a RequestReference object";
    const MEMBERS: &'static [&'static str] = &["ReferenceId"];

    fn member<M: MapAccess<'t>>(&mut self, _: usize, members: &mut M) -> Result<(), M::Error> {
        self.names = Some(members.next_value()?);
        Ok(())
    }
}

/// An xpathExpression object (3.3.3, table 2).
#[derive(Default)]
pub(super) struct XPathObject<'t> {
    pub category: Option<Str<'t>>,
    pub namespaces: Option<List<NamespaceObject<'t>>>,
    pub path: Option<Str<'t>>,
}

impl<'t> Object<'t> for XPathObject<'t> {
    const WHAT: &'static str = "an xpathExpression object";
    const MEMBERS: &'static [&'static str] = &["XPathCategory", "Namespaces", "XPath"];

    fn member<M: MapAccess<'t>>(&mut self, at: usize, members: &mut M) -> Result<(), M::Error> {
        match at {
            0 => self.category = Some(members.next_value()?),
            1 => self.namespaces = Some(members.next_value()?),
            _ => self.path = Some(members.next_value()?),
        }
        Ok(())
    }
}

/// A NamespaceDeclaration object (3.3.3, table 3).
#[derive(Default)]
pub(super) struct NamespaceObject<'t> {
    pub prefix: Option<Str<'t>>,
    pub namespace: Option<Str<'t>>,
}

impl<'t> Object<'t> for NamespaceObject<'t> {
    const WHAT: &'static str = "a NamespaceDeclaration object";
    const MEMBERS: &'static [&'static str] = &["Prefix", "Namespace"];

    fn member<M: MapAccess<'t>>(&mut self, at: usize, members: &mut M) -> Result<(), M::Error> {
        match at {
            0 => self.prefix = Some(members.next_value()?),
            _ => self.namespace = Some(members.next_value()?),
        }
        Ok(())
    }
}
