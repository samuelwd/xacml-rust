//! The values of XPath: node-sets, booleans, numbers and strings (XPath 1.0,
//! section 1), and in XPath 2.0 sequences of nodes and of atomic values.

use std::borrow::Cow;
use std::cmp::Ordering;

use super::number::Decimal;

/// A value that is no node. The strings are in Unicode's Normalization Form C,
/// as every operation is to take them (core spec 7.1.1).
#[derive(Debug, Clone)]
pub(super) enum Atom<'c> {
    Boolean(bool),
    /// The one kind of number of XPath 1.0.
    Double(f64),
    String(Cow<'c, str>),
    // Of XPath 2.0 from here on.
    /// The text of an element or an attribute, which has no type without a
    /// schema (`xs:untypedAtomic`).
    Untyped(Cow<'c, str>),
    Integer(i64),
    Decimal(Decimal),
}

#[derive(Debug, Clone)]
pub(super) enum Item<'c> {
    Node(usize),
    Atom(Atom<'c>),
}

/// What an expression gives.
#[derive(Debug, Clone)]
pub(super) enum Value<'c> {
    /// In XPath 1.0 in document order, each once. In 2.0 as they come, and the
    /// empty sequence is one of these.
    Nodes(Vec<usize>),
    One(Atom<'c>),
    /// Two or more items that are not all nodes.
    Items(Vec<Item<'c>>),
}

/// The bytes of memory that a node and an item take, as steps. A list has room
/// for up to twice as many as it holds, and is copied as it grows.
pub(super) const NODE: usize = 2;
pub(super) const ITEM: usize = 16;

impl<'c> Value<'c> {
    pub const NOTHING: Value<'static> = Value::Nodes(Vec::new());

    pub fn text(text: impl Into<Cow<'c, str>>) -> Self {
        Value::One(Atom::String(text.into()))
    }

    pub fn boolean(value: bool) -> Self {
        Value::One(Atom::Boolean(value))
    }

    pub fn from_items(mut items: Vec<Item<'c>>) -> Self {
        if items.iter().all(|item| matches!(item, Item::Node(_))) {
            let node = |item| if let Item::Node(node) = item { Some(node) } else { None };
            return Value::Nodes(items.into_iter().filter_map(node).collect());
        }
        match items.pop() {
            Some(Item::Atom(atom)) if items.is_empty() => Value::One(atom),
            last => {
                items.extend(last);
                Value::Items(items)
            }
        }
    }

    pub fn len(&self) -> usize {
        match self {
            Value::Nodes(nodes) => nodes.len(),
            Value::One(_) => 1,
            Value::Items(items) => items.len(),
        }
    }

    pub fn into_items(self) -> Vec<Item<'c>> {
        match self {
            Value::Nodes(nodes) => nodes.into_iter().map(Item::Node).collect(),
            Value::One(atom) => vec![Item::Atom(atom)],
            Value::Items(items) => items,
        }
    }
}

impl<'c> Atom<'c> {
    /// The text of a string, or of a value with no type.
    pub fn as_text(&self) -> Option<&Cow<'c, str>> {
        match self {
            Atom::String(text) | Atom::Untyped(text) => Some(text),
            _ => None,
        }
    }

    /// The number, as a double.
    pub fn as_double(&self) -> Option<f64> {
        match self {
            Atom::Double(number) => Some(*number),
            Atom::Integer(number) => Some(*number as f64),
            Atom::Decimal(number) => Some(number.to_double()),
            _ => None,
        }
    }

    pub fn as_decimal(&self) -> Option<Decimal> {
        match self {
            Atom::Integer(number) => Some((*number).into()),
            Atom::Decimal(number) => Some(*number),
            _ => None,
        }
    }

    /// How two numbers compare, as the wider of their types (XPath 2.0, B.1).
    /// `None` when one is no number, `Some(None)` when one is NaN.
    #[expect(clippy::option_option, reason = "neither has another meaning")]
    pub fn compare_numbers(&self, other: &Self) -> Option<Option<Ordering>> {
        if let (Atom::Integer(first), Atom::Integer(second)) = (self, other) {
            return Some(Some(first.cmp(second)));
        }
        if let (Some(first), Some(second)) = (self.as_decimal(), other.as_decimal()) {
            return Some(Some(first.compare(second)));
        }
        Some(self.as_double()?.partial_cmp(&other.as_double()?))
    }
}
