//! The parts of an expression, and the tables of what may be in one: XPath 1.0,
//! sections 2 to 4, and the parts of XPath 2.0 that this engine has.

use super::number::Decimal;
use crate::text::Text;

/// The XPath that an expression is written in (core spec 5.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Version {
    One,
    Two,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Test {
    /// A name with its namespace, `None` for no namespace.
    Name(Option<Text>, Text),
    /// `*`, or `prefix:*` with its namespace.
    Any(Option<Text>),
    /// `*:name`, of XPath 2.0.
    Local(Text),
    Text,
    Comment,
    /// `processing-instruction()`, with a target or without.
    Instruction(Option<Text>),
    Node,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Axis {
    Child,
    Attribute,
    Parent,
    Itself,
    /// Also the `//` between two steps.
    DescendantOrSelf,
    Descendant,
    Ancestor,
    AncestorOrSelf,
    FollowingSibling,
    PrecedingSibling,
    Following,
    Preceding,
    Namespace,
}

/// The axes by their names (XPath 1.0, 2.2).
pub(super) const AXES: [(&str, Axis); 13] = [
    ("child", Axis::Child),
    ("attribute", Axis::Attribute),
    ("parent", Axis::Parent),
    ("self", Axis::Itself),
    ("descendant-or-self", Axis::DescendantOrSelf),
    ("descendant", Axis::Descendant),
    ("ancestor", Axis::Ancestor),
    ("ancestor-or-self", Axis::AncestorOrSelf),
    ("following-sibling", Axis::FollowingSibling),
    ("preceding-sibling", Axis::PrecedingSibling),
    ("following", Axis::Following),
    ("preceding", Axis::Preceding),
    ("namespace", Axis::Namespace),
];

#[derive(Debug, Clone, PartialEq)]
pub(super) enum Predicate {
    Position(usize),
    Exists(Path),
    /// The text is in the form to compare; see [`Text::compared`].
    Equals(Path, Text),
    /// Any other expression: a number is a position, all else is true or
    /// false (XPath 1.0, 2.4).
    Holds(Expr),
}

#[derive(Debug, Clone, PartialEq)]
pub(super) struct Step {
    pub axis: Axis,
    pub test: Test,
    pub predicates: Vec<Predicate>,
}

#[derive(Debug, Clone, PartialEq)]
pub(super) struct Path {
    pub absolute: bool,
    pub steps: Vec<Step>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Operator {
    Equal,
    NotEqual,
    Less,
    LessOrEqual,
    Greater,
    GreaterOrEqual,
    Add,
    Subtract,
    Multiply,
    Divide,
    Modulo,
    // Of XPath 2.0 from here on.
    WholeDivide,
    /// `eq` and the like, which compare one value with one.
    Value(Comparison),
    Is,
    Before,
    After,
    To,
    Intersect,
    Except,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Comparison {
    Equal,
    NotEqual,
    Less,
    LessOrEqual,
    Greater,
    GreaterOrEqual,
}

/// An expression. What a source may hold thousands of in a row is a list, so
/// that the depth of this is that of the parentheses and brackets, some levels
/// for each.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Expr {
    Path(Path),
    /// An expression, and what follows it after a `/`: a relative path, or in
    /// XPath 2.0 any expression, which is evaluated for each node.
    Through(Box<Expr>, Vec<Expr>),
    Filter(Box<Expr>, Vec<Predicate>),
    Union(Vec<Expr>),
    Or(Vec<Expr>),
    And(Vec<Expr>),
    /// Operators of one precedence, from left to right.
    Chain(Box<Expr>, Vec<(Operator, Expr)>),
    Negative(Box<Expr>),
    Call(Function, Vec<Expr>),
    /// In the form to compare; see [`Text::compared`].
    Text(Text),
    Double(f64),
    // Of XPath 2.0 from here on.
    Integer(i64),
    Decimal(Box<Decimal>),
    /// A `+`, or an even number of `-`: the number itself.
    Positive(Box<Expr>),
    /// `.` where it may be no node.
    Item,
    /// A variable by how many others were bound after it.
    Variable(usize),
    Sequence(Vec<Expr>),
    /// `if`: the condition, then the two others.
    If(Box<[Expr; 3]>),
    /// `for`: what the variable goes through, and what is made of each.
    For(Box<[Expr; 2]>),
    Some(Box<[Expr; 2]>),
    Every(Box<[Expr; 2]>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Function {
    // XPath 1.0, section 4.
    Last,
    Position,
    Count,
    Id,
    LocalName,
    NamespaceUri,
    Name,
    String,
    Concat,
    StartsWith,
    Contains,
    SubstringBefore,
    SubstringAfter,
    Substring,
    StringLength,
    NormalizeSpace,
    Translate,
    Boolean,
    Not,
    True,
    False,
    Lang,
    Number,
    Sum,
    Floor,
    Ceiling,
    Round,
    // XPath 2.0 functions.
    Abs,
    Average,
    Data,
    DistinctValues,
    Empty,
    EndsWith,
    Exists,
    IndexOf,
    LowerCase,
    Maximum,
    Minimum,
    Reverse,
    Root,
    StringJoin,
    Subsequence,
    UpperCase,
}

/// What is known of a value before it is there. In XPath 1.0 it is always
/// known. In 2.0 `Any` may be a sequence of nodes, and the others are not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Type {
    Nodes,
    Boolean,
    Number,
    String,
    /// What a path in XPath 2.0 ends in, such as `a/1`: no node, and maybe
    /// nothing, which counts as no nodes.
    Values,
    Any,
}

pub(super) const MANY: usize = usize::MAX;

/// The functions of XPath 1.0 with the fewest and the most arguments, and what
/// they give (section 4). XPath 2.0 has them all.
pub(super) const FUNCTIONS: [(&str, Function, usize, usize, Type); 27] = [
    ("last", Function::Last, 0, 0, Type::Number),
    ("position", Function::Position, 0, 0, Type::Number),
    ("count", Function::Count, 1, 1, Type::Number),
    ("id", Function::Id, 1, 1, Type::Nodes),
    ("local-name", Function::LocalName, 0, 1, Type::String),
    ("namespace-uri", Function::NamespaceUri, 0, 1, Type::String),
    ("name", Function::Name, 0, 1, Type::String),
    ("string", Function::String, 0, 1, Type::String),
    ("concat", Function::Concat, 2, MANY, Type::String),
    ("starts-with", Function::StartsWith, 2, 2, Type::Boolean),
    ("contains", Function::Contains, 2, 2, Type::Boolean),
    ("substring-before", Function::SubstringBefore, 2, 2, Type::String),
    ("substring-after", Function::SubstringAfter, 2, 2, Type::String),
    ("substring", Function::Substring, 2, 3, Type::String),
    ("string-length", Function::StringLength, 0, 1, Type::Number),
    ("normalize-space", Function::NormalizeSpace, 0, 1, Type::String),
    ("translate", Function::Translate, 3, 3, Type::String),
    ("boolean", Function::Boolean, 1, 1, Type::Boolean),
    ("not", Function::Not, 1, 1, Type::Boolean),
    ("true", Function::True, 0, 0, Type::Boolean),
    ("false", Function::False, 0, 0, Type::Boolean),
    ("lang", Function::Lang, 1, 1, Type::Boolean),
    ("number", Function::Number, 0, 1, Type::Number),
    ("sum", Function::Sum, 1, 1, Type::Number),
    // In XPath 2.0 these give nothing for nothing.
    ("floor", Function::Floor, 1, 1, Type::Any),
    ("ceiling", Function::Ceiling, 1, 1, Type::Any),
    ("round", Function::Round, 1, 1, Type::Any),
];

/// Those of XPath 2.0 alone, which are a part of its library.
pub(super) const LATER_FUNCTIONS: [(&str, Function, usize, usize, Type); 16] = [
    ("abs", Function::Abs, 1, 1, Type::Any),
    ("avg", Function::Average, 1, 1, Type::Any),
    ("data", Function::Data, 1, 1, Type::Any),
    ("distinct-values", Function::DistinctValues, 1, 1, Type::Any),
    ("empty", Function::Empty, 1, 1, Type::Boolean),
    ("ends-with", Function::EndsWith, 2, 2, Type::Boolean),
    ("exists", Function::Exists, 1, 1, Type::Boolean),
    ("index-of", Function::IndexOf, 2, 2, Type::Any),
    ("lower-case", Function::LowerCase, 1, 1, Type::String),
    ("max", Function::Maximum, 1, 1, Type::Any),
    ("min", Function::Minimum, 1, 1, Type::Any),
    ("reverse", Function::Reverse, 1, 1, Type::Any),
    ("root", Function::Root, 0, 1, Type::Any),
    ("string-join", Function::StringJoin, 2, 2, Type::String),
    ("subsequence", Function::Subsequence, 2, 3, Type::Any),
    ("upper-case", Function::UpperCase, 1, 1, Type::String),
];

/// The namespace of the functions of XPath 2.0, which is also that of a name
/// with no prefix (XPath and XQuery functions, 1.2).
pub(super) const FUNCTION_NAMESPACE: &str = "http://www.w3.org/2005/xpath-functions";

/// Words that XPath 2.0 has before a `(` and that are no function (A.3). The
/// tests of a node by its type need a schema, or say no more than `*` does.
pub(super) const LATER_TESTS: [&str; 7] =
    ["attribute", "document-node", "element", "empty-sequence", "item", "schema-attribute", "schema-element"];
