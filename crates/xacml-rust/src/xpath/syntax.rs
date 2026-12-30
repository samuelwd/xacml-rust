//! The syntax tree of an expression, and the tables of names that can occur in one:
//! XPath 1.0, sections 2 to 4, and the parts of XPath 2.0 that this engine
//! supports.

use super::number::Decimal;
use crate::text::Text;

/// The XPath version of an expression (core spec 5.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Version {
    One,
    Two,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Test {
    /// A name and its namespace, or `None` for no namespace.
    Name(Option<Text>, Text),
    /// `*`, or `prefix:*` with the namespace of the prefix.
    Any(Option<Text>),
    /// `*:name`, only in XPath 2.0.
    Local(Text),
    Text,
    Comment,
    /// `processing-instruction()`, with or without a target.
    Instruction(Option<Text>),
    Node,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Axis {
    Child,
    Attribute,
    Parent,
    Itself,
    /// Also used for the `//` between two steps.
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

/// The names of the axes (XPath 1.0, 2.2).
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
    /// Whether a path selects a node with this text. The text is in the form to
    /// compare; see [`Text::compared`].
    Equals(Path, Text),
    /// Any other expression. A number is compared with the position, and any other
    /// value is converted to a boolean (XPath 1.0, 2.4).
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
    // The rest are only in XPath 2.0.
    WholeDivide,
    /// `eq` and the other operators that compare single values.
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

/// An expression. Whatever an expression can have thousands of in a row, such as
/// operands or steps, is a list, so the depth of this tree only grows with nesting:
/// of parentheses, predicates, function calls, conditions, and bound variables.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Expr {
    Path(Path),
    /// An expression and the parts after it, each of which follows a `/`: relative
    /// paths, or in XPath 2.0 any expression, which is evaluated for each node.
    Through(Box<Expr>, Vec<Expr>),
    Filter(Box<Expr>, Vec<Predicate>),
    Union(Vec<Expr>),
    Or(Vec<Expr>),
    And(Vec<Expr>),
    /// Operators of the same precedence, evaluated from left to right.
    Chain(Box<Expr>, Vec<(Operator, Expr)>),
    Negative(Box<Expr>),
    Call(Function, Vec<Expr>),
    /// A string literal, in the form to compare; see [`Text::compared`].
    Text(Text),
    Double(f64),
    // The rest are only in XPath 2.0.
    Integer(i64),
    Decimal(Box<Decimal>),
    /// An operand after a `+`, or after an even number of `-`. The value is the
    /// number itself. XPath 1.0 also has this variant, for an operand such as `--1`.
    Positive(Box<Expr>),
    /// `.` where the context item might not be a node.
    Item,
    /// A variable, given by the number of variables that were bound after it.
    Variable(usize),
    Sequence(Vec<Expr>),
    /// `if`: the condition, the `then` branch, and the `else` branch.
    If(Box<[Expr; 3]>),
    /// `for`: the items to go through, and the expression that is evaluated for
    /// each.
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
    // Functions of XPath 2.0.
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

/// The type of an expression's value, as far as it's known before evaluation. In
/// XPath 1.0 it's always known. In XPath 2.0, a value of type `Any` can still be a
/// sequence of nodes. The types other than `Nodes` and `Any` can't have a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Type {
    Nodes,
    Boolean,
    Number,
    String,
    /// The type of an XPath 2.0 path that ends in values, such as `a/1`. The value
    /// has no nodes, but can be empty, which counts as an empty list of nodes.
    Values,
    Any,
}

pub(super) const MANY: usize = usize::MAX;

/// The functions of XPath 1.0 (section 4), each with its fewest and most arguments
/// and the type of its result. XPath 2.0 has all of them.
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
    // In XPath 2.0, these return nothing if the argument is empty.
    ("floor", Function::Floor, 1, 1, Type::Any),
    ("ceiling", Function::Ceiling, 1, 1, Type::Any),
    ("round", Function::Round, 1, 1, Type::Any),
];

/// The supported functions that only XPath 2.0 has.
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

/// The namespace of the XPath 2.0 functions, and of a function name without a
/// prefix (XPath and XQuery functions, 1.2).
pub(super) const FUNCTION_NAMESPACE: &str = "http://www.w3.org/2005/xpath-functions";

/// Names that XPath 2.0 reserves before a `(`, so they can't be functions (A.3).
/// They are tests of nodes and types that this engine doesn't support, and the
/// parser says so in its error.
pub(super) const LATER_TESTS: [&str; 7] =
    ["attribute", "document-node", "element", "empty-sequence", "item", "schema-attribute", "schema-element"];
