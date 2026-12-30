//! The functions of core spec A.3: their identifiers, and the types of their
//! parameters and results. The functions of a policy are looked up here once,
//! when the policy is loaded. [`crate::evaluate`] and [`crate::apply`] evaluate
//! them.

use crate::datatype::DataType;

/// The type of an expression: one value, or a bag of values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Type {
    pub data: DataType,
    pub bag: bool,
}

pub(crate) const fn one(data: DataType) -> Type {
    Type { data, bag: false }
}

pub(crate) const fn bag(data: DataType) -> Type {
    Type { data, bag: true }
}

impl std::fmt::Display for Type {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.bag { write!(f, "bag of {}", self.data.short_name()) } else { f.write_str(self.data.short_name()) }
    }
}

impl Type {
    /// Returns the type with an article for a message, such as "an integer" or
    /// "a bag of integer". `x500Name` and `rfc822Name` also get "an", because
    /// their first letters are spoken with a vowel.
    fn with_article(self) -> String {
        let an = !self.bag && self.data.short_name().starts_with(['a', 'i', 'x', 'r']);
        format!("{} {self}", if an { "an" } else { "a" })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Comparison {
    Greater,
    GreaterOrEqual,
    Less,
    LessOrEqual,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Arithmetic {
    Add,
    Subtract,
    Multiply,
    Divide,
    Modulo,
}

/// A function that takes only single values, always uses all of them, and
/// returns one value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scalar {
    Equal(DataType),
    EqualIgnoreCase,
    Compare(Comparison, DataType),
    Integers(Arithmetic),
    Doubles(Arithmetic),
    IntegerAbs,
    DoubleAbs,
    Round,
    Floor,
    NormalizeSpace,
    NormalizeToLowerCase,
    DoubleToInteger,
    IntegerToDouble,
    DateTimeAddDays,
    DateTimeAddMonths,
    DateTimeSubtractDays,
    DateTimeSubtractMonths,
    DateAddMonths,
    DateSubtractMonths,
    TimeInRange,
    Concatenate,
    /// The arguments are a URI, and then the strings to append to it.
    UriConcatenate,
    FromString(DataType),
    StringFrom(DataType),
    /// The first argument of these three functions is the string to look for.
    /// The second is the string or URI to search.
    StartsWith(DataType),
    EndsWith(DataType),
    Contains(DataType),
    Substring(DataType),
    RegexpMatch(DataType),
    X500NameMatch,
    Rfc822NameMatch,
}

/// The logical functions, which may leave arguments unevaluated (A.3.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Logic {
    Or,
    And,
    NOf,
    Not,
}

/// The bag and set functions (A.3.10, A.3.11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BagFunction {
    OneAndOnly,
    Size,
    IsIn,
    Of,
    Intersection,
    AtLeastOneMemberOf,
    Union,
    Subset,
    SetEquals,
}

/// The higher-order functions (A.3.12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HigherOrder {
    AnyOf,
    AllOf,
    AnyOfAny,
    AllOfAny,
    AnyOfAll,
    AllOfAll,
    Map,
}

/// The XPath functions (A.3.15).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum XPathFunction {
    Count,
    SameNode,
    SameOrBelow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Function {
    Scalar(Scalar),
    Logic(Logic),
    Bag(BagFunction, DataType),
    HigherOrder(HigherOrder),
    XPath(XPathFunction),
    /// A custom function, by its index in the list of the PDP.
    Custom(u16),
}

/// The parameters of a function: a fixed list of types, or one type that can be
/// repeated.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Parameters {
    Exactly(Vec<Type>),
    AtLeast(usize, Type),
    /// One argument of the first type, and then at least this many of the
    /// second type.
    OneThen(Type, usize, Type),
}

const PREFIX: &str = "urn:oasis:names:tc:xacml:";

impl Function {
    /// Finds a function by its whole identifier, including the version. All
    /// functions that section A.4 lists for deprecation are supported, except
    /// the three XPath functions. `access-permitted` isn't supported.
    pub fn from_uri(uri: &str) -> Option<Self> {
        let (version, name) = uri.strip_prefix(PREFIX)?.split_once(":function:")?;
        match version {
            "1.0" => version_1(name),
            "2.0" => version_2(name),
            "3.0" => version_3(name),
            _ => None,
        }
    }

    /// Returns the parameters and the result type. Returns `None` for a
    /// higher-order function, whose types depend on the function passed to it,
    /// and for a custom function, whose types only
    /// [`Extensions`](crate::extension::Extensions) has.
    pub fn signature(self) -> Option<(Parameters, Type)> {
        match self {
            Function::Scalar(function) => Some(function.signature()),
            Function::Logic(function) => Some((function.parameters(), one(DataType::Boolean))),
            Function::Bag(function, data) => Some(function.signature(data)),
            Function::XPath(XPathFunction::Count) => {
                Some((Parameters::Exactly(vec![one(DataType::XPathExpression)]), one(DataType::Integer)))
            }
            Function::XPath(_) => {
                Some((Parameters::Exactly(vec![one(DataType::XPathExpression); 2]), one(DataType::Boolean)))
            }
            Function::HigherOrder(_) | Function::Custom(_) => None,
        }
    }
}

/// Returns whether `equal`, `is-in`, and the set functions of this type have
/// the prefix 1.0. For the two durations, these are the older names that
/// section A.4 lists. They also have names with the prefix 3.0.
fn has_version_1(data: DataType) -> bool {
    !matches!(data, DataType::IpAddress | DataType::DnsName | DataType::XPathExpression | DataType::Custom(_))
}

/// Splits a name such as `date-bag-size` into the type and the rest.
fn typed(name: &str) -> Option<(DataType, &str)> {
    let (data, rest) = name.split_once('-')?;
    Some((DataType::from_short_name(data)?, rest))
}

fn comparison(name: &str) -> Option<Comparison> {
    match name {
        "greater-than" => Some(Comparison::Greater),
        "greater-than-or-equal" => Some(Comparison::GreaterOrEqual),
        "less-than" => Some(Comparison::Less),
        "less-than-or-equal" => Some(Comparison::LessOrEqual),
        _ => None,
    }
}

/// The names that [`of_type`] accepts.
pub(crate) const NAMES_OF_A_TYPE: [&str; 10] = [
    "equal",
    "one-and-only",
    "bag-size",
    "bag",
    "is-in",
    "intersection",
    "at-least-one-member-of",
    "union",
    "subset",
    "set-equals",
];

/// Returns `equal`, or a bag or set function, for one type.
pub(crate) fn of_type(data: DataType, name: &str) -> Option<Function> {
    if name == "equal" {
        return Some(Function::Scalar(Scalar::Equal(data)));
    }
    let function = match name {
        "one-and-only" => BagFunction::OneAndOnly,
        "bag-size" => BagFunction::Size,
        "bag" => BagFunction::Of,
        "is-in" => BagFunction::IsIn,
        "intersection" => BagFunction::Intersection,
        "at-least-one-member-of" => BagFunction::AtLeastOneMemberOf,
        "union" => BagFunction::Union,
        "subset" => BagFunction::Subset,
        "set-equals" => BagFunction::SetEquals,
        _ => return None,
    };
    Some(Function::Bag(function, data))
}

fn version_1(name: &str) -> Option<Function> {
    use Arithmetic::{Add, Divide, Modulo, Multiply, Subtract};
    let scalar = match name {
        "integer-add" => Scalar::Integers(Add),
        "integer-subtract" => Scalar::Integers(Subtract),
        "integer-multiply" => Scalar::Integers(Multiply),
        "integer-divide" => Scalar::Integers(Divide),
        "integer-mod" => Scalar::Integers(Modulo),
        "double-add" => Scalar::Doubles(Add),
        "double-subtract" => Scalar::Doubles(Subtract),
        "double-multiply" => Scalar::Doubles(Multiply),
        "double-divide" => Scalar::Doubles(Divide),
        "integer-abs" => Scalar::IntegerAbs,
        "double-abs" => Scalar::DoubleAbs,
        "round" => Scalar::Round,
        "floor" => Scalar::Floor,
        "string-normalize-space" => Scalar::NormalizeSpace,
        "string-normalize-to-lower-case" => Scalar::NormalizeToLowerCase,
        "double-to-integer" => Scalar::DoubleToInteger,
        "integer-to-double" => Scalar::IntegerToDouble,
        "string-regexp-match" => Scalar::RegexpMatch(DataType::String),
        "x500Name-match" => Scalar::X500NameMatch,
        "rfc822Name-match" => Scalar::Rfc822NameMatch,
        "or" => return Some(Function::Logic(Logic::Or)),
        "and" => return Some(Function::Logic(Logic::And)),
        "n-of" => return Some(Function::Logic(Logic::NOf)),
        "not" => return Some(Function::Logic(Logic::Not)),
        // Older names, listed in A.4. The higher-order functions took fewer
        // arguments then, which `ExpressionLoader::apply` checks.
        "dateTime-add-dayTimeDuration"
        | "dateTime-add-yearMonthDuration"
        | "dateTime-subtract-dayTimeDuration"
        | "dateTime-subtract-yearMonthDuration"
        | "date-add-yearMonthDuration"
        | "date-subtract-yearMonthDuration"
        | "any-of"
        | "all-of"
        | "any-of-any"
        | "map" => return version_3(name),
        "all-of-any" => return Some(Function::HigherOrder(HigherOrder::AllOfAny)),
        "any-of-all" => return Some(Function::HigherOrder(HigherOrder::AnyOfAll)),
        "all-of-all" => return Some(Function::HigherOrder(HigherOrder::AllOfAll)),
        _ => {
            let (data, rest) = typed(name).filter(|(data, _)| has_version_1(*data))?;
            let ordered = matches!(
                data,
                DataType::String
                    | DataType::Integer
                    | DataType::Double
                    | DataType::Time
                    | DataType::Date
                    | DataType::DateTime
            );
            return match comparison(rest).filter(|_| ordered) {
                Some(comparison) => Some(Function::Scalar(Scalar::Compare(comparison, data))),
                None => of_type(data, rest),
            };
        }
    };
    Some(Function::Scalar(scalar))
}

fn version_2(name: &str) -> Option<Function> {
    match name {
        "string-concatenate" => return Some(Function::Scalar(Scalar::Concatenate)),
        "time-in-range" => return Some(Function::Scalar(Scalar::TimeInRange)),
        "uri-string-concatenate" => return Some(Function::Scalar(Scalar::UriConcatenate)),
        _ => {}
    }
    let (data, rest) = typed(name)?;
    if matches!(data, DataType::IpAddress | DataType::DnsName) && matches!(rest, "one-and-only" | "bag-size" | "bag") {
        return of_type(data, rest);
    }
    let named = matches!(
        data,
        DataType::AnyUri | DataType::IpAddress | DataType::DnsName | DataType::Rfc822Name | DataType::X500Name
    );
    (rest == "regexp-match" && named).then_some(Function::Scalar(Scalar::RegexpMatch(data)))
}

fn version_3(name: &str) -> Option<Function> {
    let function = match name {
        "string-equal-ignore-case" => Function::Scalar(Scalar::EqualIgnoreCase),
        "dateTime-add-dayTimeDuration" => Function::Scalar(Scalar::DateTimeAddDays),
        "dateTime-add-yearMonthDuration" => Function::Scalar(Scalar::DateTimeAddMonths),
        "dateTime-subtract-dayTimeDuration" => Function::Scalar(Scalar::DateTimeSubtractDays),
        "dateTime-subtract-yearMonthDuration" => Function::Scalar(Scalar::DateTimeSubtractMonths),
        "date-add-yearMonthDuration" => Function::Scalar(Scalar::DateAddMonths),
        "date-subtract-yearMonthDuration" => Function::Scalar(Scalar::DateSubtractMonths),
        "any-of" => Function::HigherOrder(HigherOrder::AnyOf),
        "all-of" => Function::HigherOrder(HigherOrder::AllOf),
        "any-of-any" => Function::HigherOrder(HigherOrder::AnyOfAny),
        "map" => Function::HigherOrder(HigherOrder::Map),
        "xpath-node-count" => Function::XPath(XPathFunction::Count),
        "xpath-node-equal" => Function::XPath(XPathFunction::SameNode),
        "xpath-node-match" => Function::XPath(XPathFunction::SameOrBelow),
        _ => return version_3_typed(name),
    };
    Some(function)
}

fn version_3_typed(name: &str) -> Option<Function> {
    let convertible = |data: &DataType| {
        !matches!(data, DataType::String | DataType::HexBinary | DataType::Base64Binary | DataType::XPathExpression)
    };
    if let Some(data) = name.strip_prefix("string-from-") {
        let data = DataType::from_short_name(data).filter(convertible)?;
        return Some(Function::Scalar(Scalar::StringFrom(data)));
    }
    let (data, rest) = typed(name)?;
    let text = matches!(data, DataType::String | DataType::AnyUri);
    let scalar = match rest {
        "from-string" if convertible(&data) => Scalar::FromString(data),
        "starts-with" if text => Scalar::StartsWith(data),
        "ends-with" if text => Scalar::EndsWith(data),
        "contains" if text => Scalar::Contains(data),
        "substring" if text => Scalar::Substring(data),
        _ if matches!(data, DataType::DayTimeDuration | DataType::YearMonthDuration) => {
            return of_type(data, rest);
        }
        _ => return None,
    };
    Some(Function::Scalar(scalar))
}

impl Scalar {
    pub fn signature(self) -> (Parameters, Type) {
        use DataType::{
            Boolean, Date, DateTime, DayTimeDuration, Double, Integer, Rfc822Name, String, Time, X500Name,
            YearMonthDuration,
        };
        let (parameters, result) = match self {
            Scalar::Equal(data) | Scalar::Compare(_, data) => (vec![data, data], Boolean),
            Scalar::EqualIgnoreCase => (vec![String, String], Boolean),
            // `add` and `multiply` take two or more arguments (A.3.2).
            Scalar::Integers(Arithmetic::Add | Arithmetic::Multiply) => {
                return (Parameters::AtLeast(2, one(Integer)), one(Integer));
            }
            Scalar::Doubles(Arithmetic::Add | Arithmetic::Multiply) => {
                return (Parameters::AtLeast(2, one(Double)), one(Double));
            }
            Scalar::Concatenate => return (Parameters::AtLeast(2, one(String)), one(String)),
            Scalar::UriConcatenate => {
                return (Parameters::OneThen(one(DataType::AnyUri), 1, one(String)), one(DataType::AnyUri));
            }
            Scalar::Integers(_) => (vec![Integer, Integer], Integer),
            Scalar::Doubles(_) => (vec![Double, Double], Double),
            Scalar::IntegerAbs => (vec![Integer], Integer),
            Scalar::DoubleAbs | Scalar::Round | Scalar::Floor => (vec![Double], Double),
            Scalar::NormalizeSpace | Scalar::NormalizeToLowerCase => (vec![String], String),
            Scalar::DoubleToInteger => (vec![Double], Integer),
            Scalar::IntegerToDouble => (vec![Integer], Double),
            Scalar::DateTimeAddDays | Scalar::DateTimeSubtractDays => (vec![DateTime, DayTimeDuration], DateTime),
            Scalar::DateTimeAddMonths | Scalar::DateTimeSubtractMonths => (vec![DateTime, YearMonthDuration], DateTime),
            Scalar::DateAddMonths | Scalar::DateSubtractMonths => (vec![Date, YearMonthDuration], Date),
            Scalar::TimeInRange => (vec![Time, Time, Time], Boolean),
            Scalar::FromString(data) => (vec![String], data),
            Scalar::StringFrom(data) => (vec![data], String),
            Scalar::StartsWith(data) | Scalar::EndsWith(data) | Scalar::Contains(data) | Scalar::RegexpMatch(data) => {
                (vec![String, data], Boolean)
            }
            Scalar::Substring(data) => (vec![data, Integer, Integer], String),
            Scalar::X500NameMatch => (vec![X500Name, X500Name], Boolean),
            Scalar::Rfc822NameMatch => (vec![String, Rfc822Name], Boolean),
        };
        (Parameters::Exactly(parameters.into_iter().map(one).collect()), one(result))
    }
}

impl Logic {
    fn parameters(self) -> Parameters {
        match self {
            Logic::Or | Logic::And => Parameters::AtLeast(0, one(DataType::Boolean)),
            Logic::Not => Parameters::Exactly(vec![one(DataType::Boolean)]),
            Logic::NOf => Parameters::OneThen(one(DataType::Integer), 0, one(DataType::Boolean)),
        }
    }
}

impl BagFunction {
    fn signature(self, data: DataType) -> (Parameters, Type) {
        let boolean = one(DataType::Boolean);
        match self {
            BagFunction::OneAndOnly => (Parameters::Exactly(vec![bag(data)]), one(data)),
            BagFunction::Size => (Parameters::Exactly(vec![bag(data)]), one(DataType::Integer)),
            BagFunction::IsIn => (Parameters::Exactly(vec![one(data), bag(data)]), boolean),
            BagFunction::Of => (Parameters::AtLeast(0, one(data)), bag(data)),
            BagFunction::Intersection => (Parameters::Exactly(vec![bag(data); 2]), bag(data)),
            BagFunction::Union => (Parameters::AtLeast(2, bag(data)), bag(data)),
            BagFunction::AtLeastOneMemberOf | BagFunction::Subset | BagFunction::SetEquals => {
                (Parameters::Exactly(vec![bag(data); 2]), boolean)
            }
        }
    }
}

impl Parameters {
    /// Checks the types of the arguments. The error is a description of the
    /// first problem.
    pub fn check(&self, arguments: &[Type]) -> Result<(), String> {
        let expected = |index: usize| match self {
            Parameters::Exactly(types) => types.get(index).copied(),
            Parameters::AtLeast(_, each) => Some(*each),
            Parameters::OneThen(first, _, each) => Some(if index == 0 { *first } else { *each }),
        };
        let count = arguments.len();
        let right_count = match self {
            Parameters::Exactly(types) => count == types.len(),
            Parameters::AtLeast(least, _) => count >= *least,
            Parameters::OneThen(_, least, _) => count > *least,
        };
        if !right_count {
            return Err(format!("{count} arguments, which is the wrong number"));
        }
        for (index, &found) in arguments.iter().enumerate() {
            match expected(index) {
                Some(wanted) if wanted == found => {}
                Some(wanted) => {
                    let (found, wanted) = (found.with_article(), wanted.with_article());
                    return Err(format!("argument {} is {found}, not {wanted}", index + 1));
                }
                None => return Err(format!("argument {} is one too many", index + 1)),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Checks every identifier of core spec 10.2.8. Only `access-permitted`
    /// isn't supported.
    #[test]
    fn every_function_of_the_specification_is_known() {
        let table = include_str!("../tests/data/functions.txt");
        let mut count = 0;
        for uri in table.lines().filter(|line| !line.is_empty() && !line.starts_with('#')) {
            count += 1;
            let known = Function::from_uri(uri);
            assert_eq!(known.is_some(), !uri.ends_with(":access-permitted"), "{uri}");
        }
        assert_eq!(count, 253);
    }

    #[test]
    fn a_message_names_a_type_as_it_is_spoken() {
        let wanted = Parameters::Exactly(vec![one(DataType::Integer)]);
        let message = |found| wanted.check(&[found]).unwrap_err();
        assert_eq!(message(one(DataType::String)), "argument 1 is a string, not an integer");
        assert_eq!(message(bag(DataType::Integer)), "argument 1 is a bag of integer, not an integer");
        for data in [DataType::AnyUri, DataType::IpAddress, DataType::X500Name, DataType::Rfc822Name] {
            assert_eq!(message(one(data)), format!("argument 1 is an {}, not an integer", data.short_name()));
        }
    }

    #[test]
    fn an_older_name_is_the_same_function() {
        for name in [
            "dayTimeDuration-equal",
            "yearMonthDuration-set-equals",
            "dateTime-add-dayTimeDuration",
            "date-subtract-yearMonthDuration",
            "any-of-any",
        ] {
            let of = |version: &str| Function::from_uri(&format!("{PREFIX}{version}:function:{name}"));
            assert!(of("3.0").is_some(), "{name}");
            assert_eq!(of("1.0"), of("3.0"), "{name}");
        }
    }

    #[test]
    fn a_function_of_another_version_is_unknown() {
        for uri in [
            "urn:oasis:names:tc:xacml:3.0:function:string-equal",
            "urn:oasis:names:tc:xacml:1.0:function:xpath-node-count",
            "urn:oasis:names:tc:xacml:2.0:function:ipAddress-is-in",
            "urn:oasis:names:tc:xacml:1.0:function:boolean-less-than",
            "urn:oasis:names:tc:xacml:3.0:function:string-from-string",
            "string-equal",
        ] {
            assert_eq!(Function::from_uri(uri), None, "{uri}");
        }
    }
}
