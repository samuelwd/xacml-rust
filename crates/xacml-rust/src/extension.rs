//! Custom functions and data types (core spec 8.1 and A.3.17).
//!
//! A custom data type is identified by the Rust type of its values. One table
//! for the whole program has the constants and the parser of each type, and a
//! [`DataType`] contains the index into this table. The index is a small
//! number, so `DataType` stays `Copy`, and custom types don't slow down the
//! built-in types, which every step of an evaluation passes on. The table has
//! one entry for each Rust type, so a policy or a request can't make it grow.
//! This is why the identifiers of a type are constants. A custom function is
//! identified by its index in the list of one PDP.

use std::any::{Any, TypeId};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::sync::{Arc, OnceLock};

use crate::datatype::DataType;
use crate::error::{FunctionError, InvalidValue, LoadError, LoadErrorKind, quoted};
use crate::function::{Function, NAMES_OF_A_TYPE, Parameters, Type, of_type};
use crate::integer::Integer;
use crate::value::{Value, is_scheme};

/// A data type that you define (section A.3.17).
///
/// Implement it for the Rust type of the values, and add it with
/// [`PdpBuilder::data_type`](crate::PdpBuilder::data_type). Policies and requests
/// can then use [`IDENTIFIER`](CustomDataType::IDENTIFIER) as a `DataType`, and
/// policies can use the equality, bag, and set functions of sections A.3.1,
/// A.3.10, and A.3.11: `equal`, `one-and-only`, `bag-size`, `is-in`, `bag`,
/// `intersection`, `at-least-one-member-of`, `union`, `subset`, and `set-equals`.
///
/// - `PartialEq` is the `equal` function. It must be symmetric and transitive.
/// - `Display` writes the value in responses, and [`parse`](CustomDataType::parse)
///   must accept what it writes.
///
/// Time in these methods isn't counted toward the step limit. A panic in one
/// isn't caught.
///
/// Each `Pdp` knows only the types added to it, and tells them apart by Rust
/// type, not by [`IDENTIFIER`](CustomDataType::IDENTIFIER). A request built in
/// Rust that has a value of another custom type is `Indeterminate` with
/// `ProcessingError`, as is a document with an unknown `DataType`.
///
/// # Examples
///
/// ```
/// use std::fmt;
///
/// use xacml_rust::{CustomDataType, DataType, InvalidValue, Value};
///
/// /// A clearance level, written `level-3`.
/// #[derive(PartialEq)]
/// struct Clearance(u8);
///
/// impl CustomDataType for Clearance {
///     const IDENTIFIER: &'static str = "urn:example:data-type:clearance";
///     const FUNCTION_PREFIX: &'static str = "urn:example:function:clearance";
///
///     fn parse(text: &str) -> Result<Self, InvalidValue> {
///         let level = text.trim().strip_prefix("level-").and_then(|level| level.parse().ok());
///         level.map(Clearance).ok_or_else(|| "a clearance is written level-0 to level-255".into())
///     }
/// }
///
/// impl fmt::Display for Clearance {
///     fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
///         write!(f, "level-{}", self.0)
///     }
/// }
///
/// let value = Value::custom(Clearance(3));
/// assert_eq!(value.data_type(), DataType::of::<Clearance>());
/// assert_eq!(value, Value::parse(DataType::of::<Clearance>(), "level-3")?);
/// # Ok::<(), InvalidValue>(())
/// ```
pub trait CustomDataType: PartialEq + fmt::Display + Send + Sync + Sized + 'static {
    /// The `DataType` identifier, an absolute URI that doesn't begin with
    /// `urn:oasis:names:tc:xacml:`.
    ///
    /// `build` returns a [`LoadError`] if two types of one `Pdp` have the same
    /// identifier. Two Rust types with the same identifier are still two data
    /// types, for example those of two versions of one crate. A request with a
    /// value of the type that wasn't added is `Indeterminate`.
    const IDENTIFIER: &'static str;

    /// The prefix of the function identifiers. The prefix
    /// `urn:example:function:point` gives `urn:example:function:point-equal`,
    /// `urn:example:function:point-bag`, and so on. It can't begin with
    /// `urn:oasis:names:tc:xacml:`.
    const FUNCTION_PREFIX: &'static str;

    /// Parses the text of an `<AttributeValue>`, or of an XML node that an
    /// `AttributeSelector` selects. White space around it isn't removed.
    ///
    /// # Errors
    ///
    /// Return an [`InvalidValue`] if the text isn't valid. `build` then returns
    /// a [`LoadError`] for a policy, and a request or selector is
    /// `Indeterminate`.
    fn parse(text: &str) -> Result<Self, InvalidValue>;

    /// Returns the size of the value in bytes, which counts toward the step
    /// limit when a function reads, compares, or returns the value.
    ///
    /// Override it if the value owns heap memory. A parsed value counts at least
    /// the length of its text.
    fn size(&self) -> usize {
        size_of::<Self>()
    }
}

/// Identifies a [`CustomDataType`] in [`DataType::Custom`].
///
/// Get one with [`DataType::of`]. Types sort by identifier, with Rust
/// `TypeId` breaking ties.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CustomType(u16);

struct Facts {
    rust: TypeId,
    identifier: &'static str,
    prefix: &'static str,
    parse: fn(CustomType, &str) -> Result<Value, InvalidValue>,
}

/// A block of entries of the table, and the next block. Each entry is set only
/// once, and entries are set in order, so reading one needs no lock.
struct Places {
    facts: [OnceLock<&'static Facts>; Places::EACH],
    rest: OnceLock<Box<Places>>,
}

static TABLE: Places = Places::new();

impl Places {
    const EACH: usize = 16;

    const fn new() -> Self {
        Places { facts: [const { OnceLock::new() }; Places::EACH], rest: OnceLock::new() }
    }

    /// Returns the index of the entry for the same Rust type. If there is none,
    /// sets the first free entry to `facts` and returns its index. All threads
    /// go through the entries in the same order, so two threads get the same
    /// index for the same type.
    fn place(&'static self, facts: &'static Facts) -> usize {
        let (mut places, mut before) = (self, 0);
        loop {
            let found = places.facts.iter().position(|one| one.get_or_init(|| facts).rust == facts.rust);
            if let Some(at) = found {
                return before + at;
            }
            places = places.rest.get_or_init(|| Box::new(Places::new()));
            before += Places::EACH;
        }
    }

    fn get(&'static self, place: usize) -> Option<&'static Facts> {
        let mut places = self;
        for _ in 0..place / Places::EACH {
            places = places.rest.get()?;
        }
        places.facts[place % Places::EACH].get().copied()
    }
}

impl CustomType {
    /// # Panics
    ///
    /// For the type after the 65,536th of one program.
    pub(crate) fn of<T: CustomDataType>() -> Self {
        let facts = const {
            &Facts {
                rust: TypeId::of::<T>(),
                identifier: T::IDENTIFIER,
                prefix: T::FUNCTION_PREFIX,
                parse: |data, text| {
                    let value = T::parse(text)?;
                    Ok(Value::Custom(CustomValue(Arc::new(Held { value, data, length: text.len() }))))
                },
            }
        };
        CustomType(TABLE.place(facts).try_into().expect("a program has at most 65,536 custom data types"))
    }

    fn facts(self) -> &'static Facts {
        TABLE.get(self.0.into()).expect("only a type that has a place has its number")
    }

    pub(crate) fn identifier(self) -> &'static str {
        self.facts().identifier
    }

    #[inline(never)]
    pub(crate) fn parse(self, text: &str) -> Result<Value, InvalidValue> {
        (self.facts().parse)(self, text).map_err(|error| {
            InvalidValue::from(format!("{} is not a value of the type {}: {error}", quoted(text), self.identifier()))
        })
    }
}

// The index depends on which type was used first, which can differ between
// runs. So the order, the hash, and the debug text don't use the index.
impl Hash for CustomType {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.facts().rust.hash(state);
    }
}

impl Ord for CustomType {
    fn cmp(&self, other: &Self) -> Ordering {
        let (one, other) = (self.facts(), other.facts());
        one.identifier.cmp(other.identifier).then_with(|| one.rust.cmp(&other.rust))
    }
}

impl PartialOrd for CustomType {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Debug for CustomType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.identifier())
    }
}

/// A value of a [`CustomDataType`], in [`Value::Custom`].
///
/// Create one with [`Value::custom`], and read it with [`Value::as_custom`].
/// Clones share the value.
#[derive(Clone)]
pub struct CustomValue(Arc<dyn Erased>);

/// A value, its type, and the length of the text that it was parsed from. The
/// length is 0 if the value was created in Rust.
struct Held<T> {
    value: T,
    data: CustomType,
    length: usize,
}

/// The operations on a value whose Rust type isn't known at compile time.
trait Erased: Send + Sync {
    fn data_type(&self) -> CustomType;
    fn value(&self) -> &dyn Any;
    fn same(&self, other: &dyn Any) -> bool;
    fn size(&self) -> usize;
    fn write(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result;
}

impl<T: CustomDataType> Erased for Held<T> {
    fn data_type(&self) -> CustomType {
        self.data
    }

    fn value(&self) -> &dyn Any {
        &self.value
    }

    fn same(&self, other: &dyn Any) -> bool {
        other.downcast_ref::<T>().is_some_and(|other| self.value == *other)
    }

    fn size(&self) -> usize {
        self.value.size().max(self.length)
    }

    fn write(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.value)
    }
}

/// The three methods that evaluation uses are never inlined. Inlining them
/// would make every function that handles values of any type larger and slower,
/// including those that run for each pair of values of two long bags.
impl CustomValue {
    pub(crate) fn new<T: CustomDataType>(value: T) -> Self {
        CustomValue(Arc::new(Held { value, data: CustomType::of::<T>(), length: 0 }))
    }

    pub(crate) fn get<T: CustomDataType>(&self) -> Option<&T> {
        self.0.value().downcast_ref()
    }

    #[inline(never)]
    pub(crate) fn data_type(&self) -> CustomType {
        self.0.data_type()
    }

    /// Compares the values with the `equal` function of their type. Returns
    /// `false` if the types differ.
    #[inline(never)]
    pub(crate) fn same(&self, other: &Self) -> bool {
        self.0.same(other.0.value())
    }

    #[inline(never)]
    pub(crate) fn size(&self) -> usize {
        self.0.size()
    }
}

impl fmt::Display for CustomValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.write(f)
    }
}

impl fmt::Debug for CustomValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} {:?}", self.data_type(), self.to_string())
    }
}

/// The type of an argument or result of a [`CustomFunction`]: one value or a
/// bag.
///
/// `DataType::Double.into()` is one value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExpressionType {
    /// One value of the data type.
    Value(DataType),
    /// A bag of values of the data type.
    Bag(DataType),
}

impl From<DataType> for ExpressionType {
    fn from(data: DataType) -> Self {
        ExpressionType::Value(data)
    }
}

impl From<ExpressionType> for Type {
    fn from(one: ExpressionType) -> Self {
        match one {
            ExpressionType::Value(data) => Type { data, bag: false },
            ExpressionType::Bag(data) => Type { data, bag: true },
        }
    }
}

/// The result of a [`CustomFunction`]: one value or a bag.
///
/// `true.into()` and `Value::from(5).into()` are one value.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum ExpressionValue {
    /// One value.
    Value(Value),
    /// A bag of values, in any order.
    Bag(Vec<Value>),
}

impl<T: Into<Value>> From<T> for ExpressionValue {
    fn from(value: T) -> Self {
        ExpressionValue::Value(value.into())
    }
}

impl From<Vec<Value>> for ExpressionValue {
    fn from(values: Vec<Value>) -> Self {
        ExpressionValue::Bag(values)
    }
}

/// A function that you define (section A.3.17).
///
/// Add it with [`PdpBuilder::function`](crate::PdpBuilder::function). A policy
/// uses it in `<Apply>`. If it takes and returns single values, it can also be
/// the `<Function>` of a higher-order function such as `any-of`, and if it
/// returns a `boolean`, the `MatchId` of a `<Match>`.
///
/// [`build`](crate::PdpBuilder::build) checks the number and data types of the
/// arguments, as for the functions of XACML.
///
/// The PDP calls it only with a value for each argument: an argument that's
/// `Indeterminate` makes the result `Indeterminate`. It may call it any number of
/// times for one decision, or not at all if the result can't change the decision.
/// The result must depend only on the arguments, and the function must have no
/// side effects.
///
/// Each call counts toward the step limit, with the size of its arguments and
/// result. Its time doesn't. A panic isn't caught: it unwinds through
/// [`Pdp::decide`](crate::Pdp::decide), and no decision is made. The [`Pdp`](crate::Pdp)
/// stays usable.
///
/// # Examples
///
/// ```
/// use xacml_rust::{Arguments, CustomFunction, DataType, ExpressionType, ExpressionValue, FunctionError};
///
/// /// The risk score of a session, from the country and the number of failed
/// /// sign-ins.
/// struct RiskScore;
///
/// impl CustomFunction for RiskScore {
///     fn identifier(&self) -> &str {
///         "urn:example:function:risk-score"
///     }
///
///     fn parameters(&self) -> Vec<ExpressionType> {
///         vec![DataType::String.into(), DataType::Integer.into()]
///     }
///
///     fn result(&self) -> ExpressionType {
///         DataType::Double.into()
///     }
///
///     fn call(&self, arguments: &Arguments<'_>) -> Result<ExpressionValue, FunctionError> {
///         let country = arguments.string(0)?;
///         let failures = arguments.integer(1)?.to_i64().ok_or("too many failed sign-ins")?;
///         let score = if country == "CA" { 0.1 } else { 0.4 } + 0.2 * failures as f64;
///         Ok(score.into())
///     }
/// }
/// ```
pub trait CustomFunction: Send + Sync {
    /// Returns the `FunctionId`, an absolute URI.
    fn identifier(&self) -> &str;

    /// Returns the type of each argument. It's called when policies are loaded or
    /// reloaded.
    fn parameters(&self) -> Vec<ExpressionType>;

    /// Returns the type of the result. It's called when policies are loaded or
    /// reloaded.
    fn result(&self) -> ExpressionType;

    /// Evaluates the function.
    ///
    /// # Errors
    ///
    /// Return a [`FunctionError`] if there is no result. The expression is then
    /// `Indeterminate`, with the status code `ProcessingError`, and
    /// [`Status::message`](crate::Status::message) has the text of the error. A
    /// result of another type than [`result`](CustomFunction::result) also makes
    /// it `Indeterminate`.
    fn call(&self, arguments: &Arguments<'_>) -> Result<ExpressionValue, FunctionError>;
}

/// The arguments of a [`CustomFunction`], counting from 0.
///
/// Each method returns an error if there is no argument with this number, or if
/// it has another type. That doesn't happen if the call matches
/// [`CustomFunction::parameters`].
#[derive(Debug, Clone, Copy)]
pub struct Arguments<'a>(pub(crate) &'a [Argument<'a>]);

#[derive(Debug, Clone, Copy)]
pub(crate) enum Argument<'a> {
    One(&'a Value),
    Bag(&'a [Value]),
}

fn not_of_this_type(at: usize, wanted: &str) -> FunctionError {
    FunctionError::new(format!("argument {at} is not {wanted}"))
}

impl<'a> Arguments<'a> {
    /// Returns one value.
    #[allow(clippy::missing_errors_doc, reason = "the type says when each method fails")]
    pub fn value(&self, at: usize) -> Result<&'a Value, FunctionError> {
        match self.0.get(at) {
            Some(Argument::One(value)) => Ok(value),
            _ => Err(not_of_this_type(at, "one value")),
        }
    }

    /// Returns the values of a bag, in no particular order.
    #[allow(clippy::missing_errors_doc, reason = "the type says when each method fails")]
    pub fn bag(&self, at: usize) -> Result<&'a [Value], FunctionError> {
        match self.0.get(at) {
            Some(Argument::Bag(values)) => Ok(values),
            _ => Err(not_of_this_type(at, "a bag")),
        }
    }

    /// Returns the text of a `string` or `anyURI`, in Unicode Normalization Form
    /// C, as the functions of XACML compare it.
    #[allow(clippy::missing_errors_doc, reason = "the type says when each method fails")]
    pub fn string(&self, at: usize) -> Result<&'a str, FunctionError> {
        match self.value(at)? {
            Value::String(text) | Value::AnyUri(text) => Ok(text.compared().as_str()),
            _ => Err(not_of_this_type(at, "a string")),
        }
    }

    /// Returns an `integer`.
    #[allow(clippy::missing_errors_doc, reason = "the type says when each method fails")]
    pub fn integer(&self, at: usize) -> Result<&'a Integer, FunctionError> {
        match self.value(at)? {
            Value::Integer(value) => Ok(value),
            _ => Err(not_of_this_type(at, "an integer")),
        }
    }

    /// Returns a `double`.
    #[allow(clippy::missing_errors_doc, reason = "the type says when each method fails")]
    pub fn double(&self, at: usize) -> Result<f64, FunctionError> {
        match self.value(at)? {
            Value::Double(value) => Ok(*value),
            _ => Err(not_of_this_type(at, "a double")),
        }
    }

    /// Returns a `boolean`.
    #[allow(clippy::missing_errors_doc, reason = "the type says when each method fails")]
    pub fn boolean(&self, at: usize) -> Result<bool, FunctionError> {
        match self.value(at)? {
            Value::Boolean(value) => Ok(*value),
            _ => Err(not_of_this_type(at, "a boolean")),
        }
    }

    /// Returns a value of a [`CustomDataType`].
    #[allow(clippy::missing_errors_doc, reason = "the type says when each method fails")]
    pub fn custom<T: CustomDataType>(&self, at: usize) -> Result<&'a T, FunctionError> {
        self.value(at)?.as_custom().ok_or_else(|| not_of_this_type(at, T::IDENTIFIER))
    }
}

/// A custom function. Its identifier, parameters, and result type are read once
/// and kept.
pub(crate) struct Registered {
    pub function: Arc<dyn CustomFunction>,
    pub identifier: String,
    pub parameters: Vec<Type>,
    pub result: Type,
}

impl Registered {
    /// Returns whether all parameters and the result are single values. XACML
    /// allows only such functions in a `<Match>` or a `<Function>` element.
    pub fn is_of_single_values(&self) -> bool {
        !self.result.bag && self.parameters.iter().all(|one| !one.bag)
    }
}

/// The custom functions and data types of one PDP.
#[derive(Default)]
pub(crate) struct Extensions {
    pub types: Vec<CustomType>,
    pub functions: Vec<Registered>,
    /// The custom functions, and the functions of each custom data type.
    by_identifier: HashMap<String, Function>,
}

/// Returns the type with this identifier: a built-in type or one of `types`.
pub(crate) fn find_type(types: &[CustomType], uri: &str) -> Option<DataType> {
    DataType::from_uri(uri).or_else(|| {
        let found = types.iter().find(|known| known.identifier() == uri);
        found.copied().map(DataType::Custom)
    })
}

fn refused(message: String) -> LoadError {
    LoadError::new(LoadErrorKind::Extension, message)
}

/// Returns whether the text has a scheme (RFC 3986, 3.1) and a colon, and no white
/// space or control characters. A text without a colon could be a short type name
/// of the JSON Profile (3.3.1), which means another type there.
fn is_identifier(text: &str) -> bool {
    text.split_once(':').is_some_and(|(scheme, _)| is_scheme(scheme))
        && !text.contains(|c: char| c.is_whitespace() || c.is_control())
}

/// The prefix of the identifiers that XACML and its profiles define. An
/// identifier with this prefix that this release doesn't support can still be
/// defined by one of them.
const OF_XACML: &str = "urn:oasis:names:tc:xacml:";

impl Extensions {
    /// Fails if an identifier has two definitions, because a policy that uses
    /// it would be ambiguous.
    pub fn new(types: &[CustomType], functions: &[Arc<dyn CustomFunction>]) -> Result<Self, LoadError> {
        let mut all = Extensions::default();
        for &one in types {
            let identifier = one.identifier();
            if !is_identifier(identifier) || !is_identifier(one.facts().prefix) {
                let message =
                    format!("the data type {identifier:?} needs an identifier and a prefix that are absolute URIs");
                return Err(refused(message));
            }
            if let Some(taken) = [identifier, one.facts().prefix].into_iter().find(|one| one.starts_with(OF_XACML)) {
                let message = format!("the data type {identifier:?} has {taken:?}, which begins with {OF_XACML:?}");
                return Err(refused(message));
            }
            if find_type(&all.types, identifier).is_some() {
                return Err(refused(format!("the data type {identifier:?} is already defined")));
            }
            for name in NAMES_OF_A_TYPE {
                if let Some(function) = of_type(DataType::Custom(one), name) {
                    all.name(format!("{}-{name}", one.facts().prefix), function)?;
                }
            }
            all.types.push(one);
        }
        for function in functions {
            let identifier = function.identifier().to_owned();
            if !is_identifier(&identifier) {
                return Err(refused(format!(
                    "{identifier:?} is not the identifier of a function: it is no absolute URI"
                )));
            }
            if identifier.starts_with(OF_XACML) {
                return Err(refused(format!("the function {identifier:?} begins with {OF_XACML:?}")));
            }
            let parameters: Vec<Type> = function.parameters().into_iter().map(Type::from).collect();
            let result = Type::from(function.result());
            for one in parameters.iter().chain([&result]) {
                if let DataType::Custom(custom) = one.data
                    && !all.types.contains(&custom)
                {
                    let message =
                        format!("the function {identifier:?} needs the data type {custom:?}, which isn't added");
                    return Err(refused(message));
                }
            }
            let Ok(place) = all.functions.len().try_into() else {
                return Err(refused("there are more than 65,536 custom functions".to_owned()));
            };
            all.name(identifier.clone(), Function::Custom(place))?;
            all.functions.push(Registered { function: function.clone(), identifier, parameters, result });
        }
        Ok(all)
    }

    fn name(&mut self, identifier: String, function: Function) -> Result<(), LoadError> {
        if self.function(&identifier).is_some() {
            return Err(refused(format!("the function {identifier:?} is already defined")));
        }
        self.by_identifier.insert(identifier, function);
        Ok(())
    }

    /// Returns the function with this identifier, built-in or custom.
    pub fn function(&self, uri: &str) -> Option<Function> {
        Function::from_uri(uri).or_else(|| self.by_identifier.get(uri).copied())
    }

    /// Like [`Function::signature`], but also works for custom functions.
    pub fn signature(&self, function: Function) -> Option<(Parameters, Type)> {
        match function {
            Function::Custom(at) => {
                let known = self.functions.get(usize::from(at))?;
                Some((Parameters::Exactly(known.parameters.clone()), known.result))
            }
            _ => function.signature(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::thread;

    use super::*;

    /// A family of types: each number `N` gives a different Rust type.
    #[derive(PartialEq)]
    struct Numbered<const N: usize>;

    impl<const N: usize> fmt::Display for Numbered<N> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "{N}")
        }
    }

    impl<const N: usize> CustomDataType for Numbered<N> {
        // At least three types share each identifier.
        const IDENTIFIER: &'static str = {
            let letters = "urn:z urn:y urn:x urn:w urn:v urn:u urn:t urn:s urn:r urn:q urn:p urn:o urn:n ";
            letters.split_at(6 * (N % 13)).1.split_at(5).0
        };
        const FUNCTION_PREFIX: &'static str = "urn:n";

        fn parse(_: &str) -> Result<Self, InvalidValue> {
            Ok(Numbered)
        }
    }

    fn all() -> Vec<CustomType> {
        macro_rules! of {
            ($($n:literal)*) => { vec![$(CustomType::of::<Numbered<$n>>()),*] };
        }
        of!(0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39)
    }

    #[test]
    fn each_rust_type_has_one_place_whoever_asks_first() {
        let found: Vec<Vec<CustomType>> = thread::scope(|scope| {
            let threads: Vec<_> = (0..16).map(|_| scope.spawn(all)).collect();
            threads.into_iter().map(|one| one.join().unwrap()).collect()
        });
        assert!(found.iter().all(|one| *one == found[0]));
        let places: HashSet<u16> = found[0].iter().map(|one| one.0).collect();
        assert_eq!(places.len(), found[0].len());
        assert_eq!(found[0][3].identifier(), "urn:w");
        assert_eq!(found[0][3].facts().rust, TypeId::of::<Numbered<3>>());
    }

    #[test]
    fn the_order_and_the_text_are_those_of_the_identifiers() {
        // The first type has the identifier that sorts last.
        let mut types = all();
        types.sort();
        let names: Vec<&str> = types.iter().map(|one| one.identifier()).collect();
        assert!(names.is_sorted() && names[0] == "urn:n");
        assert_eq!(format!("{:?}", DataType::Custom(types[0])), r#"Custom("urn:n")"#);
        // Two types with the same identifier are still different types, and
        // their order is always the same.
        assert!(types[0] != types[1] && types[0] < types[1] && types[0].facts().rust < types[1].facts().rust);
    }
}
