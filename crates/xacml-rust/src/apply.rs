//! Applies the functions of core spec A.3 to values. The types were checked
//! when the policy was loaded. A mismatch here would be a bug in this engine,
//! and gives "Indeterminate" instead of a result.

use std::cell::Cell;
use std::cmp::Ordering;
use std::ops::Deref;

use crate::bag_index::{self, Distinct, Search, Searched};
use crate::budget::Budget;
use crate::datatype::DataType;
use crate::error::{Failure, Status};
use crate::function::{Arithmetic, BagFunction, Comparison, Logic, Scalar};
use crate::integer::Integer;
use crate::text::Text;
use crate::value::{Value, is_well_formed_uri, trim};

fn mismatch() -> Failure {
    Status::processing("a function was given values of the wrong type").into()
}

fn overflow(what: &'static str) -> Failure {
    Status::processing(what).into()
}

/// Returns the text of a value in the form that string functions use: see
/// [`Text::compared`].
pub(crate) fn text(value: &Value) -> Result<&str, Failure> {
    value.as_text().map(|text| text.compared().as_str()).ok_or_else(mismatch)
}

/// Counts the steps for comparing two texts from one end.
fn compared(a: &str, b: &str, budget: &Budget) -> Result<(), Failure> {
    Ok(budget.steps(a.len().min(b.len()) / 256)?)
}

/// Counts the steps for parsing a value from a text, for both time and memory.
/// Two types keep more than their text: each part of an X.500 name is stored as
/// two separate texts, which may have only one letter each, and so are the
/// local part and the domain of an email address.
pub(crate) fn count_parsing(data: DataType, text: &str, budget: &Budget) -> Result<(), Failure> {
    budget.text(text)?;
    Ok(budget.steps(match data {
        DataType::X500Name => 16 + 4 * text.len(),
        DataType::Rfc822Name => 16 + text.len() / 2,
        DataType::Integer => Integer::steps_to_read(text.len()),
        DataType::Custom(_) => 16 + text.len(),
        _ => 0,
    })?)
}

fn integer(value: &Value) -> Result<&Integer, Failure> {
    if let Value::Integer(value) = value { Ok(value) } else { Err(mismatch()) }
}

fn double(value: &Value) -> Result<f64, Failure> {
    if let Value::Double(value) = value { Ok(*value) } else { Err(mismatch()) }
}

pub(crate) fn boolean(value: &Value) -> Result<bool, Failure> {
    if let Value::Boolean(value) = value { Ok(*value) } else { Err(mismatch()) }
}

/// Applies a function to single values. Regular expressions aren't included,
/// because the evaluator keeps the compiled patterns.
pub(crate) fn scalar(function: &Scalar, arguments: &[&Value], budget: &Budget) -> Result<Value, Failure> {
    match (function, arguments) {
        (Scalar::Equal(_), [a, b]) => {
            budget.steps(a.weight().min(b.weight()) / 256)?;
            Ok(Value::Boolean(a.same(b)))
        }
        (Scalar::EqualIgnoreCase, [a, b]) => {
            let (a, b) = (text(a)?, text(b)?);
            budget.text(a)?;
            budget.text(b)?;
            Ok(Value::Boolean(Text::lower_case(a) == Text::lower_case(b)))
        }
        (Scalar::Compare(comparison, _), [a, b]) => {
            budget.steps(a.weight().min(b.weight()) / 256)?;
            compare(*comparison, a, b).map(Value::Boolean)
        }
        (Scalar::Integers(operation), _) => fold_integers(*operation, arguments, budget).map(Value::Integer),
        (Scalar::Doubles(operation), _) => fold_doubles(*operation, arguments).map(Value::Double),
        (Scalar::Concatenate | Scalar::UriConcatenate, _) => {
            let mut whole = String::new();
            for part in arguments {
                // Uses the text as it was written, because nothing is compared
                // here.
                let part = part.as_text().ok_or_else(mismatch)?;
                budget.text(part)?;
                whole.push_str(part);
            }
            if *function == Scalar::UriConcatenate {
                return Value::parse(DataType::AnyUri, &whole).map_err(|error| Status::processing(error).into());
            }
            Ok(Value::string(&whole))
        }
        (_, [a]) => unary(*function, a, budget),
        (_, [a, b]) => binary(*function, a, b, budget),
        (Scalar::TimeInRange, [Value::Time(time), Value::Time(start), Value::Time(end)]) => {
            Ok(Value::Boolean(time.in_range(*start, *end)))
        }
        (Scalar::Substring(data), [subject, start, end]) => {
            let subject = text(subject)?;
            budget.text(subject)?;
            substring(*data, subject, integer(start)?.to_i64(), integer(end)?.to_i64())
        }
        _ => Err(mismatch()),
    }
}

fn unary(function: Scalar, value: &Value, budget: &Budget) -> Result<Value, Failure> {
    match function {
        Scalar::IntegerAbs => {
            let value = integer(value)?;
            budget.steps(value.weight() / 16)?;
            Ok(Value::Integer(value.abs()))
        }
        Scalar::DoubleAbs => Ok(Value::Double(double(value)?.abs())),
        // Core spec 7.5 sets round-half-even.
        Scalar::Round => Ok(Value::Double(double(value)?.round_ties_even())),
        Scalar::Floor => Ok(Value::Double(double(value)?.floor())),
        // Strips white space only at the ends, as A.3.3 says.
        Scalar::NormalizeSpace => {
            let text = text(value)?;
            budget.text(text)?;
            Ok(Value::string(trim(text)))
        }
        Scalar::NormalizeToLowerCase => {
            let text = text(value)?;
            budget.text(text)?;
            Ok(Value::string(&text.to_lowercase()))
        }
        Scalar::DoubleToInteger => {
            let whole = Integer::from_double(double(value)?);
            whole.map(Value::Integer).ok_or_else(|| overflow("a double that is no number, made an integer"))
        }
        Scalar::IntegerToDouble => {
            let value = integer(value)?;
            budget.steps(value.weight() / 16)?;
            Ok(Value::Double(value.to_double()))
        }
        Scalar::FromString(data) => {
            // White space around a value isn't part of its lexical form, but
            // XML Schema collapses it before parsing, and so does this code.
            let text = value.as_text().ok_or_else(mismatch)?;
            count_parsing(data, text, budget)?;
            Value::parse(data, text).map_err(|error| Status::syntax(error).into())
        }
        Scalar::StringFrom(_) => match value.as_text() {
            Some(text) => Ok(Value::String(text.clone())),
            None => {
                budget.steps(1 + value.written() / 4)?;
                if let Value::Integer(value) = value {
                    budget.steps(value.steps_to_write())?;
                }
                Ok(Value::string(&value.to_string()))
            }
        },
        _ => Err(mismatch()),
    }
}

fn binary(function: Scalar, a: &Value, b: &Value, budget: &Budget) -> Result<Value, Failure> {
    let too_far = || overflow("a date outside the supported years");
    match (function, a, b) {
        (Scalar::StartsWith(_), a, b) => {
            let (a, b) = (text(a)?, text(b)?);
            compared(a, b, budget)?;
            Ok(Value::Boolean(b.starts_with(a)))
        }
        (Scalar::EndsWith(_), a, b) => {
            let (a, b) = (text(a)?, text(b)?);
            compared(a, b, budget)?;
            Ok(Value::Boolean(b.ends_with(a)))
        }
        (Scalar::Contains(_), a, b) => {
            let (a, b) = (text(a)?, text(b)?);
            budget.bytes(a.len() + b.len())?;
            Ok(Value::Boolean(b.contains(a)))
        }
        (Scalar::X500NameMatch, Value::X500Name(end), Value::X500Name(name)) => {
            // The parts of a name are separate texts.
            budget.bytes(a.weight().min(b.weight()))?;
            Ok(Value::Boolean(end.ends(name)))
        }
        (Scalar::Rfc822NameMatch, Value::String(pattern), Value::Rfc822Name(name)) => {
            budget.text(pattern)?;
            budget.bytes(b.size())?;
            Ok(Value::Boolean(name.matches(pattern)))
        }
        (Scalar::DateTimeAddDays, Value::DateTime(date), Value::DayTimeDuration(duration)) => {
            date.add_duration(*duration).map(Value::DateTime).ok_or_else(too_far)
        }
        (Scalar::DateTimeSubtractDays, Value::DateTime(date), Value::DayTimeDuration(duration)) => {
            let duration = duration.negate().ok_or_else(too_far)?;
            date.add_duration(duration).map(Value::DateTime).ok_or_else(too_far)
        }
        (Scalar::DateTimeAddMonths, Value::DateTime(date), Value::YearMonthDuration(duration)) => {
            date.add_months(*duration).map(Value::DateTime).ok_or_else(too_far)
        }
        (Scalar::DateTimeSubtractMonths, Value::DateTime(date), Value::YearMonthDuration(duration)) => {
            let duration = duration.negate().ok_or_else(too_far)?;
            date.add_months(duration).map(Value::DateTime).ok_or_else(too_far)
        }
        (Scalar::DateAddMonths, Value::Date(date), Value::YearMonthDuration(duration)) => {
            date.add_months(*duration).map(Value::Date).ok_or_else(too_far)
        }
        (Scalar::DateSubtractMonths, Value::Date(date), Value::YearMonthDuration(duration)) => {
            let duration = duration.negate().ok_or_else(too_far)?;
            date.add_months(duration).map(Value::Date).ok_or_else(too_far)
        }
        _ => Err(mismatch()),
    }
}

fn compare(comparison: Comparison, a: &Value, b: &Value) -> Result<bool, Failure> {
    // A.3.8: comparing a time with a zone to one without is illegal.
    if let (Value::Time(a), Value::Time(b)) = (a, b)
        && a.has_zone() != b.has_zone()
    {
        return Err(Status::processing("a time with a zone compared with one without").into());
    }
    let order = a.order(b);
    Ok(match comparison {
        Comparison::Greater => order == Some(Ordering::Greater),
        Comparison::GreaterOrEqual => matches!(order, Some(Ordering::Greater | Ordering::Equal)),
        Comparison::Less => order == Some(Ordering::Less),
        Comparison::LessOrEqual => matches!(order, Some(Ordering::Less | Ordering::Equal)),
    })
}

fn fold_integers(operation: Arithmetic, arguments: &[&Value], budget: &Budget) -> Result<Integer, Failure> {
    let [first, rest @ ..] = arguments else { return Err(mismatch()) };
    let mut total = integer(first)?.clone();
    for value in rest {
        total = total.calculate(operation, integer(value)?, budget)?;
    }
    Ok(total)
}

fn fold_doubles(operation: Arithmetic, arguments: &[&Value]) -> Result<f64, Failure> {
    let [first, rest @ ..] = arguments else { return Err(mismatch()) };
    let mut total = double(first)?;
    for value in rest {
        let value = double(value)?;
        if value == 0.0 && operation == Arithmetic::Divide {
            return Err(overflow("division by zero"));
        }
        total = match operation {
            Arithmetic::Add => total + value,
            Arithmetic::Subtract => total - value,
            Arithmetic::Multiply => total * value,
            Arithmetic::Divide => total / value,
            Arithmetic::Modulo => return Err(mismatch()),
        };
    }
    Ok(total)
}

/// Returns part of a text. Positions count characters from 0, and an end of -1
/// means the end of the text. A position is `None` if it doesn't fit in 64
/// bits, because no text is that long.
fn substring(data: DataType, text: &str, start: Option<i64>, end: Option<i64>) -> Result<Value, Failure> {
    let bounds = || Failure::from(Status::processing("a substring outside its text"));
    // Returns the byte offset of a character position. The position after the
    // last character is allowed.
    let offset = |position: Option<i64>| -> Option<usize> {
        let position = usize::try_from(position?).ok()?;
        text.char_indices().map(|(at, _)| at).chain([text.len()]).nth(position)
    };
    let start = offset(start).ok_or_else(bounds)?;
    let end = if end == Some(-1) { text.len() } else { offset(end).ok_or_else(bounds)? };
    let part = text.get(start..end).ok_or_else(bounds)?;
    if data == DataType::AnyUri && !is_well_formed_uri(part) {
        return Err(Status::processing("a substring that is not a URI").into());
    }
    Ok(Value::string(part))
}

/// Applies a logical function to values that are already evaluated, for a
/// higher-order function that names it.
pub(crate) fn logic(function: Logic, arguments: &[&Value]) -> Result<Value, Failure> {
    let all = |values: &[&Value], wanted: bool| -> Result<bool, Failure> {
        for value in values {
            if boolean(value)? != wanted {
                return Ok(false);
            }
        }
        Ok(true)
    };
    let result = match (function, arguments) {
        (Logic::Or, _) => !all(arguments, false)?,
        (Logic::And, _) => all(arguments, true)?,
        (Logic::Not, [value]) => !boolean(value)?,
        (Logic::NOf, [wanted, rest @ ..]) => {
            let mut found = 0;
            for value in rest {
                found += usize::from(boolean(value)?);
            }
            found >= check_n_of(integer(wanted)?, rest.len())?
        }
        _ => return Err(mismatch()),
    };
    Ok(Value::Boolean(result))
}

/// A.3.5 makes it an error if `n` exceeds the number of Boolean arguments
/// following `n`. This engine also treats a negative `n` as an error.
pub(crate) fn check_n_of(wanted: &Integer, given: usize) -> Result<usize, Failure> {
    match wanted.to_i64().and_then(|wanted| usize::try_from(wanted).ok()) {
        Some(wanted) if wanted <= given => Ok(wanted),
        _ => Err(Status::processing("n-of asks for a number its arguments cannot reach").into()),
    }
}

/// Returns whether the bag contains the value, according to the type's `equal`.
pub(crate) fn is_in(value: &Value, bag: &[Value], budget: &Budget) -> Result<bool, Failure> {
    Ok(bag_index::is_in(value, bag, budget)?)
}

/// A bag as an argument. A bag of the request also has the data kept from
/// earlier searches in it.
#[derive(Clone, Copy)]
pub(crate) struct Bag<'b> {
    pub values: &'b [Value],
    pub kept: Option<(&'b Searched, &'b Cell<u8>)>,
}

/// Returns whether the second bag contains all values of the first (`wanted` is
/// true), or none of them (`wanted` is false).
fn each_is_in(first: &[Value], second: Bag<'_>, wanted: bool, budget: &Budget) -> Result<bool, Failure> {
    // Searching an empty bag takes no steps, so this returns without a search
    // for each value.
    if second.values.is_empty() {
        return Ok(!wanted || first.is_empty());
    }
    let own = (Searched::default(), Cell::new(0));
    let (kept, times) = second.kept.unwrap_or((&own.0, &own.1));
    let second = Search { bag: second.values, kept, times };
    for value in first {
        if second.holds(value, budget)? != wanted {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Applies the bag functions that return a Boolean for two bags.
pub(crate) fn compare_bags(
    function: BagFunction,
    first: Bag<'_>,
    second: Bag<'_>,
    budget: &Budget,
) -> Result<bool, Failure> {
    match function {
        BagFunction::Subset => each_is_in(first.values, second, true, budget),
        BagFunction::SetEquals => {
            Ok(each_is_in(first.values, second, true, budget)? && each_is_in(second.values, first, true, budget)?)
        }
        BagFunction::AtLeastOneMemberOf => {
            // The result is the same in either order, and it's faster to search
            // a long bag of the request for a few values.
            let turn = !budget.plain_bags
                && first.kept.is_some()
                && bag_index::is_long(first.values)
                && first.values.len() > second.values.len();
            let (few, many) = if turn { (second, first) } else { (first, second) };
            each_is_in(few.values, many, false, budget).map(|none| !none)
        }
        _ => Err(mismatch()),
    }
}

/// Returns the values of all bags without duplicates, in their original order.
pub(crate) fn union<B: Deref<Target = [Value]>>(
    bags: impl IntoIterator<Item = Result<B, Failure>>,
    budget: &Budget,
) -> Result<Vec<Value>, Failure> {
    let mut all = Distinct::default();
    for bag in bags {
        for value in &*bag? {
            all.add(value, budget)?;
        }
    }
    Ok(all.into_values())
}

/// Returns the values of the first bag that are also in the second, without
/// duplicates.
pub(crate) fn intersection(first: &[Value], second: Bag<'_>, budget: &Budget) -> Result<Vec<Value>, Failure> {
    // As in `each_is_in`, there's no search in an empty bag.
    if second.values.is_empty() {
        return Ok(Vec::new());
    }
    let own = (Searched::default(), Cell::new(0));
    let (kept, times) = second.kept.unwrap_or((&own.0, &own.1));
    let second = Search { bag: second.values, kept, times };
    let mut both = Distinct::default();
    for value in first {
        if second.holds(value, budget)? {
            both.add(value, budget)?;
        }
    }
    Ok(both.into_values())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::StatusCode;

    fn call(function: Scalar, arguments: &[Value]) -> Result<Value, StatusCode> {
        let arguments: Vec<&Value> = arguments.iter().collect();
        scalar(&function, &arguments, &Budget::new(1_000_000)).map_err(|failure| match failure {
            Failure::Indeterminate(status) => status.code,
            Failure::Stopped(_) => StatusCode::Ok,
        })
    }

    const BROKEN: Result<Value, StatusCode> = Err(StatusCode::ProcessingError);

    #[test]
    fn arithmetic_never_wraps() {
        let add = Scalar::Integers(Arithmetic::Add);
        assert_eq!(call(add, &[1.into(), 2.into(), 3.into()]), Ok(6.into()));
        let past = Value::Integer((1_u64 << 63).into());
        assert_eq!(call(add, &[i64::MAX.into(), 1.into()]), Ok(past.clone()));
        assert_eq!(call(Scalar::Integers(Arithmetic::Divide), &[1.into(), 0.into()]), BROKEN);
        assert_eq!(call(Scalar::Integers(Arithmetic::Divide), &[i64::MIN.into(), (-1).into()]), Ok(past.clone()));
        assert_eq!(call(Scalar::Integers(Arithmetic::Modulo), &[(-7).into(), 3.into()]), Ok((-1).into()));
        assert_eq!(call(Scalar::Integers(Arithmetic::Modulo), &[i64::MIN.into(), (-1).into()]), Ok(0.into()));
        assert_eq!(call(Scalar::Integers(Arithmetic::Modulo), &[1.into(), 0.into()]), BROKEN);
        assert_eq!(call(Scalar::Doubles(Arithmetic::Divide), &[1.0.into(), 0.0.into()]), BROKEN);
        assert_eq!(call(Scalar::IntegerAbs, &[i64::MIN.into()]), Ok(past));
    }

    #[test]
    fn numbers_convert_or_fail() {
        assert_eq!(call(Scalar::Round, &[2.5.into()]), Ok(2.0.into()));
        assert_eq!(call(Scalar::Floor, &[(-2.5).into()]), Ok((-3.0).into()));
        assert_eq!(call(Scalar::DoubleToInteger, &[(-2.9).into()]), Ok((-2).into()));
        assert_eq!(call(Scalar::DoubleToInteger, &[f64::NAN.into()]), BROKEN);
        assert_eq!(call(Scalar::DoubleToInteger, &[f64::INFINITY.into()]), BROKEN);
        assert_eq!(call(Scalar::DoubleToInteger, &[1e19.into()]), Ok(Integer::from(10_u64.pow(19)).into()));
        let from_string = Scalar::FromString(DataType::Integer);
        assert_eq!(call(from_string, &["x".into()]), Err(StatusCode::SyntaxError));
    }

    #[test]
    fn substrings_count_characters() {
        let cut =
            |start: i64, end: i64| call(Scalar::Substring(DataType::String), &["né?".into(), start.into(), end.into()]);
        assert_eq!(cut(1, 2), Ok("é".into()));
        assert_eq!(cut(1, -1), Ok("é?".into()));
        assert_eq!(cut(3, 3), Ok("".into()));
        for (start, end) in [(-1, 2), (0, 4), (2, 1), (0, -2), (4, -1)] {
            assert_eq!(cut(start, end), BROKEN, "{start} {end}");
        }
    }

    /// Functions that read or copy a long text take steps in proportion to its
    /// length.
    #[test]
    fn long_texts_count() {
        let long = "a".repeat(100_000);
        let (string, uri) = (Value::string(&long), Value::uri(&long));
        let mail = Value::parse(DataType::Rfc822Name, &format!("{long}@a.example")).unwrap();
        let name = Value::parse(DataType::X500Name, &format!("cn={long}")).unwrap();
        let bytes = Value::parse(DataType::HexBinary, &long).unwrap();
        let moment = Value::parse(DataType::DateTime, "2026-01-01T00:00:00.123456789Z").unwrap();
        let time = Value::parse(DataType::DayTimeDuration, "-P1067519911DT15H30M7.123456789S").unwrap();
        let data = DataType::String;
        for (function, arguments, least) in [
            (Scalar::Equal(data), vec![&string, &string], 100_000 / 256),
            (Scalar::Compare(Comparison::Less, data), vec![&string, &string], 100_000 / 256),
            (Scalar::StartsWith(data), vec![&string, &string], 100_000 / 256),
            (Scalar::EndsWith(data), vec![&string, &string], 100_000 / 256),
            (Scalar::EqualIgnoreCase, vec![&string, &string], 200_000 / 16),
            (Scalar::Contains(data), vec![&string, &string], 200_000 / 16),
            (Scalar::Concatenate, vec![&string, &string], 200_000 / 16),
            (Scalar::UriConcatenate, vec![&uri, &string], 200_000 / 16),
            (Scalar::Substring(data), vec![&string, &Value::from(0), &Value::from(1)], 100_000 / 16),
            (Scalar::NormalizeSpace, vec![&string], 100_000 / 16),
            (Scalar::NormalizeToLowerCase, vec![&string], 100_000 / 16),
            (Scalar::FromString(DataType::AnyUri), vec![&string], 100_000 / 16),
            // The parts of a name are split and written again.
            (Scalar::FromString(DataType::X500Name), vec![&Value::string(&format!("cn={long}"))], 400_000),
            (Scalar::FromString(DataType::X500Name), vec![&"a=b".into()], 28),
            (Scalar::FromString(DataType::Rfc822Name), vec![&Value::string(&format!("a@{long}"))], 50_000),
            (Scalar::FromString(DataType::Rfc822Name), vec![&"a@b".into()], 17),
            (Scalar::StringFrom(DataType::HexBinary), vec![&bytes], 50_000 / 16),
            // Each text is new, and has its own memory if it's long.
            (Scalar::StringFrom(DataType::DateTime), vec![&moment], 29 / 4),
            (Scalar::StringFrom(DataType::DayTimeDuration), vec![&time], 29 / 4),
            (Scalar::StringFrom(DataType::Double), vec![&Value::Double(-1.797_693_134_862_315_7e-300)], 24 / 4),
            (Scalar::X500NameMatch, vec![&name, &name], 100_000 / 16),
            (Scalar::Rfc822NameMatch, vec![&string, &mail], 200_000 / 16),
        ] {
            let budget = Budget::new(1_000_000);
            assert!(scalar(&function, &arguments, &budget).is_ok(), "{function:?}");
            assert!(budget.used() >= least, "{function:?}: {} steps", budget.used());
        }
    }

    /// "If the resulting substring is not syntactically a valid URI, then the
    /// function MUST evaluate to Indeterminate" (core spec A.3.9).
    #[test]
    fn a_part_of_a_uri_must_be_one() {
        let cut = |whole: &str, start: i64, end: i64| {
            call(Scalar::Substring(DataType::AnyUri), &[Value::uri(whole), start.into(), end.into()])
        };
        let whole = "http://a/b%20c";
        assert_eq!(cut(whole, 0, 13), Ok("http://a/b%20".into()));
        assert_eq!(cut(whole, 0, 11), BROKEN);
        assert_eq!(cut(whole, 0, 12), BROKEN);
        assert_eq!(cut(whole, 4, -1), BROKEN);
        assert_eq!(cut(whole, 0, 4), Ok("http".into()));
        assert_eq!(cut(whole, 7, 10), Ok("a/b".into()));
    }

    #[test]
    fn a_uri_is_told_from_what_is_none() {
        for uri in [
            "",
            "a",
            "/a:b",
            "a/b:c",
            "a:b:c",
            "urn:oasis:names:tc",
            "http://a:80/?q#f",
            "//u:p@a.example:1/x",
            "http:",
            "http://[2001:db8::1]:80/",
            "http://[::]",
            "//u@[::ffff:192.0.2.1]:/x",
            "http://[1:2:3:4:5:6:7:8]?q",
            "?a:b",
            "#a:b",
            "http://caf\u{e9}/<a>",
            "http://a:/",
            "a@b/c",
        ] {
            assert!(is_well_formed_uri(uri), "{uri}");
        }
        for text in [
            ":80",
            "1a:b",
            "a_b:c",
            "caf\u{e9}:c",
            "a#b#c",
            "http://a:b/",
            "http://[::1",
            "http://::1]",
            "http://[a]/",
            // The core specification refers to RFC 2732, in which brackets are only
            // for an IPv6 address: no zone, and no address of a later version.
            "http://[x:y]/",
            "http://[1:2]/",
            "http://[1:2:3:4:5:6:7:8:9]/",
            "http://[12345::]/",
            "http://[::256.0.0.1]/",
            "http://[ ::1]/",
            "http://[::1/64]/",
            "http://[fe80::1%25eth0]/",
            "http://[fe80::1%eth0]/",
            "http://[v1.x]/",
            "http://[v1.a:b]/",
            "http://[::1]a/",
            "http://a:80:1/",
            "a[0]",
            "http://a/[",
            "?[",
            "#]",
            "%",
            "a%2",
            "a%2g",
            "%%20",
            "http://[[::1]]/",
        ] {
            assert!(!is_well_formed_uri(text), "{text}");
        }
    }

    #[test]
    fn a_time_with_no_zone_does_not_compare_with_one_that_has() {
        let time = |text| Value::parse(DataType::Time, text).unwrap();
        let less = Scalar::Compare(Comparison::Less, DataType::Time);
        assert_eq!(call(less, &[time("08:00:00Z"), time("09:00:00Z")]), Ok(true.into()));
        assert_eq!(call(less, &[time("08:00:00"), time("09:00:00Z")]), BROKEN);
    }

    #[test]
    fn nan_is_in_no_order() {
        let order = |comparison| call(Scalar::Compare(comparison, DataType::Double), &[f64::NAN.into(), 1.0.into()]);
        assert_eq!(order(Comparison::GreaterOrEqual), Ok(false.into()));
        assert_eq!(order(Comparison::LessOrEqual), Ok(false.into()));
    }

    #[test]
    fn sets_drop_duplicates() {
        let budget = Budget::new(1000);
        let compare_bags = |function, first: &[Value], second: &[Value], budget: &Budget| {
            let [first, second] = [first, second].map(|values| Bag { values, kept: None });
            compare_bags(function, first, second, budget)
        };
        let bag = |text: &str| text.chars().map(|c| Value::string(&c.to_string())).collect::<Vec<_>>();
        assert_eq!(union([Ok(bag("aab")), Ok(bag("bcc"))], &budget), Ok(bag("abc")));
        assert_eq!(intersection(&bag("abcb"), Bag { values: &bag("bca"), kept: None }, &budget), Ok(bag("abc")));
        assert_eq!(compare_bags(BagFunction::SetEquals, &bag("aab"), &bag("ba"), &budget), Ok(true));
        assert_eq!(compare_bags(BagFunction::Subset, &bag(""), &bag("a"), &budget), Ok(true));
        assert_eq!(compare_bags(BagFunction::Subset, &bag("ab"), &bag("a"), &budget), Ok(false));
    }
}
