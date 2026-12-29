//! `xs:integer`, of any size up to a fixed number of digits, and the
//! arithmetic of core spec A.3.2 over it.
//!
//! A number that fits 64 bits is always held as one, so two that are equal are
//! held alike. All that a program usually does with integers so stays what it
//! is for an `i64`: only what does not fit takes memory, and more time.

use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::str::FromStr;
use std::sync::{Arc, LazyLock};

use num_bigint::{BigInt, BigUint, Sign};
use num_traits::{FromPrimitive, ToPrimitive};

use crate::budget::Budget;
use crate::error::{Failure, InvalidValue, Status, quoted};
use crate::function::Arithmetic;

/// The most digits of an integer. Reading and writing a number takes time in
/// proportion to the square of its length, which so stays small.
pub(crate) const MAX_DIGITS: usize = 4096;

/// The first number that has too many.
static TOO_LARGE: LazyLock<BigUint> = LazyLock::new(|| BigUint::from(10_u8).pow(MAX_DIGITS as u32));

/// An `xs:integer` value.
///
/// It has up to 4,096 digits. A value that fits in 64 bits is stored inline, and
/// cloning is always cheap, because clones share a larger value.
///
/// # Examples
///
/// ```
/// use xacml_rust::{Integer, Value};
///
/// let small = Integer::from(5);
/// assert_eq!(small.to_i64(), Some(5));
///
/// let large: Integer = "18446744073709551616".parse()?;
/// assert_eq!(large.to_i64(), None);
/// assert!(large > small);
/// assert_eq!(large.to_string(), "18446744073709551616");
///
/// let value = Value::Integer(u64::MAX.into());
/// # Ok::<(), xacml_rust::InvalidValue>(())
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct Integer(Kind);

/// A number that fits 64 bits is always `Small`.
#[derive(Clone, PartialEq, Eq)]
enum Kind {
    Small(i64),
    Large(Arc<BigInt>),
}

impl Integer {
    /// Returns the value as an `i64`, or `None` if it doesn't fit.
    #[inline]
    pub fn to_i64(&self) -> Option<i64> {
        match self.0 {
            Kind::Small(value) => Some(value),
            Kind::Large(_) => None,
        }
    }

    /// The value as the nearest double, and of two as near the even one (IEEE
    /// 754, which core spec 7.5 names). One over the range is an infinity.
    pub(crate) fn to_double(&self) -> f64 {
        match &self.0 {
            Kind::Small(value) => *value as f64,
            Kind::Large(value) => value.to_f64().unwrap_or(f64::NAN),
        }
    }

    /// The whole part of a double, `None` for an infinity and for no number.
    pub(crate) fn from_double(value: f64) -> Option<Self> {
        let whole = value.trunc();
        // 2^63 is exact as a double; the largest i64 is not.
        let limit = 9_223_372_036_854_775_808.0;
        if whole >= -limit && whole < limit {
            return Some(Integer::from(whole as i64));
        }
        // The largest has 309 digits.
        BigInt::from_f64(whole).map(Self::of)
    }

    /// Puts a number in the form that it is held in.
    fn of(value: BigInt) -> Self {
        match i64::try_from(&value) {
            Ok(small) => Integer(Kind::Small(small)),
            Err(_) => Integer(Kind::Large(Arc::new(value))),
        }
    }

    /// The same for a number that was calculated.
    fn made(value: BigInt) -> Result<Self, Failure> {
        if *value.magnitude() >= *TOO_LARGE {
            return Err(Status::processing(format!("an integer of more than {MAX_DIGITS} digits")).into());
        }
        Ok(Self::of(value))
    }

    fn to_large(&self) -> BigInt {
        match &self.0 {
            Kind::Small(value) => BigInt::from(*value),
            Kind::Large(value) => BigInt::clone(value),
        }
    }

    /// What comparing or hashing a number takes, as the bytes of a text that
    /// takes as long: none for one of 64 bits. The words of a larger one are
    /// read one by one, where a text is read many bytes at a time.
    #[inline]
    pub(crate) fn weight(&self) -> usize {
        match &self.0 {
            Kind::Small(_) => 0,
            Kind::Large(value) => 32 * words(value),
        }
    }

    /// At least as many bytes as its text has, `None` for one of 64 bits.
    pub(crate) fn digits(&self) -> Option<usize> {
        match &self.0 {
            Kind::Small(_) => None,
            // A digit is 3.32 bits. One more for the last, and one for a sign.
            Kind::Large(value) => Some(value.bits() as usize * 10 / 33 + 2),
        }
    }

    /// The steps of reading one from a text of so many bytes, besides those of
    /// the text: each of its words goes over those before.
    #[inline]
    pub(crate) fn steps_to_read(length: usize) -> usize {
        let length = length.min(MAX_DIGITS);
        if length < 20 { 0 } else { 4 + length * length / (1 << 15) }
    }

    /// The steps of writing it as a text, besides those of the text.
    #[inline]
    pub(crate) fn steps_to_write(&self) -> usize {
        self.digits().map_or(0, |digits| 4 + digits * digits / (1 << 14))
    }

    /// Core spec A.3.2 for two numbers. The quotient of a division is cut off
    /// at its decimal point, and what is left has the sign of the dividend.
    #[inline]
    pub(crate) fn calculate(&self, operation: Arithmetic, other: &Self, budget: &Budget) -> Result<Self, Failure> {
        if let (Kind::Small(a), Kind::Small(b)) = (&self.0, &other.0) {
            if *b == 0 && matches!(operation, Arithmetic::Divide | Arithmetic::Modulo) {
                return Err(division_by_zero());
            }
            let result = match operation {
                Arithmetic::Add => a.checked_add(*b),
                Arithmetic::Subtract => a.checked_sub(*b),
                Arithmetic::Multiply => a.checked_mul(*b),
                Arithmetic::Divide => a.checked_div(*b),
                // Of -1 it is always 0, where a plain one would overflow.
                Arithmetic::Modulo => Some(a.wrapping_rem(*b)),
            };
            if let Some(result) = result {
                return Ok(Integer(Kind::Small(result)));
            }
        }
        self.calculate_large(operation, other, budget)
    }

    #[cold]
    #[inline(never)]
    fn calculate_large(&self, operation: Arithmetic, other: &Self, budget: &Budget) -> Result<Self, Failure> {
        if other.0 == Kind::Small(0) && matches!(operation, Arithmetic::Divide | Arithmetic::Modulo) {
            return Err(division_by_zero());
        }
        let (a, b) = (self.to_large(), other.to_large());
        let (long, short) = (words(&a), words(&b));
        // The result is kept, with the memory it takes.
        budget.steps(4 + 2 * (long + short))?;
        Self::made(match operation {
            Arithmetic::Add => a + b,
            Arithmetic::Subtract => a - b,
            // Each word of one goes with each of the other.
            _ => {
                budget.steps(long * short / 8)?;
                match operation {
                    Arithmetic::Multiply => a * b,
                    Arithmetic::Divide => a / b,
                    _ => a % b,
                }
            }
        })
    }

    pub(crate) fn abs(&self) -> Self {
        match &self.0 {
            Kind::Small(value) => match value.checked_abs() {
                Some(value) => Integer(Kind::Small(value)),
                None => Self::of(BigInt::from(value.unsigned_abs())),
            },
            Kind::Large(value) if value.sign() == Sign::Minus => Self::of(BigInt::from(value.magnitude().clone())),
            Kind::Large(_) => self.clone(),
        }
    }

    #[cold]
    fn read_large(text: &str, digits: &str) -> Result<Self, InvalidValue> {
        if digits.trim_start_matches('0').len() > MAX_DIGITS {
            return Err(InvalidValue::new(format!("{} is an integer of more than {MAX_DIGITS} digits", quoted(text))));
        }
        BigInt::from_str(text).map(Self::of).map_err(|_| not_one(text))
    }
}

fn words(value: &BigInt) -> usize {
    (value.bits() as usize).div_ceil(64)
}

fn division_by_zero() -> Failure {
    Status::processing("division by zero").into()
}

#[cold]
fn not_one(text: &str) -> InvalidValue {
    InvalidValue::new(format!("{} is not a value of the type integer", quoted(text)))
}

/// Parses decimal digits, with an optional `+` or `-`.
impl FromStr for Integer {
    type Err = InvalidValue;

    fn from_str(text: &str) -> Result<Self, InvalidValue> {
        let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
        if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(not_one(text));
        }
        match text.parse() {
            Ok(small) => Ok(Integer(Kind::Small(small))),
            Err(_) => Self::read_large(text, digits),
        }
    }
}

/// Writes the canonical form of XML Schema: decimal digits, without leading
/// zeros or a `+`.
impl fmt::Display for Integer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Kind::Small(value) => write!(f, "{value}"),
            Kind::Large(value) => write!(f, "{value}"),
        }
    }
}

impl fmt::Debug for Integer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl Ord for Integer {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        match (&self.0, &other.0) {
            (Kind::Small(a), Kind::Small(b)) => a.cmp(b),
            (Kind::Large(a), Kind::Large(b)) => a.cmp(b),
            // One that does not fit 64 bits is past all that do.
            (Kind::Small(_), Kind::Large(b)) => Sign::NoSign.cmp(&b.sign()),
            (Kind::Large(a), Kind::Small(_)) => a.sign().cmp(&Sign::NoSign),
        }
    }
}

impl PartialOrd for Integer {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Hash for Integer {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        match &self.0 {
            Kind::Small(value) => value.hash(state),
            Kind::Large(value) => value.hash(state),
        }
    }
}

impl From<i64> for Integer {
    #[inline]
    fn from(value: i64) -> Self {
        Integer(Kind::Small(value))
    }
}

macro_rules! from_other {
    ($($of:ty),*) => {$(
        impl From<$of> for Integer {
            fn from(value: $of) -> Self {
                match i64::try_from(value) {
                    Ok(small) => Integer(Kind::Small(small)),
                    Err(_) => Integer(Kind::Large(Arc::new(BigInt::from(value)))),
                }
            }
        }
    )*};
}

from_other!(i32, u32, u64, i128, u128, usize);
