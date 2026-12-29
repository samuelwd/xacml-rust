//! The numbers of XPath: how a double is read, rounded and written, and the
//! decimals of XPath 2.0.

use std::cmp::Ordering;

use crate::value::{Value, trim};

/// The digits that a decimal has after its point, at most. XML Schema part 2,
/// 3.2.3, asks for 18 in all.
const DIGITS: u32 = 18;

/// Reads a number as XPath 1.0 does (4.4): `Number` with at most a `-` before
/// it, and space around. All else is NaN.
pub(super) fn read_double(text: &str) -> f64 {
    let text = trim(text);
    let digits = text.strip_prefix('-').unwrap_or(text);
    let is_number = digits.bytes().all(|byte| byte.is_ascii_digit() || byte == b'.')
        && digits.bytes().any(|byte| byte.is_ascii_digit());
    // Rust reads "1." and ".5" as XPath does, and two points as nothing.
    if is_number { text.parse().unwrap_or(f64::NAN) } else { f64::NAN }
}

/// Reads an integer as XML Schema does (part 2, 3.3.13), `None` when the text is
/// none or it is too large.
pub(super) fn read_integer(text: &str) -> Option<i64> {
    let text = trim(text);
    let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
    (!digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())).then(|| text.parse().ok())?
}

/// Writes a number as XPath 1.0 does (4.2): with no exponent, and as many
/// digits as tell it from every other double. Rust does the same.
pub(super) fn write_double(number: f64) -> String {
    if number.is_infinite() {
        return if number > 0.0 { "Infinity".into() } else { "-Infinity".into() };
    }
    // Both zeros are "0".
    if number == 0.0 { "0".into() } else { format!("{number}") }
}

/// Writes a double as XPath 2.0 does (functions, 17.1.2): with an exponent
/// when it is very large or very small.
pub(super) fn write_later_double(number: f64) -> String {
    if number == 0.0 || (1e-6..1e6).contains(&number.abs()) {
        format!("{number}")
    } else {
        Value::Double(number).to_string()
    }
}

/// The integer nearest to a number, the greater one of two (XPath 1.0, 4.4).
/// Adding a half would round, so it does not.
pub(super) fn round(number: f64) -> f64 {
    let below = number.floor();
    if number - below >= 0.5 {
        // What is from -0.5 up to zero gives negative zero.
        if below == -1.0 { -0.0 } else { below + 1.0 }
    } else {
        below
    }
}

/// A number with at most so many [`DIGITS`] after its point, `value` divided by
/// that power of ten.
#[derive(Debug, Clone, Copy)]
pub(super) struct Decimal {
    value: i128,
    /// No more than are needed.
    digits: u32,
}

impl PartialEq for Decimal {
    fn eq(&self, other: &Self) -> bool {
        self.value == other.value && self.digits == other.digits
    }
}

/// The one number of 128 bits that has no negative is not used.
fn negatable(value: i128) -> Option<i128> {
    (value != i128::MIN).then_some(value)
}

impl From<i64> for Decimal {
    fn from(value: i64) -> Self {
        Decimal { value: value.into(), digits: 0 }
    }
}

impl Decimal {
    fn new(mut value: i128, mut digits: u32) -> Self {
        while digits > 0 && (digits > DIGITS || value % 10 == 0) {
            (value, digits) = (value / 10, digits - 1);
        }
        Decimal { value, digits }
    }

    /// Reads a literal, `None` when it has more digits than this keeps.
    pub fn parse(text: &str) -> Option<Self> {
        let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
        let digits = u32::try_from(fraction.len()).ok().filter(|digits| *digits <= DIGITS)?;
        let value = format!("{whole}{fraction}").parse().ok()?;
        Some(Decimal::new(value, digits))
    }

    /// The two values with as many digits after the point.
    fn aligned(self, other: Self) -> Option<(i128, i128, u32)> {
        let digits = self.digits.max(other.digits);
        let value = |one: Self| one.value.checked_mul(10_i128.pow(digits - one.digits));
        Some((value(self)?, value(other)?, digits))
    }

    // Each of these is `None` when the result is too large (`FOAR0002`).

    pub fn add(self, other: Self) -> Option<Self> {
        let (first, second, digits) = self.aligned(other)?;
        Some(Decimal::new(negatable(first.checked_add(second)?)?, digits))
    }

    pub fn subtract(self, other: Self) -> Option<Self> {
        self.add(other.negative())
    }

    pub fn multiply(self, other: Self) -> Option<Self> {
        Some(Decimal::new(negatable(self.value.checked_mul(other.value)?)?, self.digits + other.digits))
    }

    /// The divisor is not zero.
    pub fn divide(self, other: Self) -> Option<Self> {
        // As many digits as there is room for.
        (0..=DIGITS).rev().find_map(|digits| {
            let power = (digits + other.digits).checked_sub(self.digits)?;
            let value = self.value.checked_mul(10_i128.checked_pow(power)?)?;
            Some(Decimal::new(value / other.value, digits))
        })
    }

    /// What is left of a division, with the sign of the first.
    pub fn remainder(self, other: Self) -> Option<Self> {
        let (first, second, digits) = self.aligned(other)?;
        Some(Decimal::new(first % second, digits))
    }

    /// How often the other one goes into this, as `idiv` rounds it.
    pub fn whole_quotient(self, other: Self) -> Option<i64> {
        let (first, second, _) = self.aligned(other)?;
        (first / second).try_into().ok()
    }

    pub fn negative(self) -> Self {
        Decimal { value: -self.value, ..self }
    }

    pub fn is_zero(self) -> bool {
        self.value == 0
    }

    pub fn is_negative(self) -> bool {
        self.value < 0
    }

    pub fn floor(self) -> Self {
        Decimal { value: self.value.div_euclid(10_i128.pow(self.digits)), digits: 0 }
    }

    pub fn ceiling(self) -> Self {
        self.negative().floor().negative()
    }

    /// The nearest integer, the greater one of two.
    pub fn round(self) -> Self {
        let whole = 10_i128.pow(self.digits);
        let below = self.value.div_euclid(whole);
        let up = i128::from(self.digits > 0 && self.value.rem_euclid(whole) >= whole / 2);
        Decimal { value: below + up, digits: 0 }
    }

    pub fn compare(self, other: Self) -> Ordering {
        // The part before the point, and what is after it as so many digits.
        let parts = |one: Self| {
            let whole = 10_i128.pow(one.digits);
            (one.value.div_euclid(whole), one.value.rem_euclid(whole) * 10_i128.pow(DIGITS - one.digits))
        };
        parts(self).cmp(&parts(other))
    }

    pub fn to_double(self) -> f64 {
        // Reading it rounds once, as a division might not.
        format!("{}e-{}", self.value, self.digits).parse().unwrap_or(f64::NAN)
    }
}

impl std::fmt::Display for Decimal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let sign = if self.value < 0 { "-" } else { "" };
        let value = self.value.unsigned_abs();
        let whole = 10_u128.pow(self.digits);
        write!(f, "{sign}{}", value / whole)?;
        if self.digits == 0 {
            return Ok(());
        }
        write!(f, ".{:0width$}", value % whole, width = self.digits as usize)
    }
}
