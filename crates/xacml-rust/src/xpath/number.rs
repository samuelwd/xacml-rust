//! The numbers of XPath: reading, rounding, and writing a double, and the decimals
//! of XPath 2.0.

use std::cmp::Ordering;

use crate::value::{Value, trim};

/// The most digits that a decimal keeps after its decimal point. XML Schema part 2,
/// 3.2.3, requires support for at least 18 digits in total.
const DIGITS: u32 = 18;

/// Parses a number as XPath 1.0 does (4.4): a `Number` with an optional `-` before
/// it and white space around it. Any other text is NaN.
pub(super) fn read_double(text: &str) -> f64 {
    let text = trim(text);
    let digits = text.strip_prefix('-').unwrap_or(text);
    let is_number = digits.bytes().all(|byte| byte.is_ascii_digit() || byte == b'.')
        && digits.bytes().any(|byte| byte.is_ascii_digit());
    // Rust parses "1." and ".5" as XPath does, and fails if there are two decimal
    // points.
    if is_number { text.parse().unwrap_or(f64::NAN) } else { f64::NAN }
}

/// Parses an integer as XML Schema does (part 2, 3.3.13). Returns `None` if the
/// text isn't an integer or the integer doesn't fit in 64 bits.
pub(super) fn read_integer(text: &str) -> Option<i64> {
    let text = trim(text);
    let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
    (!digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())).then(|| text.parse().ok())?
}

/// Writes a number as XPath 1.0 does (4.2): without an exponent, and with just
/// enough digits to distinguish it from every other double. Rust's own format does
/// the same.
pub(super) fn write_double(number: f64) -> String {
    if number.is_infinite() {
        return if number > 0.0 { "Infinity".into() } else { "-Infinity".into() };
    }
    // Zero and negative zero are both "0".
    if number == 0.0 { "0".into() } else { format!("{number}") }
}

/// Writes a double as XPath 2.0 does (functions, 17.1.2): with an exponent if it's
/// very large or very small.
pub(super) fn write_later_double(number: f64) -> String {
    if number == 0.0 || (1e-6..1e6).contains(&number.abs()) {
        format!("{number}")
    } else {
        Value::Double(number).to_string()
    }
}

/// Rounds a number to the nearest integer, and a half upward (XPath 1.0, 4.4).
/// Doesn't add 0.5 to the number, because the sum could itself be rounded.
pub(super) fn round(number: f64) -> f64 {
    let below = number.floor();
    if number - below >= 0.5 {
        // A number from -0.5 up to zero rounds to negative zero.
        if below == -1.0 { -0.0 } else { below + 1.0 }
    } else {
        below
    }
}

/// A decimal number: `value` divided by 10 to the power of `digits`.
#[derive(Debug, Clone, Copy)]
pub(super) struct Decimal {
    value: i128,
    /// The number of digits after the decimal point, at most [`DIGITS`] and without
    /// trailing zeros.
    digits: u32,
}

impl PartialEq for Decimal {
    fn eq(&self, other: &Self) -> bool {
        self.value == other.value && self.digits == other.digits
    }
}

/// Refuses `i128::MIN`, the only 128-bit integer whose negative doesn't fit in 128
/// bits.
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

    /// Parses a literal. Returns `None` if it has more digits than a `Decimal` can
    /// keep.
    pub fn parse(text: &str) -> Option<Self> {
        let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
        let digits = u32::try_from(fraction.len()).ok().filter(|digits| *digits <= DIGITS)?;
        let value = format!("{whole}{fraction}").parse().ok()?;
        Some(Decimal::new(value, digits))
    }

    /// Returns both values with the same number of digits after the decimal point,
    /// and that number.
    fn aligned(self, other: Self) -> Option<(i128, i128, u32)> {
        let digits = self.digits.max(other.digits);
        let value = |one: Self| one.value.checked_mul(10_i128.pow(digits - one.digits));
        Some((value(self)?, value(other)?, digits))
    }

    // Each of these methods returns `None` if the result is too large (`FOAR0002`).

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

    /// Divides by `other`, which must not be zero.
    pub fn divide(self, other: Self) -> Option<Self> {
        // Keeps as many digits as fit.
        (0..=DIGITS).rev().find_map(|digits| {
            let power = (digits + other.digits).checked_sub(self.digits)?;
            let value = self.value.checked_mul(10_i128.checked_pow(power)?)?;
            Some(Decimal::new(value / other.value, digits))
        })
    }

    /// Returns the remainder of a division, which has the sign of `self`.
    pub fn remainder(self, other: Self) -> Option<Self> {
        let (first, second, digits) = self.aligned(other)?;
        Some(Decimal::new(first % second, digits))
    }

    /// Returns the quotient truncated to an integer, as `idiv` does.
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

    /// Rounds to the nearest integer, and a half upward.
    pub fn round(self) -> Self {
        let whole = 10_i128.pow(self.digits);
        let below = self.value.div_euclid(whole);
        let up = i128::from(self.digits > 0 && self.value.rem_euclid(whole) >= whole / 2);
        Decimal { value: below + up, digits: 0 }
    }

    pub fn compare(self, other: Self) -> Ordering {
        // Compares the whole parts first, and then the fractions, each with the
        // same number of digits.
        let parts = |one: Self| {
            let whole = 10_i128.pow(one.digits);
            (one.value.div_euclid(whole), one.value.rem_euclid(whole) * 10_i128.pow(DIGITS - one.digits))
        };
        parts(self).cmp(&parts(other))
    }

    pub fn to_double(self) -> f64 {
        // Parsing the text rounds only once. A division could round twice.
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
