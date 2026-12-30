//! Generates values and choices for tests that compare an optimized
//! implementation with a plain one. All of them are derived from a seed, so a
//! failure can be reproduced.

use std::sync::LazyLock;

use crate::datatype::DataType;
use crate::error::InvalidValue;
use crate::extension::{CustomDataType, CustomType};
use crate::value::Value;

/// SplitMix64, a small random number generator that works with any seed.
pub(crate) struct Random(pub u64);

impl Random {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mixed = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    }

    /// Returns a number below `end`. `end` must not be 0.
    pub fn below(&mut self, end: usize) -> usize {
        (self.next() % end as u64) as usize
    }

    pub fn one_in(&mut self, times: usize) -> bool {
        self.below(times) == 0
    }

    pub fn pick<'t, T: ?Sized>(&mut self, from: &[&'t T]) -> &'t T {
        from[self.below(from.len())]
    }
}

type Texts = (DataType, &'static [&'static str]);

/// Texts for each type. They include the same value written in several ways,
/// and values that are nearly equal.
pub(crate) static TEXTS: LazyLock<[Texts; 17]> = LazyLock::new(|| -> [Texts; 17] {
    [
        (
            DataType::String,
            &[
                "",
                " ",
                "a",
                "A",
                " a",
                "a ",
                "\0",
                "a\0",
                "é",
                "e\u{301}",
                "a longer text, with \u{e9}",
                "a longer text, with e\u{301}",
                "\u{212b}",
                "\u{c5}",
                "a\u{323}\u{301}",
                "a\u{301}\u{323}",
                "\u{FFFD}",
                "1234567",
                "12345678",
                "123456789",
                "123456789012345678901",
                "1234567890123456789012",
                "1234567890123456789013",
                "12345678901234567890123",
                "12345678901234567890124",
                "urn:oasis:names:tc:xacml:1.0:subject-category:access-subject",
                "urn:oasis:names:tc:xacml:1.0:subject-category:access-subjecu",
            ],
        ),
        (DataType::Boolean, &["true", "1", "false", "0"]),
        (
            DataType::Integer,
            &[
                "0",
                "-0",
                "+0",
                "7",
                "+7",
                "007",
                "-7",
                "9223372036854775807",
                "-9223372036854775808",
                "4294967303",
                "9223372036854775808",
                "09223372036854775808",
                "-9223372036854775809",
                "18446744073709551623",
                "123456789012345678901234567890",
            ],
        ),
        (
            DataType::Double,
            &["0", "-0", "0.0E5", "1", "1.0", "1e0", "10e-1", "NaN", "INF", "-INF", "0.1", "0.10", "5e-324", "1.7e308"],
        ),
        (
            DataType::Time,
            &[
                "08:00:00Z",
                "09:00:00+01:00",
                "07:00:00-01:00",
                "08:00:00",
                "08:00:00.0Z",
                "08:00:00.000000001Z",
                "00:00:00",
                "24:00:00",
                "24:00:00Z",
                "00:00:00+14:00",
                "10:00:00-14:00",
            ],
        ),
        (
            DataType::Date,
            &[
                "2020-01-01",
                "2020-01-01Z",
                "2020-01-01+00:00",
                "2020-01-01-00:00",
                "2020-01-01+14:00",
                "2019-12-31-10:00",
                "2019-12-31",
                "-0001-01-01",
                "0001-01-01",
                "2000-02-29",
            ],
        ),
        (
            DataType::DateTime,
            &[
                "2020-01-01T00:00:00",
                "2020-01-01T00:00:00Z",
                "2019-12-31T24:00:00Z",
                "2020-01-01T01:00:00+01:00",
                "2020-01-01T00:00:00.000Z",
                "2020-01-01T00:00:00.5Z",
                "2020-01-01T00:00:00.50Z",
                "1969-12-31T23:59:59.5Z",
            ],
        ),
        (
            DataType::AnyUri,
            &[
                "",
                "a",
                " a ",
                "http://a",
                "HTTP://a",
                "http://a/",
                "http://a/b%20c",
                "http://a/b%20C",
                "http://example.com/long/path",
                "http://a/\u{e9}",
                "http://a/e\u{301}",
                "http://example.com/a/long/one/e\u{301}",
                "http://example.com/a/long/one/\u{e9}",
            ],
        ),
        (
            DataType::HexBinary,
            &["", "00", "0000", "0fb7", "0FB7", "0Fb7", "0fb700", "000102030405060708090a0b0c0d0e0f1011121314151617"],
        ),
        (DataType::Base64Binary, &["", "aGk=", "aG k=", "aGk =", "AAA=", "AAAA", "aGkh"]),
        (
            DataType::DayTimeDuration,
            &["P1D", "PT24H", "PT1440M", "PT86400S", "P0D", "PT0S", "-PT0S", "-P1D", "PT0.5S", "PT0.50S"],
        ),
        (DataType::YearMonthDuration, &["P1Y", "P12M", "P0Y12M", "P0M", "-P0M", "-P1Y", "-P12M", "P13M", "P1Y1M"]),
        (
            DataType::X500Name,
            &[
                "",
                "CN=a,O=b",
                "cn=A, o=B",
                "2.5.4.3=a;O=b",
                "OID.2.5.4.3=a,O=b",
                "O=b,CN=a",
                "CN=a+OU=c,O=b",
                "OU=c+CN=a,O=b",
                "CN=a  c,O=b",
                "CN= a c ,O=b",
                "CN=a\\,c,O=b",
                "CN=\"a,c\",O=b",
                "CN=a,OU=c,O=b",
                "CN=\u{e9},O=b",
                "CN=E\u{301},O=b",
                "CN=#0c0161,O=#130162",
                "CN=\\#0c0161,O=b",
                "CN=\u{a0}#0c0161,O=b",
                "CN=#040161,O=b",
                "CN=a\\ ,O=b\\ ",
            ],
        ),
        (
            DataType::Rfc822Name,
            &[
                "a@b.com",
                "a@B.COM",
                "A@b.com",
                "a@b.co",
                "\"a@c\"@b.com",
                "\"A@c\"@b.com",
                "ab@b.com",
                "a@bb.com",
                "a@[10.0.0.1]",
                "a@[IPv6:::1]",
                "a@[ipv6:::1]",
            ],
        ),
        (DataType::IpAddress, &["10.0.0.1", "10.0.0.1:80", "[::1]", "[0:0::1]"]),
        (DataType::DnsName, &["example.com", "EXAMPLE.com", "example.com:80", "*.example.com"]),
        (DataType::of::<Nickname>(), &["ada", "Ada", " ADA", "eve", "Eve", "bob", "\u{e9}ve"]),
    ]
});

/// The custom types in [`TEXTS`].
pub(crate) static OWN_TYPES: LazyLock<[CustomType; 1]> = LazyLock::new(|| [CustomType::of::<Nickname>()]);

/// A custom type whose `equal` ignores case.
pub(crate) struct Nickname(String);

impl PartialEq for Nickname {
    fn eq(&self, other: &Self) -> bool {
        self.0.to_lowercase() == other.0.to_lowercase()
    }
}

impl std::fmt::Display for Nickname {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl CustomDataType for Nickname {
    const IDENTIFIER: &'static str = "urn:example:data-type:nickname";
    const FUNCTION_PREFIX: &'static str = "urn:example:function:nickname";

    fn parse(text: &str) -> Result<Self, InvalidValue> {
        if text.trim().is_empty() { Err("no name".into()) } else { Ok(Nickname(text.trim().into())) }
    }

    fn size(&self) -> usize {
        self.0.len()
    }
}

/// Returns a value of the type: one of `texts`, or one of up to 400 generated
/// values.
pub(crate) fn value(random: &mut Random, data_type: DataType, texts: &[&str]) -> Value {
    let number = random.below(400);
    let made = match data_type {
        _ if random.one_in(3) => None,
        DataType::String | DataType::AnyUri => Some(match number % 3 {
            0 => format!("v{number}"),
            1 => format!("{number:0>40}"),
            _ => format!("{}{number}", "x".repeat(300)),
        }),
        DataType::Integer | DataType::Double => Some(number.to_string()),
        DataType::Time => Some(format!("0{}:{:02}:00Z", number / 60, number % 60)),
        DataType::Date => Some(format!("{}-01-01", 1700 + number)),
        DataType::DateTime => Some(format!("{}-01-01T00:00:00Z", 1700 + number)),
        DataType::HexBinary => Some(format!("{number:08x}")),
        DataType::Base64Binary => Some(format!("{number:0>8}")),
        DataType::DayTimeDuration => Some(format!("PT{number}H")),
        DataType::YearMonthDuration => Some(format!("P{number}M")),
        DataType::X500Name => Some(format!("CN=v{number},O=b")),
        DataType::Rfc822Name => Some(format!("v{number}@b.com")),
        _ => None,
    };
    let text = made.unwrap_or_else(|| random.pick(texts).to_owned());
    Value::parse(data_type, &text).unwrap_or_else(|error| panic!("{error}"))
}

/// Returns a bag of 0 to 200 values, some of which can be repeated.
pub(crate) fn bag(random: &mut Random, data_type: DataType, texts: &[&str]) -> Vec<Value> {
    let most = random.pick(&[&1_usize, &10, &40, &200]);
    let count = random.below(most + 1);
    let mut bag: Vec<Value> = Vec::with_capacity(count);
    for _ in 0..count {
        let again = !bag.is_empty() && random.one_in(5);
        bag.push(if again { bag[random.below(bag.len())].clone() } else { value(random, data_type, texts) });
    }
    bag
}
