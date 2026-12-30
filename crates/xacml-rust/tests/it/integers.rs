//! Tests `xs:integer` with numbers of any size, by comparing the functions of core
//! spec A.3 with Python's results (`data/integers.py`). Also tests the maximum
//! number of digits.

use xacml_rust::{DataType, Integer, StatusCode, Value};

use crate::functions::ask;

const TABLE: &str = include_str!("../data/integers.txt");

/// Returns an argument of the table with all of its digits.
fn read(written: &str) -> String {
    let Some((piece, count)) = written.split_once('*') else { return written.to_owned() };
    let (sign, piece) = piece.strip_prefix('-').map_or(("", piece), |piece| ("-", piece));
    format!("{sign}{}", piece.repeat(count.parse().unwrap()))
}

/// Returns a result in the form that the table uses, which has a hash in place of a
/// long number.
fn short(text: &str) -> String {
    if text.len() <= 40 {
        return text.to_owned();
    }
    let hash = |total: u64, byte: u8| (total ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3);
    format!("#{:x}/{}", text.bytes().fold(0xcbf2_9ce4_8422_2325, hash), text.len())
}

fn one(name: &str, arguments: &[&str]) -> Result<Value, StatusCode> {
    ask(name, arguments).map(|found| {
        let [(data, text)] = found.as_slice() else { panic!("{found:?}") };
        Value::parse(*data, text).unwrap()
    })
}

#[test]
fn integers_calculate_as_those_of_python() {
    let mut count = 0;
    for line in TABLE.lines() {
        let [a, b, results @ .., order, double] = &line.split(' ').collect::<Vec<_>>()[..] else { panic!("{line}") };
        let (x, y) = (format!("integer {}", read(a)), format!("integer {}", read(b)));
        for (name, wanted) in ["add", "subtract", "multiply", "divide", "mod"].iter().zip(results) {
            let found = one(&format!("1.0:integer-{name}"), &[&x, &y]);
            let found = found.map_or_else(
                |code| {
                    assert_eq!(code, StatusCode::ProcessingError);
                    "-".to_owned()
                },
                |value| short(&value.to_string()),
            );
            assert_eq!(found, **wanted, "{name} {a} {b}");
        }
        for (name, right) in [
            ("equal", *order == "0"),
            ("less-than", *order == "-1"),
            ("less-than-or-equal", *order != "1"),
            ("greater-than", *order == "1"),
            ("greater-than-or-equal", *order != "-1"),
        ] {
            let found = one(&format!("1.0:integer-{name}"), &[&x, &y]);
            assert_eq!(found, Ok(Value::Boolean(right)), "{name} {a} {b}");
        }
        let size = one("1.0:integer-abs", &[&x]).unwrap().to_string();
        assert_eq!(size, read(a).trim_start_matches('-'));

        let found = one("1.0:integer-to-double", &[&x]).unwrap();
        let wanted = Value::parse(DataType::Double, double).unwrap();
        assert_eq!(found.to_string(), wanted.to_string(), "{a}");
        // Formatting the double writes all of its digits exactly, so the expected
        // integer doesn't depend on `double-to-integer`.
        if let Value::Double(wanted) = wanted {
            let found = one("1.0:double-to-integer", &[&format!("double {double}")]);
            let whole = wanted.is_finite().then(|| format!("{wanted:.0}").parse::<Integer>().unwrap());
            assert_eq!(found.ok(), whole.map(Value::Integer), "{double}");
        }

        let texts =
            [one("3.0:string-from-integer", &[&x]), one("3.0:integer-from-string", &[&x.replace("integer", "string")])];
        assert_eq!(texts.map(|text| text.unwrap().to_string()), [read(a), read(a)]);
        count += 1;
    }
    assert!(count > 200, "{count}");
}

#[test]
fn an_integer_has_so_many_digits_and_no_more() {
    let most = "9".repeat(4096);
    let over = format!("1{}", "0".repeat(4096));
    for sign in ["", "+", "-"] {
        // Leading zeros don't count as digits of the number.
        let read: Integer = format!("{sign}000{most}").parse().unwrap();
        assert_eq!(read.to_string(), format!("{sign}{most}").trim_start_matches('+'));
        let refused = format!("{sign}{over}").parse::<Integer>().unwrap_err().to_string();
        assert!(refused.ends_with("is an integer of more than 4096 digits") && refused.len() < 1000, "{refused}");
    }
    assert_eq!(one("3.0:integer-from-string", &[&format!("string {over}")]), Err(StatusCode::SyntaxError));
    assert_eq!(one("1.0:integer-add", &[&format!("integer {most}"), "integer 1"]), Err(StatusCode::ProcessingError));
    assert!(one("1.0:integer-subtract", &[&format!("integer {most}"), "integer 1"]).is_ok());
}

#[test]
fn numbers_of_rust_and_of_64_bits_go_in_and_out() {
    for (made, text) in [
        (Integer::from(-5), "-5"),
        (i64::MIN.into(), "-9223372036854775808"),
        (u64::MAX.into(), "18446744073709551615"),
        (i128::MIN.into(), "-170141183460469231731687303715884105728"),
        (u128::MAX.into(), "340282366920938463463374607431768211455"),
        (7_usize.into(), "7"),
        (7_i128.into(), "7"),
    ] {
        assert_eq!(made.to_string(), text);
        assert_eq!(made, text.parse().unwrap());
        assert_eq!(made.to_i64(), text.parse().ok());
        assert_eq!(format!("{made:?}"), text);
    }
}
