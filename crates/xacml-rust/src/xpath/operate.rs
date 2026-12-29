//! Comparisons and arithmetic (XPath 1.0, 3.4 and 3.5; XPath 2.0, 3.3 to 3.5).

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::HashSet;

use super::evaluate::{Engine, Focus, too_large, wrong, wrong_type};
use super::number::read_integer;
use super::syntax::{Comparison, Expr, Operator};
use super::value::{Atom, ITEM, Item, Value};
use crate::error::Failure;
use crate::value::trim;

/// How the text of two operands compares, or that of two numbers.
fn holds(operator: Comparison, order: Option<Ordering>) -> bool {
    match operator {
        Comparison::Equal => order == Some(Ordering::Equal),
        Comparison::NotEqual => order != Some(Ordering::Equal),
        Comparison::Less => order == Some(Ordering::Less),
        Comparison::LessOrEqual => matches!(order, Some(Ordering::Less | Ordering::Equal)),
        Comparison::Greater => order == Some(Ordering::Greater),
        Comparison::GreaterOrEqual => matches!(order, Some(Ordering::Greater | Ordering::Equal)),
    }
}

/// The comparison with its operands changed over.
fn reversed(operator: Comparison) -> Comparison {
    match operator {
        Comparison::Less => Comparison::Greater,
        Comparison::LessOrEqual => Comparison::GreaterOrEqual,
        Comparison::Greater => Comparison::Less,
        Comparison::GreaterOrEqual => Comparison::LessOrEqual,
        same => same,
    }
}

impl<'c> Engine<'c> {
    /// A comparison of XPath 1.0 (3.4).
    pub fn compare(self, operator: Comparison, first: Value<'c>, second: Value<'c>) -> Result<bool, Failure> {
        let is_equality = matches!(operator, Comparison::Equal | Comparison::NotEqual);
        let boolean = |value: bool| Value::boolean(value);
        match (first, second) {
            (Value::Nodes(first), Value::Nodes(second)) => {
                if is_equality {
                    return self.compare_texts(operator, self.texts(&first)?, self.texts(&second)?);
                }
                // Two of them compare so when the two furthest apart do.
                let (first, second) = (self.furthest(operator, &first)?, self.furthest(reversed(operator), &second)?);
                Ok(first.zip(second).is_some_and(|(first, second)| holds(operator, first.partial_cmp(&second))))
            }
            (Value::Nodes(nodes), other @ Value::One(Atom::Boolean(_))) => {
                self.compare(operator, boolean(!nodes.is_empty()), other)
            }
            (Value::Nodes(nodes), other) => {
                if is_equality && let Value::One(Atom::String(text)) = &other {
                    return self.any_text(&nodes, |one| holds(operator, Some((*one).cmp(text))), text.len());
                }
                let other = self.number(other)?;
                for node in nodes {
                    let number = self.number_of(&self.text_of(node)?)?;
                    if holds(operator, number.partial_cmp(&other)) {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            (first, nodes @ Value::Nodes(_)) => self.compare(reversed(operator), nodes, first),
            (first, second) => {
                let either = |test: fn(&Value<'c>) -> bool| test(&first) || test(&second);
                if !is_equality || !either(|value| matches!(value, Value::One(Atom::Boolean(_)))) {
                    if !is_equality || either(|value| matches!(value, Value::One(Atom::Double(_)))) {
                        let order = self.number(first)?.partial_cmp(&self.number(second)?);
                        return Ok(holds(operator, order));
                    }
                    let (first, second) = (self.text(first)?, self.text(second)?);
                    self.budget.bytes(first.len().min(second.len()))?;
                    return Ok(holds(operator, Some(first.cmp(&second))));
                }
                Ok(holds(operator, Some(self.truth(&first)?.cmp(&self.truth(&second)?))))
            }
        }
    }

    fn any_text(self, nodes: &[usize], test: impl Fn(&Cow<'c, str>) -> bool, length: usize) -> Result<bool, Failure> {
        for &node in nodes {
            let text = self.text_of(node)?;
            self.budget.bytes(text.len().min(length))?;
            if test(&text) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn texts(self, nodes: &[usize]) -> Result<Vec<Cow<'c, str>>, Failure> {
        self.budget.steps(ITEM * nodes.len())?;
        Ok(nodes.iter().map(|node| self.text_of(*node)).collect::<Result<_, _>>()?)
    }

    /// The number among the nodes that a comparison is most likely to hold for
    /// when it is the first operand: the least for `<`, the greatest for `>`.
    fn furthest(self, operator: Comparison, nodes: &[usize]) -> Result<Option<f64>, Failure> {
        let mut found: Option<f64> = None;
        for &node in nodes {
            let number = self.number_of(&self.text_of(node)?)?;
            let is_least = matches!(operator, Comparison::Less | Comparison::LessOrEqual);
            let is_further = |a: f64, b: f64| if is_least { a < b } else { a > b };
            // NaN compares with nothing.
            if !number.is_nan() && found.is_none_or(|found| is_further(number, found)) {
                found = Some(number);
            }
        }
        Ok(found)
    }

    /// Whether a comparison holds for a text of the first and one of the second,
    /// without holding each to each. Texts are ordered by their characters, as
    /// their bytes are.
    fn compare_texts(
        self,
        operator: Comparison,
        first: Vec<Cow<'c, str>>,
        second: Vec<Cow<'c, str>>,
    ) -> Result<bool, Failure> {
        let (Some(one), Some(other)) = (first.first(), second.first()) else { return Ok(false) };
        self.budget.steps(first.iter().chain(&second).map(|text| 4 + text.len() / 8).sum())?;
        Ok(match operator {
            Comparison::Equal => {
                let (fewer, more) = if first.len() < second.len() { (&first, &second) } else { (&second, &first) };
                self.budget.steps(ITEM * fewer.len())?;
                let fewer: HashSet<&str> = fewer.iter().map(AsRef::as_ref).collect();
                more.iter().any(|text| fewer.contains(&**text))
            }
            // Unless all are the same.
            Comparison::NotEqual => first.iter().any(|text| text != other) || second.iter().any(|text| text != one),
            Comparison::Less | Comparison::LessOrEqual => {
                holds(operator, first.iter().min().zip(second.iter().max()).map(|(first, second)| first.cmp(second)))
            }
            Comparison::Greater | Comparison::GreaterOrEqual => {
                holds(operator, first.iter().max().zip(second.iter().min()).map(|(first, second)| first.cmp(second)))
            }
        })
    }

    /// `=` and the like in XPath 2.0 (3.5.2): whether it holds for any value of
    /// the first and any of the second.
    pub fn compare_any(self, operator: Comparison, first: Value<'c>, second: Value<'c>) -> Result<bool, Failure> {
        let (first, second) = (self.atoms(first)?, self.atoms(second)?);
        if first.iter().chain(&second).all(|atom| atom.as_text().is_some()) {
            let texts = |atoms: Vec<Atom<'c>>| {
                atoms
                    .into_iter()
                    .filter_map(|atom| match atom {
                        Atom::String(text) | Atom::Untyped(text) => Some(text),
                        _ => None,
                    })
                    .collect()
            };
            return self.compare_texts(operator, texts(first), texts(second));
        }
        for one in &first {
            for other in &second {
                let order = match (one, other) {
                    (Atom::Untyped(text), typed) if typed.as_text().is_none() => {
                        self.compare_atoms(&self.cast_like(text, typed)?, typed)?
                    }
                    (typed, Atom::Untyped(text)) if typed.as_text().is_none() => {
                        self.compare_atoms(typed, &self.cast_like(text, typed)?)?
                    }
                    _ => self.compare_atoms(one, other)?,
                };
                if holds(operator, order) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// A value with no type as one of the type it is compared with.
    fn cast_like(self, text: &str, typed: &Atom<'_>) -> Result<Atom<'c>, Failure> {
        if !matches!(typed, Atom::Boolean(_)) {
            return self.cast_to_double(text).map(Atom::Double);
        }
        self.budget.bytes(text.len())?;
        match trim(text) {
            "true" | "1" => Ok(Atom::Boolean(true)),
            "false" | "0" => Ok(Atom::Boolean(false)),
            _ => Err(wrong("a text that is no boolean where XPath 2.0 needs one")),
        }
    }

    /// How two values of like types compare, `None` when one is NaN.
    pub fn compare_atoms(self, first: &Atom<'c>, second: &Atom<'c>) -> Result<Option<Ordering>, Failure> {
        self.budget.step()?;
        if let (Some(first), Some(second)) = (first.as_text(), second.as_text()) {
            self.budget.bytes(first.len().min(second.len()))?;
            return Ok(Some(first.cmp(second)));
        }
        if let (Atom::Boolean(first), Atom::Boolean(second)) = (first, second) {
            return Ok(Some(first.cmp(second)));
        }
        first.compare_numbers(second).ok_or_else(wrong_type)
    }

    /// `eq` and the like (XPath 2.0, 3.5.1): a value with no type is a string.
    pub fn compare_values(
        self,
        operator: Comparison,
        first: Value<'c>,
        second: Value<'c>,
    ) -> Result<Value<'c>, Failure> {
        match (self.atom(first)?, self.atom(second)?) {
            (Some(first), Some(second)) => Ok(Value::boolean(holds(operator, self.compare_atoms(&first, &second)?))),
            _ => Ok(Value::NOTHING),
        }
    }

    /// `is`, `<<` and `>>` (XPath 2.0, 3.5.3).
    pub fn compare_nodes(self, operator: Operator, first: Value<'c>, second: Value<'c>) -> Result<Value<'c>, Failure> {
        let (Value::Nodes(first), Value::Nodes(second)) = (first, second) else { return Err(wrong_type()) };
        match (&first[..], &second[..]) {
            ([first], [second]) => {
                let order = self.content.place(*first).cmp(&self.content.place(*second));
                Ok(Value::boolean(match operator {
                    Operator::Before => order == Ordering::Less,
                    Operator::After => order == Ordering::Greater,
                    _ => order == Ordering::Equal,
                }))
            }
            ([], [] | [_]) | ([_], []) => Ok(Value::NOTHING),
            _ => Err(wrong("several nodes where XPath 2.0 takes one")),
        }
    }

    /// `intersect` and `except` (XPath 2.0, 3.3.3).
    pub fn common(self, first: Value<'c>, second: Value<'c>, wanted: bool) -> Result<Value<'c>, Failure> {
        let (Value::Nodes(mut first), Value::Nodes(second)) = (first, second) else { return Err(wrong_type()) };
        self.budget.steps(first.len() + ITEM * second.len())?;
        let second: HashSet<usize> = second.into_iter().collect();
        first.retain(|node| second.contains(node) == wanted);
        self.sort(&mut first)?;
        Ok(Value::Nodes(first))
    }

    /// `1 to 3` (XPath 2.0, 3.3.1).
    pub fn range(self, first: Value<'c>, last: Value<'c>) -> Result<Value<'c>, Failure> {
        let integer = |value| match self.atom(value)? {
            None => Ok(None),
            Some(Atom::Integer(number)) => Ok(Some(number)),
            Some(Atom::Untyped(text)) => {
                self.budget.bytes(text.len())?;
                let wrong = || wrong("a text that is no integer of 64 bits where XPath 2.0 needs one");
                read_integer(&text).map(Some).ok_or_else(wrong)
            }
            Some(_) => Err(wrong_type()),
        };
        let (Some(first), Some(last)) = (integer(first)?, integer(last)?) else { return Ok(Value::NOTHING) };
        let count = last.checked_sub(first).and_then(|count| usize::try_from(count).ok()).unwrap_or(usize::MAX);
        if first > last {
            return Ok(Value::NOTHING);
        }
        self.budget.steps(count.saturating_add(1).saturating_mul(ITEM))?;
        Ok(Value::from_items((first..=last).map(|number| Item::Atom(Atom::Integer(number))).collect()))
    }

    pub fn signed(self, operand: &Expr, is_negative: bool, focus: Focus<'_, 'c>) -> Result<Value<'c>, Failure> {
        let value = self.value(operand, focus)?;
        if !self.is_later() {
            let number = self.number(value)?;
            return Ok(Value::One(Atom::Double(if is_negative { -number } else { number })));
        }
        let Some(number) = self.operand(value)? else { return Ok(Value::NOTHING) };
        Ok(Value::One(match number {
            number if !is_negative => number,
            Atom::Integer(number) => Atom::Integer(number.checked_neg().ok_or_else(too_large)?),
            Atom::Decimal(number) => Atom::Decimal(number.negative()),
            Atom::Double(number) => Atom::Double(-number),
            _ => return Err(wrong_type()),
        }))
    }

    /// XPath 1.0, 3.5, and XPath 2.0, 3.4 with functions 6.2.
    pub fn arithmetic(self, operator: Operator, first: Value<'c>, second: Value<'c>) -> Result<Value<'c>, Failure> {
        if !self.is_later() {
            let (first, second) = (self.number(first)?, self.number(second)?);
            return Ok(Value::One(Atom::Double(doubles(operator, first, second))));
        }
        // Of no value comes none, "and the implementation need not evaluate the
        // other operand or apply the operator" (3.4).
        match (self.cast(first)?, self.cast(second)?) {
            (Some(first), Some(second)) => self.calculate(operator, &first, &second).map(Value::One),
            _ => Ok(Value::NOTHING),
        }
    }

    pub fn calculate(self, operator: Operator, first: &Atom<'c>, second: &Atom<'c>) -> Result<Atom<'c>, Failure> {
        self.budget.steps(2)?;
        let by_zero = || wrong("an XPath division by zero");
        if let (Atom::Integer(first), Atom::Integer(second)) = (first, second)
            && operator != Operator::Divide
        {
            if *second == 0 && matches!(operator, Operator::WholeDivide | Operator::Modulo) {
                return Err(by_zero());
            }
            let result = match operator {
                Operator::Add => first.checked_add(*second),
                Operator::Subtract => first.checked_sub(*second),
                Operator::Multiply => first.checked_mul(*second),
                Operator::WholeDivide => first.checked_div(*second),
                // What is left of the least integer by -1 is nothing, too.
                _ => Some(first.checked_rem(*second).unwrap_or(0)),
            };
            return Ok(Atom::Integer(result.ok_or_else(too_large)?));
        }
        if let (Some(first), Some(second)) = (first.as_decimal(), second.as_decimal()) {
            if second.is_zero() && !matches!(operator, Operator::Add | Operator::Subtract | Operator::Multiply) {
                return Err(by_zero());
            }
            let result = match operator {
                Operator::Add => first.add(second),
                Operator::Subtract => first.subtract(second),
                Operator::Multiply => first.multiply(second),
                Operator::Divide => first.divide(second),
                Operator::WholeDivide => {
                    return first.whole_quotient(second).map(Atom::Integer).ok_or_else(too_large);
                }
                _ => first.remainder(second),
            };
            return Ok(Atom::Decimal(result.ok_or_else(too_large)?));
        }
        let (Some(first), Some(second)) = (first.as_double(), second.as_double()) else { return Err(wrong_type()) };
        if operator != Operator::WholeDivide {
            return Ok(Atom::Double(doubles(operator, first, second)));
        }
        if second == 0.0 {
            return Err(by_zero());
        }
        let result = (first / second).trunc();
        // 2 to the power of 63, the first that is too large.
        const LIMIT: f64 = 9_223_372_036_854_775_808.0;
        if !(-LIMIT..LIMIT).contains(&result) {
            return Err(too_large());
        }
        Ok(Atom::Integer(result as i64))
    }
}

/// Arithmetic of IEEE 754. What is left of a division has the sign of the first
/// operand, as in Rust.
fn doubles(operator: Operator, first: f64, second: f64) -> f64 {
    match operator {
        Operator::Add => first + second,
        Operator::Subtract => first - second,
        Operator::Multiply => first * second,
        Operator::Divide => first / second,
        _ => first % second,
    }
}
