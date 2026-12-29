//! The core library of XPath 1.0 (section 4), and the functions of XPath 2.0
//! that this engine has. Where the two differ, 2.0 takes the types that
//! "XQuery 1.0 and XPath 2.0 Functions and Operators" gives each argument.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

use super::evaluate::{Engine, Focus, wrong, wrong_type};
use super::number::{Decimal, round};
use super::parse::is_name;
use super::syntax::{Expr, Function, Operator};
use super::value::{Atom, ITEM, Item, Value};
use crate::content::{Kind, NO_NAMESPACE};
use crate::error::{BudgetExceeded, Failure};
use crate::value::{SPACE, trim};
use crate::xml::XML;

impl<'c> Engine<'c> {
    pub fn call(self, function: Function, arguments: &[Expr], focus: Focus<'_, 'c>) -> Result<Value<'c>, Failure> {
        let value = |at: usize| match arguments.get(at) {
            Some(argument) => self.value(argument, focus),
            // What a function takes when it has no argument.
            None => self.item(focus),
        };
        match function {
            Function::Last => Ok(self.size(focus.size)),
            Function::Position => Ok(self.size(focus.position)),
            Function::Count => Ok(self.size(value(0)?.len())),
            Function::Id => self.by_id(value(0)?),
            Function::LocalName | Function::NamespaceUri | Function::Name => self.name(function, value(0)?),
            Function::String => Ok(Value::text(self.text(value(0)?)?)),
            Function::Boolean => Ok(Value::boolean(self.truth(&value(0)?)?)),
            Function::Not => Ok(Value::boolean(!self.truth(&value(0)?)?)),
            Function::True => Ok(Value::boolean(true)),
            Function::False => Ok(Value::boolean(false)),
            Function::Number => self.to_number(value(0)?),
            Function::Sum => self.sum(value(0)?),
            Function::Floor | Function::Ceiling | Function::Round | Function::Abs => self.rounded(function, value(0)?),
            Function::Lang => {
                let wanted = self.argument(value(0)?)?;
                match focus.atom {
                    Some(_) => Err(wrong_type()),
                    None => self.is_language(focus.node, &wanted),
                }
            }
            Function::Concat => self.concat(arguments, focus),
            Function::StartsWith | Function::Contains | Function::EndsWith => {
                self.finds(function, value(0)?, value(1)?)
            }
            Function::SubstringBefore | Function::SubstringAfter => self.beside(function, value(0)?, value(1)?),
            Function::Substring => self.substring(arguments, focus),
            Function::StringLength => {
                let text = self.argument_or_item(arguments, focus)?;
                self.budget.bytes(text.len())?;
                Ok(self.size(text.chars().count()))
            }
            Function::NormalizeSpace => {
                let text = self.argument_or_item(arguments, focus)?;
                self.normalize_space(&text)
            }
            Function::Translate => self.translate(value(0)?, value(1)?, value(2)?),
            Function::LowerCase | Function::UpperCase => {
                let text = self.argument(value(0)?)?;
                self.budget.steps(1 + text.len())?;
                self.made(&if function == Function::LowerCase { text.to_lowercase() } else { text.to_uppercase() })
            }
            Function::Empty => Ok(Value::boolean(value(0)?.len() == 0)),
            Function::Exists => Ok(Value::boolean(value(0)?.len() > 0)),
            Function::Data => {
                let atoms = self.atoms(value(0)?)?;
                self.sequence_of(atoms)
            }
            Function::DistinctValues => self.distinct(value(0)?),
            Function::IndexOf => self.index_of(value(0)?, value(1)?),
            Function::Average => self.average(value(0)?),
            Function::Maximum => self.extreme(value(0)?, Ordering::Greater),
            Function::Minimum => self.extreme(value(0)?, Ordering::Less),
            Function::Reverse => {
                let value = value(0)?;
                self.budget.steps(ITEM * value.len())?;
                let mut items = value.into_items();
                items.reverse();
                Ok(Value::from_items(items))
            }
            Function::Root => match value(0)? {
                Value::Nodes(nodes) => match nodes[..] {
                    [] => Ok(Value::NOTHING),
                    [_] => Ok(Value::Nodes(vec![0])),
                    _ => Err(wrong("several nodes where XPath 2.0 takes one")),
                },
                _ => Err(wrong_type()),
            },
            Function::StringJoin => self.join(value(0)?, value(1)?),
            Function::Subsequence => self.subsequence(arguments, focus),
        }
    }

    /// A count: a number in XPath 1.0, and an integer in 2.0.
    fn size(self, count: usize) -> Value<'c> {
        Value::One(if self.is_later() {
            Atom::Integer(i64::try_from(count).unwrap_or(i64::MAX))
        } else {
            Atom::Double(count as f64)
        })
    }

    /// A text that a function made.
    fn made(self, text: &str) -> Result<Value<'c>, Failure> {
        self.budget.steps(1 + text.len() / 2)?;
        // A part of a text, or two of them in a row, may be in another form.
        Ok(Value::text(self.normal(Cow::Owned(text.to_owned()))?))
    }

    fn sequence_of(self, atoms: Vec<Atom<'c>>) -> Result<Value<'c>, Failure> {
        self.budget.steps(ITEM * atoms.len())?;
        Ok(Value::from_items(atoms.into_iter().map(Item::Atom).collect()))
    }

    /// An argument that is a string: in XPath 1.0 made of any value (3.2), in
    /// 2.0 `xs:string?`, where nothing is the empty string.
    fn argument(self, value: Value<'c>) -> Result<Cow<'c, str>, Failure> {
        if !self.is_later() {
            return self.text(value);
        }
        Ok(self.string_or_nothing(value)?.unwrap_or_default())
    }

    /// `xs:string?`: a value with no type is one, a number is not (XPath 2.0,
    /// 3.1.5).
    fn string_or_nothing(self, value: Value<'c>) -> Result<Option<Cow<'c, str>>, Failure> {
        match self.atom(value)? {
            None => Ok(None),
            Some(Atom::String(text) | Atom::Untyped(text)) => Ok(Some(text)),
            Some(_) => Err(wrong_type()),
        }
    }

    /// `xs:string`.
    fn one_string(self, value: Value<'c>) -> Result<Cow<'c, str>, Failure> {
        if !self.is_later() {
            return self.text(value);
        }
        self.string_or_nothing(value)?.ok_or_else(|| wrong("nothing where XPath 2.0 needs a string"))
    }

    /// The first argument, or with none the string of the context item: "it
    /// defaults to the context node converted to a string" (XPath 1.0, 4.2).
    fn argument_or_item(self, arguments: &[Expr], focus: Focus<'_, 'c>) -> Result<Cow<'c, str>, Failure> {
        match arguments {
            [] => self.text(self.item(focus)?),
            [argument, ..] => self.argument(self.value(argument, focus)?),
        }
    }

    /// `xs:double`.
    fn one_double(self, value: Value<'c>) -> Result<f64, Failure> {
        if !self.is_later() {
            return self.number(value);
        }
        let number = self.operand(value)?;
        number.and_then(|number| number.as_double()).ok_or_else(|| wrong("nothing where XPath 2.0 needs a number"))
    }

    // ---- nodes (XPath 1.0, 4.1) -------------------------------------------------

    /// `id()`. Which attributes are IDs a DTD says, and there is none, but
    /// `xml:id` is one in any document ("xml:id Version 1.0", section 4). As in
    /// a document that is not valid, the first element with an ID has it.
    fn by_id(self, value: Value<'c>) -> Result<Value<'c>, Failure> {
        let content = self.content;
        let texts = match value {
            Value::Nodes(nodes) => {
                self.budget.steps(ITEM * nodes.len())?;
                nodes.into_iter().map(|node| self.text_of(node)).collect::<Result<Vec<_>, _>>()?
            }
            value if !self.is_later() => vec![self.text(value)?],
            value => {
                let texts = self.atoms(value)?.into_iter().map(|atom| match atom {
                    Atom::String(text) | Atom::Untyped(text) => Ok(text),
                    _ => Err(wrong_type()),
                });
                texts.collect::<Result<_, _>>()?
            }
        };
        let mut wanted = HashSet::new();
        for text in &texts {
            self.budget.steps(1 + 8 * text.len())?;
            wanted.extend(text.split(SPACE).filter(|id| !id.is_empty()));
        }
        self.budget.steps(content.nodes.len())?;
        let xml = content.namespace(XML).unwrap_or(NO_NAMESPACE);
        let mut found = Vec::new();
        for node in &content.nodes {
            if let Kind::Attribute(name, id) = &node.kind
                && name.namespace == xml
                && xml != NO_NAMESPACE
                && name.local == *"id"
            {
                self.budget.bytes(id.len())?;
                // Its value is that of a token: spaces around it are no part.
                let id = self.normal(Cow::Borrowed(trim(id)))?;
                if is_name(&id) && wanted.remove(&*id) {
                    found.push(node.parent);
                }
            }
        }
        Ok(Value::Nodes(found))
    }

    /// `local-name()`, `namespace-uri()` and `name()`.
    fn name(self, function: Function, value: Value<'c>) -> Result<Value<'c>, Failure> {
        let Value::Nodes(nodes) = value else { return Err(wrong_type()) };
        let node = match nodes[..] {
            [] => return Ok(Value::text("")),
            [_, _, ..] if self.is_later() => return Err(wrong("several nodes where XPath 2.0 takes one")),
            [first, ..] => first,
        };
        if self.content.is_namespace(node) {
            self.budget.steps(self.content.scope_cost())?;
        }
        let (prefix, local, uri) = self.content.name(node);
        self.budget.bytes(prefix.len() + local.len() + uri.len())?;
        Ok(Value::text(match function {
            Function::NamespaceUri => self.normal(Cow::Borrowed(uri))?,
            Function::Name if !prefix.is_empty() => {
                self.budget.steps(1 + (prefix.len() + local.len()) / 2)?;
                self.normal(Cow::Owned(format!("{prefix}:{local}")))?
            }
            _ => self.normal(Cow::Borrowed(local))?,
        }))
    }

    /// `lang()` (4.3).
    fn is_language(self, node: usize, wanted: &str) -> Result<Value<'c>, Failure> {
        let nodes = &self.content.nodes;
        let xml = self.content.namespace(XML);
        let mut around = Some(node);
        while let Some(at) = around {
            let mut inner = at + 1;
            while inner < self.content.end(at) && self.content.is_attribute(inner) {
                self.budget.step()?;
                if let Kind::Attribute(name, language) = &nodes[inner].kind
                    && Some(name.namespace) == xml
                    && name.local == *"lang"
                {
                    self.budget.bytes(wanted.len())?;
                    let is_same = language.get(..wanted.len()).is_some_and(|start| start.eq_ignore_ascii_case(wanted));
                    // "ignoring any suffix of that attribute value starting with -".
                    let rest = language.get(wanted.len()..).unwrap_or_default();
                    return Ok(Value::boolean(is_same && (rest.is_empty() || rest.starts_with('-'))));
                }
                inner += 1;
            }
            self.budget.step()?;
            around = self.content.parent(at);
        }
        Ok(Value::boolean(false))
    }

    // ---- strings (4.2) --------------------------------------------------------------

    fn finds(self, function: Function, text: Value<'c>, wanted: Value<'c>) -> Result<Value<'c>, Failure> {
        let (text, wanted) = (self.argument(text)?, self.argument(wanted)?);
        self.budget.bytes(text.len() + wanted.len())?;
        Ok(Value::boolean(match function {
            Function::StartsWith => text.starts_with(&*wanted),
            Function::EndsWith => text.ends_with(&*wanted),
            _ => text.contains(&*wanted),
        }))
    }

    /// `substring-before()` and `substring-after()`.
    fn beside(self, function: Function, text: Value<'c>, at: Value<'c>) -> Result<Value<'c>, Failure> {
        let (text, at) = (self.argument(text)?, self.argument(at)?);
        self.budget.bytes(text.len() + at.len())?;
        let (before, after) = text.split_once(&*at).unwrap_or_default();
        self.made(if function == Function::SubstringBefore { before } else { after })
    }

    fn normalize_space(self, text: &str) -> Result<Value<'c>, Failure> {
        self.budget.text(text)?;
        let mut normal = String::with_capacity(text.len());
        for word in text.split(SPACE).filter(|word| !word.is_empty()) {
            if !normal.is_empty() {
                normal.push(' ');
            }
            normal.push_str(word);
        }
        self.made(&normal)
    }

    fn concat(self, arguments: &[Expr], focus: Focus<'_, 'c>) -> Result<Value<'c>, Failure> {
        let mut whole = String::new();
        for argument in arguments {
            let value = self.value(argument, focus)?;
            let text = self.text(value)?;
            self.budget.steps(1 + text.len())?;
            whole.push_str(&text);
        }
        Ok(Value::text(self.normal(Cow::Owned(whole))?))
    }

    /// `substring()`: the characters whose positions are at least the second
    /// argument, rounded, and less than that and the third together.
    fn substring(self, arguments: &[Expr], focus: Focus<'_, 'c>) -> Result<Value<'c>, Failure> {
        let value = |at: usize| self.value(&arguments[at], focus);
        let text = self.argument(value(0)?)?;
        let start = round(self.one_double(value(1)?)?);
        let end = if arguments.len() > 2 { start + round(self.one_double(value(2)?)?) } else { f64::INFINITY };
        self.budget.bytes(text.len())?;
        // NaN is neither less nor more, so it takes no character.
        let is_taken = |position: f64| position >= start && (arguments.len() == 2 || position < end);
        let positions = text.char_indices().zip(1_u32..).filter(|(_, position)| is_taken(f64::from(*position)));
        let mut positions = positions.map(|((at, c), _)| (at, at + c.len_utf8()));
        let Some((first, after)) = positions.next() else { return Ok(Value::text("")) };
        let after = positions.last().map_or(after, |(_, after)| after);
        self.made(&text[first..after])
    }

    fn translate(self, text: Value<'c>, from: Value<'c>, to: Value<'c>) -> Result<Value<'c>, Failure> {
        let (text, from, to) = (self.argument(text)?, self.one_string(from)?, self.one_string(to)?);
        self.budget.steps(1 + text.len() + 8 * from.len() + to.len())?;
        // "If a character occurs more than once in the second argument string,
        // then the first occurrence determines the replacement character."
        let mut instead: HashMap<char, Option<char>> = HashMap::new();
        let mut to = to.chars();
        for c in from.chars() {
            let other = to.next();
            instead.entry(c).or_insert(other);
        }
        let translated: String = text.chars().filter_map(|c| instead.get(&c).copied().unwrap_or(Some(c))).collect();
        self.made(&translated)
    }

    /// `string-join()` (functions, 7.4.2).
    fn join(self, value: Value<'c>, between: Value<'c>) -> Result<Value<'c>, Failure> {
        let between = self.one_string(between)?;
        let mut whole = String::new();
        for (index, atom) in self.atoms(value)?.into_iter().enumerate() {
            let text = atom.as_text().ok_or_else(wrong_type)?;
            self.budget.steps(1 + text.len() + between.len())?;
            if index > 0 {
                whole.push_str(&between);
            }
            whole.push_str(text);
        }
        Ok(Value::text(self.normal(Cow::Owned(whole))?))
    }

    // ---- numbers (4.4) ----------------------------------------------------------------

    /// `number()`. In XPath 2.0 a text is read as an `xs:double`, which may
    /// have an exponent (functions, 14.1.1).
    fn to_number(self, value: Value<'c>) -> Result<Value<'c>, Failure> {
        let number = if !self.is_later() {
            self.number(value)?
        } else {
            match self.atom(value)? {
                None => f64::NAN,
                Some(Atom::Boolean(value)) => f64::from(u8::from(value)),
                Some(atom) => match atom.as_text() {
                    Some(text) => self.cast_to_double(text).or_else(|failure| match failure {
                        Failure::Indeterminate(_) => Ok(f64::NAN),
                        stopped => Err(stopped),
                    })?,
                    None => atom.as_double().unwrap_or(f64::NAN),
                },
            }
        };
        Ok(Value::One(Atom::Double(number)))
    }

    /// The values of a sequence, one with no type as a double (functions, 15.4).
    fn numbers(self, value: Value<'c>) -> Result<Vec<Atom<'c>>, Failure> {
        let mut atoms = self.atoms(value)?;
        for atom in &mut atoms {
            if let Atom::Untyped(text) = atom {
                *atom = Atom::Double(self.cast_to_double(text)?);
            }
        }
        Ok(atoms)
    }

    fn sum(self, value: Value<'c>) -> Result<Value<'c>, Failure> {
        if self.is_later() {
            let mut sum = Atom::Integer(0);
            for (index, number) in self.numbers(value)?.into_iter().enumerate() {
                let number = number.number()?;
                // Negative zero is lost when it is added to zero.
                sum = if index == 0 { number } else { self.calculate(Operator::Add, &sum, &number)? };
            }
            return Ok(Value::One(sum));
        }
        let Value::Nodes(nodes) = value else { return Err(wrong_type()) };
        let mut sum = 0.0;
        for node in nodes {
            sum += self.number(Value::text(self.text_of(node)?))?;
        }
        Ok(Value::One(Atom::Double(sum)))
    }

    /// `avg()` (functions, 15.4.2).
    fn average(self, value: Value<'c>) -> Result<Value<'c>, Failure> {
        let numbers = self.numbers(value)?;
        if numbers.is_empty() {
            return Ok(Value::NOTHING);
        }
        let count = Atom::Integer(i64::try_from(numbers.len()).unwrap_or(i64::MAX));
        let mut sum = Atom::Integer(0);
        for number in numbers {
            sum = self.calculate(Operator::Add, &sum, &number.number()?)?;
        }
        self.calculate(Operator::Divide, &sum, &count).map(Value::One)
    }

    /// `max()` and `min()` (functions, 15.4.3 and 15.4.4): NaN when any is.
    fn extreme(self, value: Value<'c>, wanted: Ordering) -> Result<Value<'c>, Failure> {
        let mut atoms = self.numbers(value)?.into_iter();
        let Some(mut found) = atoms.next() else { return Ok(Value::NOTHING) };
        // The result is of the widest type of them all.
        let widen = |found: &mut Atom<'c>, other: &Atom<'c>| match (&*found, other) {
            (Atom::Integer(_) | Atom::Decimal(_), Atom::Double(_)) => {
                *found = Atom::Double(found.as_double().unwrap_or(f64::NAN));
            }
            (Atom::Integer(number), Atom::Decimal(_)) => *found = Atom::Decimal(Decimal::from(*number)),
            _ => {}
        };
        let mut any_nan = found.is_nan();
        for mut other in atoms {
            any_nan |= other.is_nan();
            widen(&mut found, &other);
            widen(&mut other, &found);
            if self.compare_atoms(&other, &found)? == Some(wanted) {
                found = other;
            }
        }
        Ok(Value::One(if any_nan { Atom::Double(f64::NAN) } else { found }))
    }

    fn rounded(self, function: Function, value: Value<'c>) -> Result<Value<'c>, Failure> {
        let double = |number: f64| match function {
            Function::Floor => number.floor(),
            Function::Ceiling => number.ceil(),
            Function::Round => round(number),
            _ => number.abs(),
        };
        if !self.is_later() {
            return Ok(Value::One(Atom::Double(double(self.number(value)?))));
        }
        let Some(number) = self.operand(value)? else { return Ok(Value::NOTHING) };
        Ok(Value::One(match number {
            Atom::Double(number) => Atom::Double(double(number)),
            Atom::Decimal(number) => Atom::Decimal(match function {
                Function::Floor => number.floor(),
                Function::Ceiling => number.ceiling(),
                Function::Round => number.round(),
                _ if number.is_negative() => number.negative(),
                _ => number,
            }),
            Atom::Integer(number) if function == Function::Abs => {
                Atom::Integer(number.checked_abs().ok_or_else(|| wrong("an XPath number too large"))?)
            }
            integer => integer,
        }))
    }

    // ---- sequences of XPath 2.0 (functions, 15.1) ---------------------------------------

    /// `distinct-values()`, where NaN equals itself and what cannot be compared
    /// is not equal.
    fn distinct(self, value: Value<'c>) -> Result<Value<'c>, Failure> {
        let mut texts: HashSet<Cow<'c, str>> = HashSet::new();
        let mut others: Vec<Atom<'c>> = Vec::new();
        let mut kept = Vec::new();
        for atom in self.atoms(value)? {
            self.budget.steps(ITEM)?;
            let is_new = if let Some(text) = atom.as_text() {
                self.budget.steps(ITEM + text.len())?;
                texts.insert(text.clone())
            } else {
                let mut is_new = true;
                for other in &others {
                    is_new &= !(self.equals(&atom, other)? || atom.is_nan() && other.is_nan());
                }
                if is_new {
                    others.push(atom.clone());
                }
                is_new
            };
            if is_new {
                kept.push(atom);
            }
        }
        self.sequence_of(kept)
    }

    /// Whether two values are equal, `false` when they cannot be compared.
    fn equals(self, first: &Atom<'c>, second: &Atom<'c>) -> Result<bool, BudgetExceeded> {
        match self.compare_atoms(first, second) {
            Ok(order) => Ok(order == Some(Ordering::Equal)),
            Err(failure) => failure.status().map(|_| false),
        }
    }

    fn index_of(self, value: Value<'c>, wanted: Value<'c>) -> Result<Value<'c>, Failure> {
        let wanted = self.atom(wanted)?.ok_or_else(|| wrong("nothing where XPath 2.0 needs a value"))?;
        let mut found = Vec::new();
        for (atom, position) in self.atoms(value)?.iter().zip(1..) {
            if self.equals(atom, &wanted)? {
                found.push(Atom::Integer(position));
            }
        }
        self.sequence_of(found)
    }

    /// `subsequence()`, which counts as `substring()` does.
    fn subsequence(self, arguments: &[Expr], focus: Focus<'_, 'c>) -> Result<Value<'c>, Failure> {
        let value = |at: usize| self.value(&arguments[at], focus);
        let sequence = value(0)?;
        let start = round(self.one_double(value(1)?)?);
        let end = if arguments.len() > 2 { start + round(self.one_double(value(2)?)?) } else { f64::INFINITY };
        self.budget.steps(ITEM * sequence.len())?;
        let is_taken = |position: f64| position >= start && (arguments.len() == 2 || position < end);
        let items = sequence.into_items().into_iter().zip(1_u32..);
        let items = items.filter(|(_, position)| is_taken(f64::from(*position)));
        Ok(Value::from_items(items.map(|(item, _)| item).collect()))
    }
}

impl Atom<'_> {
    fn is_nan(&self) -> bool {
        matches!(self, Atom::Double(number) if number.is_nan())
    }

    /// The value, when it is a number.
    fn number(self) -> Result<Self, Failure> {
        match self {
            Atom::Boolean(_) | Atom::String(_) | Atom::Untyped(_) => Err(wrong_type()),
            number => Ok(number),
        }
    }
}
