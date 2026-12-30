//! Evaluates expressions over content. The paths are in `axes`, and the operators
//! in `operate`. Every loop charges the budget in proportion to the time and memory
//! that it takes.

use std::borrow::Cow;

use super::number::{read_double, write_double, write_later_double};
use super::syntax::{Comparison, Expr, Operator, Predicate, Version};
use super::value::{Atom, ITEM, Item, NODE, Value};
use crate::budget::Budget;
use crate::content::{Content, Kind};
use crate::error::{BudgetExceeded, Failure, Status};
use crate::text::Text;
use crate::value::Value as Typed;

/// The context in which an expression is evaluated (XPath 1.0, section 1).
#[derive(Clone, Copy)]
pub(super) struct Focus<'v, 'c> {
    pub node: usize,
    /// The context item if it isn't a node, which only XPath 2.0 allows. `node`
    /// then has no meaning.
    pub atom: Option<&'v Atom<'c>>,
    pub position: usize,
    pub size: usize,
    pub variables: Option<&'v Variable<'v, 'c>>,
}

/// The value of an XPath 2.0 variable, with a link to the variable that was bound
/// before it.
pub(super) struct Variable<'v, 'c> {
    value: Value<'c>,
    outer: Option<&'v Variable<'v, 'c>>,
}

#[derive(Clone, Copy)]
pub(super) struct Engine<'c> {
    pub content: &'c Content,
    pub budget: &'c Budget,
    pub version: Version,
}

/// Returns an XPath 2.0 error, which makes the element "Indeterminate" with a
/// processing error (core spec, section 6). XPath 1.0 has no such errors.
pub(super) fn wrong(message: &'static str) -> Failure {
    Status::processing(message).into()
}

/// `XPTY0004`.
pub(super) fn wrong_type() -> Failure {
    wrong("an XPath operation on a value of the wrong type")
}

/// `XPTY0019` and `XPTY0020`.
fn no_node() -> Failure {
    wrong("an XPath step from what is no node")
}

pub(super) fn too_large() -> Failure {
    wrong("an XPath number too large")
}

// ---- expressions ------------------------------------------------------------

impl<'c> Engine<'c> {
    pub fn is_later(self) -> bool {
        self.version == Version::Two
    }

    /// Returns the value of any expression. Each kind of expression has its own
    /// function, so that this recursive function uses little of the stack.
    pub fn value(self, expression: &Expr, focus: Focus<'_, 'c>) -> Result<Value<'c>, Failure> {
        self.budget.step()?;
        match expression {
            Expr::Path(path) => match focus.atom {
                // An absolute path also needs a node as its context item (XPath
                // 2.0, 3.2).
                Some(_) => Err(no_node()),
                None => self.path(path, focus).map(Value::Nodes),
            },
            Expr::Through(first, later) => self.through(first, later, focus),
            Expr::Filter(expression, predicates) => self.filter(expression, predicates, focus),
            Expr::Union(operands) => self.union(operands, focus),
            Expr::Or(operands) => self.any(operands, true, focus),
            Expr::And(operands) => self.any(operands, false, focus),
            Expr::Chain(first, others) => self.chain(first, others, focus),
            Expr::Negative(operand) => self.signed(operand, true, focus),
            Expr::Positive(operand) => self.signed(operand, false, focus),
            Expr::Call(function, arguments) => self.call(*function, arguments, focus),
            Expr::Text(text) => {
                self.budget.text(text)?;
                Ok(Value::text(text.as_str().to_owned()))
            }
            Expr::Double(number) => Ok(Value::One(Atom::Double(*number))),
            Expr::Integer(number) => Ok(Value::One(Atom::Integer(*number))),
            Expr::Decimal(number) => Ok(Value::One(Atom::Decimal(**number))),
            Expr::Item => self.item(focus),
            Expr::Variable(number) => self.variable(*number, focus),
            Expr::Sequence(items) => self.sequence(items, focus),
            Expr::If(parts) => {
                let [condition, first, second] = &**parts;
                let holds = self.condition(condition, focus)?;
                self.value(if holds { first } else { second }, focus)
            }
            Expr::For(parts) => self.each(&parts[0], &parts[1], focus),
            Expr::Some(parts) => self.quantified(&parts[0], &parts[1], true, focus),
            Expr::Every(parts) => self.quantified(&parts[0], &parts[1], false, focus),
        }
    }

    /// Returns the boolean value of an expression, converted as an operand of `and`
    /// is.
    pub fn condition(self, expression: &Expr, focus: Focus<'_, 'c>) -> Result<bool, Failure> {
        let value = self.value(expression, focus)?;
        self.truth(&value)
    }

    /// Evaluates `or` if `wanted` is true, and `and` if it's false. The operands
    /// after the one that decides the result aren't evaluated (XPath 1.0, 3.4).
    /// XPath 2.0 allows this too (3.6).
    fn any(self, operands: &[Expr], wanted: bool, focus: Focus<'_, 'c>) -> Result<Value<'c>, Failure> {
        for operand in operands {
            if self.condition(operand, focus)? == wanted {
                return Ok(Value::boolean(wanted));
            }
        }
        Ok(Value::boolean(!wanted))
    }

    pub fn item(self, focus: Focus<'_, 'c>) -> Result<Value<'c>, Failure> {
        match focus.atom {
            Some(atom) => self.copied(atom).map(Value::One),
            None => Ok(Value::Nodes(vec![focus.node])),
        }
    }

    /// Copies a value, and charges the budget if its text must be copied too.
    fn copied(self, atom: &Atom<'c>) -> Result<Atom<'c>, Failure> {
        if let Some(Cow::Owned(text)) = atom.as_text() {
            self.budget.text(text)?;
        }
        Ok(atom.clone())
    }

    fn variable(self, number: usize, focus: Focus<'_, 'c>) -> Result<Value<'c>, Failure> {
        let mut variable = focus.variables;
        for _ in 0..number {
            variable = variable.and_then(|variable| variable.outer);
        }
        match variable.map(|variable| &variable.value) {
            Some(Value::One(atom)) => self.copied(atom).map(Value::One),
            // The value of a variable is one item, because only `for`, `some`, and
            // `every` bind variables. This is a list of one node.
            Some(value) => Ok(value.clone()),
            None => Err(wrong("an XPath variable with no value")),
        }
    }

    /// Appends the items of `more` to `items`.
    fn append(self, items: &mut Vec<Item<'c>>, more: Value<'c>) -> Result<(), BudgetExceeded> {
        self.budget.steps(ITEM * more.len())?;
        items.extend(more.into_items());
        Ok(())
    }

    fn sequence(self, expressions: &[Expr], focus: Focus<'_, 'c>) -> Result<Value<'c>, Failure> {
        let mut items = Vec::new();
        for expression in expressions {
            let more = self.value(expression, focus)?;
            self.append(&mut items, more)?;
        }
        Ok(Value::from_items(items))
    }

    /// Calls `each` for the items of an expression, with each bound to a variable.
    /// Stops when `each` returns false.
    fn bind(
        self,
        through: &Expr,
        focus: Focus<'_, 'c>,
        mut each: impl FnMut(Focus<'_, 'c>) -> Result<bool, Failure>,
    ) -> Result<(), Failure> {
        let value = self.value(through, focus)?;
        self.budget.steps(ITEM * value.len())?;
        for item in value.into_items() {
            let value = match item {
                Item::Node(node) => Value::Nodes(vec![node]),
                Item::Atom(atom) => Value::One(atom),
            };
            let variable = Variable { value, outer: focus.variables };
            if !each(Focus { variables: Some(&variable), ..focus })? {
                break;
            }
        }
        Ok(())
    }

    fn each(self, through: &Expr, made: &Expr, focus: Focus<'_, 'c>) -> Result<Value<'c>, Failure> {
        let mut items = Vec::new();
        self.bind(through, focus, |focus| {
            let more = self.value(made, focus)?;
            self.append(&mut items, more)?;
            Ok(true)
        })?;
        Ok(Value::from_items(items))
    }

    fn quantified(self, through: &Expr, test: &Expr, wanted: bool, focus: Focus<'_, 'c>) -> Result<Value<'c>, Failure> {
        let mut found = false;
        self.bind(through, focus, |focus| {
            found = self.condition(test, focus)? == wanted;
            Ok(!found)
        })?;
        Ok(Value::boolean(found == wanted))
    }

    /// Evaluates an expression that must return only nodes.
    pub fn nodes(self, expression: &Expr, focus: Focus<'_, 'c>) -> Result<Vec<usize>, Failure> {
        match self.value(expression, focus)? {
            Value::Nodes(nodes) => Ok(nodes),
            _ => Err(wrong_type()),
        }
    }

    fn union(self, operands: &[Expr], focus: Focus<'_, 'c>) -> Result<Value<'c>, Failure> {
        let mut nodes = Vec::new();
        for operand in operands {
            let more = self.nodes(operand, focus)?;
            self.budget.steps(NODE * more.len())?;
            nodes.extend(more);
        }
        self.sort(&mut nodes)?;
        Ok(Value::Nodes(nodes))
    }

    /// Evaluates an expression and then the parts after it, each of which follows a
    /// `/`. If a part returns an empty sequence, the rest isn't evaluated. If it
    /// returns anything other than nodes and another part follows, that's an error.
    fn through(self, first: &Expr, later: &[Expr], focus: Focus<'_, 'c>) -> Result<Value<'c>, Failure> {
        let mut value = self.value(first, focus)?;
        for next in later {
            let Value::Nodes(mut nodes) = value else { return Err(no_node()) };
            if nodes.is_empty() {
                return Ok(Value::NOTHING);
            }
            // An absolute path is evaluated for each node below, like any other
            // expression.
            if let Expr::Path(path) = next
                && !path.absolute
            {
                self.sort(&mut nodes)?;
                value = Value::Nodes(self.steps(&path.steps, &nodes, focus)?);
                continue;
            }
            // XPath 2.0, 3.2: the results must be all nodes, or all other values.
            let mut items = Vec::new();
            for (index, &node) in nodes.iter().enumerate() {
                let here = Focus { node, atom: None, position: index + 1, size: nodes.len(), ..focus };
                let more = self.value(next, here)?;
                self.append(&mut items, more)?;
            }
            let is_node = |item: &Item<'_>| matches!(item, Item::Node(_));
            if items.iter().any(is_node) && !items.iter().all(is_node) {
                return Err(wrong("an XPath path to both nodes and other values"));
            }
            value = Value::from_items(items);
            if let Value::Nodes(nodes) = &mut value {
                self.sort(nodes)?;
            }
        }
        Ok(value)
    }

    /// Evaluates an expression and applies its predicates in turn, until no item is
    /// left.
    fn filter(self, expression: &Expr, predicates: &[Predicate], focus: Focus<'_, 'c>) -> Result<Value<'c>, Failure> {
        let mut value = self.value(expression, focus)?;
        for predicate in predicates {
            if value.len() == 0 {
                return Ok(Value::NOTHING);
            }
            if let Value::Nodes(nodes) = &value {
                value = Value::Nodes(self.keep(predicate, nodes, focus)?);
                continue;
            }
            let items = value.into_items();
            self.budget.steps(ITEM * items.len())?;
            let size = items.len();
            let mut kept = Vec::new();
            for (index, item) in items.into_iter().enumerate() {
                let (node, atom) = match &item {
                    Item::Node(node) => (*node, None),
                    Item::Atom(atom) => (0, Some(atom)),
                };
                let here = Focus { node, atom, position: index + 1, size, ..focus };
                let keep = match predicate {
                    Predicate::Position(position) => index + 1 == *position,
                    Predicate::Holds(expression) => self.is_kept(expression, here)?,
                    Predicate::Exists(_) | Predicate::Equals(..) if atom.is_some() => return Err(no_node()),
                    Predicate::Exists(path) => !self.path(path, here)?.is_empty(),
                    Predicate::Equals(path, literal) => {
                        let mut equal = false;
                        for selected in self.path(path, here)? {
                            equal = equal || self.says(selected, literal)?;
                        }
                        equal
                    }
                };
                if keep {
                    kept.push(item);
                }
            }
            value = Value::from_items(kept);
        }
        Ok(value)
    }

    fn chain(self, first: &Expr, others: &[(Operator, Expr)], focus: Focus<'_, 'c>) -> Result<Value<'c>, Failure> {
        let mut value = self.value(first, focus)?;
        for (operator, other) in others {
            let other = self.value(other, focus)?;
            self.budget.step()?;
            let comparison = match operator {
                Operator::Equal => Comparison::Equal,
                Operator::NotEqual => Comparison::NotEqual,
                Operator::Less => Comparison::Less,
                Operator::LessOrEqual => Comparison::LessOrEqual,
                Operator::Greater => Comparison::Greater,
                Operator::GreaterOrEqual => Comparison::GreaterOrEqual,
                Operator::Value(comparison) => {
                    value = self.compare_values(*comparison, value, other)?;
                    continue;
                }
                Operator::Is | Operator::Before | Operator::After => {
                    value = self.compare_nodes(*operator, value, other)?;
                    continue;
                }
                Operator::Intersect | Operator::Except => {
                    value = self.common(value, other, *operator == Operator::Intersect)?;
                    continue;
                }
                Operator::To => {
                    value = self.range(value, other)?;
                    continue;
                }
                _ => {
                    value = self.arithmetic(*operator, value, other)?;
                    continue;
                }
            };
            value = Value::boolean(if self.is_later() {
                self.compare_any(comparison, value, other)?
            } else {
                self.compare(comparison, value, other)?
            });
        }
        Ok(value)
    }

    // ---- conversions ----------------------------------------------------------

    /// Returns the string value of a node, borrowed if the text is in one piece and
    /// already normalized.
    pub fn text_of(self, node: usize) -> Result<Cow<'c, str>, BudgetExceeded> {
        self.count_texts(node)?;
        let mut pieces = self.content.texts(node);
        let Some(first) = pieces.next() else { return Ok(Cow::Borrowed("")) };
        let Some(second) = pieces.next() else {
            self.budget.bytes(first.len())?;
            return self.normal(Cow::Borrowed(first));
        };
        let mut whole = String::new();
        for piece in [first, second].into_iter().chain(pieces) {
            self.budget.steps(1 + piece.len() / 2)?;
            whole.push_str(piece);
        }
        self.normal(Cow::Owned(whole))
    }

    /// Returns a text in Unicode Normalization Form C, which every operation needs
    /// (core spec 7.1.1).
    pub fn normal(self, text: Cow<'c, str>) -> Result<Cow<'c, str>, BudgetExceeded> {
        if text.is_ascii() {
            return Ok(text);
        }
        self.budget.steps(2 * text.len())?;
        let normal = Text::new(&text);
        let normal = normal.compared();
        Ok(if *normal == *text { text } else { Cow::Owned(normal.as_str().to_owned()) })
    }

    /// Returns the atomic value of a node, which XPath 2.0 uses where a value is
    /// needed (2.4.2). Without a schema, the value is untyped, except for the nodes
    /// whose value is always a string (data model, 6.4 to 6.6).
    fn atom_of(self, node: usize) -> Result<Atom<'c>, BudgetExceeded> {
        let text = self.text_of(node)?;
        let is_string = matches!(
            self.content.nodes.get(node).map(|node| &node.kind),
            None | Some(Kind::Comment(_) | Kind::Instruction(..))
        );
        Ok(if is_string { Atom::String(text) } else { Atom::Untyped(text) })
    }

    /// Returns the items of a sequence as atomic values, with each node converted
    /// to its value (XPath 2.0, 2.4.2).
    pub fn atoms(self, value: Value<'c>) -> Result<Vec<Atom<'c>>, Failure> {
        if let Value::One(atom) = value {
            return Ok(vec![atom]);
        }
        self.budget.steps(ITEM * value.len())?;
        let mut atoms = Vec::with_capacity(value.len());
        for item in value.into_items() {
            atoms.push(match item {
                Item::Node(node) => self.atom_of(node)?,
                Item::Atom(atom) => atom,
            });
        }
        Ok(atoms)
    }

    /// Returns the atomic value of a sequence of one item, or `None` if the
    /// sequence is empty. More than one item is an error.
    pub fn atom(self, value: Value<'c>) -> Result<Option<Atom<'c>>, Failure> {
        match value {
            Value::One(atom) => Ok(Some(atom)),
            Value::Nodes(nodes) => match nodes[..] {
                [] => Ok(None),
                [node] => Ok(Some(self.atom_of(node)?)),
                _ => Err(wrong("several values where XPath 2.0 takes one")),
            },
            Value::Items(_) => Err(wrong("several values where XPath 2.0 takes one")),
        }
    }

    /// Converts a value to a boolean, by `boolean()` (XPath 1.0, 4.3) or by the
    /// effective boolean value of XPath 2.0 (2.4.3).
    pub fn truth(self, value: &Value<'c>) -> Result<bool, Failure> {
        match value {
            Value::Nodes(nodes) => Ok(!nodes.is_empty()),
            Value::One(Atom::Boolean(value)) => Ok(*value),
            Value::One(atom) => Ok(match atom.as_text() {
                Some(text) => !text.is_empty(),
                // A number is false if it's zero or NaN.
                None => atom.as_double().is_some_and(|number| number != 0.0 && !number.is_nan()),
            }),
            Value::Items(items) if matches!(items.first(), Some(Item::Node(_))) => Ok(true),
            Value::Items(_) => Err(wrong("several values are neither true nor false")),
        }
    }

    /// Returns the text of an atomic value. The two versions only differ in how
    /// they write a double.
    pub fn atom_text(self, atom: Atom<'c>) -> Result<Cow<'c, str>, BudgetExceeded> {
        let text = match atom {
            Atom::String(text) | Atom::Untyped(text) => return Ok(text),
            Atom::Boolean(value) => return Ok(Cow::Borrowed(if value { "true" } else { "false" })),
            Atom::Double(number) if self.is_later() => write_later_double(number),
            Atom::Double(number) => write_double(number),
            Atom::Integer(number) => number.to_string(),
            Atom::Decimal(number) => number.to_string(),
        };
        self.budget.steps(16 + text.len())?;
        Ok(Cow::Owned(text))
    }

    /// Implements `string()`. XPath 1.0 uses the first of several nodes (4.2). In
    /// XPath 2.0, more than one item is an error (functions, 2.3).
    pub fn text(self, value: Value<'c>) -> Result<Cow<'c, str>, Failure> {
        match value {
            Value::Nodes(nodes) => match nodes[..] {
                [] => Ok(Cow::Borrowed("")),
                [_, _, ..] if self.is_later() => Err(wrong("several values where XPath 2.0 takes one")),
                [first, ..] => Ok(self.text_of(first)?),
            },
            Value::One(atom) => Ok(self.atom_text(atom)?),
            Value::Items(_) => Err(wrong("several values where XPath 2.0 takes one")),
        }
    }

    /// Parses a number from a text (XPath 1.0, 4.4).
    pub fn number_of(self, text: &str) -> Result<f64, BudgetExceeded> {
        self.budget.steps(1 + text.len() / 4)?;
        Ok(read_double(text))
    }

    /// Implements `number()` of XPath 1.0 (4.4).
    pub fn number(self, value: Value<'c>) -> Result<f64, Failure> {
        match value {
            Value::One(Atom::Double(number)) => Ok(number),
            Value::One(Atom::Boolean(value)) => Ok(f64::from(u8::from(value))),
            value => Ok(self.number_of(&self.text(value)?)?),
        }
    }

    /// Converts an untyped value to a double, where XPath 2.0 needs a number.
    pub fn cast_to_double(self, text: &str) -> Result<f64, Failure> {
        self.budget.steps(1 + text.len() / 4)?;
        match Typed::parse(crate::DataType::Double, text) {
            Ok(Typed::Double(number)) => Ok(number),
            _ => Err(wrong("a text that is no number where XPath 2.0 needs one")),
        }
    }

    /// Returns an operand of XPath 2.0 arithmetic, or `None` if the value is empty
    /// (XPath 2.0, 3.4). A boolean or a string is an error.
    pub fn operand(self, value: Value<'c>) -> Result<Option<Atom<'c>>, Failure> {
        match self.cast(value)? {
            Some(Atom::Boolean(_) | Atom::String(_)) => Err(wrong_type()),
            other => Ok(other),
        }
    }

    /// Does the same as `operand`, but accepts a value of any type.
    pub fn cast(self, value: Value<'c>) -> Result<Option<Atom<'c>>, Failure> {
        match self.atom(value)? {
            Some(Atom::Untyped(text)) => Ok(Some(Atom::Double(self.cast_to_double(&text)?))),
            other => Ok(other),
        }
    }
}
