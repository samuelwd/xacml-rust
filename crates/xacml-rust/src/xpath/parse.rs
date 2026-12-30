//! Parses expressions: XPath 1.0, sections 2 and 3, and the parts of XPath 2.0 that
//! this engine supports. Unsupported syntax and some type errors are refused here.
//! Other errors, such as a division by zero in XPath 2.0, occur in the evaluation.

use super::number::Decimal;
use super::syntax::{
    AXES, Axis, Comparison, Expr, FUNCTION_NAMESPACE, FUNCTIONS, Function, LATER_FUNCTIONS, LATER_TESTS, Operator,
    Path, Predicate, Step, Test, Type, Version,
};
use crate::error::quoted;
use crate::names::Parts;
use crate::text::Text;
use crate::value::{SPACE, trim};

/// The deepest nesting of parentheses, predicates, arguments, and bound variables.
const MAX_NESTING: usize = 8;
/// The longest expression that is accepted, in bytes. A step compares a name or
/// text from the expression, so this also limits the cost of one step.
const MAX_LENGTH: usize = 4096;

/// An expression and the type of its value.
type Typed = (Expr, Type);

pub(super) struct Parser<'a> {
    rest: &'a str,
    version: Version,
    namespaces: &'a mut dyn FnMut(&str) -> Option<Text>,
    parts: &'a mut Parts,
    nesting: usize,
    /// The variables in scope, with the one bound last at the end.
    variables: Vec<(Option<Text>, &'a str)>,
    /// The type of the context item `.` at this place.
    item: Type,
}

fn may_start_a_name(c: char) -> bool {
    // XML 1.0, production 4, without the colon.
    matches!(c, 'A'..='Z' | '_' | 'a'..='z' | '\u{c0}'..='\u{d6}' | '\u{d8}'..='\u{f6}' | '\u{f8}'..='\u{2ff}'
        | '\u{370}'..='\u{37d}' | '\u{37f}'..='\u{1fff}' | '\u{200c}'..='\u{200d}' | '\u{2070}'..='\u{218f}'
        | '\u{2c00}'..='\u{2fef}' | '\u{3001}'..='\u{d7ff}' | '\u{f900}'..='\u{fdcf}' | '\u{fdf0}'..='\u{fffd}'
        | '\u{10000}'..='\u{effff}')
}

fn may_be_in_a_name(c: char) -> bool {
    may_start_a_name(c)
        || matches!(c, '-' | '.' | '0'..='9' | '\u{b7}' | '\u{300}'..='\u{36f}' | '\u{203f}'..='\u{2040}')
}

/// Returns the name without a colon at the start of a text (Names in XML 1.0), or
/// `None` if there is none.
fn leading_name(text: &str) -> Option<&str> {
    text.starts_with(may_start_a_name).then(|| &text[..text.find(|c| !may_be_in_a_name(c)).unwrap_or(text.len())])
}

/// Returns whether the whole text is a name without a colon.
pub(crate) fn is_name(text: &str) -> bool {
    leading_name(text).is_some_and(|name| name.len() == text.len())
}

impl<'a> Parser<'a> {
    /// Parses a whole expression. `namespaces` returns the namespace of a prefix at
    /// the place of the expression.
    pub fn read(
        text: &'a str,
        version: Version,
        namespaces: &'a mut dyn FnMut(&str) -> Option<Text>,
        parts: &'a mut Parts,
    ) -> Result<Typed, String> {
        if text.len() > MAX_LENGTH {
            return Err(format!("an XPath longer than {MAX_LENGTH} bytes"));
        }
        let rest = trim(text);
        // The context item is a node: the document, or a node that a selector
        // names.
        let mut parser =
            Parser { rest, version, namespaces, parts, nesting: 0, variables: Vec::new(), item: Type::Nodes };
        let expression = parser.sequence()?;
        parser.space();
        match parser.rest {
            "" => Ok(expression),
            rest => Err(format!("the XPath {} is not supported from {}", quoted(text), quoted(rest))),
        }
    }

    // ---- tokens (XPath 1.0, 3.7) --------------------------------------------

    fn is_later(&self) -> bool {
        self.version == Version::Two
    }

    /// Skips white space, and in XPath 2.0 also comments, which can be nested
    /// (2.6).
    fn space(&mut self) {
        // A fast path: this method is called before every possible token, and
        // mostly there is no space.
        if self.rest.as_bytes().first().is_some_and(|&next| next > b' ' && next != b'(') {
            return;
        }
        loop {
            self.rest = self.rest.trim_start_matches(SPACE);
            if !self.is_later() || !self.rest.starts_with("(:") {
                return;
            }
            let mut open = 0_usize;
            let mut at = 0;
            let bytes = self.rest.as_bytes();
            let end = loop {
                match bytes.get(at..at + 2) {
                    Some(b"(:") => (open, at) = (open + 1, at + 2),
                    Some(b":)") => (open, at) = (open - 1, at + 2),
                    Some(_) => at += 1,
                    // The comment has no end. Leaving it unread makes the next
                    // token an error.
                    None => return,
                }
                if open == 0 {
                    break at;
                }
            };
            self.rest = &self.rest[end..];
        }
    }

    /// Skips white space, and returns whether the text continues with `token`. This
    /// is also true if `token` is only the start of a longer token, as `<` is of
    /// `<=`.
    fn sees(&mut self, token: &str) -> bool {
        self.space();
        self.rest.starts_with(token)
    }

    fn take(&mut self, token: &str) -> bool {
        let sees = self.sees(token);
        if sees {
            self.rest = &self.rest[token.len()..];
        }
        sees
    }

    fn expect(&mut self, token: &str) -> Result<(), String> {
        if self.take(token) {
            return Ok(());
        }
        Err(format!("the XPath has {} where {token} is expected", self.found()))
    }

    /// Describes what comes next, for an error message.
    fn found(&self) -> String {
        if self.rest.is_empty() { "its end".into() } else { quoted(self.rest) }
    }

    /// Returns the name that comes next, without reading past it.
    fn word(&mut self) -> Option<&'a str> {
        self.space();
        leading_name(self.rest)
    }

    /// Reads `word` if it comes next. Only for a place where an operator is
    /// expected: "an NCName must be recognized as an OperatorName" there.
    fn take_word(&mut self, word: &str) -> bool {
        let sees = self.word() == Some(word);
        if sees {
            self.rest = &self.rest[word.len()..];
        }
        sees
    }

    /// Returns whether `token` follows `word`, with or without white space between
    /// them. `word` must come next.
    fn sees_after(&mut self, word: &str, token: &str) -> bool {
        let before = self.rest;
        self.rest = &before[word.len()..];
        let sees = self.sees(token);
        self.rest = before;
        sees
    }

    /// Reads the first of these operators that comes next, in the order of
    /// `operators`.
    fn operator(&mut self, operators: &[(&str, Operator)]) -> Option<Operator> {
        let word = self.word();
        if matches!(self.rest.as_bytes().first(), None | Some(b')' | b']' | b',')) {
            return None;
        }
        let (token, operator) = *operators.iter().find(|(token, _)| match word {
            Some(word) => *token == word,
            None => self.rest.starts_with(token),
        })?;
        self.rest = &self.rest[token.len()..];
        Some(operator)
    }

    /// Counts one part of the expression, and fails if there are too many.
    fn count(&mut self) -> Result<(), String> {
        self.parts.take().ok_or_else(|| "an XPath with too many steps".into())
    }

    /// Parses something nested, and fails if the nesting is too deep.
    fn within<T>(&mut self, read: impl FnOnce(&mut Self) -> Result<T, String>) -> Result<T, String> {
        self.nesting += 1;
        if self.nesting > MAX_NESTING {
            return Err("an XPath nested too deep".into());
        }
        let found = read(self)?;
        self.nesting -= 1;
        Ok(found)
    }

    // ---- expressions (XPath 1.0, section 3) -----------------------------------

    /// Parses `Expr`. In XPath 2.0, it can be several expressions separated by
    /// commas (3.3.1).
    fn sequence(&mut self) -> Result<Typed, String> {
        let first = self.single()?;
        if !self.is_later() || !self.sees(",") {
            return Ok(first);
        }
        let mut all_nodes = first.1 == Type::Nodes;
        let mut items = vec![first.0];
        while self.take(",") {
            let (item, kind) = self.single()?;
            all_nodes &= kind == Type::Nodes;
            items.push(item);
        }
        items.shrink_to_fit();
        Ok((Expr::Sequence(items), if all_nodes { Type::Nodes } else { Type::Any }))
    }

    /// Parses `ExprSingle` of XPath 2.0, or `OrExpr` of XPath 1.0.
    fn single(&mut self) -> Result<Typed, String> {
        if self.is_later()
            && let Some(word) = self.word()
        {
            if word == "if" && self.sees_after(word, "(") {
                return self.within(Self::condition);
            }
            if matches!(word, "for" | "some" | "every") && self.sees_after(word, "$") {
                self.rest = &self.rest[word.len()..];
                return self.bound(word);
            }
        }
        self.or()
    }

    /// Parses `if (a) then b else c` (XPath 2.0, 3.8).
    fn condition(&mut self) -> Result<Typed, String> {
        self.count()?;
        self.rest = &self.rest["if".len()..];
        self.expect("(")?;
        let (condition, _) = self.sequence()?;
        self.expect(")")?;
        let mut branch = |word: &str| {
            if !self.take_word(word) {
                return Err(format!("the XPath has {} where {word} is expected", self.found()));
            }
            self.single()
        };
        let (first, second) = (branch("then")?, branch("else")?);
        let kind = if first.1 == second.1 { first.1 } else { Type::Any };
        Ok((Expr::If(Box::new([condition, first.0, second.0])), kind))
    }

    /// Parses the rest of `for $a in b, $c in d return e` (XPath 2.0, 3.7), or of
    /// `some` or `every` with `satisfies` (3.9). Each variable after a comma
    /// becomes an expression nested in the one before it.
    fn bound(&mut self, word: &str) -> Result<Typed, String> {
        self.within(|parser| {
            parser.count()?;
            parser.expect("$")?;
            let name = parser.variable_name()?;
            if !parser.take_word("in") {
                return Err(format!("the XPath has {} where in is expected", parser.found()));
            }
            let (through, _) = parser.single()?;
            parser.variables.push(name);
            let (made, kind) = if parser.take(",") {
                parser.bound(word)?
            } else {
                let next = if word == "for" { "return" } else { "satisfies" };
                if !parser.take_word(next) {
                    return Err(format!("the XPath has {} where {next} is expected", parser.found()));
                }
                parser.single()?
            };
            parser.variables.pop();
            let both = Box::new([through, made]);
            Ok(match word {
                // The sequence can be empty, and so can the result.
                "for" => (Expr::For(both), if kind == Type::Nodes { kind } else { Type::Any }),
                "some" => (Expr::Some(both), Type::Boolean),
                _ => (Expr::Every(both), Type::Boolean),
            })
        })
    }

    fn or(&mut self) -> Result<Typed, String> {
        let first = self.and()?;
        if self.word() != Some("or") {
            return Ok(first);
        }
        let mut operands = vec![first.0];
        while self.take_word("or") {
            self.count()?;
            operands.push(self.and()?.0);
        }
        operands.shrink_to_fit();
        Ok((Expr::Or(operands), Type::Boolean))
    }

    fn and(&mut self) -> Result<Typed, String> {
        let first = self.comparison()?;
        if self.word() != Some("and") {
            return Ok(first);
        }
        let mut operands = vec![first.0];
        while self.take_word("and") {
            self.count()?;
            operands.push(self.comparison()?.0);
        }
        operands.shrink_to_fit();
        Ok((Expr::And(operands), Type::Boolean))
    }

    /// Parses operands separated by operators of the same precedence.
    fn chain(
        &mut self,
        operators: &[(&str, Operator)],
        kind: Type,
        operand: fn(&mut Self) -> Result<Typed, String>,
    ) -> Result<Typed, String> {
        let first = operand(self)?;
        let Some(mut operator) = self.operator(operators) else { return Ok(first) };
        let mut others = Vec::new();
        loop {
            self.count()?;
            others.push((operator, operand(self)?.0));
            match self.operator(operators) {
                Some(next) => operator = next,
                None => break,
            }
        }
        others.shrink_to_fit();
        Ok((Expr::Chain(Box::new(first.0), others), kind))
    }

    fn comparison(&mut self) -> Result<Typed, String> {
        const EQUALITY: [(&str, Operator); 2] = [("=", Operator::Equal), ("!=", Operator::NotEqual)];
        const RELATION: [(&str, Operator); 4] = [
            ("<=", Operator::LessOrEqual),
            ("<", Operator::Less),
            (">=", Operator::GreaterOrEqual),
            (">", Operator::Greater),
        ];
        if !self.is_later() {
            return self
                .chain(&EQUALITY, Type::Boolean, |parser| parser.chain(&RELATION, Type::Boolean, Self::additive));
        }
        // XPath 2.0, 3.5: comparisons can't be chained without parentheses, as in
        // `1 = 1 = 1`.
        const NODES: [(&str, Operator); 3] = [("<<", Operator::Before), (">>", Operator::After), ("is", Operator::Is)];
        const VALUES: [(&str, Operator); 6] = [
            ("eq", Operator::Value(Comparison::Equal)),
            ("ne", Operator::Value(Comparison::NotEqual)),
            ("lt", Operator::Value(Comparison::Less)),
            ("le", Operator::Value(Comparison::LessOrEqual)),
            ("gt", Operator::Value(Comparison::Greater)),
            ("ge", Operator::Value(Comparison::GreaterOrEqual)),
        ];
        let first = self.range()?;
        let (operator, kind) = if let Some(operator) = self.operator(&NODES).or_else(|| self.operator(&VALUES)) {
            // The result is empty if an operand is empty.
            (operator, Type::Any)
        } else if let Some(operator) = self.operator(&EQUALITY).or_else(|| self.operator(&RELATION)) {
            (operator, Type::Boolean)
        } else {
            return Ok(first);
        };
        self.count()?;
        let second = self.range()?;
        Ok((Expr::Chain(Box::new(first.0), vec![(operator, second.0)]), kind))
    }

    /// Parses a range such as `1 to 3` (XPath 2.0, 3.3.1).
    fn range(&mut self) -> Result<Typed, String> {
        let first = self.additive()?;
        if !self.take_word("to") {
            return Ok(first);
        }
        self.count()?;
        let last = self.additive()?;
        Ok((Expr::Chain(Box::new(first.0), vec![(Operator::To, last.0)]), Type::Any))
    }

    /// Returns the type of an arithmetic result. In XPath 2.0, the result is empty
    /// if an operand is empty.
    fn sum_type(&self) -> Type {
        if self.is_later() { Type::Any } else { Type::Number }
    }

    fn additive(&mut self) -> Result<Typed, String> {
        self.chain(&[("+", Operator::Add), ("-", Operator::Subtract)], self.sum_type(), Self::multiplicative)
    }

    fn multiplicative(&mut self) -> Result<Typed, String> {
        const OPERATORS: [(&str, Operator); 4] = [
            ("*", Operator::Multiply),
            ("div", Operator::Divide),
            ("mod", Operator::Modulo),
            ("idiv", Operator::WholeDivide),
        ];
        let count = if self.is_later() { 4 } else { 3 };
        let operand = if self.is_later() { Self::union } else { Self::unary };
        self.chain(&OPERATORS[..count], self.sum_type(), operand)
    }

    /// Parses an operand with the signs before it. `-` binds more loosely than `|`
    /// in XPath 1.0 (3.5), and more tightly in XPath 2.0 (A.4), which also has `+`.
    fn unary(&mut self) -> Result<Typed, String> {
        let mut negative = false;
        let mut signs = 0;
        loop {
            if self.take("-") {
                negative = !negative;
            } else if !self.is_later() || !self.take("+") {
                break;
            }
            signs += 1;
        }
        let (operand, kind) = if self.is_later() { self.path()? } else { self.union()? };
        if signs == 0 {
            return Ok((operand, kind));
        }
        self.count()?;
        let operand = Box::new(operand);
        Ok((if negative { Expr::Negative(operand) } else { Expr::Positive(operand) }, self.sum_type()))
    }

    fn union(&mut self) -> Result<Typed, String> {
        let operand = if self.is_later() { Self::intersection } else { Self::path };
        let first = operand(self)?;
        let mut others = Vec::new();
        loop {
            // `||` is refused, because an operand must follow the first `|`. It's
            // an operator of later versions than 2.0.
            if !self.take("|") && !(self.is_later() && self.take_word("union")) {
                break;
            }
            self.count()?;
            others.push(operand(self)?);
        }
        if others.is_empty() {
            return Ok(first);
        }
        others.insert(0, first);
        let operands: Result<Vec<_>, _> = others.into_iter().map(|operand| self.nodes(operand, "|")).collect();
        Ok((Expr::Union(operands?), Type::Nodes))
    }

    /// Parses `intersect` and `except`, and refuses `instance of` and the similar
    /// operators that can follow their operands (XPath 2.0, 3.3.3 and 3.10).
    fn intersection(&mut self) -> Result<Typed, String> {
        const OPERATORS: [(&str, Operator); 2] = [("intersect", Operator::Intersect), ("except", Operator::Except)];
        let first = self.typed()?;
        let Some(mut operator) = self.operator(&OPERATORS) else { return Ok(first) };
        let first = self.nodes(first, "intersect")?;
        let mut others = Vec::new();
        loop {
            self.count()?;
            let operand = self.typed()?;
            others.push((operator, self.nodes(operand, "intersect")?));
            match self.operator(&OPERATORS) {
                Some(next) => operator = next,
                None => break,
            }
        }
        Ok((Expr::Chain(Box::new(first), others), Type::Nodes))
    }

    fn typed(&mut self) -> Result<Typed, String> {
        let operand = self.unary()?;
        match self.word() {
            Some(word @ ("instance" | "treat" | "castable" | "cast")) => {
                Err(format!("the XPath 2.0 operator {word} is not supported"))
            }
            _ => Ok(operand),
        }
    }

    /// Returns an operand that must select nodes. Refuses an operand that can't.
    fn nodes(&self, (operand, kind): Typed, what: &str) -> Result<Expr, String> {
        match kind {
            Type::Nodes => Ok(operand),
            // This only happens in XPath 2.0, where the evaluation checks the
            // value.
            Type::Any | Type::Values if self.is_later() => Ok(operand),
            _ => Err(format!("the XPath {what} needs nodes")),
        }
    }

    // ---- paths (XPath 1.0, section 2, and 3.3) --------------------------------

    /// Returns whether a primary expression comes next, and not a step.
    fn sees_primary(&mut self) -> bool {
        self.space();
        let mut bytes = self.rest.bytes();
        match bytes.next() {
            Some(b'(' | b'$' | b'"' | b'\'' | b'0'..=b'9') => true,
            Some(b'.') => bytes.next().is_some_and(|next| next.is_ascii_digit()),
            _ => {
                let Some(name) = leading_name(self.rest) else { return false };
                let mut whole = name;
                if let Some(local) = self.rest[name.len()..].strip_prefix(':').and_then(leading_name) {
                    whole = &self.rest[..name.len() + 1 + local.len()];
                }
                let is_test = matches!(name, "comment" | "text" | "processing-instruction" | "node");
                self.sees_after(whole, "(") && (!is_test || whole != name)
            }
        }
    }

    /// Returns whether a step comes next.
    fn sees_step(&mut self) -> bool {
        self.space();
        self.rest.starts_with(|c| matches!(c, '@' | '.' | '*') || may_start_a_name(c))
    }

    fn everywhere(&mut self) -> Result<Step, String> {
        self.count()?;
        Ok(Step { axis: Axis::DescendantOrSelf, test: Test::Node, predicates: Vec::new() })
    }

    fn path(&mut self) -> Result<Typed, String> {
        let mut steps = Vec::new();
        let mut absolute = false;
        if self.take("//") {
            steps.push(self.everywhere()?);
            absolute = true;
        } else if self.take("/") {
            absolute = true;
            if !self.sees_step() && !(self.is_later() && self.sees_primary()) {
                self.count()?;
                return Ok((Expr::Path(Path { absolute, steps }), Type::Nodes));
            }
        }
        // The parts before the steps that are being read: the first expression, and
        // the ones after it.
        let mut first: Option<Expr> = None;
        let mut later = Vec::new();
        let mut kind;
        loop {
            let is_start = first.is_none() && steps.is_empty() && !absolute;
            if (self.is_later() || is_start) && self.sees_primary() {
                let (primary, its_kind) = self.filtered()?;
                kind = its_kind;
                if is_start {
                    first = Some(primary);
                } else {
                    if !steps.is_empty() || first.is_none() {
                        Self::end_path(&mut first, &mut later, absolute, &mut steps);
                    }
                    if !matches!(kind, Type::Nodes | Type::Any) {
                        kind = Type::Values;
                    }
                    later.push(primary);
                }
            } else if is_start && self.item != Type::Nodes && self.sees_item() {
                self.count()?;
                self.rest = &self.rest[1..];
                let (item, its_kind) = self.with_predicates((Expr::Item, self.item))?;
                (first, kind) = (Some(item), its_kind);
            } else {
                steps.push(self.step()?);
                kind = Type::Nodes;
            }
            let below = self.sees("//");
            if !below && !self.sees("/") {
                break;
            }
            // Only nodes can have a step after them.
            if kind != Type::Nodes && (!matches!(kind, Type::Any | Type::Values) || !self.is_later()) {
                return Err("the XPath / needs nodes before it".into());
            }
            self.rest = &self.rest[1..];
            if below {
                self.rest = &self.rest[1..];
                steps.push(self.everywhere()?);
            }
        }
        // Frees the unused capacity, because very many paths can be kept.
        steps.shrink_to_fit();
        if first.is_none() {
            return Ok((Expr::Path(Path { absolute, steps }), Type::Nodes));
        }
        if !steps.is_empty() {
            Self::end_path(&mut first, &mut later, absolute, &mut steps);
        }
        later.shrink_to_fit();
        Ok(match first {
            Some(first) if later.is_empty() => (first, kind),
            Some(first) => (Expr::Through(Box::new(first), later), kind),
            None => (Expr::Sequence(Vec::new()), Type::Any),
        })
    }

    /// Adds the steps that were read to the parts before them, as a path.
    fn end_path(first: &mut Option<Expr>, later: &mut Vec<Expr>, absolute: bool, steps: &mut Vec<Step>) {
        let steps = std::mem::take(steps);
        if first.is_none() {
            *first = Some(Expr::Path(Path { absolute, steps }));
        } else {
            later.push(Expr::Path(Path { absolute: false, steps }));
        }
    }

    /// Returns whether a `.` comes next that isn't part of `..` and has no `/`
    /// after it.
    fn sees_item(&mut self) -> bool {
        self.sees(".") && !self.rest.starts_with("..") && !self.sees_after(".", "/")
    }

    fn step(&mut self) -> Result<Step, String> {
        self.count()?;
        let (axis, test) = if self.take("..") {
            (Axis::Parent, Test::Node)
        } else if self.take(".") {
            (Axis::Itself, Test::Node)
        } else {
            let axis = self.axis()?;
            let predicates = Vec::new();
            let mut step = Step { axis, test: self.test()?, predicates };
            self.predicates(&mut step.predicates, Type::Nodes)?;
            return Ok(step);
        };
        // XPath 1.0 allows no predicate after an abbreviated step (production 4).
        let mut step = Step { axis, test, predicates: Vec::new() };
        if self.is_later() {
            self.predicates(&mut step.predicates, Type::Nodes)?;
        }
        Ok(step)
    }

    fn axis(&mut self) -> Result<Axis, String> {
        if self.take("@") {
            return Ok(Axis::Attribute);
        }
        let Some(name) = self.word().filter(|name| self.sees_after(name, "::")) else { return Ok(Axis::Child) };
        let axis =
            AXES.iter().find(|(known, _)| *known == name).ok_or(format!("the XPath axis {name} is not known"))?;
        // Core spec, section 6, leaves it open "Whether the implementation supports
        // the namespace axis" in XPath 2.0, which deprecates this axis.
        if axis.1 == Axis::Namespace && self.is_later() {
            return Err("the namespace axis is not supported in XPath 2.0".into());
        }
        self.rest = &self.rest[name.len()..];
        self.expect("::")?;
        Ok(axis.1)
    }

    fn test(&mut self) -> Result<Test, String> {
        if self.take("*") {
            if self.is_later()
                && let Some(local) = self.rest.strip_prefix(':').and_then(leading_name)
            {
                self.rest = &self.rest[1 + local.len()..];
                return Ok(Test::Local(local.into()));
            }
            return Ok(Test::Any(None));
        }
        let Some(first) = self.word() else {
            return Err(format!("the XPath has {} where a step is expected", self.found()));
        };
        self.rest = &self.rest[first.len()..];
        if let Some(rest) = self.rest.strip_prefix(':') {
            self.rest = rest;
            let namespace = self.namespace(first)?;
            if let Some(rest) = rest.strip_prefix('*') {
                self.rest = rest;
                return Ok(Test::Any(Some(namespace)));
            }
            let local = leading_name(rest).ok_or("a prefix with no name after it")?;
            self.rest = &rest[local.len()..];
            return self.named(Some(namespace), local);
        }
        let test = match first {
            "text" => Test::Text,
            "comment" => Test::Comment,
            "node" => Test::Node,
            "processing-instruction" => Test::Instruction(None),
            _ => return self.named(None, first),
        };
        if !self.take("(") {
            return Ok(Test::Name(None, first.into()));
        }
        let test = match test {
            Test::Instruction(_) if !self.sees(")") => Test::Instruction(Some(self.target()?)),
            test => test,
        };
        self.expect(")")?;
        Ok(test)
    }

    /// Parses the target in `processing-instruction()`. In XPath 2.0, it can also
    /// be a name without quotes.
    fn target(&mut self) -> Result<Text, String> {
        if self.is_later()
            && let Some(name) = self.word()
        {
            self.rest = &self.rest[name.len()..];
            return Ok(name.into());
        }
        let target = self.quoted()?;
        Ok(if self.is_later() { trim(&target).into() } else { target.into() })
    }

    fn named(&mut self, namespace: Option<Text>, local: &str) -> Result<Test, String> {
        if self.sees("(") {
            return Err(if self.is_later() && LATER_TESTS.contains(&local) {
                format!("the XPath 2.0 test {local}() is not supported")
            } else {
                format!("the XPath function {local} cannot be a step")
            });
        }
        Ok(Test::Name(namespace, local.into()))
    }

    fn namespace(&mut self, prefix: &str) -> Result<Text, String> {
        // The prefix `xml` has its namespace without a declaration (Namespaces in
        // XML, section 3).
        if prefix == "xml" {
            return Ok(Text::new(roxmltree::NS_XML_URI));
        }
        (self.namespaces)(prefix).ok_or(format!("the prefix {prefix} has no namespace"))
    }

    /// Parses the predicates that come next, for items of type `item`.
    fn predicates(&mut self, into: &mut Vec<Predicate>, item: Type) -> Result<(), String> {
        while self.take("[") {
            self.count()?;
            let around = std::mem::replace(&mut self.item, item);
            into.push(self.within(Self::predicate)?);
            self.item = around;
            self.expect("]")?;
        }
        into.shrink_to_fit();
        Ok(())
    }

    /// Parses the content of a predicate. A position has its own form, which is
    /// faster to evaluate. In a predicate on nodes, so do a path, and a path that is
    /// compared by `=` with a string literal on its right.
    fn predicate(&mut self) -> Result<Predicate, String> {
        let (expression, _) = self.sequence()?;
        let is_node = self.item == Type::Nodes;
        Ok(match expression {
            Expr::Double(number) if number >= 1.0 && number.fract() == 0.0 && number < usize::MAX as f64 => {
                Predicate::Position(number as usize)
            }
            Expr::Integer(number @ 1..) if usize::try_from(number).is_ok() => Predicate::Position(number as usize),
            Expr::Path(path) if is_node => Predicate::Exists(path),
            Expr::Chain(first, others) if is_node => match (*first, &others[..]) {
                (Expr::Path(path), [(Operator::Equal, Expr::Text(text))]) => Predicate::Equals(path, text.clone()),
                (first, _) => Predicate::Holds(Expr::Chain(Box::new(first), others)),
            },
            other => Predicate::Holds(other),
        })
    }

    /// Parses `FilterExpr` (XPath 1.0, 3.3).
    fn filtered(&mut self) -> Result<Typed, String> {
        let primary = self.primary()?;
        self.with_predicates(primary)
    }

    fn with_predicates(&mut self, (primary, kind): Typed) -> Result<Typed, String> {
        if !self.sees("[") {
            return Ok((primary, kind));
        }
        if kind != Type::Nodes && !self.is_later() {
            return Err("an XPath predicate needs nodes before it".into());
        }
        let mut predicates = Vec::new();
        let kind = if kind == Type::Nodes { kind } else { Type::Any };
        self.predicates(&mut predicates, kind)?;
        Ok((Expr::Filter(Box::new(primary), predicates), kind))
    }

    /// Parses `PrimaryExpr` (XPath 1.0, 3.1).
    fn primary(&mut self) -> Result<Typed, String> {
        self.count()?;
        if self.take("(") {
            if self.is_later() && self.take(")") {
                return Ok((Expr::Sequence(Vec::new()), Type::Any));
            }
            let within = self.within(Self::sequence)?;
            self.expect(")")?;
            return Ok(within);
        }
        if self.take("$") {
            let (namespace, name) = self.variable_name()?;
            let bound = self.variables.iter().rev().position(|known| known.0 == namespace && known.1 == name);
            // Core spec A.2: XACML defines no variables for an expression.
            let bound = bound.ok_or(format!("the XPath variable ${name} has no value: XACML has none"))?;
            return Ok((Expr::Variable(bound), Type::Any));
        }
        if self.sees("'") || self.sees("\"") {
            return Ok((Expr::Text(Text::new(&self.quoted()?).compared().clone()), Type::String));
        }
        match self.word() {
            Some(name) => self.call(name),
            None => self.number(),
        }
    }

    fn variable_name(&mut self) -> Result<(Option<Text>, &'a str), String> {
        let Some(first) = self.word() else { return Err("an XPath variable with no name".into()) };
        self.rest = &self.rest[first.len()..];
        let Some(local) = self.rest.strip_prefix(':').and_then(leading_name) else { return Ok((None, first)) };
        self.rest = &self.rest[1 + local.len()..];
        if !self.is_later() {
            return Ok((None, local));
        }
        Ok((Some(self.namespace(first)?), local))
    }

    /// Parses a string literal. In XPath 2.0, a doubled quote inside it stands for
    /// one quote (3.1.1).
    fn quoted(&mut self) -> Result<String, String> {
        self.space();
        let unclosed = || "an XPath with a quote that has no end".to_owned();
        let quote = self.rest.chars().next().filter(|quote| matches!(quote, '\'' | '"')).ok_or_else(unclosed)?;
        let mut text = String::new();
        loop {
            let (piece, rest) = self.rest[1..].split_once(quote).ok_or_else(unclosed)?;
            text.push_str(piece);
            self.rest = rest;
            if !self.is_later() || !rest.starts_with(quote) {
                return Ok(text);
            }
            text.push(quote);
        }
    }

    /// Parses a number. In XPath 1.0, it's always a double (production 30). In
    /// XPath 2.0, its notation decides between three types (3.1.1).
    fn number(&mut self) -> Result<Typed, String> {
        let digits = |text: &str| text.bytes().take_while(u8::is_ascii_digit).count();
        let whole = digits(self.rest);
        let mut length = whole;
        let mut fraction = 0;
        if self.rest[length..].starts_with('.') {
            fraction = digits(&self.rest[length + 1..]);
            length += 1 + fraction;
        }
        if whole + fraction == 0 {
            return Err(format!("the XPath has {} where a value is expected", self.found()));
        }
        let mut is_double = !self.is_later();
        if self.is_later()
            && let Some(power) = self.rest[length..].strip_prefix(['e', 'E'])
        {
            let sign = usize::from(power.starts_with(['+', '-']));
            let digits = digits(&power[sign..]);
            if digits == 0 {
                return Err("an XPath number with no exponent after its e".into());
            }
            length += 1 + sign + digits;
            is_double = true;
        }
        let (number, rest) = self.rest.split_at(length);
        self.rest = rest;
        if self.is_later() && rest.starts_with(may_start_a_name) {
            return Err(format!("the XPath number {number} has no space after it"));
        }
        let number = if is_double {
            Expr::Double(number.parse().map_err(|_| "an XPath number that is none")?)
        } else if number.contains('.') {
            let decimal = Decimal::parse(number).ok_or("an XPath decimal with too many digits")?;
            Expr::Decimal(Box::new(decimal))
        } else {
            Expr::Integer(number.parse().map_err(|_| "an XPath integer of more than 64 bits")?)
        };
        Ok((number, Type::Number))
    }

    /// Parses `FunctionCall` (XPath 1.0, 3.2).
    fn call(&mut self, first: &str) -> Result<Typed, String> {
        self.rest = &self.rest[first.len()..];
        let (mut prefix, mut name) = (None, first);
        if let Some(local) = self.rest.strip_prefix(':').and_then(leading_name) {
            (prefix, name) = (Some(first), local);
            self.rest = &self.rest[1 + local.len()..];
        }
        let is_known = match prefix {
            None => true,
            Some(prefix) => self.is_later() && self.namespace(prefix)? == *FUNCTION_NAMESPACE,
        };
        let later = if self.is_later() { &LATER_FUNCTIONS[..] } else { &[] };
        let known = FUNCTIONS.iter().chain(later).find(|known| is_known && known.0 == name);
        let Some(&(_, function, fewest, most, kind)) = known else {
            let what =
                if self.is_later() && prefix.is_none() && LATER_TESTS.contains(&name) { "test" } else { "function" };
            return Err(format!("the XPath {what} {name} is not supported"));
        };
        self.expect("(")?;
        let mut arguments = Vec::new();
        if !self.take(")") {
            loop {
                let argument = self.within(Self::single)?;
                arguments.push(self.argument(function, name, argument)?);
                if !self.take(",") {
                    break;
                }
            }
            self.expect(")")?;
        }
        if arguments.len() < fewest || arguments.len() > most {
            return Err(format!("the XPath function {name} is not supported with {} arguments", arguments.len()));
        }
        arguments.shrink_to_fit();
        let kind = if self.is_later() || kind != Type::Any { kind } else { Type::Number };
        Ok((Expr::Call(function, arguments), kind))
    }

    /// Checks an argument, and refuses it if the function takes nodes and the
    /// argument has another type. XPath 1.0 (3.2): "An argument that is not of type
    /// node-set cannot be converted to a node-set." In XPath 2.0, the type can be
    /// unknown here, and the evaluation then checks the value.
    fn argument(&self, function: Function, name: &str, argument: Typed) -> Result<Expr, String> {
        let takes_nodes = match function {
            Function::Count | Function::Sum => !self.is_later(),
            Function::Name | Function::LocalName | Function::NamespaceUri | Function::Root => true,
            _ => false,
        };
        if takes_nodes { self.nodes(argument, &format!("function {name}")) } else { Ok(argument.0) }
    }
}
