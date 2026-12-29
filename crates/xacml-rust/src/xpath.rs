//! XPath, for attribute selectors and `xpathExpression` values: all of XPath
//! 1.0, and those parts of XPath 2.0 whose meaning this engine can give. What
//! else a source has is refused when it is read, by name.
//!
//! The same source may mean two things in the two versions, so an expression
//! has the version that its policy or request declares (core spec 5.5 and
//! 5.43). `syntax` and `parse` read it, `axes`, `evaluate`, `operate` and `functions` give its value, and
//! `docs/reference.md` lists what differs.

mod axes;
mod evaluate;
mod functions;
mod number;
mod operate;
mod parse;
mod syntax;
mod value;

use self::evaluate::{Engine, Focus};
use self::parse::Parser;
use self::syntax::{Axis, Expr, Path, Predicate, Step, Test, Type};
use self::value::Value;
use crate::budget::Budget;
use crate::content::Content;
use crate::error::{Failure, Status};
use crate::names::Parts;
use crate::text::Text;

pub(crate) use self::syntax::Version;

/// An expression that gives nodes.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct XPath {
    version: Version,
    expression: Expr,
}

impl XPath {
    /// Reads an expression; `namespaces` gives the namespace of a prefix where
    /// the expression stands. With no version declared, only a path that means
    /// the same in both is read.
    pub fn parse(
        text: &str,
        version: Option<Version>,
        namespaces: &mut dyn FnMut(&str) -> Option<Text>,
        parts: &mut Parts,
    ) -> Result<Self, String> {
        let known = version.unwrap_or(Version::One);
        let (expression, kind) = Parser::read(text, known, namespaces, parts)?;
        // Core spec 7.3.7 and A.3.15: a selector and the functions of XPath
        // expressions are about nodes, and so is every use of a value.
        if !matches!(kind, Type::Nodes | Type::Any) {
            return Err("an XPath that gives a value where XACML needs nodes".into());
        }
        if version.is_none() && !matches!(&expression, Expr::Path(path) if is_alike(path)) {
            return Err("this XPath is only supported where an <XPathVersion> is declared".into());
        }
        Ok(XPath { version: known, expression })
    }

    /// The nodes selected from `context`, in document order, each once.
    pub fn select(&self, content: &Content, context: usize, budget: &Budget) -> Result<Vec<usize>, Failure> {
        let engine = Engine { content, budget, version: self.version };
        let focus = Focus { node: context, atom: None, position: 1, size: 1, variables: None };
        if let Expr::Path(path) = &self.expression {
            return engine.path(path, focus);
        }
        match engine.value(&self.expression, focus)? {
            Value::Nodes(mut nodes) => {
                budget.steps(nodes.len())?;
                content.sort(&mut nodes);
                Ok(nodes)
            }
            // "anything other than a sequence of nodes" (7.3.7).
            _ => Err(Status::syntax("an XPath gave a value that is no node").into()),
        }
    }

    /// The path to one node, by its position among its parent's children,
    /// and how it is written. An error for a namespace node whose prefix makes
    /// a longer path than may be.
    pub fn to_node(content: &Content, node: usize, budget: &Budget) -> Result<(Self, String), Failure> {
        let mut steps = Vec::new();
        let mut last = String::new();
        let mut at = node;
        while let Some(parent) = content.parent(at) {
            if content.is_namespace(at) {
                // Their order is not the same in every engine, but each has a
                // prefix of its own.
                budget.steps(content.scope_cost())?;
                let prefix = content.namespace_node(at).map_or("", |(prefix, _)| prefix);
                budget.text(prefix)?;
                last =
                    if prefix.is_empty() { "/namespace::*[name()='']".into() } else { format!("/namespace::{prefix}") };
                at = parent;
                continue;
            }
            let is_attribute = content.is_attribute(at);
            let mut position = 0;
            let mut other = parent + 1;
            while other <= at {
                budget.step()?;
                position += usize::from(content.is_attribute(other) == is_attribute);
                other = content.end(other);
            }
            let (axis, test) =
                if is_attribute { (Axis::Attribute, Test::Any(None)) } else { (Axis::Child, Test::Node) };
            steps.push(Step { axis, test, predicates: vec![Predicate::Position(position)] });
            at = parent;
        }
        steps.reverse();
        let written = |step: &Step| match (step.axis, &step.predicates[..]) {
            (Axis::Attribute, [Predicate::Position(position)]) => format!("/@*[{position}]"),
            (_, [Predicate::Position(position)]) => format!("/node()[{position}]"),
            _ => String::new(),
        };
        let mut text: String = steps.iter().map(written).collect();
        text.push_str(&last);
        if text.is_empty() {
            text.push('/');
        }
        if !last.is_empty() {
            // Without this step it would be the path to the element.
            let step =
                Self::last_step(&last).ok_or_else(|| Status::syntax("a namespace node has too long a prefix"))?;
            steps.push(step);
        }
        let expression = Expr::Path(Path { absolute: true, steps });
        Ok((XPath { version: Version::One, expression }, text))
    }

    /// The step to a namespace node, `None` if no expression may have it.
    fn last_step(text: &str) -> Option<Step> {
        let mut parts = Parts::unlimited();
        match Parser::read(text, Version::One, &mut |_| None, &mut parts).ok()?.0 {
            Expr::Path(mut path) => path.steps.pop(),
            _ => None,
        }
    }
}

/// Whether a path means the same in XPath 1.0 and 2.0: each predicate is a
/// position, such a path, or such a path equal to a text.
fn is_alike(path: &Path) -> bool {
    path.steps.iter().all(|step| {
        step.axis != Axis::Namespace
            && step.predicates.iter().all(|predicate| match predicate {
                Predicate::Position(_) => true,
                Predicate::Exists(path) | Predicate::Equals(path, _) => is_alike(path),
                Predicate::Holds(_) => false,
            })
    })
}

#[cfg(test)]
mod tests;
