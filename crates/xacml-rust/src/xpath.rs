//! XPath, for attribute selectors and `xpathExpression` values: all of XPath 1.0,
//! and the parts of XPath 2.0 that this engine supports. An expression that uses
//! any other part is refused when it's parsed, with an error that names the part.
//!
//! The same expression can have different meanings in the two versions, so each
//! expression uses the version that its policy or request declares (core spec 5.5
//! and 5.43). `syntax` and `parse` read an expression, and `axes`, `evaluate`,
//! `operate`, and `functions` evaluate it. `docs/reference.md` lists the
//! differences.

mod axes;
mod evaluate;
mod functions;
mod number;
mod operate;
pub(crate) mod parse;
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
use crate::value::trim;

pub(crate) use self::syntax::Version;

/// An expression that selects nodes.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct XPath {
    version: Version,
    expression: Expr,
}

impl XPath {
    /// Parses an expression. `namespaces` returns the namespace of a prefix at the
    /// place of the expression. If no version is declared, only a path that means
    /// the same in both versions is accepted.
    pub fn parse(
        text: &str,
        version: Option<Version>,
        namespaces: &mut dyn FnMut(&str) -> Option<Text>,
        parts: &mut Parts,
    ) -> Result<Self, String> {
        let known = version.unwrap_or(Version::One);
        let (expression, kind) = Parser::read(text, known, namespaces, parts)?;
        // Core spec 7.3.7 and A.3.15: attribute selectors and the XPath functions
        // of XACML all work on nodes, so an expression with any other value has no
        // use.
        if !matches!(kind, Type::Nodes | Type::Any) {
            return Err("an XPath that gives a value where XACML needs nodes".into());
        }
        if version.is_none() && !matches!(&expression, Expr::Path(path) if is_alike(path)) {
            return Err("this XPath is only supported where an <XPathVersion> is declared".into());
        }
        Ok(XPath { version: known, expression })
    }

    /// Returns the nodes that the expression selects from `context`, in document
    /// order and without duplicates.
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

    /// Returns the path to one node as an expression and as text. Steps use a
    /// node's position among its parent's children or attributes. A namespace
    /// step uses the prefix and fails if the step is too long to parse.
    pub fn to_node(content: &Content, node: usize, budget: &Budget) -> Result<(Self, String), Failure> {
        let mut steps = Vec::new();
        let mut last = String::new();
        let mut at = node;
        while let Some(parent) = content.parent(at) {
            if content.is_namespace(at) {
                // The order of namespace nodes differs between engines, but the
                // prefix of each is unique, so the path uses the prefix.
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
            // Without this step, the path would select the element.
            let step =
                Self::last_step(&last).ok_or_else(|| Status::syntax("a namespace node has too long a prefix"))?;
            steps.push(step);
        }
        let expression = Expr::Path(Path { absolute: true, steps });
        Ok((XPath { version: Version::One, expression }, text))
    }

    /// Parses the step to a namespace node. Returns `None` if the step isn't a
    /// valid expression.
    fn last_step(text: &str) -> Option<Step> {
        let mut parts = Parts::unlimited();
        match Parser::read(text, Version::One, &mut |_| None, &mut parts).ok()?.0 {
            Expr::Path(mut path) => path.steps.pop(),
            _ => None,
        }
    }
}

/// Returns whether a path is accepted without an XPath version, because it means the
/// same in XPath 1.0 and 2.0. Such a path has no namespace axis, and no white space
/// around the target of a `processing-instruction()`, because only XPath 2.0
/// removes it (erratum XP.E19). Each of its predicates is a position, another such
/// path, or a comparison by `=` of such a path with a string literal. Other paths
/// can also mean the same, but aren't recognized.
fn is_alike(path: &Path) -> bool {
    path.steps.iter().all(|step| {
        let is_trimmed = |target: &Text| trim(target).len() == target.len();
        step.axis != Axis::Namespace
            && !matches!(&step.test, Test::Instruction(Some(target)) if !is_trimmed(target))
            && step.predicates.iter().all(|predicate| match predicate {
                Predicate::Position(_) => true,
                Predicate::Exists(path) | Predicate::Equals(path, _) => is_alike(path),
                Predicate::Holds(_) => false,
            })
    })
}

#[cfg(test)]
mod tests;
