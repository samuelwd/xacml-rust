//! Evaluates paths over content: the axes and node tests of XPath 1.0, sections 2.1
//! to 2.4, which XPath 2.0 also has.

use super::evaluate::{Engine, Focus};
use super::syntax::{Axis, Expr, Path, Predicate, Step, Test};
use super::value::Value;
use crate::budget::Budget;
use crate::content::{Content, Kind, NO_NAMESPACE};
use crate::error::{BudgetExceeded, Failure};
use crate::text::Text;

impl Test {
    /// Returns the namespace number for a name test. An unprefixed name gives
    /// `Some(NO_NAMESPACE)`. Returns `None` if the namespace is absent from the
    /// content or the test doesn't restrict the namespace.
    fn namespace(&self, content: &Content, budget: &Budget) -> Result<Option<u32>, BudgetExceeded> {
        match self {
            Test::Name(Some(uri), _) | Test::Any(Some(uri)) => {
                budget.bytes(uri.len())?;
                Ok(content.namespace(uri))
            }
            Test::Name(None, _) => Ok(Some(NO_NAMESPACE)),
            _ => Ok(None),
        }
    }

    /// The steps to charge for testing one node.
    fn cost(&self) -> usize {
        match self {
            Test::Name(_, local) | Test::Local(local) | Test::Instruction(Some(local)) => 1 + local.len() / 256,
            _ => 1,
        }
    }

    #[inline]
    fn accepts(&self, namespace: Option<u32>, kind: &Kind) -> bool {
        match (self, kind) {
            (Test::Node, _)
            | (Test::Text, Kind::Text(_))
            | (Test::Comment, Kind::Comment(_))
            | (Test::Instruction(None), Kind::Instruction(..)) => true,
            (Test::Name(_, local), Kind::Element(name, _) | Kind::Attribute(name, _)) => {
                Some(name.namespace) == namespace && name.local == *local
            }
            (Test::Any(None), Kind::Element(..) | Kind::Attribute(..)) => true,
            (Test::Any(Some(_)), Kind::Element(name, _) | Kind::Attribute(name, _)) => {
                Some(name.namespace) == namespace
            }
            (Test::Local(local), Kind::Element(name, _) | Kind::Attribute(name, _)) => name.local == *local,
            (Test::Instruction(Some(target)), Kind::Instruction(name, _)) => name == target,
            _ => false,
        }
    }

    /// Whether this test selects nodes by name. On nearly every axis, such a test
    /// only selects elements (XPath 1.0, 2.3).
    fn is_name(&self) -> bool {
        matches!(self, Test::Name(..) | Test::Any(_) | Test::Local(_))
    }

    /// Returns whether this test accepts a namespace node with this prefix. The
    /// name of a namespace node is its prefix, in no namespace (XPath 1.0, 5.4).
    fn accepts_prefix(&self, prefix: &str) -> bool {
        match self {
            Test::Node | Test::Any(None) => true,
            Test::Name(None, local) | Test::Local(local) => local == prefix,
            _ => false,
        }
    }
}

impl Predicate {
    /// Returns the step of a relative path that has only one step, or `None` for
    /// any other predicate.
    fn one_step(&self) -> Option<&Step> {
        match self {
            Predicate::Exists(path) | Predicate::Equals(path, _) if !path.absolute => match &path.steps[..] {
                [step] => Some(step),
                _ => None,
            },
            _ => None,
        }
    }
}

impl<'c> Engine<'c> {
    /// Returns the nodes that a path selects from a node, in document order and
    /// without duplicates.
    pub fn path(self, path: &Path, focus: Focus<'_, 'c>) -> Result<Vec<usize>, Failure> {
        self.steps(&path.steps, &[if path.absolute { 0 } else { focus.node }], focus)
    }

    /// Returns the nodes that the steps select from the nodes in `from`, which must
    /// be in document order. For a step without predicates, the descendant,
    /// following, and preceding axes don't scan the same nodes repeatedly. Stops
    /// after a step that finds nothing: a path can have thousands of steps, and the
    /// rest of them would take time without costing anything in the budget.
    pub fn steps(self, steps: &[Step], from: &[usize], focus: Focus<'_, 'c>) -> Result<Vec<usize>, Failure> {
        let Engine { content, budget, .. } = self;
        if steps.is_empty() {
            return Ok(from.to_vec());
        }
        let mut last = Vec::new();
        for (index, step) in steps.iter().enumerate() {
            let current = if index == 0 { from } else { &last };
            let mut next = Vec::new();
            let namespace = step.test.namespace(content, budget)?;
            match step.axis {
                Axis::DescendantOrSelf | Axis::Descendant | Axis::Following | Axis::Preceding
                    if step.predicates.is_empty() =>
                {
                    self.all_at_once(step, current, namespace, &mut next)?;
                }
                _ => {
                    // Many nodes can have the same ancestors. Removing duplicates
                    // each time the list has doubled keeps its size in proportion
                    // to the number of nodes in the content.
                    let mut most = 1024;
                    // Calls `children` directly instead of through `step`, because
                    // `//` makes this step run from every node.
                    let is_plain = step.predicates.is_empty() && matches!(step.axis, Axis::Child | Axis::Attribute);
                    for &node in current {
                        if is_plain {
                            budget.step()?;
                            self.children(step, node, namespace, &mut next)?;
                        } else {
                            self.step(step, node, namespace, focus, &mut next)?;
                        }
                        if next.len() > most {
                            self.sort(&mut next)?;
                            most = 2 * next.len() + 1024;
                        }
                    }
                }
            }
            if next.is_empty() {
                return Ok(next);
            }
            content.sort(&mut next);
            last = next;
        }
        Ok(last)
    }

    pub fn sort(self, nodes: &mut Vec<usize>) -> Result<(), BudgetExceeded> {
        self.budget.steps(nodes.len())?;
        self.content.sort(nodes);
        Ok(())
    }

    /// Adds the nodes that a step without a predicate selects from all of
    /// `current`, for the axes that can lead to many nodes.
    fn all_at_once(
        self,
        step: &Step,
        current: &[usize],
        namespace: Option<u32>,
        next: &mut Vec<usize>,
    ) -> Result<(), BudgetExceeded> {
        if matches!(step.axis, Axis::Following | Axis::Preceding) {
            return self.all_beside(step, current, namespace, next);
        }
        let Engine { content, budget, .. } = self;
        let nodes = &content.nodes;
        let each = step.test.cost();
        let includes_itself = step.axis == Axis::DescendantOrSelf;
        // The end of the last subtree that was scanned. The subtree of a later node
        // can be inside it, and is then not scanned again.
        let mut done = 0;
        for &node in current {
            if content.is_namespace(node) || content.is_attribute(node) {
                budget.step()?;
                if includes_itself && self.is_itself(step, node, namespace)? {
                    next.push(node);
                }
                continue;
            }
            let from = (node + usize::from(!includes_itself)).max(done);
            let end = nodes[node].end;
            budget.steps(1 + each * end.saturating_sub(from))?;
            if matches!(step.test, Test::Node) {
                next.extend((from..end).filter(|&at| !content.is_attribute(at)));
            } else {
                let accepts = |at: usize| !content.is_attribute(at) && step.test.accepts(namespace, &nodes[at].kind);
                next.extend((from..end).filter(|&at| accepts(at)));
            }
            done = done.max(end);
        }
        Ok(())
    }

    /// Does the same as `all_at_once` for `following` and `preceding`.
    #[inline(never)]
    fn all_beside(
        self,
        step: &Step,
        current: &[usize],
        namespace: Option<u32>,
        next: &mut Vec<usize>,
    ) -> Result<(), BudgetExceeded> {
        let Engine { content, budget, .. } = self;
        let nodes = &content.nodes;
        let each = step.test.cost();
        let accepts = |at: usize| !content.is_attribute(at) && step.test.accepts(namespace, &nodes[at].kind);
        match step.axis {
            Axis::Following => {
                // Everything after the first node to end.
                let end = |node: &usize| {
                    if content.is_namespace(*node) { content.place(*node).0 + 1 } else { content.end(*node) }
                };
                let from = current.iter().map(end).min().unwrap_or(nodes.len());
                budget.steps(1 + current.len() + each * (nodes.len() - from))?;
                next.extend((from..nodes.len()).filter(|&at| accepts(at)));
            }
            _ => {
                // Everything that ends before the last node starts.
                let to = current.iter().map(|node| content.place(*node).0).max().unwrap_or_default();
                budget.steps(1 + current.len() + each * to)?;
                next.extend((0..to).filter(|&at| nodes[at].end <= to && accepts(at)));
            }
        }
        Ok(())
    }

    /// Returns whether the test accepts the node itself, on an axis where a name
    /// test only selects elements.
    fn is_itself(self, step: &Step, node: usize, namespace: Option<u32>) -> Result<bool, BudgetExceeded> {
        self.budget.steps(step.test.cost())?;
        if is_element(self.content, node) {
            return Ok(step.test.accepts(namespace, &self.content.nodes[node].kind));
        }
        Ok(!step.test.is_name()
            && match self.content.nodes.get(node) {
                Some(node) => step.test.accepts(namespace, &node.kind),
                None => step.test.accepts_prefix(""),
            })
    }

    /// Adds the nodes that one step selects from one node (XPath 1.0, 2.1). The
    /// nodes that the axis and the test select are filtered by each predicate in
    /// turn, until none is left.
    fn step(
        self,
        step: &Step,
        from: usize,
        namespace: Option<u32>,
        focus: Focus<'_, 'c>,
        out: &mut Vec<usize>,
    ) -> Result<(), Failure> {
        self.budget.step()?;
        if step.predicates.is_empty() {
            return Ok(self.along(step, from, namespace, out)?);
        }
        let mut found = Vec::new();
        self.along(step, from, namespace, &mut found)?;
        for predicate in &step.predicates {
            if found.is_empty() {
                break;
            }
            found = self.keep(predicate, &found, focus)?;
        }
        out.extend(found);
        Ok(())
    }

    /// Adds the nodes that the axis and the test select. For a step with
    /// predicates, the nodes are added in axis order.
    fn along(
        self,
        step: &Step,
        from: usize,
        namespace: Option<u32>,
        found: &mut Vec<usize>,
    ) -> Result<(), BudgetExceeded> {
        match step.axis {
            Axis::Attribute | Axis::Child => self.children(step, from, namespace, found)?,
            Axis::Itself if matches!(step.test, Test::Node) => found.push(from),
            Axis::Parent if matches!(step.test, Test::Node) => found.extend(self.content.parent(from)),
            _ => self.other_axis(step, from, namespace, found)?,
        }
        Ok(())
    }

    /// Adds the children of a node, or its attributes, by going from sibling to
    /// sibling. A namespace node has neither.
    #[inline(always)]
    fn children(
        self,
        step: &Step,
        from: usize,
        namespace: Option<u32>,
        found: &mut Vec<usize>,
    ) -> Result<(), BudgetExceeded> {
        let nodes = &self.content.nodes;
        let Some(end) = nodes.get(from).map(|node| node.end) else { return Ok(()) };
        let each = step.test.cost();
        let mut at = from + 1;
        while at < end {
            self.budget.steps(each)?;
            let node = &nodes[at];
            let is_attribute = matches!(node.kind, Kind::Attribute(..));
            if is_attribute == (step.axis == Axis::Attribute) && step.test.accepts(namespace, &node.kind) {
                found.push(at);
            }
            at = node.end;
        }
        Ok(())
    }

    /// Adds the nodes on the axes that few expressions use (XPath 1.0, 2.2). On an
    /// axis that goes backward, they are added nearest first if `found` is empty,
    /// as it is for a step with predicates.
    #[inline(never)]
    fn other_axis(
        self,
        step: &Step,
        from: usize,
        namespace: Option<u32>,
        found: &mut Vec<usize>,
    ) -> Result<(), BudgetExceeded> {
        let Engine { content, budget, .. } = self;
        let nodes = &content.nodes;
        let each = step.test.cost();
        let accepts = |at: usize| !content.is_attribute(at) && step.test.accepts(namespace, &nodes[at].kind);
        // The namespace nodes and attributes of an element come after it in
        // document order, but have no siblings.
        let is_beside = !content.is_namespace(from) && !content.is_attribute(from) && from != 0;
        let place = content.place(from).0;
        match step.axis {
            Axis::Itself => {
                if self.is_itself(step, from, namespace)? {
                    found.push(from);
                }
            }
            Axis::Parent | Axis::Ancestor | Axis::AncestorOrSelf => {
                if step.axis == Axis::AncestorOrSelf && self.is_itself(step, from, namespace)? {
                    found.push(from);
                }
                let mut at = content.parent(from);
                while let Some(node) = at {
                    budget.steps(each)?;
                    if accepts(node) {
                        found.push(node);
                    }
                    at = content.parent(node).filter(|_| step.axis != Axis::Parent);
                }
            }
            Axis::Descendant | Axis::DescendantOrSelf => {
                if step.axis == Axis::DescendantOrSelf && self.is_itself(step, from, namespace)? {
                    found.push(from);
                }
                if !content.is_namespace(from) {
                    budget.steps(each * (nodes[from].end - from))?;
                    found.extend((from + 1..nodes[from].end).filter(|&at| accepts(at)));
                }
            }
            Axis::FollowingSibling if is_beside => {
                let mut at = nodes[from].end;
                while at < nodes[nodes[from].parent].end {
                    budget.steps(each)?;
                    if accepts(at) {
                        found.push(at);
                    }
                    at = nodes[at].end;
                }
            }
            Axis::PrecedingSibling if is_beside => {
                let mut at = nodes[from].parent + 1;
                while at < from {
                    budget.steps(each)?;
                    if accepts(at) {
                        found.push(at);
                    }
                    at = nodes[at].end;
                }
                found.reverse();
            }
            Axis::Following => {
                let start = if content.is_namespace(from) { place + 1 } else { nodes[from].end };
                budget.steps(each * (nodes.len() - start))?;
                found.extend((start..nodes.len()).filter(|&at| accepts(at)));
            }
            Axis::Preceding => {
                budget.steps(each * place)?;
                found.extend((0..place).rev().filter(|&at| nodes[at].end <= place && accepts(at)));
            }
            Axis::Namespace if is_element(content, from) => {
                budget.steps(content.scope_cost())?;
                for node in content.namespace_nodes(from) {
                    budget.steps(content.scope_cost())?;
                    let prefix = content.namespace_node(node).map_or("", |(prefix, _)| prefix);
                    if step.test.accepts_prefix(prefix) {
                        found.push(node);
                    }
                }
            }
            Axis::FollowingSibling | Axis::PrecedingSibling | Axis::Namespace | Axis::Child | Axis::Attribute => {}
        }
        Ok(())
    }

    /// Returns the nodes for which a predicate is true. The position of each is its
    /// index in `nodes`, plus one (XPath 1.0, 2.4).
    pub fn keep(self, predicate: &Predicate, nodes: &[usize], focus: Focus<'_, 'c>) -> Result<Vec<usize>, Failure> {
        let mut kept = Vec::new();
        self.budget.steps(nodes.len())?;
        // Most paths in a predicate have one step from the node. Such a step can
        // reuse one list, and its result needs no sorting.
        let one = match predicate.one_step() {
            Some(step) => Some((step, step.test.namespace(self.content, self.budget)?)),
            None => None,
        };
        let mut found = Vec::new();
        for (index, &node) in nodes.iter().enumerate() {
            let here = || Focus { node, atom: None, position: index + 1, size: nodes.len(), ..focus };
            if let Predicate::Exists(path) | Predicate::Equals(path, _) = predicate {
                if let Some((step, namespace)) = one {
                    found.clear();
                    self.step(step, node, namespace, here(), &mut found)?;
                } else {
                    found = self.path(path, here())?;
                }
            }
            let keep = match predicate {
                Predicate::Position(position) => index + 1 == *position,
                Predicate::Exists(_) => !found.is_empty(),
                Predicate::Equals(_, literal) => {
                    let mut equal = false;
                    for &selected in &found {
                        equal = equal || self.says(selected, literal)?;
                    }
                    equal
                }
                Predicate::Holds(expression) => self.is_kept(expression, here())?,
            };
            if keep {
                kept.push(node);
            }
        }
        Ok(kept)
    }

    /// Returns whether a predicate that is an expression is true. "If the result is
    /// a number", it's compared with the position.
    #[inline(never)]
    pub fn is_kept(self, expression: &Expr, focus: Focus<'_, 'c>) -> Result<bool, Failure> {
        let value = self.value(expression, focus)?;
        if let Value::One(atom) = &value
            && let Some(number) = atom.as_double()
        {
            return Ok(number == focus.position as f64);
        }
        self.truth(&value)
    }

    /// Returns whether the string value of a node equals `wanted`, which must be in
    /// Unicode Normalization Form C. ASCII text is compared without copying it, up
    /// to the first difference. Other text may have to be normalized first.
    pub fn says(self, node: usize, wanted: &str) -> Result<bool, BudgetExceeded> {
        self.count_texts(node)?;
        if !wanted.is_ascii() {
            return self.says_in_any_form(node, wanted);
        }
        let mut rest = wanted.as_bytes();
        for piece in self.content.texts(node) {
            self.budget.steps(piece.len().min(rest.len()) / 16)?;
            let same = piece.bytes().zip(rest).take_while(|(a, b)| a == *b).count();
            match piece.as_bytes().get(same) {
                None => rest = &rest[same..],
                // Normalization can't make this ASCII byte equal to the wanted one,
                // whatever follows it.
                Some(byte) if byte.is_ascii() => return Ok(false),
                Some(_) => return self.says_in_any_form(node, wanted),
            }
        }
        Ok(rest.is_empty())
    }

    /// Charges the budget for visiting the nodes that hold the text of `node`.
    pub fn count_texts(self, node: usize) -> Result<(), BudgetExceeded> {
        let content = self.content;
        self.budget.steps(if content.is_namespace(node) { content.scope_cost() } else { content.end(node) - node })
    }

    /// Compares the normalized text of a node with `wanted`. Two texts that differ
    /// only in their Unicode form must be equal (core spec 7.1.1). The pieces are
    /// joined first, because an accent can be in a different piece than its letter.
    fn says_in_any_form(self, node: usize, wanted: &str) -> Result<bool, BudgetExceeded> {
        let mut whole = String::new();
        for piece in self.content.texts(node) {
            // The normalized text is never shorter than a third of the original.
            if whole.len() + piece.len() > 4 * wanted.len() {
                return Ok(false);
            }
            self.budget.steps(1 + piece.len())?;
            whole.push_str(piece);
        }
        Ok(Text::new(&whole).compared() == wanted)
    }
}

fn is_element(content: &Content, node: usize) -> bool {
    matches!(content.nodes.get(node).map(|node| &node.kind), Some(Kind::Element(..)))
}
