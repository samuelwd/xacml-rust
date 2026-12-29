//! The XML of a request's `<Content>` (core spec 5.45), kept as a plain
//! list of nodes in document order, which is what XPath needs.

use std::collections::{HashMap, HashSet};
use std::fmt;

use roxmltree::Node;

use crate::error::LoadError;
use crate::text::Text;
use crate::xml::{XML, elements, only_attributes, syntax};

/// The name of a node, with the numbers of its namespace and of its prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Name {
    pub namespace: u32,
    /// Only `name()` asks for it: names are equal whatever their prefixes.
    pub prefix: u32,
    pub local: Text,
}

/// The number that no namespace has.
pub(crate) const NO_NAMESPACE: u32 = 0;
/// The number of the prefix of a name that has none.
const NO_PREFIX: u32 = 0;
/// The number of the scope around the content.
const OUTSIDE: u32 = 0;

#[derive(Debug, Clone)]
pub(crate) enum Kind {
    Document,
    /// With the number of the [`Scope`] of its namespaces.
    Element(Name, u32),
    Attribute(Name, Text),
    Text(Text),
    Comment(Text),
    /// A processing instruction: its target and the rest of it.
    Instruction(Text, Text),
}

/// The namespaces that an element declares, and those around it.
#[derive(Debug, Clone)]
struct Scope {
    around: u32,
    /// Prefixes with the names of their namespaces, both empty for `xmlns=""`.
    declared: Vec<(Text, Text)>,
    /// How many are declared here and around it.
    count: usize,
    /// The steps for looking through them.
    cost: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct ContentNode {
    pub kind: Kind,
    pub parent: usize,
    /// The first node after this one and all below it.
    pub end: usize,
}

/// The XML in the `<Content>` element of a request (section 5.45).
///
/// [`Request::from_xml`](crate::Request::from_xml) creates it.
// Node 0 is the document. An element's attributes come right after it.
#[derive(Clone)]
pub struct Content {
    pub(crate) nodes: Vec<ContentNode>,
    /// The number of each namespace. Names are compared by it, for a
    /// namespace may be long and very many nodes be in it.
    namespaces: HashMap<Text, u32>,
    /// The names of the namespaces, by their numbers.
    uris: Vec<Text>,
    prefixes: Vec<Text>,
    scopes: Vec<Scope>,
    /// The most namespaces that may be in scope at one element. Namespace
    /// nodes are not kept: each has a number past those of the nodes that are,
    /// so many for each of these.
    widest: usize,
    /// The steps for finding the namespaces in scope at any element.
    scope_cost: usize,
}

// Without the map, which is in another order each time.
impl fmt::Debug for Content {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("Content")
            .field("nodes", &self.nodes)
            .field("namespaces", &self.uris)
            .field("prefixes", &self.prefixes)
            .field("scopes", &self.scopes)
            .finish()
    }
}

impl Content {
    /// The document that the contents of `<Content>` would be by themselves,
    /// "including any comment and processing-instruction markup" (core spec
    /// 7.3.7): also that beside the one element, before or after it. Such a
    /// document has no text there but space, which is no node of it (XML 1.0,
    /// 2.1; XPath 1.0, 5.1). The schema lets text stand there (`mixed`, B.1),
    /// but no document could have it, so it is refused.
    pub(crate) fn read(content: Node<'_, '_>) -> Result<Self, LoadError> {
        only_attributes(content, &[])?;
        let [top] = elements(content)?[..] else {
            return Err(syntax(content, "<Content> must hold exactly one element"));
        };
        let mut nodes = Vec::with_capacity(16);
        nodes.push(ContentNode { kind: Kind::Document, parent: 0, end: 0 });
        let mut reader = Reader {
            nodes,
            namespaces: HashMap::new(),
            uris: list(Text::EMPTY),
            seen: HashMap::new(),
            last_namespace: ("", NO_NAMESPACE),
            prefixes: vec![""],
            prefix_numbers: HashMap::new(),
            last_prefix: ("", NO_PREFIX),
            uses_default: false,
            declared: Declared::default(),
            scopes: vec![Scope { around: OUTSIDE, declared: Vec::new(), count: 0, cost: 0 }],
        };
        for child in content.children().filter(|child| !child.is_text()) {
            reader.add(child, 0, OUTSIDE);
        }
        // What the one element declares is kept with what is declared around
        // `<Content>`: a document may be written in either way. That is in scope
        // when a name in the content needs it, or it is declared there again.
        // Others "MAY not be present" (core spec 7.3.7).
        let tag = start_tag(top);
        reader.declared.extend(declared_in(tag));
        let mut declared: Vec<_> = top
            .namespaces()
            .filter(|one| match one.name() {
                Some(prefix) => reader.prefix_number(prefix).is_some() || reader.declared.contains(prefix),
                None => !one.uri().is_empty() && (reader.uses_default || tag.contains("xmlns=")),
            })
            .map(declaration)
            .collect();
        declared.sort_by(|(one, _), (other, _)| one.as_str().cmp(other.as_str()));
        let Reader { mut nodes, namespaces, uris, prefixes, mut scopes, .. } = reader;
        nodes[0].end = nodes.len();
        let (count, cost) = (declared.len(), cost(&declared));
        let widest = 1 + count + scopes.iter().map(|scope| scope.count).max().unwrap_or_default();
        let scope_cost = 1 + cost + scopes.iter().map(|scope| scope.cost).max().unwrap_or_default();
        scopes[OUTSIDE as usize].declared = declared;
        let prefixes = prefixes.into_iter().map(Text::new).collect();
        Ok(Content { nodes, namespaces, uris, prefixes, scopes, widest, scope_cost })
    }

    /// The number of a namespace, `None` when nothing here is in it.
    pub(crate) fn namespace(&self, uri: &str) -> Option<u32> {
        self.namespaces.get(uri).copied()
    }

    pub(crate) fn is_attribute(&self, node: usize) -> bool {
        matches!(self.nodes[node].kind, Kind::Attribute(..))
    }

    /// The string value of a node (XPath 1.0, section 5), in its pieces. It
    /// looks at every node below, and reads none.
    pub(crate) fn texts(&self, node: usize) -> impl Iterator<Item = &str> {
        // One of these is empty.
        let (own, below) = match self.nodes.get(node).map(|node| &node.kind) {
            Some(Kind::Text(text) | Kind::Attribute(_, text) | Kind::Comment(text) | Kind::Instruction(_, text)) => {
                (Some(text.as_str()), 0..0)
            }
            Some(Kind::Document | Kind::Element(..)) => (None, node + 1..self.nodes[node].end),
            None => (self.namespace_node(node).map(|(_, uri)| uri), 0..0),
        };
        own.into_iter().chain(self.nodes[below].iter().filter_map(|below| match &below.kind {
            Kind::Text(text) => Some(text.as_str()),
            _ => None,
        }))
    }

    /// The first number after this node and all below it.
    pub(crate) fn end(&self, node: usize) -> usize {
        self.nodes.get(node).map_or(node + 1, |node| node.end)
    }

    /// The parent of a node, `None` for the document.
    pub(crate) fn parent(&self, node: usize) -> Option<usize> {
        match self.nodes.get(node) {
            Some(_) if node == 0 => None,
            Some(node) => Some(node.parent),
            None => Some((node - self.nodes.len()) / self.widest),
        }
    }

    /// Whether this is the number of a namespace node.
    pub(crate) fn is_namespace(&self, node: usize) -> bool {
        node >= self.nodes.len()
    }

    /// Where a node is in document order: an element's namespace nodes come
    /// after it and before its attributes (XPath 1.0, section 5).
    pub(crate) fn place(&self, node: usize) -> (usize, usize) {
        match node.checked_sub(self.nodes.len()) {
            None => (node, 0),
            Some(number) => (number / self.widest, 1 + number % self.widest),
        }
    }

    /// Whether a node is this one or below it. The attributes and namespaces
    /// of an element are below it here.
    pub(crate) fn has_within(&self, node: usize, other: usize) -> bool {
        node == other || !self.is_namespace(node) && (node..self.end(node)).contains(&self.place(other).0)
    }

    /// Puts nodes in document order, each once.
    pub(crate) fn sort(&self, nodes: &mut Vec<usize>) {
        if nodes.len() < 2 {
            return;
        }
        nodes.sort_unstable();
        nodes.dedup();
        if nodes.last().is_some_and(|last| self.is_namespace(*last)) {
            nodes.sort_unstable_by_key(|node| self.place(*node));
        }
    }

    /// The namespaces in scope at a node, by prefix: that which is declared
    /// nearest counts, and `xmlns=""` takes one away (XPath 1.0, 5.4). `xml` is
    /// always among them, and a node that is no element has none.
    fn in_scope(&self, node: usize) -> Vec<(&str, &str)> {
        let Some(Kind::Element(_, scope)) = self.nodes.get(node).map(|node| &node.kind) else { return Vec::new() };
        let mut found = vec![("xml", XML)];
        let mut scope = *scope;
        loop {
            let here = &self.scopes[scope as usize];
            found.extend(here.declared.iter().map(|(prefix, uri)| (prefix.as_str(), uri.as_str())));
            if scope == OUTSIDE {
                break;
            }
            scope = here.around;
        }
        // Stable, so the nearest stays the first of its prefix.
        found.sort_by_key(|(prefix, _)| *prefix);
        found.dedup_by_key(|(prefix, _)| *prefix);
        found.retain(|(_, uri)| !uri.is_empty());
        found
    }

    /// The namespace nodes of an element, by prefix. Finding them, or one of
    /// them, takes as many steps as [`Content::scope_cost`] says.
    pub(crate) fn namespace_nodes(&self, element: usize) -> impl Iterator<Item = usize> {
        let first = self.nodes.len() + element * self.widest;
        (0..self.in_scope(element).len()).map(move |number| first + number)
    }

    pub(crate) fn scope_cost(&self) -> usize {
        self.scope_cost
    }

    /// The prefix and the namespace that a namespace node stands for.
    pub(crate) fn namespace_node(&self, node: usize) -> Option<(&str, &str)> {
        let number = node.checked_sub(self.nodes.len())?;
        self.in_scope(number / self.widest).get(number % self.widest).copied()
    }

    /// The prefix, the local part and the namespace of a node's name (XPath
    /// 1.0, section 5), each empty when it has none.
    pub(crate) fn name(&self, node: usize) -> (&str, &str, &str) {
        match self.nodes.get(node).map(|node| &node.kind) {
            Some(Kind::Element(name, _) | Kind::Attribute(name, _)) => {
                (&self.prefixes[name.prefix as usize], &name.local, &self.uris[name.namespace as usize])
            }
            Some(Kind::Instruction(target, _)) => ("", target, ""),
            Some(_) => ("", "", ""),
            None => ("", self.namespace_node(node).map_or("", |(prefix, _)| prefix), ""),
        }
    }
}

/// The prefix and the namespace that are declared.
fn declaration(one: &roxmltree::Namespace<'_>) -> (Text, Text) {
    (Text::new(one.name().unwrap_or_default()), Text::new(one.uri()))
}

/// The steps for looking through declarations: they are sorted by prefix.
fn cost(declared: &[(Text, Text)]) -> usize {
    declared.iter().map(|(prefix, _)| 2 + prefix.len() / 8).sum()
}

/// A list that mostly gets few more.
fn list(first: Text) -> Vec<Text> {
    let mut list = Vec::with_capacity(4);
    list.push(first);
    list
}

/// The start tag of an element, from its name on.
fn start_tag<'a>(element: Node<'a, '_>) -> &'a str {
    let range = element.range();
    let end = element.first_child().map_or(range.end, |child| child.range().start);
    element.document().input_text().get(range.start + 1..end).unwrap_or_default()
}

/// The prefixes that a start tag declares. The text may stand in a value too,
/// which does no harm: each is read no further than to the next colon.
fn declared_in(tag: &str) -> impl Iterator<Item = &str> {
    let after = tag.match_indices(':').filter(|(at, _)| tag[..*at].ends_with("xmlns"));
    after.filter_map(|(at, _)| tag[at + 1..].split([' ', '\t', '\r', '\n', '=', ':']).next())
}

struct Reader<'a> {
    nodes: Vec<ContentNode>,
    namespaces: HashMap<Text, u32>,
    uris: Vec<Text>,
    /// The number of each namespace by the address the parser has it at, so
    /// that each is read once and not for every node.
    seen: HashMap<*const u8, (&'a str, u32)>,
    /// The last of these: most names are in the namespace of the name before.
    last_namespace: (&'a str, u32),
    prefixes: Vec<&'a str>,
    /// The numbers of all but the first prefixes, which are looked for one by
    /// one.
    prefix_numbers: HashMap<&'a str, u32>,
    /// The last of these: most names have the prefix of the name before.
    last_prefix: (&'a str, u32),
    /// Whether a name with no prefix is in a namespace.
    uses_default: bool,
    /// The prefixes that are declared below the one element, also those that
    /// are around it with the same namespace.
    declared: Declared<'a>,
    scopes: Vec<Scope>,
}

/// How many prefixes a content has before a table of them is made.
const FIRST_PREFIXES: usize = 8;

/// Prefixes, each once. A value may have the text of any number of declarations,
/// so all but the first are looked up and not searched for.
#[derive(Default)]
struct Declared<'a> {
    first: Vec<&'a str>,
    others: HashSet<&'a str>,
}

impl<'a> Declared<'a> {
    fn contains(&self, prefix: &str) -> bool {
        self.first.contains(&prefix) || self.others.contains(prefix)
    }

    fn extend(&mut self, prefixes: impl Iterator<Item = &'a str>) {
        for prefix in prefixes {
            if self.first.contains(&prefix) {
                continue;
            }
            if self.first.len() < FIRST_PREFIXES {
                self.first.push(prefix);
            } else {
                self.others.insert(prefix);
            }
        }
    }
}

impl<'a> Reader<'a> {
    /// The number of a prefix that a name has had.
    fn prefix_number(&self, prefix: &str) -> Option<u32> {
        let first = self.prefixes.iter().take(FIRST_PREFIXES).position(|known| *known == prefix);
        first.map(|number| number as u32).or_else(|| self.prefix_numbers.get(prefix).copied())
    }

    /// The number of a namespace.
    fn namespace(&mut self, uri: &'a str) -> u32 {
        if let Some((known, number)) = self.seen.get(&uri.as_ptr())
            && known.len() == uri.len()
        {
            return *number;
        }
        let text = Text::new(uri);
        let next = self.uris.len() as u32;
        let number = *self.namespaces.entry(text.clone()).or_insert(next);
        if number == next {
            self.uris.push(text);
        }
        self.seen.insert(uri.as_ptr(), (uri, number));
        number
    }

    /// The name of a node, which `written` gives with all that comes after it.
    fn name(&mut self, namespace: Option<&'a str>, local: &str, written: impl FnOnce() -> &'a str) -> Name {
        // `xmlns=""` is no namespace, which the parser gives as an empty one.
        let Some(uri) = namespace.filter(|namespace| !namespace.is_empty()) else {
            return Name { namespace: NO_NAMESPACE, prefix: NO_PREFIX, local: Text::new(local) };
        };
        if !std::ptr::eq(self.last_namespace.0, uri) {
            self.last_namespace = (uri, self.namespace(uri));
        }
        let namespace = self.last_namespace.1;
        // It is written as its local part, or as that after a prefix and ":".
        let written = written();
        let after = written.strip_prefix(local).and_then(|rest| rest.bytes().next());
        let prefix = if !matches!(after, Some(b'=' | b'/' | b'>' | b' ' | b'\t' | b'\r' | b'\n')) {
            let end = written.bytes().position(|byte| byte == b':').unwrap_or_default();
            let prefix = &written[..end];
            if self.last_prefix.0 != prefix {
                let number = self.prefix_number(prefix).unwrap_or_else(|| {
                    self.prefixes.push(prefix);
                    let number = self.prefixes.len() as u32 - 1;
                    if self.prefixes.len() > FIRST_PREFIXES {
                        self.prefix_numbers.insert(prefix, number);
                    }
                    number
                });
                self.last_prefix = (prefix, number);
            }
            self.last_prefix.1
        } else {
            self.uses_default = true;
            NO_PREFIX
        };
        Name { namespace, prefix, local: Text::new(local) }
    }

    /// The number of the scope of an element, whose start tag this is, within
    /// another. Most elements declare nothing.
    fn scope(&mut self, node: Node<'a, '_>, tag: &'a str, around: u32) -> u32 {
        if !tag.as_bytes().contains(&b'x') || !tag.contains("xmlns") {
            return around;
        }
        self.declared.extend(declared_in(tag));
        // The parser lists what an element declares, then what is around it
        // and still holds, in the order there. So what is left of the list
        // once that is taken from its end is new. (The iterator itself, in
        // roxmltree 0.21.3, gives the same from its end as from its start.)
        let listed: Vec<_> = node.namespaces().collect();
        let outer: Vec<_> = node.parent().iter().flat_map(|parent| parent.namespaces()).collect();
        let mut count = listed.len();
        for outer in outer.into_iter().rev() {
            if count > 0 && std::ptr::eq(listed[count - 1], outer) {
                count -= 1;
            }
        }
        if count == 0 {
            return around;
        }
        let declared: Vec<_> = listed.into_iter().take(count).map(declaration).collect();
        let outer = &self.scopes[around as usize];
        let (count, cost) = (outer.count + declared.len(), outer.cost + cost(&declared));
        self.scopes.push(Scope { around, declared, count, cost });
        self.scopes.len() as u32 - 1
    }

    /// Recursive, which is safe: the reader has bounded the depth.
    #[expect(clippy::disallowed_methods, reason = "each name is kept with its namespace")]
    fn add(&mut self, node: Node<'a, '_>, parent: usize, around: u32) {
        // An empty CDATA section makes no node: "A text node always has at
        // least one character of data" (XPath 1.0, 5.7). The parser has
        // joined the texts that are next to each other.
        if node.is_text() && node.text().unwrap_or_default().is_empty() {
            return;
        }
        let at = self.nodes.len();
        let mut scope = around;
        let text = node.document().input_text();
        let kind = if node.is_element() {
            let tag = start_tag(node);
            // `read` sees to what the one element declares.
            if parent != 0 {
                scope = self.scope(node, tag, around);
            }
            Kind::Element(self.name(node.tag_name().namespace(), node.tag_name().name(), || tag), scope)
        } else if let Some(instruction) = node.pi() {
            Kind::Instruction(Text::new(instruction.target), Text::new(instruction.value.unwrap_or_default()))
        } else {
            let text = Text::new(node.text().unwrap_or_default());
            if node.is_text() { Kind::Text(text) } else { Kind::Comment(text) }
        };
        self.nodes.push(ContentNode { kind, parent, end: at + 1 });
        for attribute in node.attributes() {
            let written = || text.get(attribute.range().start..).unwrap_or_default();
            let name = self.name(attribute.namespace(), attribute.name(), written);
            let kind = Kind::Attribute(name, Text::new(attribute.value()));
            self.nodes.push(ContentNode { kind, parent: at, end: self.nodes.len() + 1 });
        }
        for child in node.children() {
            self.add(child, at, scope);
        }
        self.nodes[at].end = self.nodes.len();
    }
}
