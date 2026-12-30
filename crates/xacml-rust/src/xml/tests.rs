//! Tests that `check_tags` counts attributes correctly and enforces the limits
//! on nesting, attributes, and namespace declarations before parsing.

use std::fmt::Write;

use super::*;
use crate::generate::Random;

/// A random document, with the total number of attributes and elements, and the
/// most attributes, namespaces, and levels at any one element.
#[derive(Default)]
struct Made {
    text: String,
    all: usize,
    attributes: usize,
    namespaces: usize,
    depth: usize,
    elements: u32,
}

/// Text that looks like tags or attributes, and isn't.
const NOISE: [&str; 6] = [
    "<!-- <a x='1' xmlns:q=\"r\"> - >' -->",
    "<![CDATA[<a b=\"1\"><a>]] >]]>",
    "<?go <a x='1'> \" ?>",
    "a = \"b\" ' &lt;a b=&quot;",
    " \n",
    "",
];

impl Made {
    fn element(&mut self, random: &mut Random, depth: usize, outside: usize) {
        let space = |random: &mut Random| *random.pick(&[&" ", &"\n", &"\t ", &"  "]);
        let (attributes, namespaces) = (random.below(4), random.below(3));
        let mut parts: Vec<String> = Vec::new();
        for index in 0..attributes {
            let value = *random.pick(&[&"\"\"", &"'>'", &"\"/>\"", &"'\" x=1 xmlns=2 \"'", &"\" ' xmlns:z='1' \""]);
            // The attribute isn't a namespace declaration, though its value or name
            // looks like one.
            let name = *random.pick(&[&"a", &"b.xmlns", &"x-mlns"]);
            let equals = *random.pick(&[&"=", &" =", &"= ", &" \n = "]);
            parts.push(format!("{name}{index}{equals}{value}"));
        }
        for index in 0..namespaces {
            let name = if index == 0 { "xmlns".to_owned() } else { format!("xmlns:p{index}") };
            parts.push(format!("{name}{}'u{}'", random.pick(&[&"=", &" = "]), random.below(3)));
        }
        if random.one_in(2) {
            parts.reverse();
        }
        let inside = outside + namespaces;
        self.all += parts.len();
        self.attributes = self.attributes.max(parts.len());
        self.namespaces = self.namespaces.max(inside);
        self.depth = self.depth.max(depth);
        self.elements += 1;
        self.text.push_str("<e");
        for part in &parts {
            write!(self.text, "{}{part}", space(random)).unwrap();
        }
        if random.one_in(3) {
            self.text.push_str(random.pick(&["/>", " />"]));
            return;
        }
        self.text.push_str(random.pick(&[">", " >"]));
        for _ in 0..random.below(if depth > 5 { 1 } else { 4 }) {
            self.text.push_str(random.pick(&NOISE));
            self.element(random, depth + 1, inside);
        }
        self.text.push_str(random.pick(&["</e>", "</e >"]));
    }
}

#[test]
fn the_limits_hold_exactly_what_a_document_has() {
    let mut random = Random(4);
    for _ in 0..3000 {
        let mut made = Made::default();
        made.element(&mut random, 1, 0);
        let exact = Limits {
            depth: made.depth,
            attributes: made.attributes,
            namespaces: made.namespaces,
            ..Limits::policies()
        };
        let check = |limits: &Limits| parse(&made.text, limits).map(drop).map_err(|error| error.kind);
        assert_eq!(check_tags(&made.text, &exact).unwrap(), made.all, "{}", made.text);
        assert_eq!(check(&exact), Ok(()), "{}", made.text);
        let less = [
            Limits { depth: made.depth - 1, ..exact },
            Limits { attributes: made.attributes.wrapping_sub(1), ..exact },
            Limits { namespaces: made.namespaces.wrapping_sub(1), ..exact },
            // The document itself counts as a node too.
            Limits { nodes: made.all as u32 + made.elements - 1, ..exact },
        ];
        for (at, limits) in less.iter().enumerate() {
            // If the document has none, there is no lower limit to test.
            if [1, made.attributes, made.namespaces, 1][at] > 0 {
                assert_eq!(check(limits), Err(LoadErrorKind::Limit), "{at} of {}", made.text);
            }
        }
    }
}

/// The parser must refuse invalid XML, and never panic.
#[test]
fn what_is_not_xml_is_refused_by_the_parser() {
    let mut random = Random(5);
    for _ in 0..3000 {
        let mut made = Made::default();
        made.element(&mut random, 1, 0);
        let cut = made.text.floor_char_boundary(random.below(made.text.len()));
        let at = made.text.floor_char_boundary(random.below(made.text.len()));
        let mut changed = made.text.clone();
        changed.insert_str(at, random.pick(&["<", ">", "\"", "'", "<!--", "<![CDATA[", "é", "=", "/"]));
        for text in [&made.text[..cut], &changed] {
            let _ = parse(text, &Limits::policies());
        }
        assert!(parse(&made.text[..cut], &Limits::policies()).is_err(), "{}", &made.text[..cut]);
    }
    let deep = "<a>".repeat(200_000);
    assert_eq!(parse(&deep, &Limits::policies()).unwrap_err().kind, LoadErrorKind::Limit);
}

#[test]
fn no_limit_is_deeper_than_the_stack() {
    let limits = Limits { depth: 1_000_000, expression_depth: 1_000_000, ..Limits::policies() };
    let safe = limits.within_the_stack();
    assert_eq!((safe.depth, safe.expression_depth), (DEEPEST, DEEPEST_EXPRESSION));
    let nested = |depth: usize| "<a>".repeat(depth) + &"</a>".repeat(depth);
    assert!(parse(&nested(DEEPEST), &limits).is_ok());
    assert_eq!(parse(&nested(DEEPEST + 1), &limits).unwrap_err().kind, LoadErrorKind::Limit);
}

/// The parser processes each attribute as it reads it, so the limits must also hold
/// for a tag that has no end.
#[test]
fn a_tag_that_never_ends_has_limits() {
    let limits = Limits::requests();
    let kind = |text: &str| parse(text, &limits).unwrap_err().kind;
    let many = |count: usize, one: &str| (0..count).map(|at| one.replace('N', &at.to_string())).collect::<String>();
    for (one, limit) in [(" xmlns:aN=''", limits.namespaces), (" aN=\"\"", limits.attributes)] {
        for (start, end) in [("<a", ""), ("<a", " x=\"></a>"), ("<a", " x='></a>"), ("<b><a", ""), ("<b><a", "<c")] {
            let tag = |count: usize| format!("{start}{}{end}", many(count, one));
            assert_eq!(kind(&tag(limit + 1)), LoadErrorKind::Limit, "{one} {start} {end}");
            assert_eq!(kind(&tag(limit / 2)), LoadErrorKind::Xml, "{one} {start} {end}");
        }
    }
    // Half of the declarations are on the outer element.
    let half = many(limits.namespaces / 2, " xmlns:aN=''");
    assert_eq!(kind(&format!("<b{half}><a{half} xmlns=''")), LoadErrorKind::Limit);
    assert_eq!(kind(&format!("<b{half}><a{half}")), LoadErrorKind::Xml);
}

#[test]
fn the_name_of_a_namespace_has_a_longest() {
    for declaration in ["xmlns", "xmlns:b", "xmlns:b = ", "xmlns\n"] {
        let declare = |length: usize| {
            let equals = if declaration.contains('=') { "" } else { "=" };
            format!("<a c='{0}' {declaration}{equals}'{1}'/>", "v".repeat(5000), "u".repeat(length))
        };
        assert!(parse(&declare(LONGEST_NAMESPACE), &Limits::policies()).is_ok());
        let error = parse(&declare(LONGEST_NAMESPACE + 1), &Limits::policies()).unwrap_err();
        assert_eq!(error.kind, LoadErrorKind::Limit, "{declaration}");
    }
}

/// Only the attributes `xmlns` and `xmlns:<name>` declare a namespace (Namespaces
/// in XML, section 3).
#[test]
fn a_name_that_begins_as_a_declaration_is_none() {
    let limits = Limits { namespaces: 2, ..Limits::policies() };
    let long = "u".repeat(LONGEST_NAMESPACE + 1);
    for name in ["xmlnsa", "xmlns-", "xmlns.b", "xmlnsa:z", "axmlns", "a:xmlns"] {
        let xml = format!("<b xmlns:xmlnsa='n' xmlns:a='m'><c {name} = '{long}' xmlnsb='' xmlnsc=''/></b>");
        assert!(parse(&xml, &limits).is_ok(), "{name}");
    }
    let error = parse(&format!("<b xmlns:xmlnsa='{long}'/>"), &limits).unwrap_err();
    assert_eq!(error.kind, LoadErrorKind::Limit);
}

/// The name of a namespace is copied once, however many values use it.
#[test]
fn a_namespace_is_kept_once() {
    let xml = format!("<a xmlns:p='{}'><b/><c xmlns:p='{}'/></a>", "u".repeat(100), "v".repeat(100));
    let document = Document::parse(&xml).unwrap();
    let mut namespaces = Namespaces::new(Limits::requests());
    let mut of = |name: &str| {
        let node = document.descendants().find(|node| node.is_element() && label(*node) == name).unwrap();
        namespaces.of_prefix(node, "p").unwrap()
    };
    let (outer, within, other) = (of("a"), of("b"), of("c"));
    assert_eq!(outer.as_str().as_ptr(), within.as_str().as_ptr());
    assert_eq!((outer.as_str(), other.as_str()), (&*"u".repeat(100), &*"v".repeat(100)));
}
