use std::fmt::Write as _;

use super::evaluate::{Engine, Focus};
use super::value::{Atom, Item, Value};
use super::*;

const PREFIXES: [(&str, &str); 3] = [("p", "urn:p"), ("q", "urn:q"), ("fn", "http://www.w3.org/2005/xpath-functions")];

fn namespaces(prefix: &str) -> Option<Text> {
    PREFIXES.iter().find(|(known, _)| *known == prefix).map(|(_, uri)| Text::new(uri))
}

fn content(xml: &str) -> Content {
    let xml = format!("<Content>{xml}</Content>");
    Content::read(roxmltree::Document::parse(&xml).unwrap().root_element()).unwrap()
}

/// Evaluates an expression from a node, and returns its value as text: `b true` for
/// a boolean, `n 1.5` for a double, `s text` for a string, `x 1 2` for nodes by
/// their numbers, and `!` with a message for an error. XPath 2.0 also has `i 1` for
/// an integer, `d 1.5` for a decimal, `u text` for an untyped value, and `(b
/// true)(n 1.5)` for a sequence of several items. If the budget ends, the text is
/// `stopped`.
fn evaluate(version: Version, text: &str, content: &Content, from: usize, budget: &Budget) -> String {
    let mut parts = Parts::unlimited();
    let (expression, _) = match Parser::read(text, version, &mut namespaces, &mut parts) {
        Ok(read) => read,
        Err(message) => return format!("! {message}"),
    };
    let engine = Engine { content, budget, version };
    let focus = Focus { node: from, atom: None, position: 1, size: 1, variables: None };
    let atom = |atom: &Atom<'_>| match atom {
        Atom::Boolean(value) => format!("b {value}"),
        Atom::Double(number) => format!("n {number:?}"),
        Atom::String(text) => format!("s {text}"),
        Atom::Untyped(text) => format!("u {text}"),
        Atom::Integer(number) => format!("i {number}"),
        Atom::Decimal(number) => format!("d {number}"),
    };
    match engine.value(&expression, focus) {
        Ok(Value::Nodes(nodes)) => nodes.iter().fold("x".to_owned(), |mut text, node| {
            write!(text, " {node}").unwrap();
            text
        }),
        Ok(Value::One(one)) => atom(&one),
        Ok(Value::Items(items)) => items
            .iter()
            .map(|item| match item {
                Item::Node(node) => format!("(x {node})"),
                Item::Atom(one) => format!("({})", atom(one)),
            })
            .collect(),
        Err(Failure::Stopped(_)) => "stopped".into(),
        Err(Failure::Indeterminate(status)) => format!("! {}", status.message),
    }
}

/// Normalizes an answer for the comparison with another engine. Engines can differ
/// in the number of digits of a double, in the number of digits of a decimal
/// quotient, and in whether a whole decimal is called an integer.
fn alike(answer: &str) -> Vec<String> {
    let part = |part: &str| match part.trim_matches(['(', ')']).split_once(' ') {
        Some(("n", number)) => format!("n {:?}", number.parse::<f64>().unwrap()),
        Some(("i" | "d", number)) => match number.split_once('.') {
            Some((whole, fraction)) => format!("d {whole}.{}", &fraction[..fraction.len().min(15)]),
            None => format!("d {number}"),
        },
        _ => part.to_owned(),
    };
    answer.split_inclusive(')').map(part).collect()
}

/// Compares this engine with another engine over the cases of a file, whose fields
/// are separated by tabs. A line that starts with `#` is skipped. A line with the
/// first field `D` sets the document. Every other line is a case, with these
/// fields: the XPath version, the number of the context node, the expression, and
/// the answer of the other engine. A case without an answer is printed with this
/// engine's answer. Returns the number of cases that were compared, and a
/// description of each difference.
fn compare(cases: &str) -> (usize, Vec<String>) {
    let mut document = content("<none/>");
    let mut xml = "";
    let mut wrong = Vec::new();
    let mut count = 0;
    for line in cases.lines().filter(|line| !line.starts_with('#')) {
        if let Some(text) = line.strip_prefix("D\t") {
            xml = text;
            document = content(&text.replace("\\n", "\n"));
            continue;
        }
        let parts: Vec<&str> = line.split('\t').collect();
        let [version, from, expression, ref expected @ ..] = parts[..] else { panic!("no case: {line}") };
        let version = if version == "1" { Version::One } else { Version::Two };
        let found = evaluate(version, expression, &document, from.parse().unwrap(), &Budget::new(10_000_000));
        let found = found.replace('\n', "\\n");
        let [expected] = *expected else {
            println!("{line}\t{found}");
            continue;
        };
        let is_same = expected == "!" && found.starts_with('!') || alike(&found) == alike(expected);
        count += 1;
        if !is_same {
            wrong.push(format!("{expression}\n    from {from} of {xml}\n    is {found}\n    not {expected}"));
        }
    }
    (count, wrong)
}

#[test]
fn libxml2_and_saxon_agree() {
    for cases in [include_str!("../../tests/data/xpath-1.0.txt"), include_str!("../../tests/data/xpath-2.0.txt")] {
        let (count, wrong) = compare(cases);
        assert!(count > 500 && wrong.is_empty(), "{}", wrong.join("\n"));
    }
}

/// Compares the cases of the file that `XPATH_CASES` names, if it's set.
#[test]
fn other_engines_agree() {
    let Ok(file) = std::env::var("XPATH_CASES") else { return };
    let (count, wrong) = compare(&std::fs::read_to_string(file).unwrap());
    println!("{} of {count} cases differ", wrong.len());
    for one in wrong.iter().take(std::env::var("XPATH_SHOW").map_or(20, |text| text.parse().unwrap())) {
        println!("{one}");
    }
    assert!(wrong.is_empty());
}

// ---- by section -------------------------------------------------------------

const SHELVES: &str = r#"<!--top--><p:shelf xmlns:p="urn:p" xml:lang="en-GB" xml:id="s"><book n="1" xml:id="b1">Emma<by>Austen</by></book><book n="2" xml:id="b2" p:n="x">Dune</book><p:book n="10"/><!--note--><?go now?>end</p:shelf><?after?>"#;

/// Asserts the result of each expression, evaluated from the document node.
fn answers(version: Version, xml: &str, cases: &[(&str, &str)]) {
    let document = content(xml);
    for (text, expected) in cases {
        let found = evaluate(version, text, &document, 0, &Budget::new(1_000_000));
        let is_error = *expected == "!" && found.starts_with('!');
        assert!(found == *expected || is_error, "{text} is {found}, not {expected}");
    }
}

fn in_both(xml: &str, cases: &[(&str, &str)]) {
    answers(Version::One, xml, cases);
    answers(Version::Two, xml, cases);
}

fn first(xml: &str, cases: &[(&str, &str)]) {
    answers(Version::One, xml, cases);
}

fn second(xml: &str, cases: &[(&str, &str)]) {
    answers(Version::Two, xml, cases);
}

/// The nodes of `SHELVES` have these numbers: 0 is the document, 1 the first
/// comment, 2 the shelf with its attributes 3 and 4, 5 the first book with its
/// attributes 6 and 7, 8 its text, 9 `by` with its text 10, 11 the second book with
/// its attributes 12 to 14, 15 its text, 16 the third book with its attribute 17,
/// 18 the second comment, 19 the processing instruction `go`, 20 the last text, and
/// 21 the processing instruction `after`.
#[test]
fn section_2_1_location_steps() {
    in_both(
        SHELVES,
        &[
            ("/", "x 0"),
            (".", "x 0"),
            ("*", "x 2"),
            ("node()", "x 1 2 21"),
            ("child::p:shelf/child::book/attribute::n", "x 6 12"),
            ("p:shelf/book/@n", "x 6 12"),
            ("/child::*/child::*[position()=2]/child::text()", "x 15"),
            ("//by/..", "x 5"),
            ("//by/../..", "x 2"),
            ("/..", "x"),
            (" / p:shelf / book [ 2 ] ", "x 11"),
        ],
    );
}

#[test]
fn section_2_2_axes() {
    in_both(
        SHELVES,
        &[
            ("//by/ancestor::node()", "x 0 2 5"),
            ("//by/ancestor::node()[1]", "x 5"),
            ("//by/ancestor-or-self::node()[1]", "x 9"),
            ("//by/ancestor-or-self::*", "x 2 5 9"),
            ("//@n/ancestor::*", "x 2 5 11 16"),
            ("//@n/parent::*", "x 5 11 16"),
            ("//@n/self::node()", "x 6 12 17"),
            ("//@n/self::*", "x"),
            ("//@n/self::n", "x"),
            ("//@n/descendant-or-self::node()", "x 6 12 17"),
            ("//@n/child::node()", "x"),
            ("//by/descendant::node()", "x 10"),
            ("/p:shelf/descendant::text()", "x 8 10 15 20"),
            ("descendant::*[last()]", "x 16"),
            ("(//book | //book/@*)/descendant-or-self::node()", "x 5 6 7 8 9 10 11 12 13 14 15"),
            ("//book[1]/following-sibling::node()", "x 11 16 18 19 20"),
            ("//book[1]/following-sibling::node()[1]", "x 11"),
            ("//comment()/preceding-sibling::node()", "x 5 11 16"),
            ("//processing-instruction('go')/preceding-sibling::node()[1]", "x 18"),
            ("//@n/following-sibling::node()", "x"),
            ("//@n/preceding-sibling::node()", "x"),
            ("//by/following::node()", "x 11 15 16 18 19 20 21"),
            ("//by/following::node()[2]", "x 15"),
            // The content of an attribute's element also follows the attribute.
            ("//book[1]/@n/following::node()", "x 8 9 10 11 15 16 18 19 20 21"),
            ("//book[2]/@n/following::node()[1]", "x 15"),
            ("//by/preceding::node()", "x 1 8"),
            ("//book[2]/preceding::node()", "x 1 5 8 9 10"),
            ("//book[2]/preceding::node()[1]", "x 10"),
            ("//book[2]/@n/preceding::node()", "x 1 5 8 9 10"),
            ("//by/self::by", "x 9"),
            ("//by/self::book", "x"),
        ],
    );
    answers(Version::Two, SHELVES, &[("namespace::*", "!"), ("//by/namespace::p", "!")]);
    for text in ["other::a", "Child::a", "child:a", "child::", "::a", "@child::a", "child::@a"] {
        in_both(SHELVES, &[(text, "!")]);
    }
}

#[test]
fn section_2_3_node_tests() {
    in_both(
        SHELVES,
        &[
            // A name without a prefix is in no namespace.
            ("//book", "x 5 11"),
            ("//p:book", "x 16"),
            ("//p:*", "x 2 16"),
            ("//q:*", "x"),
            ("//q:book", "x"),
            ("//@p:n", "x 14"),
            ("//@p:*", "x 14"),
            ("//@*", "x 3 4 6 7 12 13 14 17"),
            ("//@node()", "x 3 4 6 7 12 13 14 17"),
            ("//@text()", "x"),
            ("//text()", "x 8 10 15 20"),
            ("//comment()", "x 1 18"),
            ("//processing-instruction()", "x 19 21"),
            ("//processing-instruction( 'go' )", "x 19"),
            ("//processing-instruction(\"nothing\")", "x"),
            ("//none:book", "!"),
            ("//@xml:*", "x 3 4 7 13"),
            ("//text", "x"),
        ],
    );
    answers(Version::One, SHELVES, &[("//processing-instruction(go)", "!"), ("//*:book", "!")]);
    second(SHELVES, &[("//processing-instruction(go)", "x 19"), ("//*:book", "x 5 11 16"), ("//@*:n", "x 6 12 14 17")]);
    for text in ["//element()", "//attribute(n)", "//document-node()", "//comment('a')", "//node(1)"] {
        in_both(SHELVES, &[(text, "!")]);
    }
}

#[test]
fn section_2_4_predicates() {
    in_both(
        SHELVES,
        &[
            ("//book[last()]", "x 11"),
            ("//*[last()]", "x 2 9 16"),
            ("(//*)[last()]", "x 16"),
            ("//book[position()=1]", "x 5"),
            ("//book[position() != 1]", "x 11"),
            ("//book[1.5]", "x"),
            ("//book[0]", "x"),
            ("//book[-1]", "x"),
            ("//book[2-1]", "x 5"),
            ("//book[true()]", "x 5 11"),
            ("//book['']", "x"),
            ("//book['a']", "x 5 11"),
            ("//book[by]", "x 5"),
            ("//book[not(by)]", "x 11"),
            ("//book[@n='2'][1]", "x 11"),
            ("//book[1][@n='2']", "x"),
            ("//book[@n > 1]", "x 11"),
            ("//book[by='Austen' and @n=1]", "x 5"),
            ("//*[count(ancestor::*) = 2]", "x 9"),
            // A predicate on a reverse axis counts from the nearest node. A
            // predicate on the parenthesized axis result counts from the first
            // node in document order.
            ("//by/ancestor::*[2]", "x 2"),
            ("(//by/ancestor::*)[2]", "x 5"),
        ],
    );
    // XPath 1.0 reads every number as a double. In XPath 2.0, this number is an
    // integer, and it's too large for the 64 bits that this engine supports. A
    // predicate after `.` or `..` is valid only in XPath 2.0.
    first(SHELVES, &[("//book[99999999999999999999]", "x"), ("//book/.[1]", "!"), ("//book/..[1]", "!")]);
    second(SHELVES, &[("//book[99999999999999999999]", "!"), ("//book/.[1]", "x 5 11"), ("//by/..[1]", "x 5")]);
}

#[test]
fn section_2_5_abbreviated_syntax() {
    in_both(
        SHELVES,
        &[
            ("//book[1]", "x 5"),
            ("/descendant::*[1]", "x 2"),
            ("//*[1]", "x 2 5 9"),
            (".//by", "x 9"),
            ("//by//../@n", "x 6"),
            ("p:shelf//text()", "x 8 10 15 20"),
            ("//", "!"),
            ("a//", "!"),
            ("a/", "!"),
            ("///a", "!"),
            ("a/ /b", "!"),
        ],
    );
}

#[test]
fn section_3_1_basics_and_3_2_function_calls() {
    in_both(
        SHELVES,
        &[
            ("(((//by)))", "x 9"),
            ("'a \"b\"'", "s a \"b\""),
            ("\"it's\"", "s it's"),
            ("'open", "!"),
            ("()a", "!"),
            ("(1", "!"),
            ("$a", "!"),
            ("//book[@n = $p:a]", "!"),
            ("unknown()", "!"),
            ("p:f(1)", "!"),
            ("true(1)", "!"),
            ("not()", "!"),
            ("concat('a')", "!"),
            ("substring('a', 1, 2, 3)", "!"),
            ("concat('a',)", "!"),
            ("string ( //by )", "s Austen"),
        ],
    );
    // Functions have no namespace in XPath 1.0, so `fn:count` is an error there.
    first(SHELVES, &[("fn:count(//by)", "!"), ("''''", "!"), ("()", "!"), ("1, 2", "!"), ("count(1)", "!")]);
    second(
        SHELVES,
        &[("fn:count(//by)", "i 1"), ("''''", "s '"), ("()", "x"), ("1, 2", "(i 1)(i 2)"), ("count(1)", "i 1")],
    );
}

#[test]
fn section_3_3_node_sets() {
    in_both(
        SHELVES,
        &[
            ("//by | //book", "x 5 9 11"),
            ("//book | //book", "x 5 11"),
            ("//text() | //comment() | /", "x 0 1 8 10 15 18 20"),
            ("(//book | //by)[1]", "x 5"),
            ("(//book)/by", "x 9"),
            ("(//book)//text()", "x 8 10 15"),
            ("id('b2')/text()", "x 15"),
            ("id('b1')[by]/@n", "x 6"),
            ("(//book)[2]/@n | id('s')", "x 2 12"),
            ("'a' | //book", "!"),
            ("('a')/b", "!"),
            ("true()/b", "!"),
        ],
    );
    first(SHELVES, &[("(1)[1]", "!"), ("//book/(by)", "!"), ("//book/string()", "!"), ("//by union //book", "!")]);
    second(
        SHELVES,
        &[
            ("(1)[1]", "i 1"),
            ("//book/(by)", "x 9"),
            // The absolute path is evaluated for each node before it.
            ("//by/(/p:shelf/@xml:lang)", "x 3"),
            ("//by/(//book)/@n", "x 6 12"),
            ("//book/string()", "(s EmmaAusten)(s Dune)"),
            ("//by union //book", "x 5 9 11"),
        ],
    );
}

/// Compares a node-set with a number, a string, or another node-set: "It is true if
/// and only if there is a node" (or a pair of nodes) for which the comparison is
/// true. In a comparison with a boolean, the whole node-set becomes a boolean.
#[test]
fn section_3_4_booleans() {
    first(
        SHELVES,
        &[
            // Compares a node-set with a node-set, a number, a string, and a
            // boolean.
            ("//book/@n = //p:book/@n", "b false"),
            ("//book/@n != //book/@n", "b true"),
            ("//by != //by", "b false"),
            ("//book/@n < //p:book/@n", "b true"),
            ("//p:book/@n < //book/@n", "b false"),
            ("//book/@n = 2", "b true"),
            ("//book/@n != 2", "b true"),
            ("2 < //p:book/@n", "b true"),
            ("//by > 0", "b false"),
            ("//book/@n = '2'", "b true"),
            ("//none = ''", "b false"),
            ("//none != ''", "b false"),
            ("//none = false()", "b true"),
            ("//none != true()", "b true"),
            ("//none < true()", "b true"),
            ("//by = true()", "b true"),
            // Neither operand is a node-set.
            ("true() = 'a'", "b true"),
            ("1 = '1'", "b true"),
            ("1 = '1.0'", "b true"),
            ("'1' = '1.0'", "b false"),
            ("'b' > 'a'", "b false"),
            ("'10' > '9'", "b true"),
            ("true() > false()", "b true"),
            // Operators of the same precedence are evaluated from left to right.
            // `>` binds tighter than `=`, and `and` tighter than `or`.
            ("3 > 2 > 1", "b false"),
            ("1 = 1 = 1", "b true"),
            ("0 = 2 > 1", "b false"),
            ("1 or 0 and 0", "b true"),
            ("(1 or 0) and 0", "b false"),
            ("number('a') = number('a')", "b false"),
            ("number('a') != number('a')", "b true"),
        ],
    );
    // XPath 2.0, 3.5 and 3.6.
    second(
        SHELVES,
        &[
            ("//book/@n = //p:book/@n", "b false"),
            // Two untyped values are compared as strings.
            ("//book[2]/@n < //p:book/@n", "b false"),
            ("//book[2]/@n > //p:book/@n", "b true"),
            ("//book/@n = 2", "b true"),
            ("//by > 0", "!"),
            ("//none = false()", "b false"),
            ("//none != true()", "b false"),
            ("//by = true()", "!"),
            ("//book/@n = true()", "b true"),
            ("true() = 'a'", "!"),
            ("1 = '1'", "!"),
            ("'b' > 'a'", "b true"),
            ("'10' > '9'", "b false"),
            ("3 > 2 > 1", "!"),
            ("1 = 1 = 1", "!"),
            ("1 = 1.0", "b true"),
            ("1 = 1e0", "b true"),
            ("1 eq //none", "x"),
            ("//by eq 'Austen'", "b true"),
            ("//by eq 1", "!"),
            ("//book/@n eq '1'", "!"),
            ("//comment()[1] = 'note'", "b true"),
            ("//by << //comment()[2]", "x"),
            ("//by << (//comment())[2]", "b true"),
            ("//by >> (//comment())[2]", "b false"),
            ("//by is //by", "b true"),
            ("//by is //book", "!"),
            ("//by is 1", "!"),
        ],
    );
}

#[test]
fn section_3_5_numbers() {
    first(
        SHELVES,
        &[
            ("1 + 2 * 3", "n 7.0"),
            ("(1 + 2) * 3", "n 9.0"),
            ("8 div 4 div 2", "n 1.0"),
            ("5 - 2 - 1", "n 2.0"),
            ("5 mod 2", "n 1.0"),
            ("5 mod -2", "n 1.0"),
            ("-5 mod 2", "n -1.0"),
            ("-5 mod -2", "n -1.0"),
            ("1.5 mod .5", "n 0.0"),
            ("1 div 0", "n inf"),
            ("-1 div 0", "n -inf"),
            ("0 div 0", "n NaN"),
            ("1 div -0", "n -inf"),
            ("--1", "n 1.0"),
            ("- - - 1", "n -1.0"),
            ("-//p:book/@n", "n -10.0"),
            // `|` binds more tightly, so the minus applies to the first node of the
            // union.
            ("-//by|//book/@n", "n -1.0"),
            ("-//by|//book[2]/@n", "n NaN"),
            ("//book/@n + 1", "n 2.0"),
            ("//none + 1", "n NaN"),
            ("true() + true()", "n 2.0"),
            ("'1' + '1'", "n 2.0"),
            ("+1", "!"),
            ("1 idiv 2", "!"),
            ("1e3", "!"),
        ],
    );
    // XPath 2.0, 3.4, and functions, 6.2.
    second(
        SHELVES,
        &[
            ("1 + 2 * 3", "i 7"),
            ("7 div 2", "d 3.5"),
            ("6 div 2", "d 3"),
            ("1 div 3", "d 0.333333333333333333"),
            ("7 idiv 2", "i 3"),
            ("-7 idiv 2", "i -3"),
            ("-7.5 idiv 2", "i -3"),
            ("7.5e0 idiv 2", "i 3"),
            ("-5 mod 2", "i -1"),
            ("5.5 mod 2", "d 1.5"),
            ("0.1 + 0.2", "d 0.3"),
            ("0.1e0 + 0.2", "n 0.30000000000000004"),
            ("1 div 0", "!"),
            ("1.0 div 0", "!"),
            ("1 mod 0", "!"),
            ("1 idiv 0", "!"),
            ("1e0 idiv 0", "!"),
            ("1e0 div 0", "n inf"),
            ("1e300 idiv 1", "!"),
            ("9223372036854775807 + 1", "!"),
            ("-9223372036854775807 - 1", "i -9223372036854775808"),
            ("9223372036854775808", "!"),
            ("-(-9223372036854775807 - 1)", "!"),
            ("+1", "i 1"),
            ("--1", "i 1"),
            ("-//p:book/@n", "n -10.0"),
            ("-//by|//book/@n", "!"),
            ("//book/@n + 1", "!"),
            ("//none + 1", "x"),
            ("true() + 1", "!"),
            ("'1' + 1", "!"),
            ("//by + 1", "!"),
            ("//comment()[1] + 1", "!"),
            ("1e3", "n 1000.0"),
            ("1 to 3", "(i 1)(i 2)(i 3)"),
            ("3 to 1", "x"),
            ("2 to 2", "i 2"),
            ("1.5 to 3", "!"),
        ],
    );
}

/// Tests the rules for `*` and names where an operator can occur, and that the
/// longest possible token is read.
#[test]
fn section_3_7_lexical_structure() {
    let xml = "<div and='1' or='2' a-b='3'><mod>4</mod><div>5</div></div>";
    first(
        xml,
        &[
            ("* * *", "n 2025.0"),
            ("/* div 5", "n 9.0"),
            ("div/div div div/mod", "n 1.25"),
            ("/div/@and and /div/@or", "b true"),
            ("div/@a-b", "x 4"),
            ("div/@a -b", "n NaN"),
            ("7-2", "n 5.0"),
            ("7 -2", "n 5.0"),
            ("7mod 4", "n 3.0"),
            ("6 div2", "!"),
            ("1<2", "b true"),
            ("1<=2", "b true"),
            ("1.", "n 1.0"),
            (".5", "n 0.5"),
            ("1.5.5", "!"),
            ("div[@and=1]/mod", "x 5"),
            ("1 and2", "!"),
            ("div /\n\tmod\r", "x 5"),
            ("div/\u{a0}mod", "!"),
            ("p :a", "!"),
            ("p: a", "!"),
            ("p: *", "!"),
            ("a b", "!"),
            ("#", "!"),
            ("", "!"),
            (" ", "!"),
        ],
    );
    second(
        xml,
        &[
            ("(: a (: b :) :) div (::)", "x 1"),
            ("div (: a", "!"),
            ("7mod 4", "!"),
            ("7 mod 4", "i 3"),
            ("1e", "!"),
            ("if", "x"),
            ("div[if (mod) then 1 else 2]", "x 1"),
        ],
    );
}

#[test]
fn section_4_1_node_set_functions() {
    in_both(
        SHELVES,
        &[
            ("id('b1')", "x 5"),
            ("id(' b2  b1 none b1 ')", "x 5 11"),
            ("id(//none)", "x"),
            ("local-name(//p:book)", "s book"),
            ("name(//p:book)", "s p:book"),
            ("namespace-uri(//p:book)", "s urn:p"),
            ("name(//@p:n)", "s p:n"),
            ("name(//book[2]/@xml:id)", "s xml:id"),
            ("namespace-uri(//book[1])", "s "),
            ("name(/)", "s "),
            ("name(//none)", "s "),
            ("name((//text())[1])", "s "),
            ("name(//processing-instruction('go'))", "s go"),
            ("name(//comment()[1][self::text()])", "s "),
            ("name()", "s "),
            ("name(1)", "!"),
        ],
    );
    first(
        SHELVES,
        &[("count(//book)", "n 2.0"), ("last()", "n 1.0"), ("name(//book | //p:book)", "s book"), ("id(1)", "x")],
    );
    second(
        SHELVES,
        &[
            ("count(//book)", "i 2"),
            ("last()", "i 1"),
            ("name(//book)", "!"),
            ("id(1)", "!"),
            ("id(('b1','b2'))", "x 5 11"),
        ],
    );
    // If two elements have the same ID, the first is returned. A value that isn't a
    // name isn't an ID.
    let ids = "<a xml:id='1'><b xml:id=' x '/><c xml:id='x'/><d id='y'/></a>";
    in_both(ids, &[("id('x')", "x 3"), ("id('1')", "x"), ("id('y')", "x")]);
}

#[test]
fn section_4_2_string_functions() {
    in_both(
        SHELVES,
        &[
            ("string(//book[1])", "s EmmaAusten"),
            ("string(//none)", "s "),
            ("string(/)", "s EmmaAustenDuneend"),
            ("string(//comment()[1][.='note'])", "s note"),
            ("string(//processing-instruction('go'))", "s now"),
            ("concat('a', 'b', //by, 1)", "s abAusten1"),
            ("starts-with('abc', 'ab')", "b true"),
            ("starts-with('abc', '')", "b true"),
            ("contains('abc', 'bc')", "b true"),
            ("contains('', '')", "b true"),
            ("substring-before('1999/04/01', '/')", "s 1999"),
            ("substring-after('1999/04/01', '/')", "s 04/01"),
            ("substring-after('1999/04/01', '19')", "s 99/04/01"),
            ("substring-before('a', 'b')", "s "),
            ("substring-after('abc', '')", "s abc"),
            ("substring-before('abc', '')", "s "),
            // These are examples from the XPath 1.0 recommendation.
            ("substring('12345', 2, 3)", "s 234"),
            ("substring('12345', 2)", "s 2345"),
            ("substring('12345', 1.5, 2.6)", "s 234"),
            ("substring('12345', 0, 3)", "s 12"),
            ("substring('12345', number('NaN'), 3)", "s "),
            ("substring('12345', 1, number('NaN'))", "s "),
            ("substring('12345', -42)", "s 12345"),
            ("substring('a\u{20ac}\u{1f600}b', 2, 2)", "s \u{20ac}\u{1f600}"),
            ("normalize-space('  a \t b\n')", "s a b"),
            ("translate('bar','abc','ABC')", "s BAr"),
            ("translate('--aaa--','abc-','ABC')", "s AAA"),
            ("translate('aa','aa','xy')", "s xx"),
            ("string()", "s EmmaAustenDuneend"),
        ],
    );
    first(
        SHELVES,
        &[
            ("substring('12345', -42, 1 div 0)", "s 12345"),
            ("substring('12345', -1 div 0, 1 div 0)", "s "),
            ("string-length('a\u{1f600}')", "n 2.0"),
            ("string-length()", "n 17.0"),
            ("string(//book)", "s EmmaAusten"),
            ("string(1.0)", "s 1"),
            ("string(-0)", "s 0"),
            ("string(1 div 0)", "s Infinity"),
            ("string(-1 div 0)", "s -Infinity"),
            ("string(0 div 0)", "s NaN"),
            ("string(0.1 + 0.2)", "s 0.30000000000000004"),
            ("string(1000000 * 1000000)", "s 1000000000000"),
            ("string(1 div 10000000)", "s 0.0000001"),
            ("string(true())", "s true"),
            ("contains(123, 2)", "b true"),
        ],
    );
    second(
        SHELVES,
        &[
            ("substring('12345', -42, 1e0 div 0)", "s 12345"),
            ("substring('12345', -1e0 div 0, 1e0 div 0)", "s "),
            ("string-length('a\u{1f600}')", "i 2"),
            ("string(//book)", "!"),
            ("concat(//book, 'a')", "!"),
            ("string(1.0)", "s 1"),
            ("string(1.50)", "s 1.5"),
            ("string(-0e0)", "s -0"),
            ("string(1e0 div 0)", "s INF"),
            ("string(-1e0 div 0)", "s -INF"),
            ("string(1e6)", "s 1.0E6"),
            ("string(999999e0)", "s 999999"),
            ("string(1e-6)", "s 0.000001"),
            ("string(1.5e-7)", "s 1.5E-7"),
            ("contains(123, 2)", "!"),
            ("contains(//by, 'Aus')", "b true"),
            ("contains((), ())", "b true"),
            ("translate('a', (), 'b')", "!"),
            ("translate((), 'a', 'b')", "s "),
        ],
    );
}

#[test]
fn section_4_3_boolean_functions() {
    let xml = "<a xml:lang='en'><b/><c xml:lang='EN-us'/><d xml:lang=''><e/></d></a>";
    in_both(
        xml,
        &[
            ("boolean(0)", "b false"),
            ("boolean(-1)", "b true"),
            ("boolean(number('a'))", "b false"),
            ("boolean('')", "b false"),
            ("boolean('false')", "b true"),
            ("boolean(/a)", "b true"),
            ("boolean(/b)", "b false"),
            ("not(/b)", "b true"),
            ("//*[lang('en')]", "x 1 3 4"),
            ("//*[lang('EN-US')]", "x 4"),
            ("//*[lang('en-')]", "x"),
            ("//@*[lang('en')]", "x 2 5"),
            ("lang('en')", "b false"),
        ],
    );
    second(xml, &[("boolean((1, 2))", "!"), ("boolean((/a, 2))", "b true"), ("boolean((2, /a))", "!")]);
}

#[test]
fn section_4_4_number_functions() {
    first(
        SHELVES,
        &[
            ("number(' -1.50\n')", "n -1.5"),
            ("number('1.')", "n 1.0"),
            ("number('.5')", "n 0.5"),
            ("number('- 1')", "n NaN"),
            ("number('+1')", "n NaN"),
            ("number('1e3')", "n NaN"),
            ("number('.')", "n NaN"),
            ("number('')", "n NaN"),
            ("number('1.2.3')", "n NaN"),
            ("number('Infinity')", "n NaN"),
            ("number('INF')", "n NaN"),
            ("number(true())", "n 1.0"),
            ("number(//book/@n)", "n 1.0"),
            ("sum(//@n)", "n 13.0"),
            ("sum(//none)", "n 0.0"),
            ("sum(//by)", "n NaN"),
            ("floor(-1.5)", "n -2.0"),
            ("ceiling(-1.5)", "n -1.0"),
            ("ceiling(-0.5)", "n -0.0"),
            ("round(1.5)", "n 2.0"),
            ("round(-1.5)", "n -1.0"),
            ("round(2.5)", "n 3.0"),
            ("1 div round(-0.2)", "n -inf"),
            ("round(0.49999999999999994)", "n 0.0"),
            ("round(4503599627370497)", "n 4503599627370497.0"),
            ("round(1 div 0)", "n inf"),
            ("round('a')", "n NaN"),
        ],
    );
    second(
        SHELVES,
        &[
            ("number('+1')", "n 1.0"),
            ("number('1e3')", "n 1000.0"),
            ("number('INF')", "n inf"),
            ("number('Infinity')", "n NaN"),
            ("number(//book/@n)", "!"),
            ("number(())", "n NaN"),
            ("sum(//@n)", "n 13.0"),
            ("sum(//none)", "i 0"),
            ("sum((1, 2))", "i 3"),
            ("sum((1, 2.5))", "d 3.5"),
            ("sum(//by)", "!"),
            ("sum(('a', 'b'))", "!"),
            ("round(2.5)", "d 3"),
            ("round(-2.5)", "d -2"),
            ("round(7)", "i 7"),
            ("round(//none)", "x"),
            ("round('a')", "!"),
            ("floor(-1.5)", "d -2"),
            ("ceiling(-1.5)", "d -1"),
            ("abs(-1.5)", "d 1.5"),
        ],
    );
}

/// XPath 1.0, 5.4: an element has a namespace node for each prefix in scope,
/// including `xml`. `xmlns=""` removes the default namespace.
#[test]
fn section_5_4_namespace_nodes() {
    let xml =
        r#"<a xmlns="urn:d" xmlns:p="urn:p"><b xmlns=""/><c xmlns:p="urn:other" xmlns:r="urn:r"/><p:d x="1"/></a>"#;
    let names = |at: &str| {
        let document = content(xml);
        let budget = Budget::new(100_000);
        let nodes =
            evaluate(Version::One, &format!("//node()[local-name()='{at}']/namespace::*"), &document, 0, &budget);
        let each = nodes.split(' ').skip(1).map(|node| {
            let node: usize = node.parse().unwrap();
            let name = |text: &str| evaluate(Version::One, text, &document, node, &budget)[2..].to_owned();
            assert_eq!(name("namespace-uri()"), "");
            assert_eq!(name("local-name()"), name("name()"));
            assert_eq!(name("name(..)").rsplit(':').next(), Some(at));
            format!("{}={}", name("name()"), name("string()"))
        });
        each.collect::<Vec<_>>().join(" ")
    };
    let xml_too = "xml=http://www.w3.org/XML/1998/namespace";
    assert_eq!(names("a"), format!("=urn:d p=urn:p {xml_too}"));
    assert_eq!(names("b"), format!("p=urn:p {xml_too}"));
    assert_eq!(names("c"), format!("=urn:d p=urn:other r=urn:r {xml_too}"));
    assert_eq!(names("d"), format!("=urn:d p=urn:p {xml_too}"));
    first(
        xml,
        &[
            ("count(//namespace::*)", "n 12.0"),
            ("count(//namespace::p)", "n 4.0"),
            ("count(//namespace::p:*)", "n 0.0"),
            ("count(//namespace::node())", "n 12.0"),
            ("count(//namespace::text())", "n 0.0"),
            ("count(//@x/namespace::*)", "n 0.0"),
            ("count(//namespace::r/ancestor::node())", "n 3.0"),
            ("//namespace::r/..", "x 3"),
            ("//namespace::r/following::node()", "x 4"),
            ("//namespace::r/preceding::node()", "x 2"),
            ("//namespace::r/self::*", "x"),
            ("count(//namespace::r/self::node())", "n 1.0"),
            ("count(//namespace::r/descendant-or-self::node())", "n 1.0"),
            ("//namespace::r = 'urn:r'", "b true"),
            // Namespace nodes come after their element and before its attributes.
            ("name((//namespace::* | //@x | //*)[last()])", "s x"),
        ],
    );
}

/// Of the namespaces that are declared around `<Content>`, only those that names in
/// the content use are in scope.
#[test]
fn namespaces_from_around_the_content() {
    for (xml, count) in [
        (r#"<Content xmlns="urn:d" xmlns:p="urn:p" xmlns:unused="urn:u"><p:a xmlns=""><b/></p:a></Content>"#, "n 2.0"),
        // The content declares this prefix itself, so it counts even though no name
        // uses it.
        (r#"<Content xmlns:p="urn:p"><a xmlns:p="urn:p"><b/></a></Content>"#, "n 2.0"),
        (r#"<Content xmlns:p="urn:p"><a><b xmlns:p="urn:other" p:c=""/></a></Content>"#, "n 2.0"),
        // White space around the "=" makes no difference, also if no name uses the
        // default namespace (XML 1.0, 2.3).
        (r#"<Content><p:a xmlns:p="urn:p" xmlns="urn:d"><b xmlns:b="urn:b"/></p:a></Content>"#, "n 4.0"),
        (r#"<Content><p:a xmlns:p="urn:p" xmlns = "urn:d"><p:b/></p:a></Content>"#, "n 3.0"),
        ("<Content><p:a xmlns\n=\t'urn:d' xmlns:p='urn:p'><p:b/></p:a></Content>", "n 3.0"),
        // Text that has no "=" after `xmlns` isn't a declaration.
        (r#"<Content xmlns="urn:d"><p:a xmlns:p="urn:p" c="xmlns"><p:b/></p:a></Content>"#, "n 2.0"),
    ] {
        let document = Content::read(roxmltree::Document::parse(xml).unwrap().root_element()).unwrap();
        let found =
            evaluate(Version::One, "count(//*[local-name()='b']/namespace::*)", &document, 0, &Budget::new(1000));
        assert_eq!(found, count, "{xml}");
    }
}

/// The prefix can start with the same letters as the local part, or equal it.
#[test]
fn prefixes_are_told_from_local_parts() {
    let xml = r#"<ab:a xmlns:ab="urn:p" xmlns:a="urn:q" ab:a="1" a="2" a:a="3"><a:a/><a/><ab:ab/></ab:a>"#;
    let names = "for $node in (//*, //@*) return name($node)";
    second(xml, &[(names, "(s ab:a)(s a:a)(s a)(s ab:ab)(s ab:a)(s a)(s a:a)")]);
}

/// Tests the parts of XPath 2.0 that XPath 1.0 doesn't have.
#[test]
fn what_only_xpath_2_has() {
    second(
        SHELVES,
        &[
            ("for $b in //book return $b/@n", "x 6 12"),
            ("for $a in (1, 2), $b in ('x', 'y') return concat($b, $a)", "(s x1)(s y1)(s x2)(s y2)"),
            ("for $a in 1 return for $b in 2 return ($a, $b)", "(i 1)(i 2)"),
            ("for $a in 1 return for $a in 2 return $a", "i 2"),
            ("some $b in //book satisfies $b/by", "b true"),
            ("every $b in //book satisfies $b/by", "b false"),
            ("every $b in () satisfies false()", "b true"),
            ("some $b in () satisfies true()", "b false"),
            ("if (//by) then 'yes' else 'no'", "s yes"),
            ("if (//none) then 1 div 0 else 2", "i 2"),
            ("//book intersect //*[by]", "x 5"),
            ("//book except //*[by]", "x 11"),
            ("(1, 2, 3)[. > 1]", "(i 2)(i 3)"),
            ("(1, 2, 3)[2]", "i 2"),
            ("(//by, //book)[1]", "x 9"),
            // The names are in the order of the sequence, not in document order.
            ("(//by, //book)/name()", "(s by)(s book)(s book)"),
            ("(1, 2)/a", "!"),
            ("(1, 2)[a]", "!"),
            ("(1, 2)[/a]", "!"),
            ("(1, 2)[//a = 1]", "!"),
            ("//book/(by, 1)", "!"),
            ("//book/position()", "(i 1)(i 2)"),
            // A path that finds nothing has no value that isn't a node, so it's
            // valid as an operand.
            ("//book | //none/1", "x 5 11"),
            ("//book | //by/1", "!"),
            ("//book except //none/string()", "x 5 11"),
            ("//none/1/a", "x"),
            ("//by/1/a", "!"),
            // If an operand is empty, the result is empty, even if the other one is
            // a string or a boolean (3.4). An operand with several items is still an
            // error.
            ("//none * 'a'", "x"),
            ("true() - //none", "x"),
            ("2 * 'a'", "!"),
            ("//none * (1, 2)", "!"),
            ("reverse((1, 2, 3))", "(i 3)(i 2)(i 1)"),
            ("subsequence((1, 2, 3), 2)", "(i 2)(i 3)"),
            ("subsequence((1, 2, 3), 1.5, 1)", "i 2"),
            ("index-of((10, 20, 10), 10)", "(i 1)(i 3)"),
            ("index-of((1, 'a'), 'a')", "i 2"),
            ("distinct-values((1, 1.0, 1e0, 'a', 'a', '1'))", "(i 1)(s a)(s 1)"),
            ("string-join(//book/@n, '-')", "s 1-2"),
            ("string-join((1, 2), '-')", "!"),
            ("max(//@n)", "n 10.0"),
            ("max((1, 2.5, 2))", "d 2.5"),
            ("min(('b', 'a'))", "s a"),
            ("max((1, 'a'))", "!"),
            ("max(())", "x"),
            ("max((1, number('NaN')))", "n NaN"),
            ("avg((1, 2))", "d 1.5"),
            ("avg(//@n[. < 3])", "n 1.5"),
            // The average is the sum divided by the count, and the sum of a single
            // value is that value (functions, 15.4.2 and 15.4.5).
            ("1 div sum(-0e0)", "n -inf"),
            ("1 div avg(-0e0)", "n -inf"),
            ("1 div avg((-0e0, -0e0))", "n -inf"),
            ("1 div avg((-0e0, 0e0))", "n inf"),
            ("upper-case('stra\u{df}e')", "s STRASSE"),
            ("lower-case('ABC')", "s abc"),
            ("ends-with('abc', 'bc')", "b true"),
            ("exists(//by)", "b true"),
            ("empty(//by)", "b false"),
            ("data(//by)", "u Austen"),
            ("root(//by)", "x 0"),
        ],
    );
    // The error for an unsupported part of XPath 2.0 names that part.
    for (text, name) in [
        ("//by instance of element()", "instance"),
        ("1 cast as xs:string", "cast"),
        ("'1' castable as xs:integer", "castable"),
        ("//by treat as element()", "treat"),
        ("matches('a', 'a')", "matches"),
        ("current-date()", "current-date"),
        ("doc('file:///etc/passwd')", "doc"),
        ("//element(book)", "element"),
        ("for $a in 1 return $b", "$b"),
        ("//by/namespace::*", "namespace"),
        ("starts-with('a', 'a', 'x')", "starts-with"),
    ] {
        let found = evaluate(Version::Two, text, &content(SHELVES), 0, &Budget::new(1000));
        assert!(found.starts_with('!') && found.contains(name), "{text}: {found}");
    }
}

// ---- in this engine -----------------------------------------------------------

fn parse(text: &str, version: Option<Version>) -> Result<XPath, String> {
    XPath::parse(text, version, &mut namespaces, &mut Parts::unlimited())
}

/// Core spec 7.3.7: "It shall be an error if this evaluation returns anything
/// other than a sequence of nodes".
#[test]
fn only_nodes_are_selected() {
    for version in [Version::One, Version::Two] {
        for text in ["count(//a)", "'a'", "1", "true()", "//a = 'b'", "string(//a)", "concat('a', 'b')", "a or b"] {
            assert!(parse(text, Some(version)).is_err(), "{text}");
        }
        for text in ["//a", "id('a')", "(//a)[1]", "//a | //b", "/"] {
            assert!(parse(text, Some(version)).is_ok(), "{text}");
        }
    }
    assert!(parse("1 + 1", Some(Version::One)).is_err());
    assert!(parse("//a/1", Some(Version::Two)).is_err());
    let document = content(SHELVES);
    let select = |text: &str| parse(text, Some(Version::Two)).unwrap().select(&document, 0, &Budget::new(1000));
    // The nodes are in document order without duplicates.
    assert_eq!(select("(//by, //book, //by)").unwrap(), [5, 9, 11]);
    assert_eq!(select("()").unwrap(), [0; 0]);
    let code = |text: &str| select(text).err().map(|failure| failure.status().unwrap().code);
    assert_eq!(code("data(//by)"), code("(1, 2)"));
    assert_eq!(code("(1, 2)"), Some(crate::StatusCode::SyntaxError));
    assert_eq!(code("if (//by + 1) then //by else ()"), Some(crate::StatusCode::ProcessingError));
}

/// An expression without a declared version is accepted only if it means the same
/// in both versions.
#[test]
fn an_expression_with_no_version() {
    for text in ["//a", "a/b[1]/@c", "//a[b='c']/..", "/a[b[2]]", "ancestor::a[1]", "//comment()"] {
        assert!(parse(text, None).is_ok(), "{text}");
    }
    // XPath 2.0 removes white space around a target, and XPath 1.0 doesn't.
    for text in ["//processing-instruction()", "//processing-instruction( 'go' )", "a[processing-instruction(\"go\")]"]
    {
        assert!(parse(text, None).is_ok(), "{text}");
    }
    for text in
        ["//processing-instruction(' go ')", "processing-instruction('go\n')", "a[processing-instruction(' go')]"]
    {
        assert!(parse(text, None).is_err(), "{text}");
        for version in [Version::One, Version::Two] {
            assert!(parse(text, Some(version)).is_ok(), "{text}");
        }
    }
    for text in ["//a[b=1]", "//a[last()]", "//a | //b", "(//a)[1]", "id('a')", "namespace::a", "a[namespace::b]"] {
        assert!(parse(text, None).is_err(), "{text}");
    }
}

#[test]
fn an_expression_has_limits() {
    let nested = |depth: usize| format!("{}a{}", "(".repeat(depth), ")".repeat(depth));
    let within = |depth: usize| format!("a{}{}", "[b".repeat(depth), "]".repeat(depth));
    let calls = |depth: usize| format!("a[{}1{}]", "floor(".repeat(depth), ")".repeat(depth));
    let loops = |depth: usize| format!("for {} return a", ["$a in b"; 20][..depth].join(", "));
    for version in [Version::One, Version::Two] {
        for text in [nested(8), within(8), calls(7)] {
            assert!(parse(&text, Some(version)).is_ok(), "{text}");
        }
        for text in [nested(9), within(9), calls(8), nested(2000)] {
            assert_eq!(parse(&text, Some(version)).unwrap_err(), "an XPath nested too deep");
        }
        let long = |length: usize| parse(&"a".repeat(length), Some(version));
        assert!(long(4096).is_ok() && long(4097).is_err());
        // Each step, predicate, operator, and value counts as one part.
        let parts =
            |text: &str, count: usize| XPath::parse(text, Some(version), &mut namespaces, &mut Parts::new(count));
        for (text, count) in [("a/b[c]", 4), ("a[1 + 2 = 3]", 7), ("a[not(b or c)]", 6), ("a | b", 3), ("//a", 2)] {
            assert!(parts(text, count).is_ok(), "{text}");
            assert!(parts(text, count - 1).is_err(), "{text}");
        }
    }
    assert!(parse(&loops(8), Some(Version::Two)).is_ok());
    assert!(parse(&loops(9), Some(Version::Two)).is_err());
}

/// The longest and most deeply nested expressions can be parsed, evaluated, and
/// freed on a small stack.
#[test]
fn no_expression_takes_much_of_the_stack() {
    let level = |inner: &str| format!("(a|b[1<2 and 1=1 or 1+1*-{inner}])");
    let deep = (0..2).fold("a".to_owned(), |inner, _| level(&format!("count({inner})")).replace("count", "sum"));
    let mut texts =
        vec![format!("a[{}1]", "1+".repeat(2000)), format!("a[{}1]", "-".repeat(4000)), "a/".repeat(2000) + "a"];
    texts.extend([format!("a{}", "|a".repeat(2000)), format!("a[{}a]", "a or ".repeat(800)), deep]);
    std::thread::Builder::new()
        .stack_size(1 << 19)
        .spawn(move || {
            let document = content("<a><a><b/><b/></a></a>");
            for text in texts {
                for version in [Version::One, Version::Two] {
                    let budget = Budget::new(1_000_000);
                    match parse(&text, Some(version)) {
                        Ok(path) => drop(path.select(&document, 0, &budget)),
                        Err(message) => panic!("{message}: {text}"),
                    }
                }
            }
        })
        .unwrap()
        .join()
        .unwrap();
}

/// Visiting nodes, building text, and storing values all cost steps, even if no
/// node is found.
#[test]
fn what_is_read_through_counts() {
    let many = content(&format!("<a>{}</a>", "<b/>".repeat(1000)));
    let long = content(&format!("<a>{}</a>", "x".repeat(100_000)));
    for (version, document, text, fewest) in [
        (Version::One, &many, "string(a)", 1000),
        (Version::One, &many, "count(//c)", 2000),
        (Version::One, &many, "count(//b[count(preceding-sibling::b) = 5])", 500_000),
        (Version::One, &many, "count(//b/following::c)", 1000),
        (Version::One, &many, "count(//b/preceding-sibling::b)", 500_000),
        (Version::One, &many, "//b = //b", 10_000),
        (Version::One, &many, "id('x')", 1000),
        (Version::One, &many, "count(//b/namespace::*)", 3000),
        (Version::One, &long, "concat(a, a, a)", 300_000),
        (Version::One, &long, "translate(a, 'x', 'y')", 100_000),
        (Version::One, &long, "contains(a, 'y')", 6000),
        (Version::One, &long, "a = 1", 25_000),
        (Version::Two, &many, "count(1 to 100000)", 1_000_000),
        (Version::Two, &many, "count(for $a in //b return $a)", 30_000),
        (Version::Two, &many, "count(distinct-values(1 to 1000))", 500_000),
        (Version::Two, &many, "count(//b intersect //b)", 16_000),
        (Version::Two, &long, "upper-case(a)", 100_000),
    ] {
        let budget = Budget::new(100_000_000);
        let found = evaluate(version, text, document, 0, &budget);
        assert!(!found.starts_with('!') && budget.used() >= fewest, "{text}: {found} in {} steps", budget.used());
        assert_eq!(evaluate(version, text, document, 0, &Budget::new(fewest / 2)), "stopped", "{text}");
    }
}

/// Core spec 7.1.1: the Unicode form of a text makes no difference to any function.
#[test]
fn every_operation_takes_one_form_of_a_text() {
    let xml = "<a b='caf\u{e9}'>cafe\u{301}<i>e</i>\u{301}</a>";
    in_both(
        xml,
        &[
            ("string(a)", "s caf\u{e9}\u{e9}"),
            ("contains(a, a/@b)", "b true"),
            ("starts-with(a, 'cafe\u{301}')", "b true"),
            ("a/@b = 'cafe\u{301}'", "b true"),
            ("substring('cafe\u{301}', 4)", "s \u{e9}"),
            ("concat('e', '\u{301}') = '\u{e9}'", "b true"),
            ("substring-after('cafe\u{301}', 'caf')", "s \u{e9}"),
        ],
    );
    first(xml, &[("string-length(a)", "n 5.0")]);
    second(xml, &[("string-length(a)", "i 5"), ("string-join(('e', '\u{301}'), '')", "s \u{e9}")]);
}

/// In some cases, the accent is even in a different element than its letter.
#[test]
fn a_text_equals_one_that_is_spelt_in_another_way() {
    for (inside, wanted, equal) in [
        ("caf\u{e9}", "cafe\u{301}", true),
        ("cafe\u{301}", "caf\u{e9}", true),
        ("caf<i>e</i>\u{301}", "caf\u{e9}", true),
        ("cafe", "caf\u{e9}", false),
        ("\u{212a}", "K", true),
        ("a\u{212a}<i>\u{212a}</i>", "aKK", true),
        ("K\u{327}", "K", false),
        ("K<i>\u{327}</i>", "K", false),
        ("\u{3b1}\u{313}\u{300}\u{345}", "\u{1f82}", true),
        ("", "\u{e9}", false),
    ] {
        let document = content(&format!("<a><b>{inside}</b></a>"));
        // The first is parsed as `Predicate::Equals`, and the second as a general
        // expression.
        for text in [format!("/a[b='{wanted}']"), format!("/a['{wanted}'=b]")] {
            let path = parse(&text, Some(Version::One)).unwrap();
            assert_eq!(!path.select(&document, 0, &Budget::new(1000)).unwrap().is_empty(), equal, "{text}");
        }
    }
}

#[test]
fn a_node_has_a_path_back_to_it() {
    let document = content(r#"<!--x--><a xmlns="urn:d" xmlns:p="urn:p" b="1" p:c="2">t<b/><?i?><b xmlns=""/></a>"#);
    let nodes = parse("//node() | //@* | //namespace::* | /", Some(Version::One)).unwrap();
    let nodes = nodes.select(&document, 0, &Budget::new(10_000)).unwrap();
    assert_eq!(nodes.len(), 9 + 3 + 3 + 2);
    for node in nodes {
        let (path, text) = XPath::to_node(&document, node, &Budget::new(1000)).unwrap();
        assert_eq!(path.select(&document, 0, &Budget::new(1000)).unwrap(), [node], "{text}");
        assert_eq!(parse(&text, Some(Version::One)).unwrap(), path);
    }
    // Finding the position of the node costs a step for each sibling before it.
    let many = content(&format!("<a>{}</a>", "<b/>".repeat(1000)));
    let budget = Budget::new(10_000);
    assert!(XPath::to_node(&many, many.nodes.len() - 1, &budget).unwrap().1.ends_with("/node()[1000]"));
    assert!(budget.used() >= 1000);
}
