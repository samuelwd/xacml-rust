//! Compares the translated patterns with an independent matcher, which is based
//! only on the grammar of XML Schema part 2, appendix F, and the anchors `^`
//! and `$` of XPath. The tests generate patterns from the productions of the
//! grammar, and calculate the expected matches from the same productions.

use std::collections::BTreeSet;

use super::*;
use crate::generate::Random;

fn compile(pattern: &str) -> Result<Pattern, String> {
    Read::new(pattern)?.compile(Patterns::of_a_call().room)
}

fn finds(pattern: &Pattern, text: &str) -> bool {
    pattern.is_match(text, &Budget::new(u64::MAX)).unwrap()
}

fn matches(pattern: &str, text: &str) -> bool {
    let compiled = compile(pattern).unwrap_or_else(|error| panic!("{pattern}: {error}"));
    finds(&compiled, text)
}

#[test]
fn a_pattern_matches_anywhere_unless_anchored() {
    assert!(matches("bra", "abracadabra") && matches("", "a") && matches("a|", ""));
    assert!(matches("^a.*a$", "abracadabra"));
    assert!(!matches("^bra", "abracadabra"));
    assert!(!matches("^a$", "a\n"));
    assert!(!matches("a.b", "a\rb"));
    assert!(matches("^a+?b{2}?c*?$", "aabbc"), "as little as they can");
}

#[test]
fn classes_mean_what_xml_schema_says() {
    assert!(matches(r"^\w$", "+") && matches(r"^\w$", "$") && !matches(r"^\w$", "_"));
    assert!(matches("^[a-z-[aeiou]]+$", "xyz") && !matches("^[a-z-[aeiou]]+$", "xaz"));
    assert!(matches("^[-a]+$", "a-") && matches("^[a-]+$", "a-") && matches("^[a&&b]+$", "&ab"));
    assert!(matches(r"^\p{Lu}\i\c*$", "Ab-1"));
    assert!(matches(r"^[\w\-]+$", "a-b") && matches(r"^\S+$", "a\u{a0}"));
    // The subtraction applies to the negated group (F.1).
    assert!(!matches("^[^a-z-[0-9]]+$", "123") && matches("^[^a-z-[0-9]]+$", "ABC"));
    assert!(matches("^[a-z-[b-y-[m]]]+$", "amz") && !matches("^[a-z-[b-y-[m]]]+$", "c"));
    // An escaped `[` or `^` is an ordinary character, also at the start of a
    // range.
    assert!(matches(r"^[\[-a]$", "_") && matches(r"^[\^-z]+$", "abc") && !matches(r"^[\^-z]+$", "-"));
}

#[test]
fn what_the_grammar_does_not_have_is_refused() {
    let wrong = [
        r"(a)\1",
        "(?i)a",
        r"\p{IsGreek}",
        r"\P{IsGreek}",
        r"\p{Xx}",
        r"\p{L",
        r"\pL",
        r"\p{Lul}",
        r"\p{Cs}",
        r"\q",
        r"\u0041",
        r"\b",
        r"\<",
        "[a",
        "a\\",
        "[a[b]]",
        "*a",
        "+",
        "a**",
        "a++",
        "a?{2}",
        "a+??",
        "^*",
        "^{2}",
        "$+",
        "[]",
        "[^]",
        "[]a]",
        "[].]",
        "a]",
        "a}",
        "{2}",
        "a{",
        "a{}",
        "a{,2}",
        "a{2",
        "a{2,1}",
        "a{x}",
        "a{1,2,3}",
        "a{99999999999}",
        "(a",
        "a)",
        "(a))",
        "[z-a]",
        "[a--]",
        "[--a]",
        "[a-c-e]",
        r"[\w-.]",
        "[a-[b]c]",
        "[-[a]]",
        "[a-[]]",
        r"[a-\d]",
        "[a-z",
        "[a-",
        "[a-[b]",
        "a{100000}{100000}",
        r"\w{100}",
    ];
    for wrong in wrong {
        assert!(compile(wrong).is_err(), "{wrong}");
    }
    let nested = |depth| "(".repeat(depth) + "a" + &")".repeat(depth);
    assert!(compile(&nested(MAX_NESTING)).is_ok() && compile(&nested(MAX_NESTING + 1)).is_err());
    let nested = |depth| "[a-".repeat(depth) + "[b]" + &"]".repeat(depth);
    assert!(compile(&nested(MAX_NESTING)).is_ok() && compile(&nested(MAX_NESTING + 1)).is_err());
    assert!(compile(&"a".repeat(MAX_PATTERN)).is_ok() && compile(&"a".repeat(MAX_PATTERN + 1)).is_err());
}

/// The characters in XML Schema's `SingleCharEsc` production, plus XPath's
/// `$`, except for tab, newline, and carriage return.
const ESCAPED: &str = r"\|.?*+(){}-[]^$";

fn characters() -> Vec<char> {
    ('\u{20}'..'\u{7f}').chain(['\t', '\n', '\r', '\u{e9}', '\u{3b1}']).collect()
}

fn escaped(character: char) -> Option<String> {
    match character {
        '\t' => Some(r"\t".into()),
        '\n' => Some(r"\n".into()),
        '\r' => Some(r"\r".into()),
        // `\$` is an addition of XPath. The others are also in XML Schema.
        other => ESCAPED.contains(other).then(|| format!("\\{other}")),
    }
}

/// Tests every range against the rules for `s-e` in F.1: with plain and escaped
/// ends, with and without negation, and with and without a subtraction.
#[test]
fn every_range_is_read_as_the_specification_has_it() {
    let characters = characters();
    let mut valid = 0;
    for &start in &characters {
        for &end in &characters {
            for (is_plain, is_end_plain) in [(true, true), (true, false), (false, true), (false, false)] {
                let write = |character: char, plain| {
                    if plain { Some(character.to_string()) } else { escaped(character) }
                };
                let (Some(first), Some(last)) = (write(start, is_plain), write(end, is_end_plain)) else { continue };
                for negated in [false, true] {
                    let plain_start = is_plain.then_some(start);
                    let plain_end = is_end_plain.then_some(end);
                    // The characters in the class and whether the class is
                    // negated, or `None` if no production allows the pattern.
                    let expected: Option<(Vec<char>, bool)> = match (plain_start, plain_end) {
                        (_, Some('\\' | '[' | ']')) | (Some('[' | ']'), _) => None,
                        // `[^-e]` is a negated class of two characters. In `[\-e]`,
                        // the backslash escapes the `-`.
                        (Some('^'), _) if !negated => Some((vec!['-', end], true)),
                        (Some('\\'), _) => Some((vec!['-', end], negated)),
                        (Some('-'), _) | (_, Some('-')) => None,
                        _ if end < start => None,
                        _ => Some(((start..=end).collect(), negated)),
                    };
                    for subtracted in ["", "-[m~]"] {
                        let sign = if negated { "^" } else { "" };
                        let pattern = format!("^[{sign}{first}-{last}{subtracted}]$");
                        let found = compile(&pattern);
                        let Some((set, is_negated)) = &expected else {
                            assert!(found.is_err(), "{pattern:?} should be refused");
                            continue;
                        };
                        let found = found.unwrap_or_else(|error| panic!("{pattern:?}: {error}"));
                        valid += 1;
                        for &one in &characters {
                            let expected =
                                set.contains(&one) != *is_negated && (subtracted.is_empty() || !"m~".contains(one));
                            let mut text = [0; 4];
                            let found = finds(&found, one.encode_utf8(&mut text));
                            assert_eq!(found, expected, "{pattern:?} over {one:?}");
                        }
                    }
                }
            }
        }
    }
    assert!(valid > 20_000, "{valid}");
}

/// The names of the POSIX classes in the `regex` syntax, which are written
/// between colons.
const POSIX: [&str; 14] = [
    "alnum", "alpha", "ascii", "blank", "cntrl", "digit", "graph", "lower", "print", "punct", "space", "upper", "word",
    "xdigit",
];

/// In XML Schema, `[:name:]` is a class of the characters that it's written
/// with (F.1). In the `regex` syntax, such a name inside a class is a class of
/// its own.
#[test]
fn a_name_between_colons_is_its_characters() {
    for name in POSIX {
        for (class, is_in) in [
            (format!("[:{name}:]"), true),
            (format!("[^:{name}:]"), false),
            (format!("[:^{name}:]"), true),
            (format!("[\\p{{L}}\\P{{L}}-[:{name}:]]"), false),
        ] {
            let compiled = compile(&format!("^{class}$")).unwrap();
            for one in characters() {
                let is_named = one == ':' || name.contains(one) || (class.starts_with("[:^") && one == '^');
                assert_eq!(finds(&compiled, &one.to_string()), is_named == is_in, "{class} over {one:?}");
            }
        }
        assert!(compile(&format!("[[:{name}:]]")).is_err() && compile(&format!("[a[:{name}:]]")).is_err());
    }
}

/// Tests pairs of characters, inside and outside a class. Characters that are
/// syntax there in the XML Schema grammar are left out, and no others can have
/// a special meaning. The `regex` syntax has more, such as `&&`, `--`, `~~`,
/// `(?`, and `\b`.
#[test]
fn no_two_characters_are_syntax_of_the_other_language() {
    let characters: Vec<char> = ('\u{1}'..='\u{7f}').chain(['\u{85}', '\u{2028}']).collect();
    let mut read = 0;
    for &first in &characters {
        for &second in &characters {
            // The class contains `a` and both characters. Characters that could
            // start or end a class, a range, or an escape are left out.
            if ![first, second].iter().any(|one| r"[]\-".contains(*one)) {
                let compiled = compile(&format!("^[a{first}{second}]$")).unwrap();
                for one in [first, second, 'a', 'd', 'w', ':', '&', '~', '^', '7', ' ', 'B'] {
                    let expected = one == first || one == second || one == 'a';
                    assert_eq!(finds(&compiled, &one.to_string()), expected, "[a{first:?}{second:?}] over {one:?}");
                }
                read += 1;
            }
            if [first, second].iter().any(|one| r"\|.?*+(){}[]^$".contains(*one)) {
                continue;
            }
            let compiled = compile(&format!("^x{first}{second}y$")).unwrap();
            assert!(finds(&compiled, &format!("x{first}{second}y")), "{first:?}{second:?}");
            assert!(!finds(&compiled, "xy") && !finds(&compiled, &format!("x{first}y")), "{first:?}{second:?}");
            assert!(!finds(&compiled, &format!("x{second}{first}y")) || first == second, "{first:?}{second:?}");
        }
    }
    assert!(read > 15_000, "{read}");
    // Every escape that isn't in the grammar is an error.
    for letter in '\u{1}'..='\u{7f}' {
        let known = r"\|.?*+(){}-[]^$nrtsSiIcCdDwW".contains(letter);
        assert_eq!(compile(&format!("\\{letter}")).is_ok(), known, "{letter:?}");
        assert_eq!(compile(&format!("[\\{letter}]")).is_ok(), known, "{letter:?}");
        assert!(compile(&format!("(?{letter}a)")).is_err(), "{letter:?}");
    }
}

/// The productions of the grammar. `ends` returns what each one matches.
enum Node {
    One(char),
    Class(Group),
    Dot,
    Start,
    End,
    Branches(Vec<Vec<Node>>),
    Times(Box<Node>, usize, Option<usize>),
}

struct Group {
    negated: bool,
    items: Vec<Item>,
    minus: Option<Box<Group>>,
}

enum Item {
    Range(char, char),
    Space {
        negated: bool,
    },
    Digit {
        negated: bool,
    },
    /// A name between two colons, which would be a class in the `regex` syntax.
    Name(&'static str),
}

const ALPHABET: [char; 16] = ['a', 'b', 'c', '1', '2', '-', '^', '[', ']', '\\', ' ', '\n', ':', '&', '~', 'd'];

fn any(random: &mut Random) -> char {
    ALPHABET[random.below(ALPHABET.len())]
}

impl Group {
    fn holds(&self, one: char) -> bool {
        let is_in = self.items.iter().any(|item| match item {
            Item::Range(start, end) => (*start..=*end).contains(&one),
            Item::Space { negated } => " \t\n\r".contains(one) != *negated,
            Item::Digit { negated } => one.is_ascii_digit() != *negated,
            Item::Name(name) => one == ':' || name.contains(one),
        });
        is_in != self.negated && self.minus.as_ref().is_none_or(|minus| !minus.holds(one))
    }

    fn random(random: &mut Random, depth: usize) -> Self {
        let items = (0..1 + random.below(3)).map(|_| match random.below(7) {
            6 => Item::Name(POSIX[random.below(POSIX.len())]),
            0 => Item::Space { negated: random.below(3) == 0 },
            1 => Item::Digit { negated: random.below(3) == 0 },
            2..4 => {
                let one = any(random);
                Item::Range(one, one)
            }
            _ => {
                let (a, b) = (any(random), any(random));
                Item::Range(a.min(b), a.max(b))
            }
        });
        let items = items.collect();
        let minus = (depth > 0 && random.below(3) == 0).then(|| Box::new(Group::random(random, depth - 1)));
        Group { negated: random.below(3) == 0, items, minus }
    }

    fn write(&self, random: &mut Random, out: &mut String) {
        out.push('[');
        out.push_str(if self.negated { "^" } else { "" });
        for (at, item) in self.items.iter().enumerate() {
            let mut one = |character: char, may_be_plain: bool| {
                let must_be_escaped = "[]\\-".contains(character) || (character == '^' && at == 0 && !self.negated);
                match escaped(character) {
                    Some(escaped) if (must_be_escaped && !may_be_plain) || random.below(2) == 0 => {
                        out.push_str(&escaped);
                    }
                    _ => out.push(character),
                }
            };
            match item {
                // A `-` at the start or end of the group stands for itself.
                Item::Range(start, end) if start == end => {
                    one(*start, *start == '-' && (at == 0 || at + 1 == self.items.len()));
                }
                Item::Range(start, end) => {
                    one(*start, false);
                    out.push('-');
                    let mut one = |character: char| match escaped(character) {
                        Some(escaped) if "[]\\-".contains(character) || random.below(2) == 0 => out.push_str(&escaped),
                        _ => out.push(character),
                    };
                    one(*end);
                }
                Item::Space { negated } => out.push_str(if *negated { r"\S" } else { r"\s" }),
                Item::Digit { negated } => out.push_str(if *negated { r"\D" } else { r"\d" }),
                Item::Name(name) => out.push_str(&format!(":{name}:")),
            }
        }
        if let Some(minus) = &self.minus {
            out.push('-');
            minus.write(random, out);
        }
        out.push(']');
    }
}

impl Node {
    fn random(random: &mut Random, depth: usize) -> Self {
        match random.below(if depth == 0 { 6 } else { 11 }) {
            0..3 => Node::One(any(random)),
            3..5 => Node::Class(Group::random(random, 2)),
            5 => Node::Dot,
            6 => [Node::Start, Node::End].into_iter().nth(random.below(2)).unwrap_or(Node::Dot),
            7..9 => {
                let branch = |random: &mut Random| {
                    (0..random.below(4)).map(|_| Node::random(random, depth - 1)).collect::<Vec<_>>()
                };
                Node::Branches((0..1 + random.below(3)).map(|_| branch(random)).collect())
            }
            _ => {
                let part = loop {
                    match Node::random(random, depth - 1) {
                        Node::Start | Node::End | Node::Times(..) => {}
                        part => break part,
                    }
                };
                let least = random.below(3);
                let most = random.one_in(2).then(|| least + random.below(3));
                Node::Times(part.into(), least, most)
            }
        }
    }

    fn write(&self, random: &mut Random, out: &mut String) {
        match self {
            Node::One(one) => match escaped(*one) {
                Some(escaped) if *one != '-' && *one != '\n' || random.below(2) == 0 => out.push_str(&escaped),
                _ => out.push(*one),
            },
            Node::Class(group) => group.write(random, out),
            Node::Dot => out.push('.'),
            Node::Start => out.push('^'),
            Node::End => out.push('$'),
            Node::Branches(branches) => {
                out.push('(');
                for (at, branch) in branches.iter().enumerate() {
                    out.push_str(if at > 0 { "|" } else { "" });
                    branch.iter().for_each(|node| node.write(random, out));
                }
                out.push(')');
            }
            Node::Times(part, least, most) => {
                part.write(random, out);
                match (least, most) {
                    (0, Some(1)) if random.below(2) == 0 => out.push('?'),
                    (0, None) if random.below(2) == 0 => out.push('*'),
                    (1, None) if random.below(2) == 0 => out.push('+'),
                    (least, None) => out.push_str(&format!("{{{least},}}")),
                    (least, Some(most)) if least == most => out.push_str(&format!("{{{least}}}")),
                    (least, Some(most)) => out.push_str(&format!("{{{least},{most}}}")),
                }
            }
        }
    }

    /// Returns every position where a match that starts at `at` can end.
    fn ends(&self, text: &[char], at: usize) -> BTreeSet<usize> {
        let one = |fits: &dyn Fn(char) -> bool| text.get(at).filter(|one| fits(**one)).map(|_| at + 1);
        match self {
            Node::One(wanted) => one(&|found| found == *wanted).into_iter().collect(),
            Node::Class(group) => one(&|found| group.holds(found)).into_iter().collect(),
            Node::Dot => one(&|found| found != '\n' && found != '\r').into_iter().collect(),
            Node::Start => (at == 0).then_some(at).into_iter().collect(),
            Node::End => (at == text.len()).then_some(at).into_iter().collect(),
            Node::Branches(branches) => branches.iter().flat_map(|branch| all_ends(branch, text, at)).collect(),
            Node::Times(part, least, most) => {
                let again = |from: &BTreeSet<usize>| from.iter().flat_map(|&at| part.ends(text, at)).collect();
                let mut now = BTreeSet::from([at]);
                for _ in 0..*least {
                    now = again(&now);
                }
                let mut found = now.clone();
                // More repetitions than there are characters can't add a new
                // end.
                for _ in *least..most.unwrap_or(least + text.len() + 1) {
                    now = again(&now);
                    found.extend(&now);
                }
                found
            }
        }
    }
}

fn all_ends(branch: &[Node], text: &[char], at: usize) -> BTreeSet<usize> {
    let from = BTreeSet::from([at]);
    branch.iter().fold(from, |from, node| from.into_iter().flat_map(|at| node.ends(text, at)).collect())
}

#[test]
fn whole_patterns_match_what_their_productions_say() {
    let mut random = Random(0x5851_f42d_4c95_7f2d);
    let mut found = [0_usize; 2];
    for _ in 0..4000 {
        let nodes: Vec<Node> = (0..1 + random.below(4)).map(|_| Node::random(&mut random, 3)).collect();
        let mut pattern = String::new();
        nodes.iter().for_each(|node| node.write(&mut random, &mut pattern));
        let compiled = compile(&pattern).unwrap_or_else(|error| panic!("{pattern:?}: {error}"));
        for _ in 0..30 {
            let text: Vec<char> = (0..random.below(6)).map(|_| any(&mut random)).collect();
            let expected = (0..=text.len()).any(|at| !all_ends(&nodes, &text, at).is_empty());
            let text: String = text.into_iter().collect();
            assert_eq!(finds(&compiled, &text), expected, "{pattern:?} over {text:?}");
            found[usize::from(expected)] += 1;
        }
    }
    assert!(found.iter().all(|times| *times > 10_000), "{found:?}");
}

/// Returns up to `count` characters of three or four bytes each, with the
/// distance `apart` between their code points. Leaves out code points that
/// aren't characters.
fn wide(count: u32, apart: u32) -> String {
    (0..count).filter_map(|at| char::from_u32(0x3400 + apart * at)).collect()
}

/// Tests that the estimated memory of a pattern is close to what the engine
/// needs. The budget and the memory limit of a load are based on the estimate.
#[test]
fn a_pattern_is_reckoned_to_take_what_it_does() {
    let patterns = [
        "a",
        "^[A-Za-z0-9._\\-]+@example\\.com$",
        "a{1000}",
        "(ab?){300}",
        ".{100}",
        "[^a]{100}",
        r"\w",
        r"\w+@\w+\.\w+",
        r"\w{10}x",
        r"\i\c*",
        r"[\i\c]",
        r"\d{4}-\d{2}",
        r"[\w-[\d]]",
        r"\p{Lu}\P{Lu}",
        r"\S*",
        "((((a*)*)*)*)*",
        "(|){50}",
        &format!("[{}]", wide(1300, 2)),
        &format!("[{}]{{10}}", wide(1000, 2)),
        &format!("[{}]", wide(1000, 97)),
        &format!("[^{}]{{8}}", wide(1000, 2)),
    ];
    for pattern in patterns {
        let read = Read::new(pattern).unwrap();
        let build = |memory: usize| read.build(memory).is_ok();
        assert!(build(read.size.memory * 5 / 4), "{pattern} takes more than {:?}", read.size);
        assert!(!build(read.size.memory / 40) || read.size.memory < 10_000, "{pattern}: far less than {:?}", read.size);
    }
}

#[test]
fn matching_counts_the_text_and_the_pattern() {
    let steps = |pattern: &str, length: usize| {
        let budget = Budget::new(1 << 40);
        compile(pattern).unwrap().is_match(&"0".repeat(length), &budget).unwrap();
        budget.used()
    };
    assert!(steps("a", 20) < 100, "a usual one costs little");
    let (one, more) = (steps("[01]*1[01]{30}[2-9]", 1000), steps("[01]*1[01]{3000}[2-9]", 1000));
    assert!(more > 50 * one && one > 5000, "{one} {more}");
    let mut patterns = Patterns::of_a_load();
    let budget = Budget::new(1 << 40);
    let find = |patterns: &mut Patterns, pattern: &str| {
        let before = budget.used();
        patterns.find(&pattern.into(), &budget).unwrap().unwrap();
        budget.used() - before
    };
    assert!(find(&mut patterns, r"\w{10}") > 100_000);
    assert!(find(&mut patterns, r"\w{10}") < 10, "it was kept");
    assert!(patterns.find(&r"\w{1000}".into(), &Budget::new(100_000)).is_err(), "counted before it is tried");
}

#[test]
fn all_patterns_of_a_load_have_one_limit() {
    let mut patterns = Patterns::of_a_load();
    let load = |patterns: &mut Patterns, count: usize| {
        (0..count).find_map(|at| patterns.load(&format!("{at}[^{at}]").as_str().into()).err())
    };
    assert_eq!(load(&mut patterns, 100), None);
    // Simulates that very many patterns have been compiled.
    patterns.memory = MAX_TOGETHER;
    assert_eq!(load(&mut patterns, 100), None, "they are known");
    assert!(load(&mut patterns, 101).is_some());
}

/// Tests that the memory use that the engine reports is counted if the estimate
/// was too low.
#[test]
fn the_true_size_of_a_pattern_counts() {
    let pattern: String = (0..500_u32).filter_map(|at| char::from_u32(0x1_0003 + 1021 * at)).collect();
    let pattern = Text::from(format!("[{pattern}]{{20}}"));
    let read = Read::new(&pattern).unwrap();
    let reckoned = read.size.memory;
    let true_size = read.build(MAX_COMPILED).unwrap().memory_usage();
    assert!(true_size > 5 * reckoned / 4, "{true_size} {reckoned}");
    let budget = Budget::new(1 << 40);
    Patterns::of_a_call().find(&pattern, &budget).unwrap().unwrap();
    assert!(budget.used() as usize > true_size / 4, "{}", budget.used());
    let mut patterns = Patterns::of_a_load();
    patterns.load(&pattern).unwrap();
    assert!(patterns.memory > true_size, "{}", patterns.memory);
    // A pattern that is too large counts as much as the largest allowed
    // pattern, because the attempt takes as much time. The pattern isn't kept.
    let mut patterns = Patterns::of_a_load();
    let large = |at: usize| patterns.load(&format!("[{}]{{30}}{at}", wide(1200, 2)).as_str().into()).unwrap_err().0;
    let refused: Vec<LoadErrorKind> = (0..200).map(large).collect();
    let limit = refused.iter().filter(|kind| **kind == LoadErrorKind::Limit).count();
    assert!((60..100).contains(&limit), "{limit}");
    let budget = Budget::new(1 << 40);
    let large = format!("[{}]{{30}}", wide(1200, 2));
    assert!(Patterns::of_a_call().find(&large.as_str().into(), &budget).unwrap().is_err());
    assert!(budget.used() as usize > MAX_COMPILED / 4);
}

/// Tests the limit for the caches that matches leave for later matches. A cache
/// is only kept while all patterns together are within the limit.
#[test]
fn what_matches_leave_behind_has_a_limit() {
    let mut random = Random(3);
    let text: String = (0..20_000).map(|_| *random.pick(&[&'0', &'1'])).collect();
    let mut patterns = Patterns::new(1 << 20);
    let compiled: Vec<_> = (0..40)
        .map(|at| {
            let pattern = patterns.load(&format!("[01]*1[01]{{12}}{at}x").as_str().into()).unwrap();
            assert!(!finds(&pattern, &text));
            assert!(!finds(&pattern, "0"), "again, with what was left or without");
            pattern
        })
        .collect();
    let kept = |pattern: &Arc<Pattern>| {
        let caches = pattern.caches.lock().unwrap();
        assert!(caches.iter().all(|(cache, counted)| cache.memory_usage() <= *counted));
        caches.iter().map(|(_, counted)| counted).sum::<usize>()
    };
    let sum = compiled.iter().map(kept).sum::<usize>();
    assert_eq!(sum, patterns.room.used.load(Ordering::Relaxed), "all that is kept is counted, and no more");
    assert!((1 << 19..=1 << 20).contains(&sum), "{sum}");
    // Threads that match at the same time each use their own cache, under the
    // same limit.
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| compiled.iter().for_each(|pattern| assert!(!finds(pattern, &text[..2000]))));
        }
    });
    let sum = compiled.iter().map(kept).sum::<usize>();
    assert_eq!(sum, patterns.room.used.load(Ordering::Relaxed));
    assert!(sum <= 1 << 20, "{sum}");
}

/// Tests that groups don't capture. For capturing groups, the engine keeps a
/// table of states and groups, which takes gigabytes if there are thousands of
/// both.
#[test]
fn groups_take_no_memory_of_their_own() {
    let filled = |piece: &str| piece.repeat(MAX_PATTERN / piece.len());
    let text = "ab".repeat(1000);
    for pattern in [
        filled("(a)?"),
        filled("((a)b)"),
        filled("((a)|(b))*"),
        format!("{}c", "(a)?".repeat(1000)),
        "((a{100}){100})".into(),
        "(((a)?){50}){20}c".into(),
        filled(r"([\p{L}\p{N}])?"),
    ] {
        let start: String = pattern.chars().take(20).collect();
        let Ok(compiled) = compile(&pattern) else {
            assert!(Read::new(&pattern).unwrap().size.memory > MAX_COMPILED, "{start} is refused");
            continue;
        };
        assert_eq!(compiled.regex.group_info().all_group_len(), 1, "{start}: only the whole match");
        finds(&compiled, &text);
        let caches = compiled.caches.lock().unwrap();
        let kept: usize = caches.iter().map(|(cache, _)| cache.memory_usage()).sum();
        assert!(kept < MAX_COMPILED, "{start}: {kept} bytes");
    }
}
