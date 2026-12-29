//! Regular expressions of XPath functions 7.6: those of XML Schema part 2,
//! appendix F, with `^`, `$` and quantifiers that take as little as they can.
//! They are read by that grammar and written anew in the language of the
//! `regex` crate, whose engine, `regex-automata`, is used here without it: the
//! engine says how much memory a pattern takes, and lets us keep that within
//! limits. What the grammar does not have is refused, and so are the two
//! parts that are not supported: back references and `\p{Is…}` blocks.
//!
//! That engine takes time in proportion to the text and to the pattern, so no
//! pattern can hang a decision; the budget counts both.

use std::collections::HashMap;
use std::fmt::Write;
use std::iter::Peekable;
use std::str::Chars;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use regex_automata::meta::{BuildError, Cache, Config, Regex};
use regex_automata::{Input, util::syntax};

use crate::budget::Budget;
use crate::error::{BudgetExceeded, LoadErrorKind, quoted};
use crate::text::Text;

/// The longest pattern compiled, in bytes.
const MAX_PATTERN: usize = 4096;
/// The most memory one compiled pattern may take, in bytes. One `\w` takes
/// about 55,000.
const MAX_COMPILED: usize = 1 << 20;
/// The memory that one match may build up to be quicker, besides what goes by
/// the size of the pattern. When that is too little it matches slower, as the
/// steps that it takes allow for.
const MAX_CACHE: usize = 1 << 18;
/// How much of that memory is kept for the next match: by all the patterns of
/// a `Pdp`, whichever threads use them, and by those of one call. What is over
/// is freed after the match, and has to be built again.
const KEPT_BY_A_LOAD: usize = 1 << 26;
const KEPT_BY_A_CALL: usize = 1 << 24;
/// How deep groups, and classes in classes, may nest.
const MAX_NESTING: usize = 50;
/// How much memory all compiled patterns of one load may take: that of some
/// hundred like `\w+@\w+`, or of ten thousands with no class of letters.
const MAX_TOGETHER: usize = 1 << 27;
/// What a compiled pattern takes besides what the engine says.
const EACH: usize = 2000;

const NAME_START: &str = r"\p{L}\p{Nl}_:";
const NAME: &str = r"\p{L}\p{Nl}\p{M}\p{Nd}_:.\-·";
const NOT_A_WORD: &str = r"\p{P}\p{Z}\p{C}";

/// A compiled pattern.
#[derive(Debug)]
pub(crate) struct Pattern {
    regex: Regex,
    size: Size,
    /// Its memory from earlier matches, with the size that was counted: one
    /// for each that ran at the same time.
    caches: Mutex<Vec<(Cache, usize)>>,
    room: Arc<Room>,
}

/// The memory that patterns keep between matches, by its true size.
#[derive(Debug)]
struct Room {
    used: AtomicUsize,
    most: usize,
}

impl Room {
    /// Takes so much more, unless that is too much.
    fn take(&self, more: usize) -> bool {
        let fits = more == 0 || self.used.fetch_add(more, Ordering::Relaxed) + more <= self.most;
        if !fits {
            self.give(more);
        }
        fits
    }

    fn give(&self, back: usize) {
        self.used.fetch_sub(back, Ordering::Relaxed);
    }
}

/// What a pattern costs, reckoned from its text before it is compiled. Each
/// part counts as often as a quantifier repeats it.
#[derive(Debug, Clone, Copy, Default)]
struct Size {
    /// Its parts. Each may have to be tried at each byte of a text.
    parts: usize,
    /// About how many bytes it takes when compiled.
    memory: usize,
}

impl Size {
    const PART: Size = Size { parts: 1, memory: 100 };
    const CLASS: Size = Size { parts: 1, memory: 1200 };
    /// What a class of letters or the like adds.
    const LETTERS: usize = 60_000;
    const DIGITS: usize = 6000;
    /// What each character or range in a class adds.
    const RANGE: usize = 60;

    fn and(self, other: Size) -> Size {
        Size { parts: self.parts.saturating_add(other.parts), memory: self.memory.saturating_add(other.memory) }
    }

    fn times(self, times: usize) -> Size {
        Size { parts: self.parts.saturating_mul(times), memory: self.memory.saturating_mul(times) }
    }
}

impl Pattern {
    /// Whether it matches anywhere in the text. Both must be in the form of
    /// [`Text::compared`].
    pub fn is_match(&self, text: &str, budget: &Budget) -> Result<bool, BudgetExceeded> {
        // At worst some 5 ns for each byte and part. The memory that it needs
        // may have to be made first, whether an earlier match left it or not.
        budget.steps((text.len() + 1).saturating_mul(self.size.parts + 16) / 4)?;
        budget.steps(self.size.memory / 512)?;
        let kept = self.caches.lock().unwrap_or_else(PoisonError::into_inner).pop();
        let (mut cache, counted) = kept.unwrap_or_else(|| (self.regex.create_cache(), 0));
        let found = self.regex.search_half_with(&mut cache, &Input::new(text).earliest(true)).is_some();
        let size = cache.memory_usage().max(counted);
        if self.room.take(size - counted) {
            self.caches.lock().unwrap_or_else(PoisonError::into_inner).push((cache, size));
        } else {
            self.room.give(counted);
        }
        Ok(found)
    }
}

/// The patterns that were compiled, each once.
#[derive(Debug)]
pub(crate) struct Patterns {
    known: HashMap<Text, Arc<Pattern>>,
    memory: usize,
    room: Arc<Room>,
}

impl Patterns {
    pub fn of_a_load() -> Self {
        Self::new(KEPT_BY_A_LOAD)
    }

    pub fn of_a_call() -> Self {
        Self::new(KEPT_BY_A_CALL)
    }

    fn new(most: usize) -> Self {
        Patterns { known: HashMap::new(), memory: 0, room: Room { used: AtomicUsize::new(0), most }.into() }
    }

    /// Compiles a pattern that a policy writes out.
    pub fn load(&mut self, pattern: &Text) -> Result<Arc<Pattern>, (LoadErrorKind, String)> {
        let unsupported = |error| (LoadErrorKind::Unsupported, error);
        if let Some(known) = self.known.get(pattern) {
            return Ok(known.clone());
        }
        let read = Read::new(pattern.compared()).map_err(unsupported)?;
        // Not one is compiled that would be over what is left. One that is
        // refused took the time of the largest.
        let before = self.memory;
        self.take(before, read.size.memory)?;
        let compiled = self.keep(pattern, read);
        self.take(before, compiled.as_ref().map_or(MAX_COMPILED, |compiled| compiled.size.memory))?;
        compiled.map_err(unsupported)
    }

    /// Counts a pattern of a load, after so much for those before it.
    fn take(&mut self, before: usize, memory: usize) -> Result<(), (LoadErrorKind, String)> {
        self.memory = before.saturating_add(memory);
        if self.memory > MAX_TOGETHER {
            let message = "the policies' regular expressions take too much memory together".to_owned();
            return Err((LoadErrorKind::Limit, message));
        }
        Ok(())
    }

    /// Compiles a pattern that an expression gives. That takes steps, which
    /// also bound the memory that all of one call take.
    pub fn find(&mut self, pattern: &Text, budget: &Budget) -> Result<Result<Arc<Pattern>, String>, BudgetExceeded> {
        budget.bytes(pattern.len())?;
        if let Some(known) = self.known.get(pattern) {
            return Ok(Ok(known.clone()));
        }
        budget.steps(pattern.len().min(MAX_PATTERN))?;
        let read = match Read::new(pattern.compared()) {
            Ok(read) => read,
            Err(error) => return Ok(Err(error)),
        };
        let reckoned = read.size.memory.min(4 * MAX_COMPILED);
        budget.steps(2000 + reckoned / 4)?;
        let compiled = self.keep(pattern, read);
        let true_size = compiled.as_ref().map_or(MAX_COMPILED, |compiled| compiled.size.memory);
        budget.steps(true_size.saturating_sub(reckoned) / 4)?;
        Ok(compiled)
    }

    fn keep(&mut self, pattern: &Text, read: Read) -> Result<Arc<Pattern>, String> {
        let compiled = Arc::new(read.compile(self.room.clone())?);
        self.known.insert(pattern.clone(), compiled.clone());
        Ok(compiled)
    }
}

/// A pattern in the other language.
struct Read {
    text: String,
    size: Size,
}

impl Read {
    fn new(pattern: &str) -> Result<Self, String> {
        if pattern.len() > MAX_PATTERN {
            return Err(format!("a pattern longer than {MAX_PATTERN} bytes"));
        }
        let mut reader = Reader { left: pattern.chars().peekable(), out: String::with_capacity(pattern.len() + 8) };
        let size = reader.expression(0).and_then(|size| match reader.left.next() {
            Some(_) => Err("a ) that closes nothing"),
            None => Ok(size),
        });
        let size = size.map_err(|error| format!("{} is not a valid regular expression: {error}", quoted(pattern)))?;
        Ok(Read { text: reader.out, size })
    }

    fn compile(self, room: Arc<Room>) -> Result<Pattern, String> {
        let regex = self.build(MAX_COMPILED).map_err(|error| match error.size_limit() {
            Some(_) => "a regular expression that takes too much memory".to_owned(),
            None => format!("not a valid regular expression: {error}"),
        })?;
        // What it was reckoned to take may be too little, and never counts
        // for less than it was.
        let size = Size { memory: self.size.memory.max(EACH + regex.memory_usage()), ..self.size };
        Ok(Pattern { regex, size, caches: Mutex::default(), room })
    }

    /// Builds it as the `regex` crate does.
    fn build(&self, memory: usize) -> Result<Regex, Box<BuildError>> {
        let config = Config::new().nfa_size_limit(Some(memory)).hybrid_cache_capacity(MAX_CACHE);
        Regex::builder().configure(config).syntax(syntax::Config::new()).build(&self.text).map_err(Box::new)
    }
}

/// Reads by the productions of appendix F, which each method names.
struct Reader<'p> {
    left: Peekable<Chars<'p>>,
    out: String,
}

/// What the escape of a class of characters is.
struct Escape {
    /// The character, when it stands for one alone.
    one: Option<char>,
    memory: usize,
}

type Part<T> = Result<T, &'static str>;

impl Reader<'_> {
    fn next_is(&mut self, wanted: char) -> bool {
        self.left.next_if_eq(&wanted).is_some()
    }

    /// The character after the next.
    fn second(&self) -> Option<char> {
        self.left.clone().nth(1)
    }

    /// Writes one character that means itself. The other language has syntax
    /// that this one doesn't, such as `[:digit:]`, `&&` and `\b`, and may get
    /// more. So no character of ASCII is written as it is, but letters and
    /// digits, and those can't be syntax without one of the others before them.
    fn write(&mut self, character: char) {
        if !character.is_ascii() || character.is_ascii_alphanumeric() {
            self.out.push(character);
        } else {
            let _ = write!(self.out, r"\x{{{:X}}}", u32::from(character));
        }
    }

    /// `regExp` and `branch`, up to the end or a `)`.
    fn expression(&mut self, nesting: usize) -> Part<Size> {
        if nesting > MAX_NESTING {
            return Err("groups that nest too deep");
        }
        let mut size = Size::PART;
        while let Some(&next) = self.left.peek() {
            match next {
                ')' => break,
                '|' => {
                    self.left.next();
                    self.out.push('|');
                    size = size.and(Size::PART);
                }
                _ => size = size.and(self.piece(nesting)?),
            }
        }
        Ok(size)
    }

    /// `piece`: an atom and its quantifier.
    fn piece(&mut self, nesting: usize) -> Part<Size> {
        let size = match self.left.next().ok_or("nothing where a part should be")? {
            anchor @ ('^' | '$') => {
                // With no quantifier, for there is nothing to repeat.
                self.out.push(anchor);
                return Ok(Size::PART);
            }
            '(' => {
                if self.left.peek() == Some(&'?') {
                    return Err("a group that begins with (?");
                }
                self.out.push_str("(?:");
                let size = self.expression(nesting + 1)?;
                if !self.next_is(')') {
                    return Err("a ( that is not closed");
                }
                self.out.push(')');
                size
            }
            '[' => {
                let memory = self.class(nesting)?;
                Size { memory, ..Size::CLASS }
            }
            // XPath's dot leaves out the carriage return too.
            '.' => {
                self.out.push_str(r"[^\n\r]");
                Size::CLASS
            }
            '\\' => {
                let escape = self.escape()?;
                Size { memory: Size::PART.memory + escape.memory, ..Size::PART }
            }
            '?' | '*' | '+' | '{' => return Err("a quantifier with nothing to repeat before it"),
            ']' | '}' => return Err("a ] or } with no backslash before it"),
            other => {
                self.write(other);
                Size::PART
            }
        };
        self.quantifier(size)
    }

    /// `quantifier`, with the `?` that XPath allows after it.
    fn quantifier(&mut self, size: Size) -> Part<Size> {
        let times = match self.left.next_if(|next| matches!(next, '?' | '*' | '+' | '{')) {
            None => return Ok(size),
            Some('{') => self.quantity()?,
            Some(other) => {
                self.out.push(other);
                1
            }
        };
        if self.next_is('?') {
            self.out.push('?');
        }
        Ok(size.times(times.max(1)).and(Size::PART))
    }

    /// `quantity`: gives the most times that the part is written out.
    fn quantity(&mut self) -> Part<usize> {
        const WRONG: &str = "a quantifier that is not {n}, {n,} or {n,m}";
        let least = self.number()?.ok_or(WRONG)?;
        let (times, text) = if self.next_is(',') {
            match self.number()? {
                Some(most) if most < least => return Err("a quantifier whose end is before its start"),
                Some(most) => (most, format!("{{{least},{most}}}")),
                None => (least.saturating_add(1), format!("{{{least},}}")),
            }
        } else {
            (least, format!("{{{least}}}"))
        };
        self.out.push_str(&text);
        if self.next_is('}') { Ok(times) } else { Err(WRONG) }
    }

    fn number(&mut self) -> Part<Option<usize>> {
        let mut number = None;
        while let Some(digit) = self.left.next_if(char::is_ascii_digit) {
            let more =
                number.unwrap_or(0_u32).checked_mul(10).and_then(|ten| ten.checked_add(digit as u32 - '0' as u32));
            number = Some(more.ok_or("a quantifier with too large a number")?);
        }
        Ok(number.map(|number| number as usize))
    }

    /// `charClassExpr`, after its `[`. Gives the memory it takes.
    fn class(&mut self, nesting: usize) -> Part<usize> {
        if nesting > MAX_NESTING {
            return Err("classes that nest too deep");
        }
        // The group has brackets of its own, since a `^` in the other
        // language would be about all that follows, what is subtracted too.
        self.out.push_str("[[");
        if self.next_is('^') {
            self.out.push('^');
        }
        let mut memory = Size::CLASS.memory;
        let mut is_first = true;
        loop {
            let next = self.left.next().ok_or("a [ that is not closed")?;
            match next {
                ']' if is_first => return Err("an empty character class"),
                ']' => {
                    self.out.push_str("]]");
                    return Ok(memory);
                }
                '-' if !is_first && self.next_is('[') => {
                    self.out.push_str("]--");
                    memory += self.class(nesting + 1)?;
                    if !self.next_is(']') {
                        return Err("a class that goes on after what is subtracted from it");
                    }
                    self.out.push(']');
                    return Ok(memory);
                }
                // One that means itself may only be the first or the last.
                '-' => {
                    let is_last = match self.left.peek() {
                        Some(']') => true,
                        Some('-') => self.second() == Some('['),
                        _ => false,
                    };
                    if !is_first && !is_last {
                        return Err("a - within a class, where it needs a backslash");
                    }
                    self.write('-');
                }
                '[' => return Err("a [ within a class, where it needs a backslash"),
                '\\' => {
                    let escape = self.escape()?;
                    memory += escape.memory;
                    if let Some(start) = escape.one {
                        memory += Size::RANGE;
                        self.range(start)?;
                    }
                }
                other => {
                    memory += Size::RANGE;
                    self.write(other);
                    self.range(other)?;
                }
            }
            is_first = false;
        }
    }

    /// The rest of a `seRange`, if its first character begins one.
    fn range(&mut self, start: char) -> Part<()> {
        if self.left.peek() != Some(&'-') {
            return Ok(());
        }
        // Here the `-` is the last character, or subtracts a class.
        match self.second() {
            Some(']' | '[') | None => return Ok(()),
            Some('-') if self.left.clone().nth(2) == Some('[') => return Ok(()),
            _ => {}
        }
        self.left.next();
        self.out.push('-');
        let end = match self.left.next() {
            Some('-') => return Err("a range that ends with a -, which needs a backslash"),
            Some('\\') => self.escape()?.one.ok_or("a range that ends with a class")?,
            Some(end) => {
                self.write(end);
                end
            }
            None => return Err("a [ that is not closed"),
        };
        if end < start { Err("a range whose end is before its start") } else { Ok(()) }
    }

    /// `charClassEsc`, after its backslash.
    fn escape(&mut self) -> Part<Escape> {
        let escape = self.left.next().ok_or("a backslash with nothing after it")?;
        let (class, memory) = match escape {
            's' => (r"[ \t\n\r]".to_owned(), 0),
            'S' => (r"[^ \t\n\r]".to_owned(), Size::CLASS.memory),
            'i' => (format!("[{NAME_START}]"), Size::LETTERS),
            'I' => (format!("[^{NAME_START}]"), Size::LETTERS),
            'c' => (format!("[{NAME}]"), Size::LETTERS),
            'C' => (format!("[^{NAME}]"), Size::LETTERS),
            // In XML Schema a word character is any but punctuation,
            // separators and the "other" category; `+` and `$` are.
            'w' => (format!("[^{NOT_A_WORD}]"), Size::LETTERS),
            'W' => (format!("[{NOT_A_WORD}]"), Size::LETTERS),
            'd' => (r"\p{Nd}".to_owned(), Size::DIGITS),
            'D' => (r"\P{Nd}".to_owned(), Size::DIGITS),
            'p' | 'P' => (format!(r"\{escape}{{{}}}", self.category()?), Size::LETTERS),
            'n' | 'r' | 't' => {
                self.out.push('\\');
                self.out.push(escape);
                let one = match escape {
                    'n' => '\n',
                    'r' => '\r',
                    _ => '\t',
                };
                return Ok(Escape { one: Some(one), memory: 0 });
            }
            '\\' | '|' | '.' | '-' | '^' | '?' | '*' | '+' | '{' | '}' | '(' | ')' | '[' | ']' | '$' => {
                self.write(escape);
                return Ok(Escape { one: Some(escape), memory: 0 });
            }
            '0'..='9' => return Err("a back reference, which is not supported"),
            _ => return Err("an unknown escape"),
        };
        self.out.push_str(&class);
        Ok(Escape { one: None, memory })
    }

    /// `IsCategory`, with its braces.
    fn category(&mut self) -> Part<String> {
        const WRONG: &str = "a \\p or \\P with no known {category}";
        if !self.next_is('{') {
            return Err(WRONG);
        }
        let mut name = String::new();
        while let Some(letter) = self.left.next_if(|next| *next != '}') {
            name.push(letter);
            if name == "Is" {
                return Err("a \\p{Is…} block, which is not supported");
            }
            if name.len() > 2 {
                return Err(WRONG);
            }
        }
        let mut letters = name.chars();
        let minor = match letters.next() {
            Some('L') => "ultmo",
            Some('M') => "nce",
            Some('N') => "dlo",
            Some('P') => "cdseifo",
            Some('Z') => "slp",
            Some('S') => "mcko",
            Some('C') => "cfon",
            _ => return Err(WRONG),
        };
        let is_known = letters.next().is_none_or(|letter| minor.contains(letter));
        if is_known && self.next_is('}') { Ok(name) } else { Err(WRONG) }
    }
}

#[cfg(test)]
mod tests;
