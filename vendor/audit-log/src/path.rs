//! Paths into a record, for the lists in [`Privacy`](crate::Privacy).

use std::fmt;
use std::str::FromStr;

/// A path into a record's JSON form: a JSON Pointer (RFC 6901) in which a segment `*`
/// stands for any single member or element.
///
/// ```text
/// path    = 1*("/" segment)
/// segment = "*" / name
/// name    = *(character / "~0" / "~1" / "~2")
/// ```
///
/// `~0` is `~`, `~1` is `/`, and `~2` is `*`. In an array, the name is the index.
/// A path also covers everything below it. A segment that has a `*` beside other
/// characters is an error, as is a path of more than 512 bytes or 32 segments.
///
/// ```
/// use audit_log::Path;
///
/// assert!("/decision/input/users/*/email".parse::<Path>().is_ok());
/// assert!("/decision/input/user*".parse::<Path>().is_err());
/// assert!("decision".parse::<Path>().is_err());
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct Path {
    segments: Box<[Segment]>,
}

#[derive(Clone, PartialEq, Eq)]
enum Segment {
    Any,
    Name(Box<str>),
}

const LONGEST: usize = 512;
const DEEPEST: usize = 32;

/// Why a text isn't a [`Path`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PathError {
    /// The text doesn't begin with `/`.
    NoSlash,
    /// The text has more than 512 bytes or 32 segments.
    TooLong,
    /// A `*` that isn't a whole segment. Write `~2` for the character.
    PartialWildcard,
    /// A `~` without `0`, `1`, or `2` after it.
    Escape,
}

impl fmt::Display for PathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PathError::NoSlash => "a path begins with /",
            PathError::TooLong => "a path has at most 512 bytes and 32 segments",
            PathError::PartialWildcard => {
                "* stands for a whole segment (write ~2 for the character)"
            }
            PathError::Escape => "~ is followed by 0, 1, or 2",
        })
    }
}

impl std::error::Error for PathError {}

impl FromStr for Path {
    type Err = PathError;

    fn from_str(text: &str) -> Result<Self, PathError> {
        if text.len() > LONGEST {
            return Err(PathError::TooLong);
        }
        let rest = text.strip_prefix('/').ok_or(PathError::NoSlash)?;
        let segments = rest
            .split('/')
            .map(segment)
            .collect::<Result<Box<[_]>, _>>()?;
        if segments.len() > DEEPEST {
            Err(PathError::TooLong)
        } else {
            Ok(Path { segments })
        }
    }
}

fn segment(text: &str) -> Result<Segment, PathError> {
    if text == "*" {
        return Ok(Segment::Any);
    }
    let mut name = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        name.push(match c {
            '*' => return Err(PathError::PartialWildcard),
            '~' => match chars.next() {
                Some('0') => '~',
                Some('1') => '/',
                Some('2') => '*',
                _ => return Err(PathError::Escape),
            },
            other => other,
        });
    }
    Ok(Segment::Name(name.into()))
}

/// How a path relates to a place in a record.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Relation {
    /// The path names the place itself or something above it.
    Covers,
    /// The path names something below the place.
    Below,
    /// The path names something else.
    Apart,
}

impl Path {
    /// Returns the segments from the top, with `None` for a `*`.
    pub(crate) fn names(&self) -> Vec<Option<&str>> {
        let name = |segment| match segment {
            &Segment::Any => None,
            Segment::Name(name) => Some(&**name),
        };
        self.segments.iter().map(name).collect()
    }

    /// Returns how this path relates to `place`, which lists the names from the
    /// top.
    pub(crate) fn relation(&self, place: &[&str]) -> Relation {
        let same = self
            .segments
            .iter()
            .zip(place)
            .all(|(segment, name)| match segment {
                Segment::Any => true,
                Segment::Name(own) => **own == **name,
            });
        match (same, self.segments.len() <= place.len()) {
            (false, _) => Relation::Apart,
            (true, true) => Relation::Covers,
            (true, false) => Relation::Below,
        }
    }
}

impl fmt::Display for Path {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for segment in &self.segments {
            match segment {
                Segment::Any => f.write_str("/*")?,
                Segment::Name(name) => {
                    f.write_str("/")?;
                    f.write_str(
                        &name
                            .replace('~', "~0")
                            .replace('/', "~1")
                            .replace('*', "~2"),
                    )?;
                }
            }
        }
        Ok(())
    }
}

impl fmt::Debug for Path {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Path({self})")
    }
}

/// Returns the JSON Pointer of a place.
pub(crate) fn pointer(place: &[&str]) -> String {
    let mut text = String::new();
    for name in place {
        text.push('/');
        text.push_str(&name.replace('~', "~0").replace('/', "~1"));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(text: &str) -> Path {
        text.parse().unwrap()
    }

    #[test]
    fn reads_and_writes() {
        for text in [
            "/a",
            "/a/*/b",
            "/",
            "/a//b",
            "/~0~1~2",
            "/decision/input/urn:x/0",
        ] {
            assert_eq!(path(text).to_string(), text);
        }
        assert_eq!("".parse::<Path>(), Err(PathError::NoSlash));
        assert_eq!("a/b".parse::<Path>(), Err(PathError::NoSlash));
        assert_eq!("/a*".parse::<Path>(), Err(PathError::PartialWildcard));
        assert_eq!("/**".parse::<Path>(), Err(PathError::PartialWildcard));
        assert_eq!("/a~".parse::<Path>(), Err(PathError::Escape));
        assert_eq!("/a~3".parse::<Path>(), Err(PathError::Escape));
        assert_eq!("/a".repeat(33).parse::<Path>(), Err(PathError::TooLong));
        assert_eq!(
            format!("/{}", "a".repeat(512)).parse::<Path>(),
            Err(PathError::TooLong)
        );
    }

    #[test]
    fn relations() {
        let users = path("/input/users/*/email");
        assert_eq!(
            users.relation(&["input", "users", "0", "email"]),
            Relation::Covers
        );
        assert_eq!(
            users.relation(&["input", "users", "0", "email", "work"]),
            Relation::Covers
        );
        assert_eq!(users.relation(&["input", "users", "0"]), Relation::Below);
        assert_eq!(
            users.relation(&["input", "users", "0", "name"]),
            Relation::Apart
        );
        assert_eq!(users.relation(&["input", "user"]), Relation::Apart);
        assert_eq!(path("/~2").relation(&["*"]), Relation::Covers);
        assert_eq!(path("/~2").relation(&["a"]), Relation::Apart);
    }

    #[test]
    fn pointers_of_odd_names() {
        assert_eq!(pointer(&["a/b", "c~d"]), "/a~1b/c~0d");
    }
}
