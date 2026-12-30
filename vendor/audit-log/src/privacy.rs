//! What gets into a record, and what doesn't.

use std::fmt;
use std::io::{self, Read};
use std::path::Path as FilePath;

use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::catalog::{Catalog, FieldKind};
use crate::event::to_hex;
use crate::json::{self, Charset};
use crate::path::{Path, PathError, Relation, pointer};
use crate::primitives::{self, MacKey, Unready};
use crate::secrets::{self, SECRET};

const MASKED: &str = "[masked]";
/// In place of a value whose hash can't be made, as the FIPS module can't be used.
/// This is final: the value is nowhere, so its hash can't be made later.
const UNHASHED: &str = "[unhashed]";
/// The longest file that a key is read from.
const LONGEST_KEY: usize = 1 << 20;

/// A key for the keyed hashes (HMAC-SHA-256) that stand in place of values.
///
/// A hash without a key hides little: whoever has the log can hash every user
/// name and compare. Keep the key away from the readers of the log.
#[derive(Clone)]
pub struct HashKey {
    mac: MacKey,
    name: String,
}

impl HashKey {
    /// Reads a key from a file. Spaces and line breaks at the end aren't part of
    /// it. Make one with `openssl rand -hex 32`.
    ///
    /// # Errors
    ///
    /// The file can't be read or is longer than 1 MiB, or as
    /// [`from_bytes`](Self::from_bytes).
    pub fn from_file(path: impl AsRef<FilePath>) -> io::Result<Self> {
        primitives::ready()?;
        let key = read_key(std::fs::File::open(path)?)?;
        Self::from_bytes(key.trim_ascii_end())
    }

    /// A key of at least 32 bytes. `None` if there are fewer, or if
    /// [`from_bytes`](Self::from_bytes) has another error.
    #[must_use]
    pub fn new(key: &[u8]) -> Option<Self> {
        Self::from_bytes(key).ok()
    }

    /// The same key as [`new`](Self::new), or why there's none.
    ///
    /// # Errors
    ///
    /// The key has less than 32 bytes. With the feature `fips`, also if the OpenSSL FIPS
    /// module can't be used.
    pub fn from_bytes(key: &[u8]) -> io::Result<Self> {
        let short = || {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "a hash key has at least 32 bytes",
            )
        };
        if key.len() < 32 {
            return Err(short());
        }
        primitives::ready()?;
        let mac = MacKey::new(key)?.ok_or_else(short)?;
        let name = to_hex(&mac.mac(b"audit-log key name")?[..4]);
        Ok(HashKey { mac, name })
    }

    /// `hmac-sha256:<key name>:<hash>`. The hash of a text is that of its UTF-8
    /// bytes, and of any other value that of its JSON.
    fn hash(&self, value: &Value) -> Result<String, Unready> {
        let mac = if let Value::String(text) = value {
            self.mac.mac(text.as_bytes())?
        } else {
            let mut bytes = Vec::new();
            json::write(&mut bytes, value, Charset::Utf8);
            self.mac.mac(&bytes)?
        };
        Ok(format!("hmac-sha256:{}:{}", self.name, to_hex(&mac)))
    }
}

/// Reads all of a key into a buffer that is cleared when it goes. It never grows, as the
/// memory that it left would keep a part of the key.
fn read_key(mut file: impl Read) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut key = Zeroizing::new(vec![0; LONGEST_KEY + 1]);
    let mut length = 0;
    loop {
        match file.read(&mut key[length..]) {
            Ok(0) => break,
            Ok(read) => length += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    if length > LONGEST_KEY {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the file of a hash key has at most 1 MiB",
        ));
    }
    key.truncate(length);
    Ok(key)
}

impl fmt::Debug for HashKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HashKey")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// Which values a record may have, and in what form.
///
/// Without any setting, a decision's record has no subject, action, resource,
/// input, or result, only that they were left out. The paths are those of the
/// record's own JSON form ([`Path`] has the grammar):
///
/// ```
/// use audit_log::{HashKey, Privacy};
///
/// let key = HashKey::new(b"0123456789abcdef0123456789abcdef").unwrap();
/// let privacy = Privacy::new()
///     .allow("/decision/action")?
///     .allow("/decision/resource")?
///     .hash_key(key)
///     .hash("/decision/subject/id")?
///     .allow("/decision/input/request")?
///     .mask("/decision/input/request/headers")?;
/// # Ok::<(), audit_log::PathError>(())
/// ```
///
/// If several lists name a value, the strictest one counts: a mask, then a hash,
/// then an allowed path. A value under the name of a password, token, or key, or in
/// the form of one, isn't written, whatever the lists say. A secret with neither gets
/// in: allow only what you know.
///
/// The paths begin with `/actor`, `/address`, `/targets`, `/reason`, `/request_id`,
/// `/details`, or `/decision`. The rest is always written: the time, type, outcome,
/// severity, service, trace, and count, and a decision's `effect`, `duration_ns`, and
/// `steps`. [`Builder::start`](crate::Builder::start) refuses a path that names one
/// of them, or nothing.
#[derive(Debug, Clone, Default)]
pub struct Privacy {
    allow: Vec<Path>,
    hash: Vec<Path>,
    mask: Vec<Path>,
    key: Option<HashKey>,
}

impl Privacy {
    /// Nothing listed.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Writes the values at and below a path that are left out by default.
    ///
    /// # Errors
    ///
    /// The text isn't a [`Path`].
    pub fn allow(mut self, path: &str) -> Result<Self, PathError> {
        self.allow.push(path.parse()?);
        Ok(self)
    }

    /// Writes a keyed hash in place of the value at a path, so that the records
    /// about one person can be joined without naming them. It takes a
    /// [`hash_key`](Self::hash_key). An object or an array gets one hash as a whole.
    ///
    /// # Errors
    ///
    /// The text isn't a [`Path`].
    pub fn hash(mut self, path: &str) -> Result<Self, PathError> {
        self.hash.push(path.parse()?);
        Ok(self)
    }

    /// Writes `[masked]` in place of the value at a path.
    ///
    /// # Errors
    ///
    /// The text isn't a [`Path`].
    pub fn mask(mut self, path: &str) -> Result<Self, PathError> {
        self.mask.push(path.parse()?);
        Ok(self)
    }

    /// Sets the key of the hashes.
    #[must_use]
    pub fn hash_key(mut self, key: HashKey) -> Self {
        self.key = Some(key);
        self
    }

    pub(crate) fn lacks_key(&self) -> bool {
        self.key.is_none() && !self.hash.is_empty()
    }

    /// A path that names nothing that the settings can change.
    pub(crate) fn unknown(&self, catalog: &Catalog) -> Option<String> {
        [&self.allow, &self.hash, &self.mask]
            .into_iter()
            .flatten()
            .find(|path| !names_something(&path.names(), catalog))
            .map(Path::to_string)
    }

    /// Whether anything at or below a private place can get into a record.
    pub(crate) fn wants(&self, place: &[&str]) -> bool {
        [&self.allow, &self.hash, &self.mask]
            .iter()
            .any(|list| best(list, place) != Relation::Apart)
    }
}

type Names<'n> = &'n [Option<&'n str>];

fn is(name: Option<&str>, known: &[&str]) -> bool {
    name.is_none_or(|name| known.contains(&name))
}

fn is_index(name: Option<&str>) -> bool {
    name.is_none_or(|name| {
        !name.is_empty() && name.bytes().all(|byte| byte.is_ascii_digit()) && name.len() < 10
    })
}

fn names_something(path: Names<'_>, catalog: &Catalog) -> bool {
    let Some((&top, rest)) = path.split_first() else {
        return false;
    };
    (is(top, &["address", "reason", "request_id"]) && rest.is_empty())
        || (is(top, &["actor"]) && in_party(rest))
        || (is(top, &["targets"]) && in_list(rest, in_party))
        || (is(top, &["details"]) && in_details(rest, catalog))
        || (is(top, &["decision"]) && in_decision(rest))
}

fn in_party(path: Names<'_>) -> bool {
    match path {
        [] => true,
        [name] => is(*name, &["kind", "id", "name"]),
        _ => false,
    }
}

fn in_list(path: Names<'_>, element: fn(Names<'_>) -> bool) -> bool {
    match path {
        [] => true,
        [index, rest @ ..] => is_index(*index) && element(rest),
    }
}

fn in_details(path: Names<'_>, catalog: &Catalog) -> bool {
    match path {
        [] => true,
        [name] => catalog.fields(*name).next().is_some(),
        [name, index] => {
            is_index(*index)
                && catalog
                    .fields(*name)
                    .any(|field| matches!(field.kind, FieldKind::Texts { .. }))
        }
        _ => false,
    }
}

fn in_decision(path: Names<'_>) -> bool {
    let Some((&name, rest)) = path.split_first() else {
        return true;
    };
    let policy = |path: Names<'_>| match path {
        [] => true,
        [name] => is(*name, &["id", "version"]),
        _ => false,
    };
    is(name, &["input", "result"])
        || (is(name, &["path", "action"]) && rest.is_empty())
        || (is(name, &["subject", "resource"]) && in_party(rest))
        || (is(name, &["policies"]) && in_list(rest, policy))
        || (is(name, &["reasons", "obligations"]) && in_list(rest, |rest| rest.is_empty()))
        || (is(name, &["revisions"]) && rest.len() <= 1)
}

fn best(paths: &[Path], place: &[&str]) -> Relation {
    let mut found = Relation::Apart;
    for path in paths {
        match path.relation(place) {
            Relation::Covers => return Relation::Covers,
            Relation::Below => found = Relation::Below,
            Relation::Apart => {}
        }
    }
    found
}

/// The most that a record takes of what it's given.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    /// Bytes of a text in a document.
    pub text: usize,
    /// Members of an object or elements of an array.
    pub items: usize,
    pub depth: usize,
    /// Values in one document.
    pub values: usize,
}

/// Bytes past a text's limit that are still searched for a secret, so that one
/// that the cut would split is found.
const LOOK_PAST: usize = 8192;
const LONGEST_NAME: usize = 256;
const MOST_NOTES: usize = 32;

/// Takes values into a record by the rules, and notes what it did.
pub(crate) struct Intake<'r> {
    rules: &'r Privacy,
    limits: Limits,
    indexes: &'r [String],
    left: usize,
    pub withheld: Notes,
    pub masked: Notes,
    pub cut: Notes,
    /// Whether a value stands there without its hash, as none could be made.
    pub unhashed: Option<Unready>,
}

/// Places, at most [`MOST_NOTES`] of them by name.
#[derive(Default)]
pub(crate) struct Notes {
    places: Vec<String>,
    more: usize,
}

impl Notes {
    pub fn add(&mut self, place: String) {
        if self.places.contains(&place) {
            return;
        }
        if self.places.len() < MOST_NOTES && place.len() <= 1024 {
            self.places.push(place);
        } else {
            self.more += 1;
        }
    }

    pub fn into_value(self) -> Option<Value> {
        if self.places.is_empty() && self.more == 0 {
            return None;
        }
        let more = (self.more > 0).then(|| format!("{} more", self.more));
        Some(Value::Array(
            self.places
                .into_iter()
                .chain(more)
                .map(Value::String)
                .collect(),
        ))
    }
}

/// The names of the elements of an array.
pub(crate) fn indexes(limits: Limits) -> Vec<String> {
    (0..limits.items).map(|index| index.to_string()).collect()
}

impl<'r> Intake<'r> {
    pub fn new(rules: &'r Privacy, limits: Limits, indexes: &'r [String]) -> Self {
        let (withheld, masked, cut) = Default::default();
        Intake {
            rules,
            limits,
            indexes,
            left: limits.values,
            withheld,
            masked,
            cut,
            unhashed: None,
        }
    }

    /// Notes what the application took out of a document itself, or replaced. A place is named
    /// if a value there would be written. Otherwise its name could be what nobody may see, and
    /// only the document is named. `more` are those that there was no room for.
    #[cfg(feature = "decision")]
    pub fn note_removed(&mut self, places: &[crate::Text], more: usize, is_masked: bool) {
        let mut unnamed = more;
        for place in places {
            let names: Option<Vec<String>> = place.as_str().strip_prefix('/').map(|rest| {
                let name = |name: &str| name.replace("~1", "/").replace("~0", "~");
                rest.split('/').map(name).collect()
            });
            let names: Vec<&str> = names.iter().flatten().map(String::as_str).collect();
            let ["decision", document @ ("input" | "result"), below @ ..] = &names[..] else {
                unnamed += 1;
                continue;
            };
            let rules = self.rules;
            let covers = |list| best(list, &names) == Relation::Covers;
            if !covers(&rules.allow) || covers(&rules.mask) || covers(&rules.hash) {
                self.withheld.add(pointer(&["decision", document]));
            } else if below
                .iter()
                .any(|name| name.len() > LONGEST_NAME || secrets::value(name))
            {
                unnamed += 1;
            } else if is_masked {
                self.masked.add(pointer(&names));
            } else {
                self.withheld.add(pointer(&names));
            }
        }
        let notes = if is_masked {
            &mut self.masked
        } else {
            &mut self.withheld
        };
        notes.more += unnamed;
    }

    /// Takes a value at a place, or leaves it out. `private` says that it's
    /// written only if a list names it, and `longest` bounds its texts.
    pub fn take<'v>(
        &mut self,
        place: &mut Vec<&'v str>,
        value: &'v Value,
        private: bool,
        longest: usize,
    ) -> Option<Value>
    where
        'r: 'v,
    {
        let root = if private {
            pointer(place)
        } else {
            String::new()
        };
        self.walk(place, value, private, longest, &root)
    }

    fn walk<'v>(
        &mut self,
        place: &mut Vec<&'v str>,
        value: &'v Value,
        private: bool,
        longest: usize,
        root: &str,
    ) -> Option<Value>
    where
        'r: 'v,
    {
        let masked = best(&self.rules.mask, place);
        let hashed = best(&self.rules.hash, place);
        let allowed = best(&self.rules.allow, place);
        let listed = [masked, hashed, allowed];
        let covered = listed.contains(&Relation::Covers);
        if private
            && !covered
            && (!listed.contains(&Relation::Below) || !(value.is_object() || value.is_array()))
        {
            self.withheld.add(root.to_owned());
            return None;
        }
        if self.left == 0 {
            self.cut.add(pointer(place));
            return None;
        }
        self.left -= 1;
        if place.last().is_some_and(|name| secrets::name(name)) {
            self.masked.add(pointer(place));
            return Some(SECRET.into());
        }
        if masked == Relation::Covers {
            self.masked.add(pointer(place));
            return Some(MASKED.into());
        }
        if let Value::String(text) = value
            && secrets::value(up_to(text, longest.saturating_add(LOOK_PAST)))
        {
            self.masked.add(pointer(place));
            return Some(SECRET.into());
        }
        if hashed == Relation::Covers {
            self.masked.add(pointer(place));
            // Without a key the builder refuses the settings. A mask is what is left.
            let Some(key) = &self.rules.key else {
                return Some(MASKED.into());
            };
            return Some(key.hash(value).map_or_else(
                |unready| {
                    self.unhashed = Some(unready);
                    UNHASHED.into()
                },
                Value::from,
            ));
        }
        let private = private && allowed != Relation::Covers;
        match value {
            Value::String(text) if text.len() > longest => {
                self.cut.add(pointer(place));
                Some(format!("{}…", up_to(text, longest)).into())
            }
            Value::Array(items) => {
                if place.len() >= self.limits.depth && !items.is_empty() {
                    self.cut.add(pointer(place));
                    return None;
                }
                let mut taken = Vec::with_capacity(items.len().min(self.indexes.len()));
                let pair = is_index(place.last().copied()) && names_a_secret(items);
                for (item, index) in items.iter().zip(self.indexes) {
                    place.push(index);
                    if pair && *index == "1" {
                        if !private {
                            self.masked.add(pointer(place));
                            taken.push(SECRET.into());
                        }
                        place.pop();
                        continue;
                    }
                    taken.extend(self.walk(place, item, private, longest, root));
                    place.pop();
                }
                if items.len() > self.indexes.len() {
                    self.cut.add(pointer(place));
                }
                (!private || !taken.is_empty()).then_some(Value::Array(taken))
            }
            Value::Object(members) => {
                if place.len() >= self.limits.depth && !members.is_empty() {
                    self.cut.add(pointer(place));
                    return None;
                }
                let labelled = labels_a_secret(members);
                let mut taken = Map::new();
                for (name, member) in members.iter().take(self.limits.items) {
                    if name.len() > LONGEST_NAME {
                        self.cut.add(pointer(place));
                    } else if secrets::value(name) {
                        self.masked.add(pointer(place));
                    } else if labelled && VALUES.contains(&name.to_ascii_lowercase().as_str()) {
                        if !private {
                            taken.insert(name.clone(), SECRET.into());
                            self.masked.add(pointer(place));
                        }
                    } else {
                        place.push(name);
                        if let Some(member) = self.walk(place, member, private, longest, root) {
                            taken.insert(name.clone(), member);
                        }
                        place.pop();
                    }
                }
                if members.len() > self.limits.items {
                    self.cut.add(pointer(place));
                }
                (!private || !taken.is_empty()).then_some(Value::Object(taken))
            }
            other => Some(other.clone()),
        }
    }
}

const VALUES: &[&str] = &["attributevalue", "content", "val", "value", "values"];

/// `{"name": "password", "value": "x"}`, as lists of attributes are often written.
fn labels_a_secret(members: &Map<String, Value>) -> bool {
    members.iter().any(|(name, value)| {
        matches!(
            name.to_ascii_lowercase().as_str(),
            "attributeid" | "id" | "key" | "name"
        ) && value.as_str().is_some_and(secrets::name)
    })
}

/// `["x-api-key", "x"]`, as lists of headers are often written.
fn names_a_secret(items: &[Value]) -> bool {
    matches!(items, [Value::String(name), _] if secrets::name(name))
}

/// The first bytes of a text, up to a character's end.
pub(crate) fn up_to(text: &str, bytes: usize) -> &str {
    &text[..text.floor_char_boundary(bytes)]
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const LIMITS: Limits = Limits {
        text: 40,
        items: 8,
        depth: 6,
        values: 1000,
    };

    struct Taken {
        value: Option<Value>,
        withheld: Option<Value>,
        masked: Option<Value>,
        cut: Option<Value>,
    }

    fn take(rules: &Privacy, value: &Value, private: bool) -> Taken {
        let indexes = indexes(LIMITS);
        let mut intake = Intake::new(rules, LIMITS, &indexes);
        let value = intake.take(&mut vec!["input"], value, private, LIMITS.text);
        Taken {
            value,
            withheld: intake.withheld.into_value(),
            masked: intake.masked.into_value(),
            cut: intake.cut.into_value(),
        }
    }

    fn key() -> HashKey {
        HashKey::new(&[7; 32]).unwrap()
    }

    /// Gives a key in pieces, as a pipe does.
    struct Pieces<'k>(&'k [u8]);

    impl Read for Pieces<'_> {
        fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
            let (now, later) = self.0.split_at(self.0.len().min(7_000));
            self.0 = later;
            into[..now.len()].copy_from_slice(now);
            Ok(now.len())
        }
    }

    #[test]
    fn a_key_is_read_into_memory_that_never_grows() {
        let most: Vec<u8> = (0..=LONGEST_KEY).map(|at| (at % 251) as u8).collect();
        for length in [0, 32, 7_000, 100_000, LONGEST_KEY] {
            let key = read_key(Pieces(&most[..length])).unwrap();
            assert!(*key == most[..length], "{length} bytes");
            // Another capacity would mean another place in memory before.
            assert_eq!(key.capacity(), LONGEST_KEY + 1);
        }
        let error = read_key(Pieces(&most)).unwrap_err();
        assert_eq!(
            error.to_string(),
            "the file of a hash key has at most 1 MiB"
        );
        assert!(read_key(io::repeat(b'a')).is_err());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn a_key_can_come_through_a_pipe() {
        use std::os::fd::AsRawFd as _;
        let bytes = vec![b'k'; 200_000];
        let (reader, mut writer) = io::pipe().unwrap();
        let path = format!("/proc/self/fd/{}", reader.as_raw_fd());
        let given = bytes.clone();
        let giver = std::thread::spawn(move || {
            io::Write::write_all(&mut writer, &given).unwrap();
            io::Write::write_all(&mut writer, b" \r\n").unwrap();
        });
        let key = HashKey::from_file(path).unwrap();
        giver.join().unwrap();
        assert_eq!(key.name, HashKey::new(&bytes).unwrap().name);
    }

    #[test]
    fn nothing_private_by_default() {
        let taken = take(
            &Privacy::new(),
            &json!({"user": "alice", "password": "x"}),
            true,
        );
        assert_eq!(
            (taken.value, taken.withheld, taken.masked),
            (None, Some(json!(["/input"])), None)
        );
    }

    #[test]
    fn only_what_is_listed() {
        let rules = Privacy::new()
            .allow("/input/user/id")
            .unwrap()
            .allow("/input/roles/*/name")
            .unwrap();
        let input = json!({"user": {"id": 7, "name": "Alice"}, "roles": [{"name": "a", "x": 1}, {"x": 2}], "z": 1});
        let taken = take(&rules, &input, true);
        assert_eq!(
            taken.value,
            Some(json!({"user": {"id": 7}, "roles": [{"name": "a"}]}))
        );
        assert_eq!(taken.withheld, Some(json!(["/input"])));
        // A path to a member of something that isn't an object shows nothing.
        assert_eq!(take(&rules, &json!({"user": "alice"}), true).value, None);
    }

    #[test]
    fn the_strictest_list_counts() {
        let rules = Privacy::new()
            .hash_key(key())
            .allow("/input")
            .unwrap()
            .hash("/input/a")
            .unwrap();
        let rules = rules
            .mask("/input/a/b")
            .unwrap()
            .mask("/input/c")
            .unwrap()
            .hash("/input/c")
            .unwrap();
        let taken = take(&rules, &json!({"a": {"b": 1}, "c": 2, "d": 3}), true)
            .value
            .unwrap();
        assert!(taken["a"].as_str().unwrap().starts_with("hmac-sha256:"));
        assert_eq!((&taken["c"], &taken["d"]), (&json!(MASKED), &json!(3)));
    }

    #[test]
    fn hashes_are_hmac_sha_256() {
        // RFC 4231, test case 6, has a longer key: 131 times 0xaa.
        let key = HashKey::new(&[0xaa; 131]).unwrap();
        let hash = key.hash(&json!(
            "Test Using Larger Than Block-Size Key - Hash Key First"
        ));
        let hash = hash.unwrap();
        assert!(
            hash.ends_with(":60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"),
            "{hash}"
        );
        let hash = |key: &HashKey, value| key.hash(&value).unwrap();
        assert_eq!(hash(&key, json!(12)), hash(&key, json!("12")));
        assert_ne!(
            hash(&HashKey::new(&[1; 32]).unwrap(), json!("a")),
            hash(&HashKey::new(&[2; 32]).unwrap(), json!("a"))
        );
        assert!(HashKey::new(&[1; 31]).is_none());
        assert!(!format!("{key:?}").contains("170"));
    }

    #[test]
    fn no_list_lets_a_secret_in() {
        let rules = Privacy::new()
            .hash_key(key())
            .allow("/input")
            .unwrap()
            .allow("/input/password")
            .unwrap();
        let rules = rules
            .hash("/input/pin")
            .unwrap()
            .allow("/input/credentials/kind")
            .unwrap();
        let input = json!({
            "password": "hunter2", "pin": "1234", "credentials": {"kind": "basic"}, "note": "Bearer abcdefgh.12345",
            "nested": [{"api_key": {"deep": "k"}}], "headers": {"name": "Authorization", "value": "opaque"},
            "Bearer abcdefgh.12345": 1,
        });
        let taken = take(&rules, &input, true);
        let text = taken.value.unwrap().to_string();
        for secret in ["hunter2", "1234", "basic", "abcdefgh", "\"k\"", "opaque"] {
            assert!(!text.contains(secret), "{secret} in {text}");
        }
        assert!(taken.masked.unwrap().as_array().unwrap().len() >= 6);
        // With only the path below a secret name listed, too.
        let rules = Privacy::new().allow("/input/credentials/kind").unwrap();
        let taken = take(&rules, &json!({"credentials": {"kind": "basic"}}), true);
        assert_eq!(taken.value, Some(json!({"credentials": SECRET})));
    }

    #[test]
    fn a_pair_in_a_list_can_name_a_secret() {
        let rules = Privacy::new().allow("/input").unwrap();
        let input = json!({
            "headers": [["x-api-key", "k-1"], ["cookie", ["a", "b"]], ["accept", "text"]],
            // Not a pair of a name and its value.
            "amr": ["pwd", "otp"],
        });
        let taken = take(&rules, &input, true);
        assert_eq!(
            taken.value.unwrap(),
            json!({
                "headers": [["x-api-key", SECRET], ["cookie", SECRET], ["accept", "text"]],
                "amr": ["pwd", "otp"],
            })
        );
        assert_eq!(
            taken.masked,
            Some(json!(["/input/headers/0/1", "/input/headers/1/1"]))
        );
    }

    #[test]
    fn a_secret_that_the_cut_would_split() {
        let text = format!("{} Bearer 0123456789abcdef", "x".repeat(30));
        let taken = take(&Privacy::new(), &json!(text), false);
        assert_eq!(taken.value, Some(json!(SECRET)));
    }

    #[test]
    fn sizes_are_bounded() {
        let long = "é".repeat(100);
        let mut deep = json!(1);
        for _ in 0..200 {
            deep = json!([deep]);
        }
        let input = json!({"long": long, "many": vec![1; 100], "deep": deep, "n".repeat(300): 1});
        let taken = take(&Privacy::new(), &input, false);
        let value = taken.value.unwrap();
        assert_eq!(
            value["long"].as_str().unwrap(),
            format!("{}…", "é".repeat(20))
        );
        assert_eq!(value["many"].as_array().unwrap().len(), 8);
        assert_eq!(value["deep"], json!([[[[]]]]));
        assert_eq!(value.as_object().unwrap().len(), 3);
        assert!(taken.cut.unwrap().as_array().unwrap().len() >= 4);
        let wide: Vec<Value> = (0..8)
            .map(|_| json!([[[1, 1, 1, 1], [1, 1, 1, 1]], [[1, 1, 1, 1], [1, 1, 1, 1]]]))
            .collect();
        let few = Limits {
            values: 20,
            ..LIMITS
        };
        let (rules, indexes) = (Privacy::new(), indexes(few));
        let mut intake = Intake::new(&rules, few, &indexes);
        intake.take(&mut vec!["input"], &json!(wide), false, 40);
        assert!(intake.cut.into_value().is_some());
    }

    #[test]
    fn an_object_has_a_depth_and_a_number_of_members_too() {
        let mut deep = json!(1);
        for _ in 0..200 {
            deep = json!({"a": deep});
        }
        let taken = take(&Privacy::new(), &deep, false);
        let mut value = &taken.value.unwrap();
        let mut depth = 0;
        while let Some(inner) = value.get("a") {
            (value, depth) = (inner, depth + 1);
        }
        assert!(depth < LIMITS.depth, "{depth}");
        assert_eq!(taken.cut.unwrap().as_array().unwrap().len(), 1);

        let members = |count| {
            (0..count)
                .map(|n| (n.to_string(), json!(n)))
                .collect::<Map<_, _>>()
        };
        let taken = take(&Privacy::new(), &json!(members(LIMITS.items)), false);
        assert_eq!(taken.cut, None);
        let taken = take(&Privacy::new(), &json!(members(LIMITS.items + 1)), false);
        assert_eq!(
            taken.value.unwrap().as_object().unwrap().len(),
            LIMITS.items
        );
        assert_eq!(taken.cut, Some(json!(["/input"])));
    }
}
