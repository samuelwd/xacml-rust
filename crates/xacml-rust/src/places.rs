//! A hash table of the positions of things in a list. A hash only says where to
//! look, so the caller compares the things themselves.

use std::hash::{BuildHasher, Hasher};

use crate::model::NameHashes;
use crate::text::Text;

/// For each thing, a part of its hash and its position in the list, counted
/// from 1. The position 0 marks a free entry. A table from [`Places::new`]
/// always has free entries, and its size is a power of two.
#[derive(Debug, Default)]
pub(crate) struct Places {
    places: Vec<(u32, u32)>,
    used: usize,
}

impl Places {
    /// Creates a table with room for this many things. The table grows if more
    /// are added.
    pub fn new(count: usize) -> Self {
        Places { places: vec![(0, 0); (count + count / 4).next_power_of_two().max(8)], used: 0 }
    }

    /// Returns the position in the list, counted from 0, of the thing with this
    /// hash for which `is_it` returns `true`. If there is none, the error is
    /// the index of the free entry for the thing. Only 32 bits of the hash are
    /// compared.
    #[inline]
    pub fn find(&self, hash: u64, is_it: impl Fn(usize) -> bool) -> Result<usize, usize> {
        let mask = self.places.len() - 1;
        let part = hash as u32;
        let mut place = part as usize & mask;
        loop {
            match self.places[place] {
                (_, 0) => return Err(place),
                (other, at) if other == part && is_it(at as usize - 1) => return Ok(at as usize - 1),
                _ => place = (place + 1) & mask,
            }
        }
    }

    #[cfg(test)]
    pub fn used(&self) -> usize {
        self.used
    }

    /// Fills the free entry that [`Places::find`] returned.
    pub fn take(&mut self, free: usize, hash: u64, at: usize) {
        self.places[free] = (hash as u32, at as u32 + 1);
        self.used += 1;
        if self.used * 5 > self.places.len() * 4 {
            self.grow();
        }
    }

    fn grow(&mut self) {
        let double = vec![(0, 0); self.places.len() * 2];
        let mask = double.len() - 1;
        for entry in std::mem::replace(&mut self.places, double) {
            if entry.1 != 0 {
                let mut place = entry.0 as usize & mask;
                while self.places[place].1 != 0 {
                    place = (place + 1) & mask;
                }
                self.places[place] = entry;
            }
        }
    }
}

/// A map with texts as keys, which are compared as they are written. Nearly
/// every decision uses such a map. It's faster than a map of the standard
/// library, which has to hash a [`Text`] in the same way as a `str`.
#[derive(Debug)]
pub(crate) struct TextMap<V> {
    hashes: NameHashes,
    places: Places,
    entries: Vec<(Text, V)>,
}

impl<V> Default for TextMap<V> {
    fn default() -> Self {
        TextMap { hashes: NameHashes::default(), places: Places::new(0), entries: Vec::new() }
    }
}

impl<V> TextMap<V> {
    #[inline]
    fn hash(&self, text: &Text) -> u64 {
        let mut hasher = self.hashes.build_hasher();
        text.hash_quickly(&mut hasher);
        hasher.finish()
    }

    #[inline]
    pub fn get(&self, text: &Text) -> Option<&V> {
        if self.entries.is_empty() {
            return None;
        }
        let found = self.places.find(self.hash(text), |at| self.entries[at].0 == *text);
        found.ok().map(|at| &self.entries[at].1)
    }

    /// Returns the value for a text. Inserts the default value if there is
    /// none.
    pub fn entry(&mut self, text: &Text) -> &mut V
    where
        V: Default,
    {
        let hash = self.hash(text);
        let at = self.places.find(hash, |at| self.entries[at].0 == *text).unwrap_or_else(|free| {
            let at = self.entries.len();
            self.places.take(free, hash, at);
            self.entries.push((text.clone(), V::default()));
            at
        });
        &mut self.entries[at].1
    }

    pub fn entries(&self) -> &[(Text, V)] {
        &self.entries
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_text_finds_its_own_value() {
        let text = |index: usize| {
            Text::from(format!("{index}{}", ["", "\u{e9}", "e\u{301}", "-long-long-long-long"][index % 4]))
        };
        let mut map: TextMap<usize> = TextMap::default();
        assert_eq!(map.get(&text(0)), None);
        for round in 1..3 {
            for index in 0..1000 {
                *map.entry(&text(index)) += index;
                assert_eq!(map.get(&text(index)), Some(&(round * index)));
            }
        }
        assert_eq!(map.entries().len(), 1000);
        assert!((0..1000).all(|index| map.get(&text(index)) == Some(&(2 * index))));
        assert!((1000..2000).all(|index| map.get(&text(index)).is_none()));
    }
}
