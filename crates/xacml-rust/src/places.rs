//! Where things are in a list, by a hash of each. The hash only says where to
//! look, and whoever asks compares.

use std::hash::{BuildHasher, Hasher};

use crate::model::NameHashes;
use crate::text::Text;

/// Part of the hash of each thing, and its place in the list from 1; 0 is
/// free. There are always free ones, and their number is a power of two.
#[derive(Debug, Default)]
pub(crate) struct Places {
    places: Vec<(u32, u32)>,
    used: usize,
}

impl Places {
    /// With room for so many things. It grows when more come.
    pub fn new(count: usize) -> Self {
        Places { places: vec![(0, 0); (count + count / 4).next_power_of_two().max(8)], used: 0 }
    }

    /// Where in the list the thing with this hash is that `is_it` says yes
    /// to, or else the free place it would take.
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

    /// Takes the free place that [`Places::find`] gave.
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

/// A map from texts, each compared as it is written. It is asked once or more
/// for each decision, and quicker than one of the standard library: that has
/// to hash a [`Text`] as it does a `str`.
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

    /// The value of a text, which is made when there is none.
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
