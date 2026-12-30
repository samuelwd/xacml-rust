//! Finds the rules of a policy, or the policies of a policy set, that can
//! affect the decision for a request, without evaluating all of them.
//!
//! [`guard`] defines when a child can be skipped, and why this is
//! safe. The index stores, for each slot, which children wait for which value.
//! The values of a request then lead to the children to evaluate. They are
//! returned in the order of the policy, so every algorithm of appendix C,
//! including the ordered ones, gets them in the same order as without the
//! index. These children are evaluated in full: the index never creates a
//! result itself.
//!
//! A skipped child would have been "NotApplicable", which no algorithm takes
//! into account, or a decision without obligations or advice. Of the skipped
//! decisions, the index still returns the first one of each effect, in its
//! place, to represent the others. This is enough, because a decision either
//! ends the algorithm, or a second decision with the same effect and no
//! obligations or advice changes nothing (C.2 to C.8, C.10, C.12). If the
//! request asks for the list of policies that applied (5.48), the index returns
//! all of these children.

use std::cell::Cell;
use std::collections::HashMap;
use std::ops::Range;
use std::sync::Arc;

use crate::context::Context;
use crate::error::{BudgetExceeded, Failure};
use crate::guard::{self, Guard, Key, Needs, Outlook, Quiet};
use crate::model::{Effect, NameMap, Policy, PolicySet};
use crate::places::TextMap;
use crate::text::Text;
use crate::value::Value;

/// Minimum number of children with a guard for which an index is created. With
/// fewer children, evaluating each of them is about as fast: four rules with
/// one match each cost as much as the index.
pub(crate) const INDEXED_FROM: usize = 6;
/// Maximum number of guard parts in all indexes of a [`Pdp`](crate::Pdp). Each
/// part takes about 50 bytes, so this is 100 MB. A policy counts again for each
/// policy set that refers to it, but only once for several references in the
/// same policy set.
const ROOM: usize = 2_000_000;
/// Maximum number of guard parts in all indexes of one document:
/// `DOCUMENT_ROOM`, plus `PARTS_PER_BYTE` for each byte of the document. In
/// addition, a document only gets a fair share of `ROOM`, in proportion to its
/// length plus `EACH_DOCUMENT` bytes. Parts that a document doesn't use are
/// available to the others, and no document can reduce the share of another.
const DOCUMENT_ROOM: usize = 65_536;
const PARTS_PER_BYTE: usize = 16;
const EACH_DOCUMENT: usize = 1024;
/// The same limits for the index of a single policy or policy set. They are
/// much lower than those of a document, so that one index leaves enough for the
/// others in the same document. A policy set can be short but refer to policies
/// with many parts.
const OWN_ROOM: usize = 4096;
const OWN_PARTS_PER_BYTE: usize = 4;
/// Once the indexes have read more texts than this many times the length of a
/// long bag, an index with few texts looks up each of them in the bag, instead
/// of reading the whole bag.
const READ_THROUGH: usize = 8;
/// Maximum number of times that the children are determined again when a
/// provider returns new values, and maximum number of slots that are watched
/// for this. Without another update, more children than necessary are
/// evaluated, but never too few.
const NEW_LOOKS: usize = 16;

/// The children that wait for one value, as a range of [`BySlot::waiting`].
type Waiting = Range<u32>;

/// Rules out most texts that aren't in a table, at the cost of a few
/// instructions. The filter can return `true` for any text, but never returns
/// `false` for a text in the table.
#[derive(Debug)]
struct Filter(Vec<u64>);

impl Filter {
    fn new<'t>(texts: impl ExactSizeIterator<Item = &'t Text>) -> Self {
        // Reserves at least 16 bits for each text.
        let mut words = vec![0; (texts.len() / 4 + 1).next_power_of_two()];
        for text in texts {
            let (word, bit) = Self::place(text, words.len());
            words[word] |= bit;
        }
        Filter(words)
    }

    #[inline]
    fn place(text: &Text, words: usize) -> (usize, u64) {
        let mark = text.mark();
        ((mark >> 32) as usize & (words - 1), 1 << (mark >> 58))
    }

    #[inline]
    fn may_hold(&self, text: &Text) -> bool {
        let (word, bit) = Self::place(text, self.0.len());
        self.0[word] & bit != 0
    }
}

#[derive(Debug)]
enum Values {
    /// Strings or URIs. The fast hash of [`TextMap`] is safe here, because only
    /// policies add entries, and never requests.
    Texts {
        waiting: TextMap<Waiting>,
        /// The indexes of the entries of `waiting`, sorted by their first
        /// child. The order of `waiting` itself differs between runs, and the
        /// number of steps of a search can depend on the order. Sorting
        /// `waiting` itself made lookups slower.
        in_order: Box<[u32]>,
        filter: Filter,
        are_uris: bool,
    },
    Numbers(NameMap<i64, Waiting>),
}

#[derive(Debug)]
struct BySlot {
    slot: usize,
    values: Values,
    waiting: Vec<u32>,
    /// The children to evaluate if the bag is empty.
    unless_some: Vec<u32>,
    /// The children to evaluate if the bag doesn't have exactly one value.
    unless_one: Vec<u32>,
    /// All children that depend on this slot. They are evaluated if the slot
    /// isn't settled.
    all: Vec<u32>,
}

#[derive(Debug)]
pub(crate) struct PolicyIndex {
    /// The children without a guard in this index, in order. The index never
    /// skips them.
    always: Vec<u32>,
    slots: Vec<BySlot>,
    /// The children whose result is a Permit if they are skipped, and those
    /// whose result is a Deny.
    decided: [Vec<u32>; 2],
    /// Children that are references to the same policy, by the first of them.
    /// Only the first one is in `slots`.
    copies: NameMap<u32, Vec<u32>>,
}

/// Creates the indexes of one [`Pdp`](crate::Pdp).
pub(crate) struct Indexer {
    /// Minimum number of children with a guard for which an index is created.
    least: usize,
    /// The parts that aren't assigned to a document yet, and the total weight
    /// of the documents that haven't been loaded yet.
    left: usize,
    to_come: usize,
    /// The share of the document that is being loaded.
    share: Share,
}

/// The parts that one document can use.
#[derive(Default)]
pub(crate) struct Share {
    left: usize,
    used: usize,
    weight: usize,
    most: usize,
}

impl Share {
    /// Creates the share of a document with this length. It has no parts yet.
    fn new(bytes: usize) -> Self {
        let most = DOCUMENT_ROOM.saturating_add(PARTS_PER_BYTE.saturating_mul(bytes));
        Share { left: 0, used: 0, weight: Self::weight(bytes), most }
    }

    fn weight(bytes: usize) -> usize {
        EACH_DOCUMENT.saturating_add(bytes)
    }
}

impl Indexer {
    /// `documents` has the lengths of all documents. Call [`Indexer::enter`]
    /// once for each of them.
    pub fn new(least: usize, documents: impl IntoIterator<Item = usize>) -> Self {
        let to_come = documents.into_iter().map(Share::weight).fold(0, usize::saturating_add);
        Indexer { least, left: ROOM, to_come, share: Share::default() }
    }

    /// Starts a document of this length. Returns the share of the outer
    /// document, which the caller passes to [`Indexer::leave`] afterward.
    pub fn enter(&mut self, bytes: usize) -> Share {
        let share = Share::new(bytes);
        self.to_come = self.to_come.saturating_sub(share.weight);
        let outer = std::mem::replace(&mut self.share, share);
        self.divide();
        outer
    }

    /// Ends the document. The parts that it didn't use become available to the
    /// others.
    pub fn leave(&mut self, outer: Share) {
        self.left += std::mem::replace(&mut self.share, outer).left;
    }

    /// Recalculates the share of the current document from all parts that are
    /// available now, including those that the document already used. The share
    /// can be larger than before, because documents that this one refers to
    /// have returned the parts that they didn't need. This never reduces the
    /// parts per byte for the documents that haven't been loaded yet.
    fn divide(&mut self) {
        let share = &mut self.share;
        let all = self.left + share.left + share.used;
        let part = all as u128 * share.weight as u128 / (share.weight.saturating_add(self.to_come)).max(1) as u128;
        let fair = (part as usize).min(share.most).saturating_sub(share.used);
        self.left = self.left + share.left - fair;
        share.left = fair;
    }

    /// Creates the index of a policy, and returns what a policy set can know
    /// about the policy. `bytes` is the length of the policy.
    pub fn policy(&mut self, policy: &mut Policy, bytes: usize) -> Outlook {
        if self.least == usize::MAX {
            return Outlook::default();
        }
        let rules: Vec<_> = policy.rules.iter().map(|rule| guard::of_rule(rule).map(|guard| (guard, None))).collect();
        policy.index = self.index(&rules, bytes);
        guard::of_policy(policy, &rules)
    }

    pub fn set(&mut self, set: &mut PolicySet, children: &[Outlook], bytes: usize) -> Outlook {
        if self.least == usize::MAX {
            return Outlook::default();
        }
        let children = guard::for_set(set.combining, children);
        set.index = self.index(&children, bytes);
        guard::of_set(set, &children)
    }

    fn index(&mut self, children: &[Option<(Arc<Guard>, Quiet)>], bytes: usize) -> Option<PolicyIndex> {
        if children.iter().flatten().count() < self.least {
            return None;
        }
        // If a guard has several alternatives, the best one is the one whose
        // values occur least often in all guards. Fewer children then wait for
        // these values, so the index can skip more.
        self.divide();
        let mut own = OWN_ROOM.saturating_add(OWN_PARTS_PER_BYTE.saturating_mul(bytes));
        let mut shared = Shared::default();
        let mut chosen = Vec::new();
        // The first child with each guard. If other children have the same
        // guard, they are references to the same policy, and the first one
        // represents them.
        let mut firsts: NameMap<*const Guard, u32> = NameMap::default();
        let mut copies: NameMap<u32, Vec<u32>> = NameMap::default();
        for (child, (guard, quiet)) in children.iter().enumerate().filter_map(|(at, known)| Some((at, known.as_ref()?)))
        {
            if let Some(first) = firsts.get(&Arc::as_ptr(guard)) {
                copies.entry(*first).or_default().push(child as u32);
                chosen.push((child as u32, None, *quiet));
                continue;
            }
            let size = guard.size();
            if size <= self.share.left.min(own) {
                (self.share.left, self.share.used, own) = (self.share.left - size, self.share.used + size, own - size);
                count(guard, &mut shared);
                firsts.insert(Arc::as_ptr(guard), child as u32);
                chosen.push((child as u32, Some(guard), *quiet));
            }
        }
        if chosen.len() < self.least {
            return None;
        }
        let mut index =
            PolicyIndex { always: Vec::new(), slots: Vec::new(), decided: [Vec::new(), Vec::new()], copies };
        let mut slots: HashMap<usize, Draft<'_>> = HashMap::new();
        let mut known = chosen.iter().peekable();
        for child in 0..children.len() as u32 {
            let Some((_, guard, quiet)) = known.next_if(|(at, ..)| *at == child) else {
                index.always.push(child);
                continue;
            };
            if let Some(guard) = guard {
                add(guard, child, &shared, &mut slots);
            }
            if let Some(effect) = quiet {
                index.decided[usize::from(*effect == Effect::Deny)].push(child);
            }
        }
        let mut slots: Vec<_> = slots.into_iter().collect();
        slots.sort_unstable_by_key(|(slot, _)| *slot);
        index.slots = slots.into_iter().map(|(slot, draft)| draft.finish(slot)).collect();
        Some(index)
    }
}

/// The number of leaves for each value in a slot.
type Shared<'g> = NameMap<(usize, &'g Key), usize>;

fn count<'g>(guard: &'g Guard, shared: &mut Shared<'g>) {
    match guard {
        Guard::Leaf { slot, key, .. } => *shared.entry((*slot, key)).or_default() += 1,
        Guard::Found { .. } => {}
        Guard::Either(parts) | Guard::Each(parts) => parts.iter().for_each(|part| count(part, shared)),
    }
}

/// Estimates how many children are evaluated together with this one if the best
/// alternatives are chosen: the number of leaves that have the same values as
/// this guard.
fn cost(guard: &Guard, shared: &Shared<'_>) -> usize {
    match guard {
        Guard::Leaf { slot, key, .. } => shared.get(&(*slot, key)).copied().unwrap_or(usize::MAX),
        Guard::Found { .. } => 0,
        Guard::Either(parts) => parts.iter().map(|part| cost(part, shared)).min().unwrap_or(0),
        Guard::Each(parts) => parts.iter().map(|part| cost(part, shared)).fold(0, usize::saturating_add),
    }
}

/// The part of an unfinished index for one slot.
#[derive(Default)]
struct Draft<'g> {
    values: NameMap<&'g Key, Vec<u32>>,
    unless_some: Vec<u32>,
    unless_one: Vec<u32>,
    all: Vec<u32>,
}

fn add<'g>(guard: &'g Guard, child: u32, shared: &Shared<'_>, slots: &mut HashMap<usize, Draft<'g>>) {
    // Children are added in order, so if the child is already in the list, it's
    // the last one.
    let push = |list: &mut Vec<u32>| {
        if list.last() != Some(&child) {
            list.push(child);
        }
    };
    match guard {
        Guard::Leaf { slot, needs, .. } | Guard::Found { slot, needs } => {
            let draft = slots.entry(*slot).or_default();
            push(&mut draft.all);
            match needs {
                Needs::Nothing => {}
                Needs::Some => push(&mut draft.unless_some),
                Needs::One => push(&mut draft.unless_one),
            }
            if let Guard::Leaf { key, .. } = guard {
                push(draft.values.entry(key).or_default());
            }
        }
        Guard::Either(parts) => {
            if let Some(best) = parts.iter().min_by_key(|part| cost(part, shared)) {
                add(best, child, shared, slots);
            }
        }
        Guard::Each(parts) => parts.iter().for_each(|part| add(part, child, shared, slots)),
    }
}

impl Draft<'_> {
    fn finish(self, slot: usize) -> BySlot {
        let mut waiting = Vec::new();
        let mut texts = TextMap::default();
        let mut numbers = NameMap::default();
        let mut are_uris = false;
        for (key, children) in self.values {
            let start = waiting.len() as u32;
            waiting.extend(children);
            let range = start..waiting.len() as u32;
            // A slot has one type, so all of its keys have the same variant.
            match key {
                Key::Text(text) | Key::Uri(text) => {
                    are_uris = matches!(key, Key::Uri(_));
                    *texts.entry(text) = range;
                }
                Key::Number(number) => {
                    numbers.insert(*number, range);
                }
            }
        }
        let filter = Filter::new(texts.entries().iter().map(|(text, _)| text));
        let values = if numbers.is_empty() {
            Values::Texts { in_order: in_order(&texts, &waiting), waiting: texts, filter, are_uris }
        } else {
            Values::Numbers(numbers)
        };
        waiting.shrink_to_fit();
        BySlot { slot, values, waiting, unless_some: self.unless_some, unless_one: self.unless_one, all: self.all }
    }
}

/// See [`Values::Texts`].
#[inline(never)]
fn in_order(texts: &TextMap<Waiting>, waiting: &[u32]) -> Box<[u32]> {
    let mut order: Box<[u32]> = (0..texts.entries().len() as u32).collect();
    order.sort_unstable_by_key(|&at| {
        let (text, range) = &texts.entries()[at as usize];
        (waiting[range.start as usize], text)
    });
    order
}

impl BySlot {
    /// Adds the children that wait for a value of this bag. Counts a step for
    /// each value that is looked up and for each child, because a bag can have
    /// the same value very many times.
    fn find(
        &self,
        bag: &[Value],
        context: &Context<'_>,
        read: &Cell<usize>,
        out: &mut Vec<u32>,
    ) -> Result<(), Failure> {
        let mut take = |range: &Waiting| {
            context.budget.steps(range.len())?;
            out.extend_from_slice(&self.waiting[range.start as usize..range.end as usize]);
            Ok::<(), Failure>(())
        };
        match &self.values {
            // The guards only require that the slot was found, and have no
            // values to look up.
            Values::Texts { waiting, .. } if waiting.entries().is_empty() => {}
            // Many small policy sets can look at the same long bag. Each one
            // then looks up its own few values in the bag, as evaluating its
            // children would.
            Values::Texts { waiting, in_order, are_uris, .. }
                if bag.len() / 4 > waiting.entries().len() && read.get() / READ_THROUGH > bag.len() =>
            {
                for &at in in_order {
                    let (text, range) = &waiting.entries()[at as usize];
                    context.budget.step()?;
                    let wanted = if *are_uris { Value::AnyUri(text.clone()) } else { Value::String(text.clone()) };
                    if context.holds(self.slot, &wanted)? {
                        take(range)?;
                    }
                }
            }
            Values::Texts { waiting, filter, .. } => {
                read.set(read.get().saturating_add(bag.len()));
                context.budget.steps(bag.len())?;
                for value in bag {
                    let (Value::String(text) | Value::AnyUri(text)) = value else { continue };
                    let text = text.compared();
                    // A text is hashed only if the filter doesn't rule it out.
                    if !filter.may_hold(text) {
                        continue;
                    }
                    context.budget.steps(text.len() / 256)?;
                    if let Some(range) = waiting.get(text) {
                        take(range)?;
                    }
                }
            }
            Values::Numbers(waiting) => {
                context.budget.steps(bag.len())?;
                for value in bag {
                    let number = match value {
                        Value::Integer(number) => match number.to_i64() {
                            Some(number) => number,
                            // An integer that doesn't fit in 64 bits has no key, so no
                            // child waits for it.
                            None => continue,
                        },
                        Value::Boolean(truth) => (*truth).into(),
                        _ => continue,
                    };
                    if let Some(range) = waiting.get(&number) {
                        take(range)?;
                    }
                }
            }
        }
        Ok(())
    }
}

/// Iterates over the children to evaluate, in order.
pub(crate) enum Order<'e, 'r> {
    /// All children. This is the plain implementation, which the tests compare
    /// the index with.
    All(Range<usize>),
    Likely(Likely<'e, 'r>),
}

impl Iterator for Order<'_, '_> {
    type Item = Result<usize, BudgetExceeded>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Order::All(all) => all.next().map(Ok),
            Order::Likely(likely) => likely.next(),
        }
    }
}

/// Iterates over the children that an index doesn't skip.
pub(crate) struct Likely<'e, 'r> {
    index: &'e PolicyIndex,
    context: &'e Context<'r>,
    /// Whether the request asks for the policies that applied.
    list_policies: bool,
    /// The number of bag values that indexes of strings and URIs have read so
    /// far in this evaluation.
    read: &'e Cell<usize>,
    children: Vec<u32>,
    at: usize,
    /// The first child that hasn't been returned or skipped yet.
    from: u32,
    /// The slots that weren't settled when the children were last determined.
    unsettled: Vec<usize>,
    looks: usize,
}

impl<'e, 'r> Likely<'e, 'r> {
    pub fn new(index: &'e PolicyIndex, context: &'e Context<'r>, list_policies: bool, read: &'e Cell<usize>) -> Self {
        let (children, unsettled) = (Vec::new(), Vec::new());
        Likely { index, context, list_policies, read, children, at: 0, from: 0, unsettled, looks: 0 }
    }

    fn next(&mut self) -> Option<Result<usize, BudgetExceeded>> {
        // As without the index, a provider is only asked when a child that
        // needs it is evaluated. Its answer can then allow the index to skip
        // more of the remaining children.
        let settled = |slot: &usize| self.context.settled(*slot).is_some();
        if self.looks == 0 || (self.looks <= NEW_LOOKS && self.unsettled.iter().any(settled)) {
            self.looks += 1;
            if let Err(stopped) = self.gather() {
                return Some(Err(stopped));
            }
        }
        let child = *self.children.get(self.at)?;
        self.at += 1;
        self.from = child + 1;
        Some(Ok(child as usize))
    }

    /// Determines the children to evaluate, starting at `from`. This function
    /// is never inlined, because inlining it made the evaluator slower.
    #[inline(never)]
    fn gather(&mut self) -> Result<(), BudgetExceeded> {
        let Likely { index, context, children, unsettled, .. } = self;
        children.clear();
        unsettled.clear();
        context.budget.steps(index.slots.len())?;
        children.extend_from_slice(&index.always);
        // The number of children that `find` has already counted.
        let mut found = 0;
        for by_slot in &index.slots {
            let Some(bag) = context.settled(by_slot.slot) else {
                if unsettled.len() < NEW_LOOKS {
                    unsettled.push(by_slot.slot);
                }
                children.extend_from_slice(&by_slot.all);
                continue;
            };
            if bag.is_empty() {
                children.extend_from_slice(&by_slot.unless_some);
            }
            if bag.len() != 1 {
                children.extend_from_slice(&by_slot.unless_one);
            }
            let before = children.len();
            match by_slot.find(bag, context, self.read, children) {
                Ok(()) => found += children.len() - before,
                Err(Failure::Stopped(stopped)) => return Err(stopped),
                // The bag of a settled slot never gives an error. If it did,
                // all children that depend on the slot would be evaluated and
                // would find the error themselves.
                Err(Failure::Indeterminate(_)) => children.extend_from_slice(&by_slot.all),
            }
        }
        if self.list_policies {
            index.decided.iter().for_each(|decided| children.extend_from_slice(decided));
        }
        context.budget.steps(children.len() - found)?;
        children.sort_unstable();
        children.dedup();
        if !index.copies.is_empty() {
            for at in 0..children.len() {
                let copies = index.copies.get(&children[at]).map_or(&[][..], Vec::as_slice);
                context.budget.steps(copies.len())?;
                children.extend_from_slice(copies);
            }
            children.sort_unstable();
            children.dedup();
        }
        for decided in &index.decided {
            let left = &decided[decided.partition_point(|&child| child < self.from)..];
            let passed_over = left.iter().find(|child| children.binary_search(child).is_err());
            if let Some(&first) = passed_over {
                let place = children.partition_point(|&child| child < first);
                children.insert(place, first);
            }
        }
        self.at = children.partition_point(|&child| child < self.from);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use roxmltree::Document;

    use super::*;
    use crate::datatype::DataType;
    use crate::extension::Extensions;
    use crate::generate::{Random, TEXTS, value};
    use crate::load::{BrokenReferences, Loader};
    use crate::model::{AttributeTable, PolicyNode};
    use crate::xml::Limits;

    /// Loads a policy with one rule for each target. A target is a list of
    /// `<AnyOf>`s, each of which has a list of values. The position of the
    /// `<AnyOf>` is the ID of the attribute.
    fn load(rules: &[&[&[&str]]], indexer: Indexer) -> (Option<PolicyIndex>, AttributeTable) {
        let string = "http://www.w3.org/2001/XMLSchema#string";
        let one = |attribute: usize, value: &str| {
            format!(
                r#"<AllOf><Match MatchId="urn:oasis:names:tc:xacml:1.0:function:string-equal">
                <AttributeValue DataType="{string}">{value}</AttributeValue><AttributeDesignator Category="c"
                AttributeId="{attribute}" DataType="{string}" MustBePresent="false"/></Match></AllOf>"#
            )
        };
        let rules = rules.iter().map(|target| {
            let any_of = |(attribute, values): (usize, &&[&str])| {
                format!("<AnyOf>{}</AnyOf>", values.iter().map(|value| one(attribute, value)).collect::<String>())
            };
            let target: String = target.iter().enumerate().map(any_of).collect();
            format!(r#"<Rule RuleId="r" Effect="Deny"><Target>{target}</Target></Rule>"#)
        });
        let xml = format!(
            r#"<Policy xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" PolicyId="p" Version="1.0"
            RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-overrides"><Target/>{}</Policy>"#,
            rules.collect::<String>()
        );
        let document = Document::parse(&xml).unwrap();
        let none = Extensions::default();
        let mut loader = Loader::new(Limits::policies(), BrokenReferences::Refuse, indexer, &none);
        let PolicyNode::Policy(policy) = loader.document(&document).unwrap().node else {
            panic!("a policy is expected");
        };
        (Arc::into_inner(policy).unwrap().index, loader.finish())
    }

    #[test]
    fn of_two_values_the_one_that_fewer_rules_name_is_waited_for() {
        let rules: [&[&[&str]]; 3] = [&[&["read"], &["a"]], &[&["read"], &["b"]], &[&["read"], &["c", "d"]]];
        let (index, table) = load(&rules, Indexer::new(1, []));
        let index = index.unwrap();
        assert!(index.always.is_empty());
        let [by_slot] = &index.slots[..] else { panic!("one slot is expected") };
        assert_eq!(&*table.slots()[by_slot.slot].attribute.id, "1");
        assert_eq!(by_slot.all, [0, 1, 2]);
        assert_eq!(by_slot.waiting.len(), 4);
    }

    #[test]
    fn what_there_is_no_room_for_is_always_evaluated() {
        let rules: [&[&[&str]]; 3] = [&[&["a"]], &[], &[&["b"]]];
        let always = |indexer| load(&rules, indexer).0.map(|index| index.always);
        assert_eq!(always(Indexer::new(1, [])), Some(vec![1]));
        assert_eq!(always(Indexer { left: 1, ..Indexer::new(1, []) }), Some(vec![1, 2]));
        assert_eq!(always(Indexer { left: 0, ..Indexer::new(1, []) }), None);
        assert_eq!(always(Indexer::new(3, [])), None, "too few");
        let many: Vec<String> = (0..2000).map(|index| index.to_string()).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        let rules: [&[&[&str]]; 2] = [&[&many], &[&["a"]]];
        assert_eq!(load(&rules, Indexer::new(1, [])).0.unwrap().always, [0], "too many values");
    }

    /// A policy set that refers to large policies must leave enough parts for
    /// the other policy sets in its document.
    #[test]
    fn one_set_takes_a_part_of_the_room_alone() {
        let large = |policy: usize| {
            let leaf = |index: usize| {
                let key = Key::Number((policy * 1000 + index) as i64);
                Arc::new(Guard::Leaf { slot: 0, needs: crate::guard::Needs::Nothing, key })
            };
            Some((Arc::new(Guard::Either((0..999).map(leaf).collect())), None))
        };
        let children: Vec<_> = (0..20).map(large).collect();
        let mut indexer = Indexer::new(1, []);
        indexer.enter(0);
        let always = |indexer: &mut Indexer, bytes: usize| indexer.index(&children, bytes).unwrap().always.len();
        let before = indexer.share.left;
        assert_eq!(always(&mut indexer, 0), 16, "four thousand parts");
        assert_eq!(before - indexer.share.left, 4000);
        assert_eq!(always(&mut indexer, 1000), 12);
        assert_eq!(always(&mut indexer, usize::MAX), 0);
    }

    /// Whatever each document uses, all documents together stay within the
    /// limit, and each one gets at least its fair share. Parts that a document
    /// doesn't use are available to the others.
    #[test]
    fn the_documents_of_a_load_share_the_room() {
        let mut random = Random(7);
        for round in 0..200 {
            let lengths: Vec<usize> = (0..1 + random.below(300)).map(|_| random.below(100_000)).collect();
            let all: usize = lengths.iter().map(|length| Share::weight(*length)).sum();
            let mut indexer = Indexer::new(1, lengths.iter().copied());
            // Some documents are loaded while another is being loaded, up to
            // three deep.
            let mut within: Vec<Share> = Vec::new();
            let mut taken = 0;
            for &length in &lengths {
                while !within.is_empty() && (within.len() > 2 || random.one_in(2)) {
                    indexer.leave(within.pop().unwrap());
                }
                within.push(indexer.enter(length));
                let fair = (ROOM as u128 * Share::weight(length) as u128 / all as u128) as usize;
                let most = DOCUMENT_ROOM + PARTS_PER_BYTE * length;
                assert!(indexer.share.left + 1 >= fair.min(most), "{round}: {} of {fair}", indexer.share.left);
                // The document uses nothing, a part, or all of its share, in
                // several steps.
                for _ in 0..random.below(4) {
                    let parts = if random.one_in(2) { indexer.share.left } else { indexer.share.left / 3 };
                    (indexer.share.left, indexer.share.used) = (indexer.share.left - parts, indexer.share.used + parts);
                    taken += parts;
                    indexer.divide();
                }
                assert!(indexer.share.used <= most);
            }
            while let Some(outer) = within.pop() {
                indexer.leave(outer);
            }
            assert_eq!(indexer.left + taken, ROOM);
        }
        // A single document can use all parts, up to the limit for its length.
        let mut indexer = Indexer::new(1, [1 << 24]);
        indexer.enter(1 << 24);
        assert_eq!(indexer.share.left, ROOM);
    }

    /// The index can skip a child if none of its keys is in the bag. So two
    /// values must have equal keys exactly if the `equal` function of their
    /// type says that they're equal, however they are written (core spec
    /// A.3.1). The filter must not rule out an equal text.
    #[test]
    fn keys_and_filters_are_equal_where_the_type_says_so() {
        let mut kinds = 0;
        for (data_type, texts) in *TEXTS {
            let mut values: Vec<Value> = texts.iter().map(|text| Value::parse(data_type, text).unwrap()).collect();
            let mut random = Random(1);
            values.extend((0..200).map(|_| value(&mut random, data_type, texts)));
            let keys: Vec<Key> = values.iter().filter_map(Key::of).collect();
            // Integers that don't fit in 64 bits have no key.
            values.retain(|one| data_type != DataType::Integer || Key::of(one).is_some());
            assert!(keys.is_empty() || keys.len() == values.len(), "{data_type:?}");
            kinds += usize::from(!keys.is_empty());
            let map: NameMap<&Key, ()> = keys.iter().map(|key| (key, ())).collect();
            for (key, one) in keys.iter().zip(&values) {
                let (Key::Text(text) | Key::Uri(text)) = key else { continue };
                let filter = Filter::new([text].into_iter());
                for other in &values {
                    let (Value::String(other_text) | Value::AnyUri(other_text)) = other else { panic!("{other:?}") };
                    assert!(!one.same(other) || filter.may_hold(other_text.compared()), "{one:?} {other:?}");
                }
            }
            for (key, one) in keys.iter().zip(&values) {
                for (other_key, other) in keys.iter().zip(&values) {
                    assert_eq!(key == other_key, one.same(other), "{one:?} {other:?}");
                    assert!(!one.same(other) || map.contains_key(other_key));
                }
            }
        }
        assert_eq!(kinds, 4, "string, anyURI, integer and boolean");
    }

    #[test]
    fn a_filter_never_denies_a_text_it_was_given() {
        let texts = |index: usize| Text::new(&("\u{e9}x".repeat(index % 23) + &index.to_string()));
        let texts: Vec<Text> = (0..200).map(texts).collect();
        for count in [0, 1, 3, 4, 200] {
            let filter = Filter::new(texts[..count].iter());
            assert!(texts[..count].iter().all(|text| filter.may_hold(text)));
            assert!(count == 0 || !(0..1000).all(|other| filter.may_hold(&Text::new(&format!("other-{other}")))));
        }
        assert!(Filter::new([Text::new("")].iter()).may_hold(&Text::new("")));
    }
}
