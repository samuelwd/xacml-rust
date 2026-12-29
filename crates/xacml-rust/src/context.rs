//! A request sorted into the slots of a loaded policy, with what else an
//! evaluation needs: the attribute provider, the clock and the budget.

use std::cell::{Cell, OnceCell, RefCell};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::bag_index::{Search, Searched};
use crate::budget::Budget;
use crate::content::Content;
use crate::datatype::DataType;
use crate::error::{BudgetExceeded, Failure, LookupError, MissingAttribute, Status};
use crate::extension::CustomType;
use crate::model::{AttributeTable, Clock};
use crate::multiple::Part;
use crate::regexp::Patterns;
use crate::request::Attribute;
use crate::temporal::DateTime;
use crate::value::Value;

/// Resolves attributes that aren't in the request (section 7.3.5), for example
/// from a database or directory.
///
/// XACML calls this a policy information point (PIP). Set one with
/// [`PdpBuilder::attribute_provider`](crate::PdpBuilder::attribute_provider).
///
/// It's called only for an attribute that a policy needs and the request doesn't
/// have, at most once for each decision. The call blocks the evaluation, and its
/// time isn't limited. Set a timeout in your implementation.
pub trait AttributeProvider: Send + Sync {
    /// Returns the values of an attribute, or an empty list if it has none.
    ///
    /// The values must have the data type in `wanted`.
    ///
    /// # Errors
    ///
    /// Return a [`LookupError`] if the lookup fails. The attribute is then
    /// `Indeterminate`, and [`Status::message`](crate::Status::message) has the
    /// text of the error. A value of another data type also makes it
    /// `Indeterminate`.
    fn values(&self, wanted: &MissingAttribute) -> Result<Vec<Value>, LookupError>;
}

/// Where the current time comes from: `current-time`, `current-date`, and
/// `current-dateTime` in the environment category (section 10.2.5).
///
/// Set it with [`PdpBuilder::current_time`](crate::PdpBuilder::current_time).
/// All decisions of one call use the same clock value, which is in UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum CurrentTime {
    /// The request, then the [`AttributeProvider`], then the system clock
    /// (section 7.3.5).
    #[default]
    RequestOrSystem,
    /// Only the system clock. Use this if the client can write attributes of the
    /// request.
    ///
    /// For an `AttributeDesignator` without an `Issuer`:
    ///
    /// - The attributes of the request are ignored, whatever their data type and
    ///   `Issuer`.
    /// - The [`AttributeProvider`] isn't called.
    /// - The bag is empty if the data type isn't the one of section B.7, such as
    ///   a `current-time` of type `string`.
    ///
    /// A designator with an `Issuer` doesn't use the system clock. It gets the
    /// attributes of that issuer from the request or the [`AttributeProvider`].
    /// The `Issuer` in a request isn't verified.
    ///
    /// [`Outcome::attributes`](crate::Outcome::attributes) leaves out all three
    /// attributes, so it never has a time that the decision didn't use. An
    /// `AttributeSelector` reads the `<Content>` of the request, as always.
    System,
}

fn now() -> Option<DateTime> {
    told(SystemTime::now())
}

/// `None` for a clock that is before 1970, or past the years that this engine
/// holds.
fn told(clock: SystemTime) -> Option<DateTime> {
    let since = clock.duration_since(UNIX_EPOCH).ok()?;
    DateTime::from_unix(i64::try_from(since.as_secs()).ok()?, since.subsec_nanos())
}

/// The type, if it is none of these. Kept out of the loop over a request's
/// attributes, which hardly ever have a type of the program's own.
#[inline(never)]
fn unless_known(types: &[CustomType], custom: CustomType) -> Option<CustomType> {
    (!types.contains(&custom)).then_some(custom)
}

/// A bag that is not as the request has it.
struct Own {
    values: Vec<Value>,
    searched: Searched,
}

/// What a slot holds that no one attribute of the request does.
enum Found {
    Nothing,
    Own(Box<Own>),
    Failed(Box<Status>),
}

impl Found {
    fn own(values: Vec<Value>) -> Self {
        Found::Own(Box::new(Own { values, searched: Searched::default() }))
    }
}

/// A slot's values in one evaluation.
#[derive(Default)]
struct Filled<'r> {
    /// The usual case: they are one attribute of the request, not copied.
    attribute: Option<&'r Attribute>,
    /// When the request does not hold them they are looked up when first
    /// asked for, and stay the same from then on (7.3.5).
    other: OnceCell<Found>,
    /// How often a value was looked for in it.
    searches: Cell<u8>,
}

/// What the decisions of one call share.
#[derive(Default)]
pub(crate) struct Call {
    /// The time, read when a policy first asks for it. It is the same through
    /// all of the call, as every attribute is (core spec 7.3.5).
    now: OnceCell<Option<DateTime>>,
    /// The regular expressions that come from the request.
    patterns: OnceCell<Box<RefCell<Patterns>>>,
}

pub(crate) struct Context<'r> {
    table: &'r AttributeTable,
    /// One for each slot.
    bags: Vec<Filled<'r>>,
    groups: &'r [Part<'r>],
    provider: Option<&'r dyn AttributeProvider>,
    call: &'r Call,
    pub budget: &'r Budget,
    /// Whether any attribute asks to be in the result, which few do.
    pub includes_some: bool,
    /// A type of the program's own that a value of the request has, and that
    /// this PDP does not know.
    pub unknown_type: Option<CustomType>,
}

impl<'r> Filled<'r> {
    /// Adds the values of one attribute to those of the others. Copying
    /// values takes steps: many slots may each ask for the same ones.
    fn add(&mut self, attribute: &'r Attribute, budget: &Budget) -> Result<(), BudgetExceeded> {
        if self.attribute.is_some() || self.other.get().is_some() {
            budget.steps(attribute.values().len())?;
        }
        match (self.attribute.take(), self.other.get_mut()) {
            (None, None) => self.attribute = Some(attribute),
            (_, Some(Found::Own(own))) => own.values.extend_from_slice(attribute.values()),
            (first, _) => {
                let first = first.map_or(&[][..], Attribute::values);
                self.other = OnceCell::from(Found::own([first, attribute.values()].concat()));
            }
        }
        Ok(())
    }
}

impl<'r> Context<'r> {
    pub fn new(
        table: &'r AttributeTable,
        types: &[CustomType],
        groups: &'r [Part<'r>],
        provider: Option<&'r dyn AttributeProvider>,
        call: &'r Call,
        budget: &'r Budget,
    ) -> Result<Self, BudgetExceeded> {
        budget.steps(table.slots().len() / 4)?;
        let mut bags: Vec<Filled<'r>> = Vec::new();
        bags.resize_with(table.slots().len(), Filled::default);
        let (mut includes_some, mut unknown_type) = (false, None);
        for group in groups {
            for attribute in group.attributes() {
                includes_some |= attribute.include_in_result;
                if let DataType::Custom(custom) = attribute.data_type() {
                    unknown_type = unknown_type.or_else(|| unless_known(types, custom));
                }
                let same_id = table.by_id(&attribute.id);
                // A policy may ask for one identifier in very many categories,
                // each of which has to be compared.
                budget.steps(same_id.len() * (1 + group.group.category.len() / 256) / 4)?;
                for wanted in same_id {
                    if wanted.fits(&group.group.category, attribute.data_type(), attribute.issuer.as_ref()) {
                        bags[wanted.slot].add(attribute, budget)?;
                    }
                }
            }
        }
        Ok(Context { table, bags, groups, provider, call, budget, includes_some, unknown_type })
    }

    fn found(&self, slot: usize) -> Result<(&[Value], Option<&Searched>), Status> {
        let filled = &self.bags[slot];
        if let Some(attribute) = filled.attribute {
            return Ok((attribute.values(), Some(attribute.searched())));
        }
        match filled.other.get_or_init(|| self.look_up(slot)) {
            Found::Nothing => Ok((&[], None)),
            Found::Own(own) => Ok((&own.values, Some(&own.searched))),
            Found::Failed(status) => Err(Status::clone(status)),
        }
    }

    /// The values of a slot; empty when the attribute is missing.
    pub fn bag(&self, slot: usize) -> Result<&[Value], Status> {
        self.found(slot).map(|(bag, _)| bag)
    }

    /// The values of a slot, if they are known or can be with no provider to
    /// ask; `None` when finding them could fail, or did. It never asks the
    /// provider: the index over policies must not ask for more than they do.
    pub fn settled(&self, slot: usize) -> Option<&[Value]> {
        let filled = &self.bags[slot];
        let known = filled.attribute.is_some() || filled.other.get().is_some() || self.provider.is_none();
        if known { self.bag(slot).ok() } else { None }
    }

    /// Whether a slot holds the value, by its type's `equal`. Many policies
    /// may ask this of one long bag, a person's groups say, and many requests
    /// may be asked about it.
    pub fn holds(&self, slot: usize, wanted: &Value) -> Result<bool, Failure> {
        let (bag, Some(kept)) = self.found(slot)? else { return Ok(false) };
        Ok(Search { bag, kept, times: &self.bags[slot].searches }.holds(wanted, self.budget)?)
    }

    /// What was kept of searches in a slot's bag.
    pub fn kept(&self, slot: usize) -> Option<(&Searched, &Cell<u8>)> {
        let (_, kept) = self.found(slot).ok()?;
        kept.map(|kept| (kept, &self.bags[slot].searches))
    }

    fn look_up(&self, slot: usize) -> Found {
        self.ask(slot).unwrap_or_else(|status| Found::Failed(Box::new(status)))
    }

    fn ask(&self, slot: usize) -> Result<Found, Status> {
        let slot = &self.table.slots()[slot];
        let provider = if slot.clock_alone { None } else { self.provider };
        if let Some(provider) = provider {
            let values = provider
                .values(&slot.attribute)
                .map_err(|error| Status::processing(format!("the attribute provider failed: {error}")))?;
            if values.iter().any(|value| value.data_type() != slot.attribute.data_type) {
                return Err(Status::processing("the attribute provider gave a value of another type"));
            }
            if !values.is_empty() {
                return Ok(Found::own(values));
            }
        }
        let Some(clock) = slot.clock else { return Ok(Found::Nothing) };
        let now = self.call.now.get_or_init(now).ok_or_else(|| Status::processing("the machine's clock is wrong"))?;
        let value = match clock {
            Clock::Time => Value::Time(now.time()),
            Clock::Date => Value::Date(now.date()),
            Clock::DateTime => Value::DateTime(now),
        };
        Ok(Found::own(vec![value]))
    }

    /// Whether a text matches a pattern that the loader could not compile.
    pub fn is_match(&self, pattern: &Value, subject: &str) -> Result<bool, Failure> {
        let Value::String(pattern) = pattern else {
            return Err(Status::processing("a pattern that is not a string").into());
        };
        let found = self
            .call
            .patterns
            .get_or_init(|| Box::new(RefCell::new(Patterns::of_a_call())))
            .borrow_mut()
            .find(pattern, self.budget)?;
        Ok(found.map_err(Status::processing)?.is_match(subject, self.budget)?)
    }

    pub fn missing(&self, slot: usize) -> Arc<MissingAttribute> {
        self.table.slots()[slot].attribute.clone()
    }

    /// The content of a category. Looking for it among very many groups takes
    /// steps, as every selector does so again.
    pub fn content(&self, category: &str) -> Result<Option<&'r Content>, BudgetExceeded> {
        let at = self.groups.iter().position(|part| part.group.category == category);
        self.budget.steps(at.unwrap_or(self.groups.len()) * (1 + category.len() / 256) / 4)?;
        Ok(at.and_then(|at| self.groups[at].group.content.as_deref()))
    }
}

#[cfg(test)]
mod tests;
