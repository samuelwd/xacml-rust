//! Tests which values of a request each slot gets, against a plain reading of
//! core spec 7.3.5: the values of every attribute that has the category, the
//! identifier, the data type, and, if the slot names one, the issuer.

use super::*;
use crate::generate::{OWN_TYPES, Random, TEXTS, bag, value};
use crate::request::Attributes;

const SEED: u64 = 20_261_223;
const CATEGORIES: [&str; 4] =
    ["c", "urn:oasis:names:tc:xacml:3.0:attribute-category:action", "urn:example:a-category-of-our-own", "C"];
const IDS: [&str; 4] = ["a", "urn:oasis:names:tc:xacml:1.0:action:action-id", "urn:example:an-attribute-of-ours", "A"];
const ISSUERS: [&str; 3] = ["i", "I", "http://example.com/a-long-issuer"];

fn issuer(random: &mut Random) -> Option<&'static str> {
    if random.one_in(2) { Some(random.pick(&ISSUERS)) } else { None }
}

#[test]
fn each_slot_has_the_values_that_were_asked_for() {
    let mut random = Random(SEED);
    let (mut merged, mut answers) = (0, [0; 2]);
    for round in 0..3000 {
        // Uses only two types in a round. With more, attributes would hardly
        // ever have the same type and be merged into one bag.
        let types: Vec<_> = (0..2).map(|at| TEXTS[(round + at) % TEXTS.len()]).collect();
        let mut table = AttributeTable::default();
        let asked: Vec<_> = (0..1 + random.below(12))
            .map(|_| {
                let (category, id) = (random.pick(&CATEGORIES), random.pick(&IDS));
                let ((data_type, texts), issuer) = (types[random.below(2)], issuer(&mut random));
                (table.slot(category, id, data_type, issuer), category, id, data_type, issuer, texts)
            })
            .collect();
        let mut groups = Vec::new();
        for category in CATEGORIES {
            let mut group = Attributes::new(category);
            for _ in 0..random.below(12) {
                let (data_type, texts) = types[random.below(2)];
                let id = random.pick(&IDS);
                if let Some(mut attribute) = Attribute::new(id, bag(&mut random, data_type, texts)) {
                    attribute.issuer = issuer(&mut random).map(Into::into);
                    group.attributes.push(attribute);
                }
            }
            groups.push(group);
        }
        // The second pass evaluates the same request again, with the search
        // data that the first pass left in the attributes.
        for _ in 0..2 {
            let parts: Vec<Part<'_>> = groups.iter().map(Part::whole).collect();
            let (now, budget) = (Call::default(), Budget::new(u64::MAX));
            let context = Context::new(&table, &*OWN_TYPES, &parts, None, &now, &budget).unwrap();
            for &(slot, category, id, data_type, issuer, texts) in &asked {
                let case =
                    || format!("seed {SEED} round {round}: {category} {id} {data_type:?} {issuer:?} of {groups:?}");
                let fits = |attribute: &&Attribute| {
                    attribute.id == id
                        && attribute.data_type() == data_type
                        && (issuer.is_none() || attribute.issuer.as_deref() == issuer)
                };
                let of_category = groups.iter().filter(|group| group.category == category);
                let attributes: Vec<&Attribute> =
                    of_category.flat_map(|group| &group.attributes).filter(fits).collect();
                merged += usize::from(attributes.len() > 1);
                let expected: Vec<&Value> = attributes.iter().flat_map(|attribute| attribute.values()).collect();
                let got: Vec<&Value> = context.bag(slot).unwrap().iter().collect();
                assert_eq!(format!("{got:?}"), format!("{expected:?}"), "{}", case());
                for _ in 0..random.below(10) {
                    let wanted = value(&mut random, data_type, texts);
                    let holds = expected.iter().any(|member| wanted.same(member));
                    assert_eq!(context.holds(slot, &wanted), Ok(holds), "{wanted:?} {}", case());
                    answers[usize::from(holds)] += 1;
                }
            }
        }
    }
    assert!(merged > 1000 && answers.iter().all(|times| *times > 5000), "{merged} {answers:?}");
}

/// The policy index skips policies based on what `settled` returns for a slot.
/// So `settled` must return `None`, and not an empty bag, for a slot whose
/// provider hasn't been asked yet or has failed.
#[test]
fn a_slot_is_settled_only_when_it_is_known() {
    struct Provider;
    impl AttributeProvider for Provider {
        fn values(&self, wanted: &MissingAttribute) -> Result<Vec<Value>, LookupError> {
            match &*wanted.id {
                "failing" => Err("no answer".into()),
                "wrong" => Ok(vec![Value::from(1)]),
                "had" => Ok(vec![Value::string("a"), Value::string("b")]),
                _ => Ok(Vec::new()),
            }
        }
    }
    let mut table = AttributeTable::default();
    let slots =
        ["failing", "wrong", "had", "missing", "one", "two"].map(|id| table.slot("c", id, DataType::String, None));
    let mut group = Attributes::new("c");
    // The attribute "two" comes in two parts, so its bag has to be merged from
    // two attributes of the request.
    for (id, text) in [("one", "x"), ("two", "x"), ("two", "y")] {
        group.attributes.push(Attribute::new(id, vec![Value::string(text)]).unwrap());
    }
    let (groups, now, budget) = ([Part::whole(&group)], Call::default(), Budget::new(1000));
    let sizes = |context: &Context<'_>| slots.map(|slot| context.settled(slot).map(<[Value]>::len));
    let context = Context::new(&table, &*OWN_TYPES, &groups, Some(&Provider), &now, &budget).unwrap();
    assert_eq!(sizes(&context), [None, None, None, None, Some(1), Some(2)], "nobody has asked");
    for slot in slots {
        let _ = context.holds(slot, &Value::string("a"));
    }
    assert_eq!(sizes(&context), [None, None, Some(2), Some(0), Some(1), Some(2)], "all were asked for");
    assert!(context.holds(slots[0], &Value::string("a")).is_err());
    let alone = Context::new(&table, &*OWN_TYPES, &groups, None, &now, &budget).unwrap();
    assert_eq!(sizes(&alone), [Some(0), Some(0), Some(0), Some(0), Some(1), Some(2)], "there is nobody to ask");
}

/// A clock before 1970, or after the years that this engine supports, gives no
/// time. The caller then reports an error instead of using a wrong date, such
/// as the first day of 1970.
#[test]
fn a_clock_before_1970_tells_no_time() {
    let second = std::time::Duration::from_secs(1);
    let past_all = std::time::Duration::from_secs(40_000_000_000_000);
    assert_eq!(told(UNIX_EPOCH + second).unwrap().to_string(), "1970-01-01T00:00:01Z");
    assert!(told(UNIX_EPOCH - second).is_none());
    assert!(told(UNIX_EPOCH + past_all).is_none());
}
