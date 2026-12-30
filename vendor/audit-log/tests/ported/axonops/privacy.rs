//! `sanitizer`, `sensitivity_labels`, `hmac_integrity`, and `taxonomy_validation`.
//!
//! In go-audit, each record has its own HMAC with a secret salt, which shows whether a
//! record was changed, but not whether one was removed. In this crate, a file has a hash
//! chain, and the keyed hash replaces values that shouldn't be readable. So the scenarios
//! about integrity test the chain, and those about the salt test the key.

use audit_log::{
    Catalog, CatalogError, Destination, Event, EventType, Field, HashKey, LogFile, Party, Privacy,
    StartError,
};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use super::{builder, user_create, write};
use crate::common::{Folder, Gate, LONG, records};

const KEY: &[u8] = b"0123456789abcdef0123456789abcdef";

fn written(privacy: Privacy, events: impl IntoIterator<Item = Event>) -> Vec<Value> {
    let gate = Gate::default();
    let log = builder()
        .privacy(privacy)
        .to(Destination::writer(gate.clone()))
        .start()
        .unwrap();
    events
        .into_iter()
        .for_each(|event| write(&log.logger(), event));
    log.shutdown(LONG);
    gate.records()
}

mod sanitizer {
    use super::*;

    #[test]
    fn sanitizer_scrubs_a_field_value_on_every_audit_call() {
        let rules = Privacy::new().mask("/actor/id").unwrap();
        let events =
            (0..3).map(|_| user_create("a").actor(Party::new("user", "alice@example.com")));
        let records = written(rules, events);
        assert!(
            records.len() == 3
                && records
                    .iter()
                    .all(|record| record["actor"]["id"] == "[masked]")
        );
        assert_eq!(records[0]["masked"], json!(["/actor/id"]));
    }

    #[test]
    fn sanitizer_with_no_configuration_is_a_no_op() {
        let event = user_create("a").actor(Party::new("user", "alice@example.com"));
        let record = written(Privacy::new(), [event]).remove(0);
        assert_eq!(
            (&record["actor"]["id"], record.get("masked")),
            (&json!("alice@example.com"), None)
        );
    }

    #[test]
    fn sanitizer_is_invoked_concurrently_across_many_goroutines() {
        let gate = Gate::default();
        let rules = Privacy::new().mask("/actor/id").unwrap();
        let log = builder()
            .privacy(rules)
            .to(Destination::writer(gate.clone()))
            .start()
            .unwrap();
        std::thread::scope(|scope| {
            for _ in 0..50 {
                let logger = log.logger();
                scope.spawn(move || (0..20).for_each(|_| write(&logger, user_create("a"))));
            }
        });
        log.shutdown(LONG);
        let records = gate.records();
        assert_eq!(records.len(), 1000);
        assert!(
            records
                .iter()
                .all(|record| record["actor"]["id"] == "[masked]")
        );
    }
}

mod sensitivity_labels {
    use super::*;

    #[test]
    fn no_sensitivity_config_all_fields_delivered_to_all_outputs() {
        let gates = [Gate::default(), Gate::default()];
        let to = |at: usize| Destination::writer(gates[at].clone()).name(at.to_string());
        let log = builder().to(to(0)).to(to(1)).start().unwrap();
        log.logger()
            .record(user_create("a").address("192.0.2.1"))
            .unwrap();
        log.shutdown(LONG);
        for gate in &gates {
            let record = gate.records().remove(0);
            assert_eq!(
                (&record["address"], &record["actor"]["id"]),
                (&json!("192.0.2.1"), &json!("alice"))
            );
        }
    }

    #[test]
    fn explicit_field_label_in_taxonomy_yaml_resolves_correctly() {
        // In this crate, a field is declared private, and an operator can allow it.
        let kind = EventType::new("test.user.update", "User changed")
            .field(Field::text("email", 256).private());
        for (rules, there) in [
            (Privacy::new(), false),
            (Privacy::new().allow("/details/email").unwrap(), true),
        ] {
            let gate = Gate::default();
            let log = builder()
                .catalog(Catalog::new([kind.clone()]).unwrap())
                .privacy(rules);
            let log = log.to(Destination::writer(gate.clone())).start().unwrap();
            log.logger()
                .record(Event::new("test.user.update").detail("email", "a@example.com"))
                .unwrap();
            log.shutdown(LONG);
            let record = gate.records().remove(0);
            assert_eq!(record["details"].get("email").is_some(), there, "{record}");
            assert_eq!(record.get("withheld").is_some(), !there, "{record}");
        }
    }

    #[test]
    fn field_with_excluded_label_stripped_from_output() {
        let record = written(
            Privacy::new().mask("/details/marker").unwrap(),
            [user_create("pii-value")],
        )
        .remove(0);
        assert!(!record.to_string().contains("pii-value"), "{record}");
    }

    #[test]
    fn multiple_exclude_labels_on_one_output_strips_all_matching_fields() {
        let rules = Privacy::new()
            .mask("/details/marker")
            .unwrap()
            .mask("/actor")
            .unwrap()
            .mask("/address")
            .unwrap();
        let record = written(rules, [user_create("pii-1").address("192.0.2.1")]).remove(0);
        for text in ["pii-1", "alice", "192.0.2.1"] {
            assert!(!record.to_string().contains(text), "{record}");
        }
    }

    #[test]
    fn framework_fields_never_stripped_all_four_verified() {
        let names = ["type", "time", "severity", "id", "service"];
        // Differs: a path that names one of these fields is an error, and a path that
        // covers all fields doesn't change them.
        for name in names {
            let rules = Privacy::new().mask(&format!("/{name}")).unwrap();
            let log = builder()
                .privacy(rules)
                .to(Destination::writer(std::io::sink()));
            assert!(
                matches!(log.start(), Err(StartError::UnknownPath(_))),
                "{name}"
            );
        }
        let rules = Privacy::new().mask("/*").unwrap();
        let record = written(rules, [user_create("a")]).remove(0);
        for name in names {
            assert!(
                !record[name].is_null() && record[name] != "[masked]",
                "{record}"
            );
        }
    }

    #[test]
    fn all_user_fields_excluded_event_still_has_framework_fields() {
        let rules = Privacy::new().mask("/*").unwrap();
        let record = written(rules, [user_create("a")]).remove(0);
        assert_eq!(
            (&record["type"], &record["actor"]["id"]),
            (&json!("test.user.create"), &Value::Null),
            "{record}"
        );
    }

    #[test]
    fn invalid_regex_pattern_gives_a_taxonomy_parse_error() {
        // The counterpart in this crate is an invalid path.
        for path in ["details", "/details/mark*", "/a~3", ""] {
            assert!(Privacy::new().mask(path).is_err(), "{path}");
        }
    }
}

mod hmac_integrity {
    use super::*;

    fn chained(events: impl IntoIterator<Item = Event>) -> (Folder, Vec<String>) {
        let folder = Folder::new();
        let log = builder()
            .to(Destination::file(
                LogFile::new(folder.path("audit.log")).chain(),
            ))
            .start()
            .unwrap();
        events
            .into_iter()
            .for_each(|event| write(&log.logger(), event));
        log.shutdown(LONG);
        let text = std::fs::read_to_string(folder.path("audit.log")).unwrap();
        (folder, text.lines().map(str::to_owned).collect())
    }

    /// Computes the hash of a line as the documentation describes it.
    fn recomputed(line: &str) -> String {
        let covered = line.rsplit_once(",\"hash\":\"").unwrap().0;
        let hash = Sha256::new()
            .chain_update("audit-log chain 1\n")
            .chain_update(covered)
            .finalize();
        hash.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn hash(line: &str) -> String {
        serde_json::from_str::<Value>(line).unwrap()["chain"]["hash"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    #[test]
    fn hmac_fields_present_when_enabled() {
        let (_folder, lines) = chained([user_create("a")]);
        let chain = serde_json::from_str::<Value>(&lines[0]).unwrap()["chain"].clone();
        assert_eq!(
            (&chain["seq"], chain["hash"].as_str().unwrap().len()),
            (&json!(1), 64)
        );
    }

    #[test]
    fn hmac_fields_absent_when_not_configured() {
        let folder = Folder::new();
        let log = builder()
            .to(Destination::file(LogFile::new(folder.path("audit.log"))))
            .start()
            .unwrap();
        log.logger().record(user_create("a")).unwrap();
        log.shutdown(LONG);
        assert_eq!(records(&folder.path("audit.log"))[0].get("chain"), None);
    }

    #[test]
    fn hmac_is_independently_verifiable_with_hmac_sha_256() {
        let (_folder, lines) = chained([user_create("a"), user_create("b")]);
        assert!(lines.iter().all(|line| recomputed(line) == hash(line)));
    }

    #[test]
    fn hmac_authentication_covers_consumer_event_fields() {
        let (folder, lines) = chained([user_create("before")]);
        let changed = lines[0].replace("before", "beyond");
        assert_ne!(recomputed(&changed), hash(&changed));
        std::fs::write(folder.path("audit.log"), format!("{changed}\n")).unwrap();
        assert!(audit_log::verify(&[folder.path("audit.log")], &[]).is_err());
    }

    #[test]
    fn tampering_event_category_breaks_hmac_verification() {
        let (_folder, lines) = chained([user_create("a")]);
        let changed = lines[0].replace("test.user.create", "test.user.delete");
        assert!(changed != lines[0] && recomputed(&changed) != hash(&changed));
    }

    #[test]
    fn salt_too_short_rejected_at_startup() {
        assert!(HashKey::new(b"short").is_none() && HashKey::new(&KEY[..31]).is_none());
        let folder = Folder::new();
        std::fs::write(folder.path("key"), "short\n").unwrap();
        assert!(HashKey::from_file(folder.path("key")).is_err());
    }

    #[test]
    fn salt_version_appears_in_output() {
        // The key's name is derived from the key itself, so it changes with the key.
        let hashed = |key: &[u8]| {
            let rules = Privacy::new()
                .hash_key(HashKey::new(key).unwrap())
                .hash("/actor/id")
                .unwrap();
            let record = written(rules, [user_create("a")]).remove(0);
            record["actor"]["id"]
                .as_str()
                .unwrap()
                .split(':')
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        let (one, two) = (hashed(KEY), hashed(b"another key of 32 bytes or more.."));
        assert_eq!(
            (one.len(), one[0].as_str(), one[2].len()),
            (3, "hmac-sha256", 64)
        );
        assert!(one[1] != two[1] && one[2] != two[2]);
    }

    #[test]
    fn reserved_library_field_name_rejected_at_runtime() {
        // Differs: the application's fields are under `details`, so they can't replace a
        // member of the record.
        let kind =
            EventType::new("test.user.update", "User changed").field(Field::text("chain", 64));
        let folder = Folder::new();
        let log = builder().catalog(Catalog::new([kind]).unwrap());
        let log = log
            .to(Destination::file(
                LogFile::new(folder.path("audit.log")).chain(),
            ))
            .start()
            .unwrap();
        log.logger()
            .record(Event::new("test.user.update").detail("chain", "attacker-controlled"))
            .unwrap();
        log.shutdown(LONG);
        let record = records(&folder.path("audit.log")).remove(0);
        assert_eq!(record["details"]["chain"], "attacker-controlled");
        assert!(record["chain"]["hash"].is_string());
        audit_log::verify(&[folder.path("audit.log")], &[]).unwrap();
    }
}

mod taxonomy_validation {
    use super::*;

    fn refused(kind: EventType) -> CatalogError {
        Catalog::new([kind]).unwrap_err()
    }

    fn name(name: &'static str) -> CatalogError {
        refused(EventType::new(name, "A title"))
    }

    fn field(name: &'static str) -> CatalogError {
        refused(EventType::new("test.user.create", "A title").field(Field::integer(name)))
    }

    #[test]
    fn duplicate_field_name_is_rejected() {
        let kind = EventType::new("test.user.create", "A title")
            .field(Field::integer("a"))
            .field(Field::text("a", 9));
        refused(kind);
    }

    #[test]
    fn event_type_name_with_uppercase_is_rejected() {
        name("test.User.create");
    }

    #[test]
    fn event_type_name_with_hyphen_is_rejected() {
        name("test.user-one.create");
    }

    #[test]
    fn event_type_name_with_bidi_override_is_rejected() {
        name("test.user\u{202e}.create");
    }

    #[test]
    fn error_message_quotes_bidi_bytes_as_go_escape_sequences() {
        let message = name("test.user\u{202e}.create").to_string();
        assert!(!message.contains('\u{202e}'), "{message}");
    }

    #[test]
    fn field_name_with_dot_is_rejected() {
        field("a.b");
    }

    #[test]
    fn overlong_event_type_name_is_rejected_as_a_dos_defence() {
        name(String::leak(format!("test.user.{}", "a".repeat(200))));
    }

    #[test]
    fn valid_name_at_exactly_128_bytes_is_accepted() {
        // Differs: the limit is 64 bytes.
        let longest = |more: usize| -> &'static str {
            String::leak(format!("test.user.{}", "a".repeat(54 + more)))
        };
        assert!(Catalog::new([EventType::new(longest(0), "A title")]).is_ok());
        name(longest(1));
    }

    #[test]
    fn unknown_fields_accepted_with_warning_in_warn_mode() {
        // The record lists the field's name as a warning, but not the value, which could
        // be confidential.
        let record = written(
            Privacy::new(),
            [user_create("a").detail("unknown", "value")],
        )
        .remove(0);
        assert_eq!(record["undeclared"], json!(["unknown"]));
        assert!(!record.to_string().contains("\"value\""));
    }
}
