//! This project's own cases for the Search APIs (`AR-S`), paging (`AR-P`), and the metadata
//! (`AR-M`).

use std::collections::BTreeSet;

use serde_json::{Value, json};

use super::{
    Area, Case, Ctx, ENDPOINTS, Endpoint, Fixture, PAGES, action, case, evaluation, good, names,
    record, resource, subject, user, with, without, working_group::metadata,
};
use crate::{
    report::{Weight, brief},
    table::Kind::{self, Action, Resource, Subject},
};

const CORE: Area = Area::SearchCore;

pub(super) fn cases() -> Vec<Case> {
    let mut cases = searches();
    cases.extend(paging());
    cases.extend(discovery());
    cases
}

fn plain(kind: Kind) -> Value {
    good(Endpoint::Search(kind))
}

fn folders() -> Value {
    evaluation(
        subject("member", "carol"),
        action("open"),
        json!({"type": "folder"}),
    )
}

fn folder_names() -> Vec<String> {
    (1..=25).map(|at| format!("folder-{at:02}")).collect()
}

fn searches() -> Vec<Case> {
    vec![
        case("AR-S01", "8.4", "exactly the subjects that are permitted", &["R33", "R34"], CORE, |ctx| {
            let who = |what: &str, which: Value| evaluation(json!({"type": "member"}), action(what), which);
            ctx.finds_exactly(Subject, &plain(Subject), &["alice", "bob"]);
            ctx.finds_exactly(Subject, &with(plain(Subject), "action", action("write")), &["alice"]);
            ctx.finds_exactly(Subject, &who("open", resource("folder", "folder-01")), &["carol", "用户-ø-🦀"]);
            ctx.finds_exactly(Subject, &who("open", resource("folder", "folder-07")), &["carol", "dave"]);
            ctx.finds_exactly(Subject, &with(plain(Subject), "subject", json!({"type": "robot"})), &[]);
            ctx.finds_exactly(Subject, &with(plain(Subject), "resource", resource("spaceship", "one")), &[]);
        })
        .on_reference(),
        case("AR-S02", "8.5", "exactly the resources that are permitted", &["R33", "R34"], CORE, |ctx| {
            ctx.finds_exactly(Resource, &plain(Resource), &["record-1", "record-2"]);
            ctx.finds_exactly(Resource, &with(plain(Resource), "action", action("write")), &["record-1"]);
            ctx.finds_exactly(Resource, &with(folders(), "subject", subject("member", "dave")), &["folder-07"]);
            ctx.finds_exactly(Resource, &with(plain(Resource), "subject", user("nonexistent-user")), &[]);
            let all = folder_names();
            ctx.finds_exactly(Resource, &folders(), &all.iter().map(String::as_str).collect::<Vec<_>>());
        })
        .on_reference(),
        case("AR-S03", "8.6", "exactly the actions that are permitted", &["R33", "R34"], CORE, |ctx| {
            ctx.finds_exactly(Action, &plain(Action), &["read", "write"]);
            ctx.finds_exactly(Action, &json!({"subject": user("bob"), "resource": record("record-1")}), &["read"]);
            ctx.finds_exactly(Action, &json!({"subject": user("alice"), "resource": resource("folder", "folder-01")}), &[]);
            ctx.finds_exactly(Action, &with(plain(Action), "subject", user("nonexistent-user")), &[]);
        })
        .on_reference(),
        case("AR-S04", "8", "the context reaches a search", &["N13", "R33"], CORE, |ctx| {
            let carol = json!({"subject": subject("member", "carol"), "resource": resource("folder", "folder-03")});
            ctx.finds_exactly(Action, &carol, &["open"]);
            ctx.finds_exactly(Action, &with(carol, "context", json!({"emergency": true})), &["open", "approve"]);
            let who = evaluation(json!({"type": "member"}), action("approve"), resource("folder", "folder-03"));
            ctx.finds_exactly(Subject, &who, &[]);
            ctx.finds_exactly(Subject, &with(who, "context", json!({"emergency": true})), &["carol"]);
        })
        .on_reference(),
        case("AR-S05", "8.1", "what a search finds is permitted", &["R19"], CORE, |ctx| {
            for kind in ctx.searches() {
                let request = plain(kind);
                let Some((results, _)) = ctx.search(kind, &request) else { continue };
                // In the fixture, the decision for `delete` depends on a property that a search
                // result doesn't contain.
                for found in results.into_iter().filter(|found| found["name"] != "delete") {
                    let body = with(request.clone(), kind.member(), found);
                    let decision = ctx.ask(Endpoint::Evaluation, &body).and_then(|answer| answer["decision"].as_bool());
                    ctx.check.should(decision == Some(true), || {
                        format!("{decision:?} for {}", brief(&body.to_string()))
                    });
                }
            }
        }),
        case("AR-S06", "8.4.1, 8.5.1, 8.6.1", "a search that lacks a member is refused", &["R14", "R35", "R38", "R39", "R40", "R41", "R42", "R45", "R46", "R72"], CORE, |ctx| {
            for kind in ctx.searches() {
                let endpoint = Endpoint::Search(kind);
                for member in ["subject", "action", "resource"] {
                    if (kind, member) != (Action, "action") {
                        ctx.refuses(endpoint, &without(plain(kind), member));
                    }
                }
                ctx.refuses(endpoint, &json!({}));
            }
        }),
        case("AR-S07", "8.4.1, 8.5.1, 8.6.1", "a search with an incomplete member is refused", &["R5", "R6", "R7", "R8", "R10", "R35", "R42", "R72"], CORE, |ctx| {
            let offered = ctx.searches();
            for (kind, member, part) in [
                (Subject, "subject", json!({})),
                (Subject, "subject", json!({"id": "alice"})),
                (Subject, "action", json!({})),
                (Subject, "resource", json!({"id": "record-1"})),
                (Resource, "resource", json!({})),
                (Resource, "resource", json!({"id": "record-1"})),
                (Resource, "action", json!({})),
                (Resource, "subject", json!({"id": "alice"})),
                (Action, "subject", json!({"id": "alice"})),
                (Action, "resource", json!({"type": "record"})),
                (Action, "resource", json!({"id": "record-1"})),
            ] {
                if offered.contains(&kind) {
                    ctx.refuses(Endpoint::Search(kind), &with(plain(kind), member, part));
                }
            }
        }),
        case("AR-S08", "10.1.1", "a wrong type inside a search is refused", &["R67"], CORE, |ctx| {
            let offered = ctx.searches();
            for (kind, member, value) in [
                (Subject, "subject", json!("user")),
                (Subject, "subject", json!({"type": 1})),
                (Subject, "context", json!("now")),
                (Resource, "resource", json!({"type": null})),
                (Resource, "action", json!({"name": ["read"]})),
                (Action, "resource", json!([])),
                (Action, "context", json!([])),
            ] {
                if offered.contains(&kind) {
                    ctx.refuses(Endpoint::Search(kind), &with(plain(kind), member, value));
                }
            }
        }),
        case("AR-S09", "8.4.1, 8.5.1", "an id to be ignored, of the wrong type", &["R37", "R44"], CORE, |ctx| {
            for (kind, value) in [(Subject, json!({"type": "user", "id": 7})), (Resource, json!({"type": "record", "id": null}))] {
                let asked = with(plain(kind), kind.member(), value);
                let Some(reply) = ctx.post(Endpoint::Search(kind), &asked) else { continue };
                if reply.status == 400 {
                    ctx.check.note("refused");
                } else {
                    // The results must be the same as without the id.
                    let Some(expected) = ctx.search_all(kind, &plain(kind)) else { continue };
                    let expected: Vec<&str> = expected.iter().map(String::as_str).collect();
                    ctx.finds_exactly(kind, &asked, &expected);
                    ctx.check.note("accepted");
                }
            }
        }),
        case("AR-S10", "8.6.1", "an action in an action search", &["R73"], CORE, |ctx| {
            let Some(expected) = ctx.search_all(Action, &plain(Action)) else { return };
            let asked = with(plain(Action), "action", action("delete"));
            let Some(reply) = ctx.post(Endpoint::Search(Action), &asked) else { return };
            if reply.status == 400 {
                ctx.check.should(false, || "refused, though unknown members are to be ignored".to_owned());
            } else {
                let expected: Vec<&str> = expected.iter().map(String::as_str).collect();
                ctx.finds_exactly(Action, &asked, &expected);
            }
        }),
        case("AR-S11", "8.3", "no entity twice", &[], CORE, |ctx| {
            for kind in ctx.searches() {
                if let Some(mut names) = ctx.search_all(kind, &plain(kind)) {
                    let count = names.len();
                    names.sort();
                    names.dedup();
                    if names.len() < count {
                        ctx.check.note(format!("{} of {count} are repeated", count - names.len()));
                    }
                }
            }
        }),
        case("AR-S12", "7.2.1, 8.1", "what fails to evaluate is not found", &["R19", "N7"], CORE, |ctx| {
            let body = with(plain(Subject), "action", action("break"));
            let Some(reply) = ctx.post(Endpoint::Search(Subject), &body) else { return };
            if reply.status >= 500 {
                ctx.check.note(format!("status {}", reply.status));
            } else if let Some(answer) = ctx.success(&reply, "a search that fails") {
                ctx.check.must(answer["results"] == json!([]), || format!("results {}", answer["results"]));
            }
        })
        .on_reference(),
    ]
}

/// Returns the search that has the most results in the server's data, with the names of its
/// results.
fn long_search(ctx: &Ctx<'_>) -> (Kind, Value, Vec<String>) {
    if ctx.settings.fixture == Fixture::Reference {
        (Resource, folders(), folder_names())
    } else {
        (
            Subject,
            plain(Subject),
            vec!["alice".to_owned(), "bob".to_owned()],
        )
    }
}

fn page(body: &Value, page: Value) -> Value {
    with(body.clone(), "page", page)
}

/// Requests the first page of a search that has more than one. Marks the case as skipped if the
/// server doesn't support paging.
fn first(ctx: &mut Ctx<'_>) -> Option<(Kind, Value, Vec<Value>, String)> {
    let (kind, body, _) = long_search(ctx);
    let (results, answer) = ctx.search(kind, &page(&body, json!({"limit": 1})))?;
    let token = ctx.page_of(&answer);
    if token.is_empty() {
        ctx.check.skip("the server doesn't page");
        return None;
    }
    Some((kind, body, results, token))
}

/// Checks that the results in a response without a page token include all of `expected` (Section
/// 8.2.2).
fn whole(ctx: &mut Ctx<'_>, kind: Kind, results: &[Value], answer: &Value, expected: &[String]) {
    if ctx.page_of(answer).is_empty() {
        let found = names(kind, results);
        ctx.check
            .must(expected.iter().all(|one| found.contains(one)), || {
                format!("no token, and {found:?} without all of {expected:?}")
            });
    }
}

/// Follows the page tokens to the last page, and checks each page and the combined results.
fn walk(ctx: &mut Ctx<'_>, limit: usize) {
    let (kind, body, expected) = long_search(ctx);
    // Section 8.3 allows a result to be returned twice, also on different pages.
    let mut found = BTreeSet::new();
    let mut asked = page(&body, json!({ "limit": limit }));
    for turn in 0.. {
        let Some((results, answer)) = ctx.search(kind, &asked) else {
            return;
        };
        let token = ctx.page_of(&answer);
        ctx.check
            .must(turn == 0 || answer.get("page").is_some(), || {
                "no page in the answer to a request with a token".to_owned()
            });
        if turn == 0 && token.is_empty() && results.len() > limit {
            // Section 8.2: a server may choose whether to use paging.
            ctx.check.note("the server doesn't page");
        } else {
            ctx.check.must(results.len() <= limit, || {
                format!("{} results for a limit of {limit}", results.len())
            });
        }
        if let Some(count) = answer["page"].get("count") {
            ctx.check
                .must(count.as_u64() == Some(results.len() as u64), || {
                    format!("a count of {count} for {} results", results.len())
                });
        }
        found.extend(names(kind, &results));
        if token.is_empty() {
            break;
        }
        if turn + 1 >= PAGES {
            ctx.check
                .say(Weight::Must, format!("no end after {PAGES} pages"));
            return;
        }
        asked["page"]["token"] = json!(token);
    }
    let expected: BTreeSet<_> = expected.into_iter().collect();
    let all = if ctx.settings.fixture == Fixture::Reference {
        found == expected
    } else {
        expected.is_subset(&found)
    };
    ctx.check.must(all, || {
        format!("{found:?} on all pages together where {expected:?} is expected")
    });
}

fn paging() -> Vec<Case> {
    let mut cases = walks();
    cases.extend(limits_and_forms());
    cases
}

fn walks() -> Vec<Case> {
    vec![
        case(
            "AR-P01",
            "8.2",
            "the pages together are the whole, and they end",
            &["R21", "R29", "R30", "R31", "N8"],
            CORE,
            |ctx| {
                for limit in [1, 2, 7, 24, 25, 26, 1000] {
                    walk(ctx, limit);
                }
            },
        ),
        case(
            "AR-P02",
            "8.2, 8.2.1",
            "a token with a changed request is refused",
            &["R22", "R23", "R25", "R26"],
            CORE,
            |ctx| {
                let Some((kind, body, _, token)) = first(ctx) else {
                    return;
                };
                let next = page(&body, json!({"limit": 1, "token": token}));
                for (what, changed) in [
                    (
                        "subject",
                        with(next.clone(), "subject", subject("member", "dave")),
                    ),
                    ("action", with(next.clone(), "action", action("approve"))),
                    (
                        "resource",
                        with(next.clone(), "resource", resource("record", "record-2")),
                    ),
                    (
                        "context",
                        with(next.clone(), "context", json!({"time": "now"})),
                    ),
                    ("limit", page(&body, json!({"limit": 2, "token": token}))),
                ] {
                    // An action search has no `action`, so the server would ignore it as an unknown
                    // member.
                    if kind == Action && what == "action" {
                        continue;
                    }
                    if let Some(reply) = ctx.post(Endpoint::Search(kind), &changed) {
                        let text = || format!("status {} for a changed {what}", reply.status);
                        ctx.check.must(reply.status < 500, text);
                        ctx.check.should(reply.status >= 400, text);
                    }
                }
            },
        ),
        case(
            "AR-P03",
            "8.2.1",
            "a token that no answer gave is refused",
            &["N8"],
            CORE,
            |ctx| {
                let Some((kind, body, _, token)) = first(ctx) else {
                    return;
                };
                for wrong in ["x", "0", "-1", &format!("{token}x"), &"A".repeat(5000)] {
                    let request = page(&body, json!({"limit": 1, "token": wrong}));
                    if let Some(reply) = ctx.post(Endpoint::Search(kind), &request) {
                        ctx.check.should((400..500).contains(&reply.status), || {
                            format!("status {} for the token {}", reply.status, brief(wrong))
                        });
                    }
                }
            },
        ),
        case(
            "AR-P04",
            "8.2.1",
            "a token of another search is refused",
            &["R23", "R26"],
            CORE,
            |ctx| {
                let Some((kind, _, _, token)) = first(ctx) else {
                    return;
                };
                for other in [Subject, Resource, Action]
                    .into_iter()
                    .filter(|other| *other != kind)
                {
                    if ctx.has(Endpoint::Search(other))
                        && let Some(reply) = ctx.post(
                            Endpoint::Search(other),
                            &page(&plain(other), json!({"limit": 1, "token": token})),
                        )
                    {
                        ctx.check.should((400..500).contains(&reply.status), || {
                            format!(
                                "status {} at the search for a {}",
                                reply.status,
                                other.member()
                            )
                        });
                    }
                }
            },
        ),
        case(
            "AR-P05",
            "8.2",
            "the same token has the same page",
            &["N8"],
            CORE,
            |ctx| {
                let Some((kind, body, one, token)) = first(ctx) else {
                    return;
                };
                let next = page(&body, json!({"limit": 1, "token": token}));
                let Some((two, _)) = ctx.search(kind, &next) else {
                    return;
                };
                let Some((again, _)) = ctx.search(kind, &next) else {
                    return;
                };
                ctx.check.should(two == again, || {
                    "another page, though nothing has changed".to_owned()
                });
                ctx.check.must(one != two, || {
                    "the second page is the first again".to_owned()
                });
            },
        ),
        case(
            "AR-P06",
            "8.2.1, 8.2.3",
            "a later request without the limit",
            &["R22", "R25"],
            CORE,
            |ctx| {
                // The rule and the example in the specification contradict each other
                // (requirements.md, "Ambiguities").
                let Some((kind, body, one, token)) = first(ctx) else {
                    return;
                };
                let asked = page(&body, json!({"token": token}));
                let Some(reply) = ctx.post(Endpoint::Search(kind), &asked) else {
                    return;
                };
                ctx.check
                    .must(reply.status == 200 || reply.status == 400, || {
                        format!("status {}", reply.status)
                    });
                if reply.status == 200 {
                    ctx.check.note("accepted");
                    // If this is the last page, it must have all results that the first page
                    // didn't have.
                    let (_, _, mut rest) = long_search(ctx);
                    let seen = names(kind, &one);
                    rest.retain(|name| !seen.contains(name));
                    if let Some(answer) = ctx.success(&reply, "a token without the limit")
                        && let Some(results) = ctx.results_of(kind, &asked, &answer)
                    {
                        whole(ctx, kind, &results, &answer, &rest);
                    }
                } else {
                    ctx.check.note("refused");
                }
            },
        ),
    ]
}

fn limits_and_forms() -> Vec<Case> {
    vec![
        case("AR-P07", "8.2.1", "a limit of 0", &["N8"], CORE, |ctx| {
            let (kind, body, expected) = long_search(ctx);
            let asked = page(&body, json!({"limit": 0}));
            let Some(reply) = ctx.post(Endpoint::Search(kind), &asked) else {
                return;
            };
            if reply.status == 400 {
                ctx.check.should(false, || {
                    "refused, though 0 is a non-negative integer".to_owned()
                });
            } else if let Some(answer) = ctx.success(&reply, "a limit of 0")
                && let Some(results) = ctx.results_of(kind, &asked, &answer)
            {
                let token = ctx.page_of(&answer);
                ctx.check.must(results.is_empty() || token.is_empty(), || {
                    format!("{} results for a limit of 0", results.len())
                });
                whole(ctx, kind, &results, &answer, &expected);
            }
        }),
        case(
            "AR-P08",
            "8.2.1",
            "a limit that is no non-negative integer",
            &["N8", "R67"],
            CORE,
            |ctx| {
                wrong_page(
                    ctx,
                    &[
                        json!({"limit": -1}),
                        json!({"limit": 1.5}),
                        json!({"limit": "1"}),
                        json!({"limit": true}),
                        json!({"limit": [1]}),
                    ],
                );
            },
        ),
        case(
            "AR-P09",
            "8.2.1",
            "a page or token of the wrong type",
            &["N8", "R67"],
            CORE,
            |ctx| {
                wrong_page(
                    ctx,
                    &[
                        json!([]),
                        json!("x"),
                        json!(1),
                        json!({"token": 1}),
                        json!({"token": {}}),
                        json!({"properties": []}),
                    ],
                );
            },
        ),
        case("AR-P10", "8.2", "an empty token", &["N8"], CORE, |ctx| {
            let (kind, body, expected) = long_search(ctx);
            let asked = page(&body, json!({"limit": 1, "token": ""}));
            let Some(reply) = ctx.post(Endpoint::Search(kind), &asked) else {
                return;
            };
            if reply.status == 400 {
                ctx.check.note("refused");
            } else if let Some(answer) = ctx.success(&reply, "an empty token")
                && let Some(results) = ctx.results_of(kind, &asked, &answer)
            {
                whole(ctx, kind, &results, &answer, &expected);
                ctx.check.note("accepted");
            }
        }),
        case(
            "AR-P11",
            "8.2.1",
            "a page that asks for nothing",
            &["N8"],
            CORE,
            |ctx| {
                let (kind, body, expected) = long_search(ctx);
                let expected: Vec<&str> = expected.iter().map(String::as_str).collect();
                for asked in [
                    json!({}),
                    json!({"properties": {}}),
                    json!({"properties": {"sort": "id"}}),
                ] {
                    ctx.finds(kind, &page(&body, asked), &expected);
                }
            },
        ),
        case(
            "AR-P12",
            "8.2.1, 10.1.1",
            "an unknown member of the page",
            &["R73"],
            CORE,
            |ctx| {
                // The client violates the specification by sending this member, but the server must
                // ignore members that it doesn't recognize.
                let (kind, body, expected) = long_search(ctx);
                let asked = page(&body, json!({"limit": 1, "zzz": 1}));
                if let Some((results, answer)) = ctx.search(kind, &asked) {
                    whole(ctx, kind, &results, &answer, &expected);
                }
            },
        ),
        case(
            "AR-P13",
            "8.3",
            "the page comes first in the answer",
            &["R32"],
            CORE,
            |ctx| {
                let (kind, body, _) = long_search(ctx);
                let Some(reply) =
                    ctx.post(Endpoint::Search(kind), &page(&body, json!({"limit": 1})))
                else {
                    return;
                };
                if ctx
                    .success(&reply, "a search with a page")
                    .is_some_and(|answer| answer.get("page").is_some())
                {
                    let text = reply.text();
                    let first = text.trim_start().trim_start_matches('{').trim_start();
                    ctx.check.should(first.starts_with("\"page\""), || {
                        format!(
                            "it begins {}",
                            brief(first).chars().take(30).collect::<String>()
                        )
                    });
                }
            },
        ),
        case(
            "AR-P14",
            "8.2",
            "a search without a page holds everything, or a token",
            &["R29"],
            CORE,
            |ctx| {
                let (kind, body, expected) = long_search(ctx);
                if let Some((results, answer)) = ctx.search(kind, &body) {
                    whole(ctx, kind, &results, &answer, &expected);
                }
            },
        ),
    ]
}

/// Checks that a server rejects each page object with status 400. A server that doesn't support
/// paging may ignore the object (Section 7.5.4 of the scenario), so status 200 is only a warning.
fn wrong_page(ctx: &mut Ctx<'_>, pages: &[Value]) {
    let (kind, body, _) = long_search(ctx);
    for asked in pages {
        let Some(reply) = ctx.post(Endpoint::Search(kind), &page(&body, asked.clone())) else {
            return;
        };
        ctx.check
            .must(reply.status == 200 || reply.status == 400, || {
                format!("status {} for {asked}", reply.status)
            });
        ctx.check.should(reply.status == 400, || {
            format!("status {} where 400 is expected, for {asked}", reply.status)
        });
    }
}

fn discovery() -> Vec<Case> {
    vec![
        case(
            "AR-M01",
            "9.2.2",
            "metadata: no member without a value",
            &["R60"],
            Area::Discovery,
            |ctx| {
                let Some(metadata) = metadata(ctx) else {
                    return;
                };
                for (name, value) in metadata.as_object().into_iter().flatten() {
                    let empty = [json!(null), json!([]), json!(""), json!({})].contains(value);
                    ctx.check.must(!empty, || format!("{name} is {value}"));
                }
            },
        ),
        case(
            "AR-M02",
            "9.1.3",
            "metadata: the signed form",
            &["R50", "R51", "R53"],
            Area::Discovery,
            |ctx| {
                let Some(metadata) = metadata(ctx) else {
                    return;
                };
                let Some(signed) = metadata.get("signed_metadata") else {
                    ctx.check.skip("the metadata is not signed");
                    return;
                };
                let parts: Vec<&str> = signed.as_str().unwrap_or_default().split('.').collect();
                let read = |at: usize| {
                    parts
                        .get(at)
                        .and_then(|part| decode(part))
                        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
                };
                let (Some(header), Some(claims), 3) = (read(0), read(1), parts.len()) else {
                    ctx.check.say(
                        Weight::Must,
                        format!(
                            "signed_metadata is no signed JWT: {}",
                            brief(&signed.to_string())
                        ),
                    );
                    return;
                };
                let algorithm = header["alg"].as_str().unwrap_or_default();
                let signature = decode(parts[2]).unwrap_or_default();
                ctx.check.must(!algorithm.is_empty() && !algorithm.eq_ignore_ascii_case("none") && !signature.is_empty(), || {
                format!("signed_metadata has the algorithm {:?} and a signature of {} bytes in base64url", algorithm, signature.len())
            });
                ctx.check.must(
                    claims["iss"].as_str().is_some_and(|iss| !iss.is_empty()),
                    || "no iss claim".to_owned(),
                );
                ctx.check
                    .should(claims.get("signed_metadata").is_none(), || {
                        "signed_metadata is a claim of itself".to_owned()
                    });
                ctx.check.note(
                    "the signature itself is not verified: the suite has no key of the issuer",
                );
            },
        ),
        case(
            "AR-M03",
            "9.1.1",
            "metadata: what it names answers, and what it doesn't",
            &["R49", "R68", "N9"],
            Area::Discovery,
            |ctx| {
                if metadata(ctx).is_none() {
                    return;
                }
                for endpoint in ENDPOINTS {
                    if ctx.session.address(endpoint).is_some() {
                        ctx.answers(endpoint, &good(endpoint));
                    } else {
                        ctx.check.note(format!("no {}", endpoint.parameter()));
                    }
                }
            },
        ),
        case(
            "AR-M04",
            "4",
            "the endpoints have v1 in their addresses",
            &["R3"],
            Area::Discovery,
            |ctx| {
                // `Ctx::offered` leaves out the APIs whose own areas aren't tested in this run.
                for endpoint in ENDPOINTS {
                    let Some(address) = ctx.session.address(endpoint) else {
                        continue;
                    };
                    ctx.check
                        .should(address.contains("v1"), || format!("{address} has no v1"));
                }
            },
        ),
    ]
}

/// Base64url without padding (RFC 7515, Section 2).
fn decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut bits, mut held) = (0u32, 0u32);
    for byte in text.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        bits = (bits << 6) | u32::from(value);
        held += 6;
        if held >= 8 {
            held -= 8;
            out.push((bits >> held) as u8);
            bits &= (1 << held) - 1;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::decode;

    #[test]
    fn base64url_is_read() {
        assert_eq!(decode("eyJhbGciOiJub25lIn0").unwrap(), br#"{"alg":"none"}"#);
        assert_eq!(decode("-_8").unwrap(), [0xfb, 0xff]);
        assert_eq!(decode("a+b"), None);
    }
}
