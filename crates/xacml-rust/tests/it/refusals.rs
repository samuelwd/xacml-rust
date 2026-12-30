//! Tests what is refused when a policy or request is read.

use xacml_rust::{Combining, Decision, Limits, LoadErrorKind, Pdp, PolicyDocument, Request, StatusCode, category};

use crate::support::{STRING, XACML, apply, load, policy, rule, set, string, subject, typed};

fn kind(xml: &str) -> LoadErrorKind {
    match load(xml) {
        Ok(_) => panic!("loaded, and should not have:\n{xml}"),
        Err(error) => error.kind,
    }
}

fn condition(condition: &str) -> String {
    policy("p", "deny-overrides", &rule("Permit", condition))
}

#[test]
fn a_document_type_is_refused() {
    let bomb = r#"<!DOCTYPE p [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;">]>"#;
    assert_eq!(
        kind(&(bomb.to_owned() + &condition("").replace("<Target/>", "<Description>&b;</Description><Target/>"))),
        LoadErrorKind::Xml
    );
    let external = r#"<!DOCTYPE p SYSTEM "file:///etc/passwd">"#;
    assert_eq!(kind(&(external.to_owned() + &condition(""))), LoadErrorKind::Xml);
    let request = Request::from_xml(&(external.to_owned() + "<Request/>"), &Limits::requests());
    assert_eq!(request.unwrap_err().code, StatusCode::SyntaxError);
}

#[test]
fn what_is_not_known_is_refused() {
    let good = condition("");
    assert!(load(&good).is_ok());
    for (from, to, expected) in [
        ("deny-overrides", "deny-sometimes", LoadErrorKind::Unsupported),
        ("schema:wd-17", "schema:wd-16", LoadErrorKind::Syntax),
        (r#"Effect="Permit""#, r#"Effect="permit""#, LoadErrorKind::Syntax),
        (r#"Effect="Permit""#, r#"Effect="Permit" Unless="friday""#, LoadErrorKind::Syntax),
        ("<Target/>", "", LoadErrorKind::Syntax),
        ("<Target/>", "<Target/><Exception/>", LoadErrorKind::Syntax),
        ("<Target/>", "<PolicyIssuer/><Target/>", LoadErrorKind::Unsupported),
        ("<Target/>", "<Target><AnyOf/></Target>", LoadErrorKind::Syntax),
        ("<Target/>", "<Target/><Description/>", LoadErrorKind::Syntax),
        ("<Target/>", "<Target/><Target/>", LoadErrorKind::Syntax),
        ("<Target/>", "<PolicyDefaults><Other/></PolicyDefaults><Target/>", LoadErrorKind::Syntax),
        (
            "<Target/>",
            "<PolicyDefaults><XPathVersion>http://www.w3.org/TR/xpath-31</XPathVersion></PolicyDefaults><Target/>",
            LoadErrorKind::Unsupported,
        ),
        // A `<Description>` can't have elements or attributes, which the engine
        // would otherwise ignore.
        ("<Target/>", "<Description><Target/></Description><Target/>", LoadErrorKind::Syntax),
        ("</Rule>", "<Description><Condition/></Description></Rule>", LoadErrorKind::Syntax),
        ("</Rule>", "<Description Effect=\"Deny\"/></Rule>", LoadErrorKind::Syntax),
        (
            "</Rule>",
            "<Condition><Apply FunctionId=\"urn:oasis:names:tc:xacml:1.0:function:and\"><Description><Apply/></Description></Apply></Condition></Rule>",
            LoadErrorKind::Syntax,
        ),
        ("</Rule>", "<Target/><Target/></Rule>", LoadErrorKind::Syntax),
        ("</Rule>", "<Condition/></Rule>", LoadErrorKind::Syntax),
        ("</Rule>", "<Other/></Rule>", LoadErrorKind::Syntax),
        (r#"Version="1.0""#, r#"Version="one""#, LoadErrorKind::Syntax),
        (r#"Version="1.0""#, r#"Version="1.0" MaxDelegationDepth="-1""#, LoadErrorKind::Syntax),
    ] {
        assert!(good.contains(from));
        assert_eq!(kind(&good.replace(from, to)), expected, "{to}");
    }
}

const EQUAL: &str = r#"<Function FunctionId="urn:oasis:names:tc:xacml:1.0:function:string-equal"/>"#;
const CONCATENATE: &str = r#"<Function FunctionId="urn:oasis:names:tc:xacml:2.0:function:string-concatenate"/>"#;

#[test]
fn a_type_error_is_found_before_any_request() {
    let bag = subject("team", false);
    for wrong in [
        string("true"),
        bag.clone(),
        apply("string-equal", &[&string("a"), &bag]),
        apply("string-equal", &[&string("a")]),
        apply("string-equal", &[&string("a"), &typed("integer", "1")]),
        apply("not", &[&string("a")]),
        apply("urn:oasis:names:tc:xacml:3.0:function:any-of", &[&string("a"), &bag]),
        r#"<Function FunctionId="urn:oasis:names:tc:xacml:1.0:function:not"/>"#.to_owned(),
        apply("any-of", &[EQUAL, &bag, &string("a")]),
        apply("any-of", &[EQUAL, &bag]),
        apply("any-of-any", &[EQUAL, &bag, &string("a")]),
        apply("all-of-all", &[EQUAL, &bag, &string("a")]),
        apply("urn:oasis:names:tc:xacml:3.0:function:any-of", &[CONCATENATE, &string("a"), &bag]),
    ] {
        assert_eq!(kind(&condition(&wrong)), LoadErrorKind::Type, "{wrong}");
    }
    assert_eq!(kind(&condition(&typed("boolean", "maybe"))), LoadErrorKind::Syntax);
    // The names from version 1.0 of the higher-order functions load with the
    // arguments of that version.
    assert!(load(&condition(&apply("any-of", &[EQUAL, &string("a"), &bag]))).is_ok());
    assert!(load(&condition(&apply("any-of-any", &[EQUAL, &bag, &bag]))).is_ok());
    assert_eq!(kind(&condition(&apply("string-guess", &[]))), LoadErrorKind::Unsupported);
}

#[test]
fn a_fault_in_a_part_nothing_uses_is_found_too() {
    let variable = |body: &str| format!(r#"<VariableDefinition VariableId="v">{body}</VariableDefinition>"#);
    let xml = |body: &str| policy("p", "deny-overrides", &(variable(body) + &rule("Permit", "")));
    assert!(load(&xml(&string("a"))).is_ok());
    assert_eq!(kind(&xml(&apply("not", &[&string("a")]))), LoadErrorKind::Type);
    assert_eq!(kind(&xml(r#"<VariableReference VariableId="v"/>"#)), LoadErrorKind::Syntax, "a circle");
    assert_eq!(kind(&xml(r#"<VariableReference VariableId="w"/>"#)), LoadErrorKind::Syntax);
    assert_eq!(
        kind(&policy("p", "deny-overrides", &(variable(&string("a")) + &variable(&string("b"))))),
        LoadErrorKind::Syntax
    );
    let same = policy("same", "deny-overrides", "");
    assert!(Pdp::builder().root(condition("")).reference(&*same).build().is_ok());
    assert!(Pdp::builder().root(condition("")).reference(&*same).reference(&*same).build().is_err());
    let library = Pdp::builder().root(condition("")).reference("<Policy/>").build();
    assert!(library.is_err());
}

#[test]
fn references_that_go_round_are_refused() {
    let refers =
        |id: &str, to: &str| set(id, "deny-overrides", &format!("<PolicySetIdReference>{to}</PolicySetIdReference>"));
    let error = Pdp::builder().root(refers("a", "b")).reference(refers("b", "c")).reference(refers("c", "b")).build();
    assert_eq!(error.err().map(|error| error.kind), Some(LoadErrorKind::Reference));
    let missing = load(&refers("a", "b"));
    assert_eq!(missing.err().map(|error| error.kind), Some(LoadErrorKind::Reference));
}

#[test]
fn limits_hold() {
    let limited = |change: fn(&mut Limits)| {
        let mut limits = Limits::policies();
        change(&mut limits);
        limits
    };
    let small = limited(|limits| limits.document_bytes = 100);
    let load_with =
        |xml: &str, limits: Limits| Pdp::builder().root(xml).limits(limits).build().err().map(|error| error.kind);
    assert_eq!(load_with(&condition(""), small), Some(LoadErrorKind::Limit));

    let mut nested = policy("p", "deny-overrides", "");
    for index in 0..40 {
        nested = set(&format!("s{index}"), "deny-overrides", &nested);
    }
    assert!(load(&nested).is_ok());
    let shallow = limited(|limits| limits.expression_depth = 30);
    assert_eq!(load_with(&nested, shallow), Some(LoadErrorKind::Limit));

    let mut deep = typed("boolean", "true");
    for _ in 0..200 {
        deep = apply("not", &[&deep]);
    }
    assert_eq!(kind(&condition(&deep)), LoadErrorKind::Limit);

    // The depth comes from variables, although each expression is flat.
    let mut variables =
        format!(r#"<VariableDefinition VariableId="v0">{}</VariableDefinition>"#, typed("boolean", "true"));
    for index in 1..300 {
        let previous = format!(r#"<VariableReference VariableId="v{}"/>"#, index - 1);
        let body = apply("not", &[&previous]);
        variables = format!(r#"<VariableDefinition VariableId="v{index}">{body}</VariableDefinition>"#) + &variables;
    }
    assert_eq!(kind(&policy("p", "deny-overrides", &(variables + &rule("Permit", "")))), LoadErrorKind::Limit);

    let many_nodes = limited(|limits| limits.nodes = 5);
    assert_eq!(load_with(&condition(&string("a")), many_nodes), Some(LoadErrorKind::Limit));
}

/// The parts of X.500 names and the steps and predicates of XPaths take far more
/// memory than their text, so each one counts as a node. Each document is counted
/// separately.
#[test]
fn the_parts_of_values_count_as_nodes() {
    const NAME: &str = "urn:oasis:names:tc:xacml:1.0:data-type:x500Name";
    const PATH: &str = "urn:oasis:names:tc:xacml:3.0:data-type:xpathExpression";
    let subject = category::SUBJECT;
    let name = |parts: usize| {
        format!(r#"<AttributeValue DataType="{NAME}">{}</AttributeValue>"#, ["a=b"; 40][..parts].join(","))
    };
    // Paths that repeat 1 or 3 parts: a step; a step, a predicate, and the step in
    // it; and three steps.
    let step = |count: usize| ["a", "a[b]", ".//a"].map(|step| (step, [step; 40][..count].join("/")));
    let path =
        |path: &str| format!(r#"<AttributeValue DataType="{PATH}" XPathCategory="{subject}">{path}</AttributeValue>"#);
    let selector = |path: &str| {
        format!(r#"<AttributeSelector Category="{subject}" Path="{path}" DataType="{STRING}" MustBePresent="false"/>"#)
    };
    // Returns the lowest node limit with which the document is accepted.
    let least = |read: &dyn Fn(Limits) -> Result<(), bool>| {
        let limited = |nodes| {
            let mut limits = Limits::policies();
            limits.nodes = nodes;
            read(limits)
        };
        let nodes = (1..1000).find(|&nodes| limited(nodes).is_ok()).unwrap();
        assert_eq!(limited(nodes - 1), Err(true), "another refusal");
        nodes
    };
    let of_request = |value: &str| {
        let xml = format!(
            r#"<Request xmlns="{XACML}" ReturnPolicyIdList="false" CombinedDecision="false"><Attributes Category="{subject}"><Attribute AttributeId="a" IncludeInResult="false">{value}</Attribute></Attributes></Request>"#
        );
        least(&|limits| {
            Request::from_xml(&xml, &limits).map(drop).map_err(|status| status.message.contains("Limit error"))
        })
    };
    let of_policies = |conditions: &[&str]| {
        let xml = |at: usize| {
            let defaults = "<PolicyDefaults><XPathVersion>http://www.w3.org/TR/1999/REC-xpath-19991116</XPathVersion></PolicyDefaults><Target/>";
            policy(&format!("p{at}"), "deny-overrides", &rule("Permit", conditions[at])).replacen(
                "<Target/>",
                defaults,
                1,
            )
        };
        least(&|limits| {
            let mut builder = Pdp::builder().limits(limits).combine_roots(Combining::DenyOverrides);
            for at in 0..conditions.len() {
                builder = builder.root(xml(at));
            }
            builder.build().map(drop).map_err(|error| error.kind == LoadErrorKind::Limit)
        })
    };
    let bag = |value: &str| {
        let size = apply("x500Name-bag-size", &[&apply("x500Name-bag", &[value])]);
        apply("integer-equal", &[&size, &typed("integer", "1")])
    };
    assert_eq!(of_request(&name(31)), of_request(&name(1)) + 30);
    assert_eq!(of_policies(&[&bag(&name(31))]), of_policies(&[&bag(&name(1))]) + 30);
    assert_eq!(of_request(&(name(11) + &name(21))), of_request(&(name(1) + &name(1))) + 30);
    // Two documents need no higher limit than one.
    assert_eq!(of_policies(&[&bag(&name(31)), &bag(&name(31))]), of_policies(&[&bag(&name(31))]));
    // After a policy that it refers to, a document continues with its own count.
    let after_a_reference = |parts: usize| {
        let refers = "<PolicyIdReference>other</PolicyIdReference>";
        let own = policy("own", "deny-overrides", &rule("Permit", &bag(&name(parts))));
        let root = set("s", "deny-overrides", &(refers.to_owned() + &own));
        let other = policy("other", "deny-overrides", &rule("Permit", &bag(&name(5))));
        least(&|limits| {
            let pdp = Pdp::builder().limits(limits).root(&*root).reference(&*other).build();
            pdp.map(drop).map_err(|error| error.kind == LoadErrorKind::Limit)
        })
    };
    assert_eq!(after_a_reference(31), after_a_reference(1) + 30);
    for (at, (kind, _)) in step(1).into_iter().enumerate() {
        let [one, many] = [1, 11].map(|count| step(count)[at].1.clone());
        let more = [10, 30, 30][at];
        assert_eq!(of_request(&path(&many)), of_request(&path(&one)) + more, "{kind}");
        let found = |path: &str| apply("string-is-in", &[&string("x"), &selector(path)]);
        assert_eq!(of_policies(&[&found(&many)]), of_policies(&[&found(&one)]) + more, "{kind}");
    }
}

#[test]
fn a_request_that_cannot_be_read_is_indeterminate() {
    let pdp = load(&condition("")).unwrap();
    let request = |attributes: &str| {
        format!(
            r#"<Request xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" ReturnPolicyIdList="false"
                CombinedDecision="false"><Attributes Category="c">{attributes}</Attributes></Request>"#
        )
    };
    let decide = |xml: &str| pdp.respond_to_xml(xml).unwrap().results[0].decision;
    assert_eq!(decide(&request("")), Decision::Permit);
    for bad in [
        "",
        "<Request/>",
        &request("<Attribute/>"),
        &request("<Extra/>"),
        &request("").replace("\"c\"", "\"c\" X=\"\""),
    ] {
        assert_eq!(decide(bad), Decision::Indeterminate, "{bad}");
    }
}

/// Core spec 5.12 and 5.13: a reference finds the newest version that matches,
/// compared by number.
#[test]
fn a_reference_finds_the_newest_version_that_fits() {
    let version = |version: &str, effect: &str| {
        policy("p", "deny-overrides", &rule(effect, "")).replace(r#"Version="1.0""#, &format!(r#"Version="{version}""#))
    };
    let decide = |attributes: &str, versions: &[(&str, &str)]| {
        let reference = format!("<PolicyIdReference{attributes}>p</PolicyIdReference>");
        let mut builder = Pdp::builder().root(set("s", "deny-overrides", &reference));
        for (number, effect) in versions {
            builder = builder.reference(version(number, effect));
        }
        builder.build().map(|pdp| pdp.decide(&Request::new()).unwrap().decision).map_err(|error| error.kind)
    };
    let both = [("1.10", "Permit"), ("1.9", "Deny")];
    assert_eq!(decide("", &both), Ok(Decision::Permit), "10 is more than 9");
    assert_eq!(decide(r#" LatestVersion="1.9""#, &both), Ok(Decision::Deny));
    assert_eq!(decide(r#" Version="1.9.+""#, &both), Err(LoadErrorKind::Reference));
    assert_eq!(decide(r#" EarliestVersion="1.+" LatestVersion="1.09""#, &both), Ok(Decision::Deny));
    assert_eq!(decide(r#" Version="01.9""#, &both), Ok(Decision::Deny));
    for wrong in ["+1.9", "1.+.x", "1.+.9", "", "1.", "1.9 "] {
        assert_eq!(decide(&format!(" Version=\"{wrong}\""), &both), Err(LoadErrorKind::Syntax), "{wrong:?}");
    }
    // The number of parts is limited, because each reference can compare all
    // versions.
    let numbers = |count: usize| ["1"].repeat(count).join(".");
    assert_eq!(decide("", &[(&numbers(16), "Permit")]), Ok(Decision::Permit));
    assert_eq!(decide("", &[(&numbers(17), "Permit")]), Err(LoadErrorKind::Limit));
    // It would be ambiguous which of these two policies is meant.
    for same in ["1.0", "01.0", "1.00", "001.0"] {
        assert_eq!(decide("", &[("1.0", "Permit"), (same, "Deny")]), Err(LoadErrorKind::Syntax), "{same}");
    }
    assert_eq!(decide("", &[("1.0", "Permit"), ("1", "Deny")]), Ok(Decision::Permit), "1.0 is newer than 1");
    for wrong in ["+1", "1.+", "1..0", "", "99999999999999999999"] {
        assert_eq!(decide("", &[(wrong, "Permit")]), Err(LoadErrorKind::Syntax), "{wrong:?}");
    }
}

#[test]
fn a_request_has_nothing_that_is_passed_over() {
    let pdp = load(&condition("")).unwrap();
    let version = "<XPathVersion>http://www.w3.org/TR/1999/REC-xpath-19991116</XPathVersion>";
    let read = |body: &str| {
        let xml = format!(
            r#"<Request xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" ReturnPolicyIdList="false" CombinedDecision="false">{body}</Request>"#
        );
        pdp.respond_to_xml(&xml).unwrap().results[0].decision
    };
    let group = r#"<Attributes Category="c" xml:id="c"/>"#;
    let one = r#"<RequestReference><AttributesReference ReferenceId="c"/></RequestReference>"#;
    let good = format!("<RequestDefaults>{version}</RequestDefaults>{group}<MultiRequests>{one}</MultiRequests>");
    assert_eq!(read(&good), Decision::Permit);
    assert_eq!(read(&format!("<RequestDefaults/>{group}")), Decision::Permit);
    for wrong in [
        format!("<RequestDefaults><Attributes Category=\"c\"/></RequestDefaults>{group}"),
        format!("<RequestDefaults>{version}{version}</RequestDefaults>{group}"),
        format!("<RequestDefaults><XPathVersion>3.1</XPathVersion></RequestDefaults>{group}"),
        format!("<RequestDefaults X=\"\"/>{group}"),
        format!("<RequestDefaults/><RequestDefaults/>{group}"),
        format!("{group}<RequestDefaults/>"),
        format!("<MultiRequests>{one}</MultiRequests>{group}"),
        format!("{group}<MultiRequests>{one}</MultiRequests><MultiRequests>{one}</MultiRequests>"),
        format!("{group}<MultiRequests X=\"\">{one}</MultiRequests>"),
        good.replace("ReferenceId", "Extra=\"\" ReferenceId"),
        good.replace("<RequestReference>", "<RequestReference X=\"\">"),
    ] {
        assert_eq!(read(&wrong), Decision::Indeterminate, "{wrong}");
    }
}

/// Returns the document once for each of its elements, with `inside` as the first
/// thing in that element, except for the elements in `open`. It also returns the
/// name of the element.
fn with_inside<'x>(xml: &'x str, inside: &str, open: &[&str]) -> Vec<(&'x str, String)> {
    let starts = xml.match_indices('<').filter(|&(at, _)| !xml[at..].starts_with("</"));
    let changed = starts.filter_map(|(at, _)| {
        let end = at + xml[at..].find('>').unwrap();
        let name = xml[at + 1..end].split([' ', '/', '\n']).next().unwrap();
        let changed = match xml[..end].strip_suffix('/') {
            Some(empty) => format!("{empty}>{inside}</{name}>{}", &xml[end + 1..]),
            None => format!("{}{inside}{}", &xml[..=end], &xml[end + 1..]),
        };
        (!open.contains(&name)).then_some((name, changed))
    });
    changed.collect()
}

/// The schema (core spec, section 5) gives each element its children, and allows
/// text only in the elements that `TEXT` names. Any other child or text is an
/// error. The engine would otherwise ignore something that the author wrote.
#[test]
fn no_element_has_a_child_or_text_that_is_passed_over() {
    const TEXT: [&str; 5] =
        ["Description", "XPathVersion", "PolicyIdReference", "PolicySetIdReference", "AttributeValue"];
    const ELEMENTS: [&str; 3] = [
        r#"<Junk/>"#,
        r#"<x:Target xmlns:x="urn:x"/>"#,
        r#"<AttributeValue DataType="http://www.w3.org/2001/XMLSchema#string">a</AttributeValue>"#,
    ];
    const ALLOWED: [&str; 4] = [" ", "\n\t", "<!-- a -->", "<?a b?>"];

    let selector = format!(r#"<AttributeSelector MustBePresent="false" Category="c" Path="a" DataType="{STRING}"/>"#);
    let one = |source: &str| apply("string-one-and-only", &[source]).replacen('>', "><Description>d</Description>", 1);
    let given = |kind: &str, id: &str, when: &str| {
        let value = format!(
            r#"<AttributeAssignmentExpression AttributeId="a">{}</AttributeAssignmentExpression>"#,
            string("a")
        );
        format!(
            r#"<{kind}Expressions><{kind}Expression {id}="i" {when}="Permit">{value}</{kind}Expression></{kind}Expressions>"#
        )
    };
    let given = given("Obligation", "ObligationId", "FulfillOn") + &given("Advice", "AdviceId", "AppliesTo");
    let matches = |source: &str| {
        format!(
            r#"<Match MatchId="urn:oasis:names:tc:xacml:1.0:function:string-equal">{}{source}</Match>"#,
            string("a")
        )
    };
    let target = format!(
        "<Target><AnyOf><AllOf>{}{}</AllOf></AnyOf></Target>",
        matches(&subject("a", false)),
        matches(&selector)
    );
    let condition = apply(
        "and",
        &[
            &apply("any-of", &[EQUAL, r#"<VariableReference VariableId="v"/>"#, &subject("a", false)]),
            &apply("string-equal", &[&one(&selector), &string("a")]),
        ],
    );
    let version = "<XPathVersion>http://www.w3.org/TR/1999/REC-xpath-19991116</XPathVersion>";
    let of_policy = format!(
        r#"<VariableDefinition VariableId="v">{}</VariableDefinition>{}{given}"#,
        string("a"),
        rule("Permit", &condition)
            .replacen('>', &format!("><Description>d</Description>{target}"), 1)
            .replace("</Rule>", &format!("{given}</Rule>")),
    );
    let inner = policy("p", "deny-overrides", &of_policy).replacen(
        "<Target/>",
        &format!("<Description>d</Description><PolicyDefaults>{version}</PolicyDefaults>{target}"),
        1,
    );
    let whole = set(
        "s",
        "deny-overrides",
        &format!(
            "{inner}<PolicyIdReference>q</PolicyIdReference><PolicySetIdReference>t</PolicySetIdReference>{given}"
        ),
    )
    .replacen(
        "<Target/>",
        &format!("<Description>d</Description><PolicySetDefaults>{version}</PolicySetDefaults>{target}"),
        1,
    );
    let read = |xml: &str| {
        let other = policy("q", "deny-overrides", &rule("Permit", ""));
        let built = Pdp::builder().root(xml).reference(other).reference(set("t", "deny-overrides", "")).build();
        built.map(drop).map_err(|error| error.kind)
    };
    assert_eq!(read(&whole), Ok(()), "{whole}");

    let request = r#"<Request xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" ReturnPolicyIdList="false" CombinedDecision="false"><RequestDefaults><XPathVersion>http://www.w3.org/TR/1999/REC-xpath-19991116</XPathVersion></RequestDefaults><Attributes Category="c" xml:id="c"><Content><a/></Content><Attribute AttributeId="a" IncludeInResult="false"><AttributeValue DataType="http://www.w3.org/2001/XMLSchema#string">a</AttributeValue></Attribute></Attributes><MultiRequests><RequestReference><AttributesReference ReferenceId="c"/></RequestReference></MultiRequests></Request>"#;
    // `<Content>` holds any element.
    let free = ["Content", "a"];
    let ask = |xml: &str| Request::from_xml(xml, &Limits::requests()).map(drop).map_err(|status| status.code);
    assert_eq!(ask(request), Ok(()));

    for junk in ELEMENTS {
        // An `<AttributeValue>` is allowed to have elements, and an expression is
        // allowed where another one is.
        for (name, xml) in with_inside(&whole, junk, &["AttributeValue"]) {
            let Err(wrong) = read(&xml) else { panic!("{junk} in <{name}>") };
            assert!(
                matches!(wrong, LoadErrorKind::Syntax | LoadErrorKind::Type | LoadErrorKind::Unsupported),
                "{junk} in <{name}>: {wrong:?}"
            );
        }
        for (name, xml) in with_inside(request, junk, &[&free[..], &["AttributeValue"]].concat()) {
            // Here, the third one is a second value of the attribute.
            if (name, junk) == ("Attribute", ELEMENTS[2]) {
                continue;
            }
            assert_eq!(ask(&xml), Err(StatusCode::SyntaxError), "{junk} in <{name}>");
        }
    }
    for text in ["a", "&#xA0;", "<![CDATA[a]]>"] {
        for (name, xml) in with_inside(&whole, text, &TEXT) {
            assert_eq!(read(&xml), Err(LoadErrorKind::Syntax), "{text} in <{name}>");
        }
        for (name, xml) in with_inside(request, text, &[&free[..], &TEXT].concat()) {
            assert_eq!(ask(&xml), Err(StatusCode::SyntaxError), "{text} in <{name}>");
        }
    }
    for allowed in ALLOWED {
        for (name, xml) in with_inside(&whole, allowed, &TEXT) {
            assert_eq!(read(&xml), Ok(()), "{allowed} in <{name}>");
        }
        for (name, xml) in with_inside(request, allowed, &[&free[..], &TEXT].concat()) {
            assert_eq!(ask(&xml), Ok(()), "{allowed} in <{name}>");
        }
    }
}

/// An error message that quotes a long text would be stored for each reference to
/// the policy.
#[test]
fn a_message_is_never_long() {
    let long = "x".repeat(100_000);
    let error = load(&condition(&apply(&format!("urn:{long}"), &[]))).err().unwrap();
    assert!(error.to_string().len() < 1000, "{}", error.to_string().len());
    let request = crate::support::request("n", &[&long]);
    let convert = apply(
        "urn:oasis:names:tc:xacml:3.0:function:integer-from-string",
        &[&apply("string-one-and-only", &[&subject("n", false)])],
    );
    let xml = condition(&apply("integer-equal", &[&convert, &typed("integer", "1")]));
    let message = load(&xml).unwrap().decide(&request).unwrap().status.message;
    assert!(message.len() < 1000 && message.contains("xxx"), "{message}");
}

/// An error names the document that it's in, even if another document refers to
/// that one.
#[test]
fn an_error_names_its_document() {
    let good = |id: &str| policy(id, "deny-overrides", &rule("Permit", ""));
    let wrong = policy("wrong", "deny-overrides", "\n<Rule/>");
    let referring = set("s", "deny-overrides", "<PolicyIdReference>wrong</PolicyIdReference>");
    let combining = Combining::DenyOverrides;
    let builder = |roots: &[&str], library: &[&str]| {
        let builder = roots.iter().fold(Pdp::builder().combine_roots(combining), |builder, xml| builder.root(*xml));
        library.iter().fold(builder, |builder, xml| builder.reference(*xml)).build().map(drop).unwrap_err()
    };
    let error = builder(&[&good("a"), &wrong], &[]);
    assert_eq!((&error.document, error.line), (&Some(PolicyDocument::Root(2)), Some(4)));
    assert!(error.to_string().ends_with(" (line 4 of root 2)"), "{error}");
    for root in [&good("a"), &referring] {
        let error = builder(&[root], &[&good("b"), &good("c"), &wrong]);
        assert_eq!((&error.document, error.line), (&Some(PolicyDocument::Reference(3)), Some(4)), "{error}");
    }
    assert_eq!(builder(&[&good("a")], &["<a/>", &good("b")]).document, Some(PolicyDocument::Reference(1)));
    assert_eq!(builder(&[&good("a"), "<a"], &[]).document, Some(PolicyDocument::Root(2)), "it is no XML");
    let error = builder(&[&good("a")], &[&good("b"), &good("b")]);
    assert_eq!((error.kind, error.document), (LoadErrorKind::Syntax, Some(PolicyDocument::Reference(2))));
    assert_eq!(builder(&[&referring], &[]).document, Some(PolicyDocument::Root(1)));
    assert_eq!(builder(&[], &[]).document, None);
    assert!(builder(&["<a/>"], &[]).to_string().contains("<a> in no namespace"));
}

/// XML has four white space characters (2.3), and the schema's types ignore no
/// others at the ends of a value.
#[test]
fn a_space_that_is_not_of_xml_is_text() {
    let load = |xml: &str| load(xml).map(drop).map_err(|error| error.kind);
    let whole = |space: &str| policy("p", "deny-overrides", &format!("{space}{}", rule("Permit", "")));
    let path = |space: &str| {
        let selector = format!(
            r#"<AttributeSelector MustBePresent="{space}false{space}" Category="c" Path="{space}a{space}/{space}b" DataType="{}"/>"#,
            crate::support::STRING
        );
        let defaults = format!(
            "<PolicyDefaults><XPathVersion>{space}http://www.w3.org/TR/1999/REC-xpath-19991116{space}</XPathVersion></PolicyDefaults><Target/>"
        );
        let condition = apply("string-is-in", &[&string("x"), &selector]);
        policy("p", "deny-overrides", &rule("Permit", &condition)).replace("<Target/>", &defaults)
    };
    for space in [" ", "\t", "\r\n", "&#13;"] {
        assert_eq!(load(&whole(space)), Ok(()), "{space:?}");
        assert_eq!(load(&path(space)), Ok(()), "{space:?}");
    }
    for space in ["\u{a0}", "\u{2003}", "\u{85}", "&#xA0;"] {
        assert_eq!(load(&whole(space)), Err(LoadErrorKind::Syntax), "{space:?}");
        for (at, _) in path(space).match_indices(space) {
            let one = path("");
            let at = path(space)[..at].replace(space, "").len();
            let one = format!("{}{space}{}", &one[..at], &one[at..]);
            assert!(load(&one).is_err(), "{one}");
        }
    }
}
