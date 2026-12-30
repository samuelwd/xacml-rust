//! Tests names of people and hosts in a request that are compared with a name in a
//! policy. The expected results are those of AuthzForce Core for the same policy
//! and request, unless a comment says otherwise.

use xacml_rust::{DataType, Decision, Request, Value, category};

use crate::support::{V1, load, policy, rule};

const PERMIT: Decision = Decision::Permit;
const DENY: Decision = Decision::Deny;
const ERROR: Decision = Decision::Indeterminate;

fn uri(kind: &str) -> String {
    match kind {
        "string" => format!("http://www.w3.org/2001/XMLSchema#{kind}"),
        "dnsName" => format!("urn:oasis:names:tc:xacml:2.0:data-type:{kind}"),
        _ => format!("urn:oasis:names:tc:xacml:1.0:data-type:{kind}"),
    }
}

/// Returns the decision of a policy with one rule for a request with this name. The
/// rule applies if `function` is true for `wanted` and the name. If it's false, the
/// decision is the opposite effect. An invalid name gives "Indeterminate".
fn decide(effect: &str, function: &str, wanted: (&str, &str), name: (&str, &str)) -> Decision {
    let subject = category::SUBJECT;
    let of_type = uri(name.0);
    let prefix = if name.0 == "dnsName" { V1.replace("1.0", "2.0") } else { V1.to_owned() };
    let target = format!(
        r#"<Target><AnyOf><AllOf><Match MatchId="{prefix}{function}"><AttributeValue DataType="{}">{}</AttributeValue>
        <AttributeDesignator Category="{subject}" AttributeId="who" DataType="{of_type}" MustBePresent="false"/>
        </Match></AllOf></AnyOf></Target>"#,
        uri(wanted.0),
        wanted.1
    );
    let other = if effect == "Permit" { "deny-unless-permit" } else { "permit-unless-deny" };
    let rule = rule(effect, "").replacen('>', &format!(">{target}"), 1);
    let request = format!(
        r#"<Request xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" ReturnPolicyIdList="false" CombinedDecision="false"><Attributes Category="{subject}"><Attribute AttributeId="who" IncludeInResult="false"><AttributeValue DataType="{of_type}">{}</AttributeValue></Attribute></Attributes></Request>"#,
        name.1.replace('<', "&lt;")
    );
    let decision = |response: xacml_rust::Response| response.results[0].decision;
    let pdp = load(&policy("p", other, &rule)).unwrap_or_else(|error| panic!("{wanted:?}: {error}"));
    let quick = decision(pdp.respond_to_xml(&request).unwrap());
    // The general parser must give the same decision as the fast one.
    let commented = request.replacen("<Attributes", "<!-- --><Attributes", 1);
    assert_eq!(decision(pdp.respond_to_xml(&commented).unwrap()), quick, "{name:?}");
    // A request that is built in Rust must also give the same decision.
    if let Ok(value) = Value::parse(DataType::from_uri(&of_type).unwrap(), name.1) {
        let built = Request::new().with(subject, "who", [value]);
        assert_eq!(pdp.decide(&built).unwrap().decision, quick, "{name:?}");
    } else {
        assert_eq!(quick, ERROR, "{name:?}");
    }
    quick
}

/// RFC 2821, 4.1.2: a text that isn't a mailbox isn't an `rfc822Name` (core spec
/// A.2). A policy can't permit it because of the way it ends.
#[test]
fn what_is_no_mail_address_is_in_no_domain() {
    for (name, expected) in [
        ("a@x.good.com", PERMIT),
        ("a@good.com", PERMIT),
        ("a@evil.com", DENY),
        ("a@x>.good.com", ERROR),
        ("a@x,.good.com", ERROR),
        ("a@evil.com/.good.com", ERROR),
        ("a@evil.com;.good.com", ERROR),
        ("a@evil.com?.good.com", ERROR),
        ("(a@evil.com).good.com", ERROR),
    ] {
        assert_eq!(
            decide("Permit", "rfc822Name-match", ("string", ".good.com"), ("rfc822Name", name)),
            expected,
            "{name}"
        );
    }
    for (name, expected) in [
        ("a@good.com", PERMIT),
        // The first `@` is part of the quoted local part. AuthzForce gives another
        // result here.
        ("\"a@evil.com\"@good.com", PERMIT),
        ("<evil.com>@good.com", ERROR),
        ("a,b;c@good.com", ERROR),
        ("\"@good.com", ERROR),
    ] {
        assert_eq!(
            decide("Permit", "rfc822Name-match", ("string", "good.com"), ("rfc822Name", name)),
            expected,
            "{name}"
        );
    }
}

/// RFC 2253, 2.4: `#` followed by the BER encoding of a value is the same name as
/// the plain value. It's a different name from the text `\#...`.
#[test]
fn a_name_in_hexadecimal_is_the_same_name() {
    let name = |effect, wanted, name| decide(effect, "x500Name-equal", ("x500Name", wanted), ("x500Name", name));
    for (wanted, given, is_same) in [
        ("cn=a", "cn=#0c0161", true),
        ("cn=a", "CN=#0C0161", true),
        ("cn=a", "cn=#130161", true),
        ("cn=a", "cn=#0c0141", true),
        ("cn=a", "2.5.4.3=#0c0161", true),
        ("cn=a", "cn=#0c03206120", true),
        ("cn=a", "cn=#0c810161", true),
        ("cn=#0c0161", "cn=a", true),
        ("cn=", "cn=#0c00", true),
        ("cn=a+ou=b", "cn=#0c0161+ou=b", true),
        ("cn=#040161", "cn=#040161", true),
        ("cn=\\#0c0161", "cn=\"#0c0161\"", true),
        ("cn=\\#0c0161", "cn=#0c0161", false),
        ("cn=#0c0161", "cn=\\#0c0161", false),
        ("cn=\\#040161", "cn=#040161", false),
        ("cn=a", "cn=#040161", false),
        ("cn=a", "cn=#0401FF", false),
        ("cn=a", "cn=#3003020101", false),
        ("cn=a", "cn=#0500", false),
        // In AuthzForce, the next two are different names from `cn=a`.
        ("cn=a", "cn=#160161", true),
        ("cn=a", "cn=#1e020061", true),
        ("dc=a", "dc=#160161", true),
    ] {
        assert_eq!(name("Permit", wanted, given), if is_same { PERMIT } else { DENY }, "{wanted} {given}");
        assert_eq!(name("Deny", wanted, given), if is_same { DENY } else { PERMIT }, "{wanted} {given}");
    }
    let end = decide("Deny", "x500Name-match", ("x500Name", "o=b"), ("x500Name", "cn=x,o=#0c0162"));
    assert_eq!(end, DENY);
    for wrong in [
        "cn=#",
        "cn=#x",
        "cn=#0c",
        "cn=#0c016",
        "cn=#0c01 61",
        "cn=#0c0161#",
        "cn=#0c0261",
        "cn=#0c016162",
        "cn=#0c80610000",
        "cn=#1e01",
        "cn=#1f810161",
        "cn=#30030201",
        "cn=#3080",
        // In AuthzForce, these are different names from `cn=a`. Here they are
        // invalid.
        "cn=#0c01ff",
        "cn=#1401e9",
        "cn=#2c030c0161",
        "cn=#1e02d800",
    ] {
        assert_eq!(name("Permit", "cn=a", wrong), ERROR, "{wrong}");
        assert_eq!(name("Deny", "cn=a", wrong), ERROR, "{wrong}");
    }
}

/// RFC 2253, 2.4: a space at the end of a value is written after a `\`, even at the
/// end of the name. Outer spaces make no difference (A.3.1).
#[test]
fn a_name_can_end_in_an_escaped_space() {
    let name = |wanted, name| decide("Deny", "x500Name-equal", ("x500Name", wanted), ("x500Name", name));
    for (wanted, given, expected) in [
        ("cn=a", "cn=a\\ ", DENY),
        ("cn=a\\ ", "cn=a", DENY),
        ("cn=a", " cn=a\\  \n", DENY),
        ("cn=a", "cn=\\ a\\ ", DENY),
        ("cn=a,o=b", "cn=a\\ ,o=b\\ ", DENY),
        ("cn=a\\\\", "cn=a\\\\ ", DENY),
        ("cn=a\\\\", "cn=a\\\\\\ ", DENY),
        ("cn=b", "cn=a\\ ", PERMIT),
        // A `\` before the end or a line break is an error.
        ("cn=a", "cn=a\\", ERROR),
        ("cn=a", "cn=a\\\n ", ERROR),
    ] {
        assert_eq!(name(wanted, given), expected, "{wanted:?} {given:?}");
    }
    // A space that isn't part of the name isn't written again.
    for (given, kept) in [(" cn=a\\  ", "cn=a\\ "), ("cn=a\\\\ ", "cn=a\\\\"), ("cn=a ", "cn=a")] {
        assert_eq!(Value::parse(DataType::X500Name, given).unwrap().to_string(), kept);
    }
}

/// RFC 2396, 3.2.2: the last label of a host name starts with a letter.
#[test]
fn a_host_name_does_not_end_in_a_number() {
    let any = |name| decide("Permit", "dnsName-regexp-match", ("string", "."), ("dnsName", name));
    for (name, expected) in [
        ("a.b1", PERMIT),
        ("1.a", PERMIT),
        ("*.a", PERMIT),
        ("1", ERROR),
        ("a.1b", ERROR),
        ("10.0.0.1", ERROR),
        ("*.1b:80", ERROR),
    ] {
        assert_eq!(any(name), expected, "{name}");
    }
}
