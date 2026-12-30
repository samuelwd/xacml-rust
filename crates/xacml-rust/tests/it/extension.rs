//! Tests custom functions and data types in every place where a policy or request
//! can name one.

use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use xacml_rust::{
    Arguments, AttributeProvider, CustomDataType, CustomFunction, DataType, Decision, ExpressionType, ExpressionValue,
    FunctionError, InvalidValue, Limits, LoadError, LoadErrorKind, LookupError, MissingAttribute, Pdp, PdpBuilder,
    PolicyProvider, PolicyReference, ProvidedPolicy, ReloadablePdp, Request, StatusCode, Value, category,
};

use crate::support::{STRING, apply, policy, rule, string, subject, typed};

const V3: &str = "urn:oasis:names:tc:xacml:3.0:function:";
const POINT: &str = "urn:example:data-type:point";

/// A point on a map with integer coordinates, written as `3,4`. Equal points can be
/// written differently.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Point(i64, i64);

impl fmt::Display for Point {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{},{}", self.0, self.1)
    }
}

impl CustomDataType for Point {
    const IDENTIFIER: &'static str = POINT;
    const FUNCTION_PREFIX: &'static str = "urn:example:function:point";

    fn parse(text: &str) -> Result<Self, InvalidValue> {
        let (x, y) = text.split_once(',').ok_or("no comma")?;
        let number = |text: &str| text.trim().parse().map_err(|_| InvalidValue::from("not a number"));
        Ok(Point(number(x)?, number(y)?))
    }
}

/// Another type with the same identifier as `Point`.
#[derive(PartialEq)]
struct Impostor;

impl fmt::Display for Impostor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("3,4")
    }
}

impl CustomDataType for Impostor {
    const IDENTIFIER: &'static str = POINT;
    const FUNCTION_PREFIX: &'static str = "urn:example:function:impostor";

    fn parse(_: &str) -> Result<Self, InvalidValue> {
        Ok(Impostor)
    }
}

type Body = Box<dyn Fn(&Arguments<'_>) -> Result<ExpressionValue, FunctionError> + Send + Sync>;

struct Own {
    identifier: String,
    parameters: Vec<ExpressionType>,
    result: ExpressionType,
    body: Body,
}

impl CustomFunction for Own {
    fn identifier(&self) -> &str {
        &self.identifier
    }

    fn parameters(&self) -> Vec<ExpressionType> {
        self.parameters.clone()
    }

    fn result(&self) -> ExpressionType {
        self.result
    }

    fn call(&self, arguments: &Arguments<'_>) -> Result<ExpressionValue, FunctionError> {
        (self.body)(arguments)
    }
}

fn own<const N: usize>(
    name: &str,
    parameters: [ExpressionType; N],
    result: impl Into<ExpressionType>,
    body: impl Fn(&Arguments<'_>) -> Result<ExpressionValue, FunctionError> + Send + Sync + 'static,
) -> Own {
    Own { identifier: uri(name), parameters: parameters.into(), result: result.into(), body: Box::new(body) }
}

fn uri(name: &str) -> String {
    format!("urn:example:function:{name}")
}

fn one(data: DataType) -> ExpressionType {
    data.into()
}

fn point() -> DataType {
    DataType::of::<Point>()
}

/// Returns a builder with the type `Point` and some functions for it.
fn builder() -> PdpBuilder {
    Pdp::builder()
        .data_type::<Point>()
        .function(own("distance", [one(point()); 2], DataType::Integer, |arguments| {
            let (from, to) = (arguments.custom::<Point>(0)?, arguments.custom::<Point>(1)?);
            Ok(Value::from((from.0 - to.0).abs() + (from.1 - to.1).abs()).into())
        }))
        .function(own("near", [one(point()); 2], DataType::Boolean, |arguments| {
            let (from, to) = (arguments.custom::<Point>(0)?, arguments.custom::<Point>(1)?);
            if to.0 < 0 { Err("off the map".into()) } else { Ok(((from.0 - to.0).abs() < 10).into()) }
        }))
        .function(own("mirrored", [one(point())], point(), |arguments| {
            let point = arguments.custom::<Point>(0)?;
            Ok(Value::custom(Point(point.1, point.0)).into())
        }))
        .function(own("corners", [ExpressionType::Bag(point())], ExpressionType::Bag(point()), |arguments| {
            let points: Vec<&Point> = arguments.bag(0)?.iter().filter_map(Value::as_custom).collect();
            let far = |pick: fn(&Point) -> i64| points.iter().map(|point| pick(point)).max().ok_or("an empty bag");
            let corner = Value::custom(Point(far(|point| point.0)?, far(|point| point.1)?));
            Ok(vec![Value::custom(Point(0, 0)), corner].into())
        }))
}

fn literal(text: &str) -> String {
    format!(r#"<AttributeValue DataType="{POINT}">{text}</AttributeValue>"#)
}

fn places(must_be_present: bool) -> String {
    subject("place", must_be_present).replace(STRING, POINT)
}

fn call(name: &str, arguments: &[&str]) -> String {
    apply(&uri(name), arguments)
}

fn over(name: &str, function: &str, arguments: &[&str]) -> String {
    let function = format!(r#"<Function FunctionId="{function}"/>"#);
    apply(name, &[&[&*function], arguments].concat())
}

fn at(places: &[Point]) -> Request {
    Request::new().with(category::SUBJECT, "place", places.iter().map(|place| Value::custom(*place)))
}

fn load(condition: &str) -> Result<Pdp, LoadError> {
    builder().root(policy("p", "deny-overrides", &rule("Permit", condition))).build()
}

/// Returns whether the condition is true, or the status if the decision is
/// "Indeterminate".
fn ask(condition: &str, request: &Request) -> Result<bool, (StatusCode, String)> {
    let outcome = load(condition).unwrap_or_else(|error| panic!("{error}\n{condition}")).decide(request).unwrap();
    match outcome.decision {
        Decision::Permit => Ok(true),
        Decision::NotApplicable => Ok(false),
        _ => Err((outcome.status.code, outcome.status.message.to_string())),
    }
}

fn refused(result: Result<Pdp, LoadError>, kind: LoadErrorKind, part: &str) {
    let error = result.err().unwrap_or_else(|| panic!("it was let in: {part}"));
    assert!(error.kind == kind && error.message.contains(part), "{error}, not {part}");
}

/// Core spec A.3.1, A.3.10, and A.3.11, with the type's own function prefix.
#[test]
fn a_type_has_its_equality_its_bags_and_its_sets() {
    let bag = |texts: &[&str]| {
        call(
            "point-bag",
            &texts.iter().map(|text| literal(text)).collect::<Vec<_>>().iter().map(|one| &**one).collect::<Vec<_>>(),
        )
    };
    let (one, same, other) = ("3,4", " 3 , +4", "4,3");
    let equal = |first: &str, second: &str| call("point-equal", &[first, second]);
    let size = |bag: &str, wanted: usize| {
        apply("integer-equal", &[&call("point-bag-size", &[bag]), &typed("integer", &wanted.to_string())])
    };
    for (condition, expected) in [
        (equal(&literal(one), &literal(same)), Some(true)),
        (equal(&literal(one), &literal(other)), Some(false)),
        (call("point-is-in", &[&literal(one), &bag(&[other, same])]), Some(true)),
        (call("point-is-in", &[&literal(one), &bag(&[other])]), Some(false)),
        (size(&bag(&[one, same, other]), 3), Some(true)),
        (size(&call("point-union", &[&bag(&[one, same]), &bag(&[other, one])]), 2), Some(true)),
        (size(&call("point-intersection", &[&bag(&[one, same]), &bag(&[one])]), 1), Some(true)),
        (call("point-subset", &[&bag(&[one, same]), &bag(&[other, one])]), Some(true)),
        (call("point-subset", &[&bag(&[one, other]), &bag(&[one])]), Some(false)),
        (call("point-set-equals", &[&bag(&[one, other]), &bag(&[other, same, one])]), Some(true)),
        (call("point-at-least-one-member-of", &[&bag(&[one]), &bag(&[other])]), Some(false)),
        (call("point-at-least-one-member-of", &[&bag(&[one]), &bag(&[other, same])]), Some(true)),
        (equal(&call("point-one-and-only", &[&bag(&[one])]), &literal(one)), Some(true)),
        (equal(&call("point-one-and-only", &[&bag(&[one, one])]), &literal(one)), None),
    ] {
        assert_eq!(ask(&condition, &Request::new()).ok(), expected, "{condition}");
    }
}

/// Tests long bags too. For a built-in type, these would have an index.
#[test]
fn a_long_bag_is_searched_by_the_equality_of_its_type() {
    let many: Vec<Point> = (0..100).map(|index| Point(index, index)).collect();
    let request = at(&many);
    let searches: Vec<String> =
        (0..150).map(|index| call("point-is-in", &[&literal(&format!("{index},{index}")), &places(false)])).collect();
    let sum = apply("n-of", &[&typed("integer", "100"), &searches.concat()]);
    assert_eq!(ask(&sum, &request), Ok(true));
    let sum = apply("n-of", &[&typed("integer", "101"), &searches.concat()]);
    assert_eq!(ask(&sum, &request), Ok(false));
    let all = call("point-set-equals", &[&call("point-union", &[&places(false), &places(false)]), &places(false)]);
    assert_eq!(ask(&all, &request), Ok(true));
}

#[test]
fn a_function_takes_and_gives_values_and_bags() {
    let request = at(&[Point(1, 2), Point(7, 1)]);
    let distance = |to: &str, wanted: &str| {
        apply("integer-equal", &[&call("distance", &[&literal("0,0"), to]), &typed("integer", wanted)])
    };
    assert_eq!(ask(&distance(&literal("3,-4"), "7"), &request), Ok(true));
    assert_eq!(ask(&distance(&call("mirrored", &[&literal("3,4")]), "8"), &request), Ok(false));
    let corners = call("corners", &[&places(false)]);
    assert_eq!(ask(&call("point-is-in", &[&literal("7,2"), &corners]), &request), Ok(true));
    assert_eq!(ask(&call("point-is-in", &[&literal("1,2"), &corners]), &request), Ok(false));
    // If an argument is missing, the function isn't called.
    let missing = call("corners", &[&places(true)]);
    let (code, _) = ask(&call("point-is-in", &[&literal("7,2"), &missing]), &Request::new()).unwrap_err();
    assert_eq!(code, StatusCode::MissingAttribute);
}

/// Core spec A.3.12 and 7.6.
#[test]
fn a_function_goes_where_xacml_takes_the_name_of_one() {
    let request = at(&[Point(30, 2), Point(7, 1)]);
    let near = uri("near");
    let here = literal("1,1");
    assert_eq!(ask(&over(&format!("{V3}any-of"), &near, &[&here, &places(false)]), &request), Ok(true));
    assert_eq!(ask(&over(&format!("{V3}all-of"), &near, &[&here, &places(false)]), &request), Ok(false));
    assert_eq!(ask(&over("any-of-all", &near, &[&places(false), &places(false)]), &request), Ok(true));
    assert_eq!(ask(&over("all-of-all", &near, &[&places(false), &places(false)]), &request), Ok(false));
    let mirrored = over(&format!("{V3}map"), &uri("mirrored"), &[&places(false)]);
    assert_eq!(ask(&call("point-is-in", &[&literal("1,7"), &mirrored]), &request), Ok(true));
    let equal = over(&format!("{V3}any-of"), &uri("point-equal"), &[&literal("7,1"), &places(false)]);
    assert_eq!(ask(&equal, &request), Ok(true));

    let one_match = |function: &str, value: &str| {
        let (function, value, places) = (uri(function), literal(value), places(false));
        let target = format!(
            r#"<Target><AnyOf><AllOf><Match MatchId="{function}">{value}{places}</Match></AllOf></AnyOf></Target>"#
        );
        builder().root(policy("p", "deny-overrides", &rule("Permit", "")).replace("<Target/>", &target)).build()
    };
    for (function, value, decision) in [
        ("near", "1,1", Decision::Permit),
        ("near", "60,1", Decision::NotApplicable),
        ("point-equal", "30, 2", Decision::Permit),
        ("point-equal", "2,30", Decision::NotApplicable),
    ] {
        let found = one_match(function, value).unwrap().decide(&request).unwrap();
        assert_eq!(found.decision, decision, "{function} {value}");
    }
    let failing = one_match("near", "1,1").unwrap().decide(&at(&[Point(-1, 1), Point(60, 1)])).unwrap();
    assert_eq!(failing.decision, Decision::Indeterminate);
    refused(one_match("distance", "1,1"), LoadErrorKind::Type, "gives no truth value");
    refused(one_match("corners", "1,1"), LoadErrorKind::Unsupported, "does not take and give single values");
}

#[test]
fn what_goes_wrong_in_a_function_is_indeterminate_with_its_message() {
    let near = call("near", &[&literal("1,1"), &literal("-1,1")]);
    let failed = "the function urn:example:function:near failed: off the map";
    assert_eq!(ask(&near, &Request::new()), Err((StatusCode::ProcessingError, failed.into())));
    // Like any other error, this error only matters if the result depends on it.
    let no = typed("boolean", "false");
    assert_eq!(ask(&apply("and", &[&near, &no]), &Request::new()), Ok(false));

    let give = |result: ExpressionType, value: ExpressionValue| {
        let function = own("give", [], result, move |_| Ok(value.clone()));
        let condition = match result {
            ExpressionType::Bag(_) => {
                apply("integer-equal", &[&apply("boolean-bag-size", &[&call("give", &[])]), &typed("integer", "2")])
            }
            _ => call("give", &[]),
        };
        let pdp = builder().function(function).root(policy("p", "deny-overrides", &rule("Permit", &condition)));
        let outcome = pdp.build().unwrap().decide(&Request::new()).unwrap();
        (outcome.decision, outcome.status.message.to_string())
    };
    let (single, bag) = (one(DataType::Boolean), ExpressionType::Bag(DataType::Boolean));
    let yes = Value::from(true);
    assert_eq!(give(single, true.into()).0, Decision::Permit);
    assert_eq!(give(bag, vec![yes.clone(), yes.clone()].into()).0, Decision::Permit);
    for (result, value, message) in [
        (single, "true".into(), "it gave a value of another type"),
        (single, vec![yes.clone()].into(), "it gave a bag for a value, or a value for a bag"),
        (bag, true.into(), "it gave a bag for a value, or a value for a bag"),
        (bag, vec![yes, Value::custom(Point(1, 1))].into(), "it gave a value of another type"),
    ] {
        let expected = format!("the function urn:example:function:give failed: {message}");
        assert_eq!(give(result, value), (Decision::Indeterminate, expected));
    }
}

#[test]
fn arguments_are_checked_when_a_policy_is_loaded() {
    let here = literal("1,1");
    for (condition, kind, part) in [
        (call("near", &[&here]), LoadErrorKind::Type, "1 arguments, which is the wrong number"),
        (call("near", &[&here, &string("1,1")]), LoadErrorKind::Type, "argument 2 is a string, not a urn:example:"),
        (call("near", &[&here, &places(false)]), LoadErrorKind::Type, "argument 2 is a bag of urn:example:"),
        (call("corners", &[&here]), LoadErrorKind::Type, "not a bag of urn:example:data-type:point"),
        (call("distance", &[&here, &here]), LoadErrorKind::Type, ""),
        (call("point-equal", &[&here, &string("1,1")]), LoadErrorKind::Type, "argument 2 is a string"),
        (over(&format!("{V3}any-of"), &uri("corners"), &[&places(false)]), LoadErrorKind::Unsupported, "single values"),
        (
            over(&format!("{V3}any-of"), &uri("near"), &[&string("a"), &places(false)]),
            LoadErrorKind::Type,
            "argument 1",
        ),
        (call("unheard-of", &[]), LoadErrorKind::Unsupported, "is not known"),
        (call("point-less-than", &[&here, &here]), LoadErrorKind::Unsupported, "is not known"),
        (call("near", &[&here, &literal("1")]), LoadErrorKind::Syntax, "point: no comma"),
        (call("near", &[&here, &literal("<a/>")]), LoadErrorKind::Syntax, "an element within"),
    ] {
        refused(load(&condition), kind, part);
    }
}

struct Directory;

impl AttributeProvider for Directory {
    fn values(&self, wanted: &MissingAttribute) -> Result<Vec<Value>, LookupError> {
        match (wanted.data_type == point(), &*wanted.id) {
            (true, "place") => Ok(vec![Value::parse(wanted.data_type, "5,6")?]),
            (true, "impostor") => Ok(vec![Value::custom(Impostor)]),
            _ => Ok(vec![]),
        }
    }
}

/// Tests a designator, a selector, and a provider, and the values in the response.
#[test]
fn a_type_comes_from_wherever_a_value_does() {
    let is_in = |source: &str| call("point-is-in", &[&literal("5,6"), source]);
    let defaults = "<PolicyDefaults><XPathVersion>http://www.w3.org/TR/1999/REC-xpath-19991116</XPathVersion></PolicyDefaults><Target/>";
    let selector = format!(
        r#"<AttributeSelector Category="{}" Path="//place" DataType="{POINT}" MustBePresent="true"/>"#,
        category::SUBJECT
    );
    let pdp = |condition: &str| {
        let duty = format!(
            r#"<ObligationExpressions><ObligationExpression ObligationId="go" FulfillOn="Permit">
                <AttributeAssignmentExpression AttributeId="to">{}</AttributeAssignmentExpression>
            </ObligationExpression></ObligationExpressions>"#,
            literal(" 7, 8")
        );
        let xml =
            policy("p", "deny-overrides", &(rule("Permit", condition) + &duty)).replacen("<Target/>", defaults, 1);
        builder().root(xml).attribute_provider(Directory).build().unwrap()
    };
    let request = |inside: &str| {
        format!(
            r#"<Request xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" ReturnPolicyIdList="false" CombinedDecision="false"><Attributes Category="{}">{inside}</Attributes></Request>"#,
            category::SUBJECT
        )
    };
    let attribute = |text: &str| {
        format!(
            r#"<Attribute AttributeId="place" IncludeInResult="true"><AttributeValue DataType="{POINT}">{text}</AttributeValue><AttributeValue DataType="{STRING}">here</AttributeValue><AttributeValue DataType="{POINT}">0,0</AttributeValue></Attribute>"#
        )
    };
    let answer = |pdp: &Pdp, xml: &str| pdp.respond_to_xml(xml).unwrap().single().unwrap();

    let designator = pdp(&is_in(&places(true)));
    let xml = request(&attribute("5, 6"));
    let outcome = answer(&designator, &xml);
    assert_eq!(outcome.decision, Decision::Permit, "{:?}", outcome.status);
    assert_eq!(outcome.obligations[0].assignments[0].value, Value::custom(Point(7, 8)));
    let written = designator.respond_to_xml(&xml).unwrap().to_xml().unwrap();
    for value in ["7,8", "5,6", "0,0"] {
        assert!(written.contains(&format!(r#"DataType="{POINT}">{value}</Attribute"#)), "{written}");
    }
    // The fast parser and the general one must return the same request.
    let read = designator.request_from_xml(&xml).unwrap();
    assert_eq!(format!("{read:?}"), format!("{:?}", designator.request_from_xml_whole(&xml).unwrap()));
    let types: Vec<DataType> = read.groups[0].attributes.iter().map(|attribute| attribute.data_type()).collect();
    assert_eq!(types, [point(), DataType::String]);

    assert_eq!(answer(&designator, &request(&attribute("9,9"))).decision, Decision::NotApplicable);
    let wrong = answer(&designator, &request(&attribute("nowhere")));
    assert_eq!((wrong.decision, wrong.status.code), (Decision::Indeterminate, StatusCode::SyntaxError));
    assert!(wrong.status.message.contains(r#""nowhere" is not a value of the type urn:example:data-type:point"#));
    assert_eq!(designator.decide(&Request::new()).unwrap().decision, Decision::Permit, "from the provider");

    let selected = pdp(&is_in(&selector));
    let content = |text: &str| request(&format!(r#"<Content><r xmlns=""><place>{text}</place></r></Content>"#));
    assert_eq!(answer(&selected, &content("5,6")).decision, Decision::Permit);
    assert_eq!(answer(&selected, &content("5,7")).decision, Decision::NotApplicable);
    let wrong = answer(&selected, &content("5"));
    assert_eq!((wrong.decision, wrong.status.code), (Decision::Indeterminate, StatusCode::ProcessingError));

    // A value of another type with the same identifier isn't accepted.
    let impostor = pdp(&is_in(&places(false).replace("\"place\"", "\"impostor\"")));
    let outcome = impostor.decide(&Request::new()).unwrap();
    assert!(outcome.status.message.contains("a value of another type"), "{:?}", outcome.status);
    assert_ne!(Value::custom(Impostor), Value::custom(Point(3, 4)));
}

/// A custom type parses the text of each node that an XPath selects, whatever the
/// kind of node. The string, number, or boolean result of an expression is never
/// used (core spec 7.3.7).
#[test]
fn a_type_comes_from_nodes_alone() {
    const ONE: &str = "http://www.w3.org/TR/1999/REC-xpath-19991116";
    const TWO: &str = "http://www.w3.org/TR/2007/REC-xpath20-20070123";
    let subject = category::SUBJECT;
    let build = |version: &str, path: &str| {
        let selector = format!(
            r#"<AttributeSelector Category="{subject}" Path="{path}" DataType="{POINT}" MustBePresent="true"/>"#
        );
        let defaults = format!("<PolicyDefaults><XPathVersion>{version}</XPathVersion></PolicyDefaults><Target/>");
        let condition = call("point-is-in", &[&literal("5,6"), &selector]);
        let xml = policy("p", "deny-overrides", &rule("Permit", &condition)).replacen("<Target/>", &defaults, 1);
        builder().root(xml).build()
    };
    let content = r#"<r xmlns="" at="5,6"><place n="1">3,4</place><place n="2"><x>5</x>,<y>6</y></place><!--5,6--><?at 5,6?><word>here</word></r>"#;
    let request = format!(
        r#"<Request xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" ReturnPolicyIdList="false" CombinedDecision="false"><Attributes Category="{subject}"><Content>{content}</Content></Attributes></Request>"#
    );
    let ask = |version: &str, path: &str| {
        let pdp = build(version, path).unwrap_or_else(|error| panic!("{path}: {error}"));
        let outcome = pdp.respond_to_xml(&request).unwrap().single().unwrap();
        if outcome.decision == Decision::Indeterminate { Err(outcome.status.code) } else { Ok(outcome.decision) }
    };
    for version in [ONE, TWO] {
        for path in
            ["//place", "//place[last()]", "//place[@n + 0 = 2]", "//@at", "//comment()", "//processing-instruction()"]
        {
            assert_eq!(ask(version, path), Ok(Decision::Permit), "{version} {path}");
        }
        assert_eq!(ask(version, "//place[1] | //place[1]/text()"), Ok(Decision::NotApplicable), "{version}");
        assert_eq!(ask(version, "//place | //word"), Err(StatusCode::ProcessingError), "{version}");
        assert_eq!(ask(version, "//none"), Err(StatusCode::MissingAttribute), "{version}");
        // These expressions return no nodes, although the text of the first two is
        // a valid point.
        for path in ["'5,6'", "string(//place[2])", "count(//place)", "//place = '5,6'"] {
            refused(build(version, path), LoadErrorKind::Unsupported, "");
        }
    }
    refused(build(TWO, "//place/string()"), LoadErrorKind::Unsupported, "");
    assert_eq!(ask(TWO, "data(//place[2])"), Err(StatusCode::SyntaxError));
}

/// JSON Profile, 3.3: a value of a custom type is a string with the identifier of
/// its type, and the type is never inferred.
#[cfg(feature = "json")]
#[test]
fn a_type_has_its_place_in_json() {
    let pdp = load(&call("point-is-in", &[&literal("5,6"), &places(false)])).unwrap();
    let ask = |members: &str| {
        let subject = category::SUBJECT;
        let attribute = format!(r#"{{"AttributeId":"place","IncludeInResult":true,{members}}}"#);
        let json = format!(r#"{{"Request":{{"Category":[{{"CategoryId":"{subject}","Attribute":[{attribute}]}}]}}}}"#);
        (pdp.respond_to_json(&json).unwrap(), json)
    };
    let typed = |value: &str| ask(&format!(r#""DataType":"{POINT}","Value":{value}"#));
    for value in [r#""5, 6""#, r#"["0,0"," 5,6"]"#] {
        let (response, json) = typed(value);
        assert_eq!(response.results[0].decision, Decision::Permit, "{:?}", response.results[0].status);
        let written = response.to_json().unwrap();
        let end = if value.starts_with('[') { r#"["0,0","5,6"]"# } else { r#"["5,6"]"# };
        assert!(written.contains(&format!(r#""DataType":"{POINT}","Value":{end}"#)), "{written}");
        let request = pdp.request_from_json(&json).unwrap();
        assert_eq!(request.groups[0].attributes[0].data_type(), point());
        assert!(Request::from_json(&json, pdp.request_limits()).unwrap_err().message.contains("is not known"));
    }
    assert_eq!(ask(r#""Value":"5,6""#).0.results[0].decision, Decision::NotApplicable, "a string");
    let wrong = |found: (xacml_rust::Response, String), code: StatusCode, part: &str| {
        let outcome = found.0.single().unwrap();
        assert_eq!((outcome.decision, outcome.status.code), (Decision::Indeterminate, code));
        assert!(outcome.status.message.contains(part), "{:?}", outcome.status);
    };
    for value in ["5", "5.6", "true", r#"["5,6",5]"#] {
        wrong(typed(value), StatusCode::SyntaxError, "needs a string");
    }
    wrong(typed(r#"{"XPath":"/"}"#), StatusCode::SyntaxError, "an object");
    wrong(typed("[]"), StatusCode::SyntaxError, "no value");
    wrong(typed(r#""5""#), StatusCode::SyntaxError, "point: no comma");
    wrong(ask(r#""DataType":"point","Value":"5,6""#), StatusCode::ProcessingError, "is not known");
}

/// Names in a policy or request that this PDP doesn't have.
#[test]
fn a_type_or_function_that_was_not_added_is_unknown() {
    let xml = policy("p", "deny-overrides", &rule("Permit", &call("point-is-in", &[&literal("1,1"), &places(false)])));
    refused(Pdp::builder().root(&*xml).build(), LoadErrorKind::Unsupported, "is not known");
    let plain = Pdp::builder().root(policy("p", "deny-overrides", &rule("Permit", ""))).build().unwrap();
    let request = format!(
        r#"<Request xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" ReturnPolicyIdList="false" CombinedDecision="false"><Attributes Category="c"><Attribute AttributeId="a" IncludeInResult="false">{}</Attribute></Attributes></Request>"#,
        literal("1,1")
    );
    let outcome = plain.respond_to_xml(&request).unwrap().single().unwrap();
    assert_eq!((outcome.decision, outcome.status.code), (Decision::Indeterminate, StatusCode::ProcessingError));
    assert!(outcome.status.message.contains("the data type \"urn:example:data-type:point\" is not known"));
    let whole = Request::from_xml(&request, plain.request_limits());
    assert_eq!(whole.unwrap_err(), outcome.status);
}

/// A request built in Rust can have a value of a type that the PDP doesn't have, even
/// if the PDP has a type with the same identifier. This happens in a program that
/// uses two versions of one crate. It can't happen with a document, which only names
/// the identifier. If the value were only treated as missing, a rule that denies
/// because of it wouldn't apply.
#[test]
fn a_value_of_a_type_that_the_pdp_does_not_have_is_no_missing_one() {
    let deny = over(&format!("{V3}any-of"), &uri("near"), &[&literal("1,1"), &places(false)]);
    let known = builder().root(policy("p", "permit-unless-deny", &rule("Deny", &deny))).build().unwrap();
    let plain = Pdp::builder().root(policy("p", "deny-overrides", &rule("Permit", ""))).build().unwrap();
    assert_eq!(known.decide(&at(&[Point(1, 1)])).unwrap().decision, Decision::Deny);
    assert_eq!(known.decide(&at(&[Point(90, 1)])).unwrap().decision, Decision::Permit);

    let refused = |pdp: &Pdp, request: &Request| {
        let outcome = pdp.decide(request).unwrap();
        assert_eq!((outcome.decision, outcome.status.code), (Decision::Indeterminate, StatusCode::ProcessingError));
        let expected = "the request has a value of the type \"urn:example:data-type:point\"";
        assert!(outcome.status.message.contains(expected), "{:?}", outcome.status);
        let responded = pdp.respond(request).unwrap().single().unwrap();
        assert_eq!((responded.decision, responded.status), (outcome.decision, outcome.status));
    };
    let impostor = || Request::new().with(category::SUBJECT, "place", [Value::custom(Impostor)]);
    refused(&known, &impostor());
    refused(&plain, &at(&[Point(1, 1)]));
    // The result is the same with other values in the request, and with a value
    // that no policy uses.
    refused(&known, &impostor().with(category::SUBJECT, "place", [Value::custom(Point(90, 1))]));
    refused(&known, &at(&[Point(90, 1)]).with("urn:example:other", "unheard-of", [Value::custom(Impostor)]));

    // If the request is for several decisions, only the ones that have the value
    // fail.
    let mut request = at(&[Point(90, 1)]);
    for resource in [Value::custom(Impostor), Value::custom(Point(1, 1))] {
        request.groups.extend(Request::new().with(category::RESOURCE, "near", [resource]).groups);
    }
    let decisions = |request: &Request| {
        let response = known.respond(request).unwrap();
        response.results.iter().map(|one| one.decision).collect::<Vec<_>>()
    };
    assert_eq!(decisions(&request), [Decision::Indeterminate, Decision::Permit]);
    request.combined_decision = true;
    assert_eq!(decisions(&request), [Decision::Indeterminate]);
}

#[test]
fn no_identifier_has_two_meanings() {
    #[derive(PartialEq)]
    struct Named<const N: usize>;
    impl<const N: usize> fmt::Display for Named<N> {
        fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
            Ok(())
        }
    }
    impl<const N: usize> CustomDataType for Named<N> {
        const IDENTIFIER: &'static str = [
            // The type of an XPath expression, a type from a future version of
            // XACML, and an unrelated type.
            "urn:oasis:names:tc:xacml:3.0:data-type:xpathExpression",
            "urn:oasis:names:tc:xacml:4.0:data-type:point",
            "urn:example:zero",
            "http://www.w3.org/2001/XMLSchema#string",
            "http://www.w3.org/TR/2002/WD-xquery-operators-20020816#dayTimeDuration",
            "",
            "urn:example:a b",
            "urn:example:one",
            "urn:example:two",
            "urn:example:three",
            ":four",
            "urn:example:five",
        ][N];
        const FUNCTION_PREFIX: &'static str = [
            "urn:x",
            "urn:y",
            "urn:oasis:names:tc:xacml:3.0:function:point",
            "urn:a",
            "urn:b",
            "urn:c",
            "urn:d",
            "urn:oasis:names:tc:xacml:1.0:function:string",
            "urn:example:function:point",
            "",
            "urn:e",
            "5:function",
        ][N];
        fn parse(_: &str) -> Result<Self, InvalidValue> {
            Ok(Named)
        }
    }
    let root = || builder().root(policy("p", "deny-overrides", &rule("Permit", "")));
    assert!(root().build().is_ok());
    let kind = LoadErrorKind::Extension;
    refused(root().data_type::<Point>().build(), kind, "data-type:point\" is already defined");
    refused(root().data_type::<Impostor>().build(), kind, "data-type:point\" is already defined");
    let of_xacml = "begins with \"urn:oasis:names:tc:xacml:\"";
    refused(root().data_type::<Named<0>>().build(), kind, of_xacml);
    refused(root().data_type::<Named<1>>().build(), kind, of_xacml);
    refused(root().data_type::<Named<2>>().build(), kind, of_xacml);
    refused(root().data_type::<Named<3>>().build(), kind, "XMLSchema#string\" is already defined");
    refused(root().data_type::<Named<4>>().build(), kind, "dayTimeDuration\" is already defined");
    refused(root().data_type::<Named<5>>().build(), kind, "that are absolute URIs");
    refused(root().data_type::<Named<6>>().build(), kind, "that are absolute URIs");
    refused(root().data_type::<Named<7>>().build(), kind, of_xacml);
    refused(root().data_type::<Named<8>>().build(), kind, "point-equal\" is already defined");
    refused(root().data_type::<Named<9>>().build(), kind, "that are absolute URIs");
    refused(root().data_type::<Named<10>>().build(), kind, "that are absolute URIs");
    refused(root().data_type::<Named<11>>().build(), kind, "that are absolute URIs");

    let named =
        |identifier: &str| Own { identifier: identifier.into(), ..own("", [], DataType::Boolean, |_| Ok(true.into())) };
    // The last-but-one is in no version of XACML yet. If a later version defines
    // such a function, a policy that uses it must not get a custom function in its
    // place.
    for name in ["1.0:function:string-equal", "3.0:function:any-of", "3.0:function:not-in-xacml", ""] {
        refused(root().function(named(&format!("urn:oasis:names:tc:xacml:{name}"))).build(), kind, of_xacml);
    }
    for identifier in [uri("near"), uri("point-equal"), uri("point-bag")] {
        refused(root().function(named(&identifier)).build(), kind, "is already defined");
    }
    for identifier in [
        "",
        "integer",
        "a b",
        " urn:a",
        "urn:a\n",
        ":a",
        "1a:b",
        "-a:b",
        "a_b:c",
        "a/b:c",
        "a%62:c",
        "\u{e9}:a",
        "a\u{e9}:b",
    ] {
        refused(root().function(named(identifier)).build(), kind, "it is no absolute URI");
    }
    // Every scheme of RFC 3986, 3.1.
    for identifier in ["a:b", "URN:a", "a+b-c.1:d", "http://a.example/b", "urn:caf\u{e9}"] {
        assert!(root().function(named(identifier)).build().is_ok(), "{identifier}");
    }
    let needs = || own("needs", [one(DataType::of::<Impostor>())], DataType::Boolean, |_| Ok(true.into()));
    refused(root().function(needs()).build(), kind, "needs the data type");
    // Other OASIS standards have similar identifiers, which are allowed.
    assert!(root().function(named("urn:oasis:names:tc:SAML:2.0:function:equal")).build().is_ok());
}

/// A panic isn't caught and gives no decision. The PDP and the request can still be
/// used afterward.
#[test]
fn a_panic_goes_through_and_the_pdp_goes_on() {
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = calls.clone();
    let function = own("panics-once", [one(DataType::String)], DataType::Boolean, move |_| {
        assert!(counted.fetch_add(1, Ordering::Relaxed) > 0, "the first call");
        Ok(true.into())
    });
    let condition = call("panics-once", &[&apply("string-one-and-only", &[&subject("name", true)])]);
    let xml = policy("p", "permit-unless-deny", &rule("Deny", &condition));
    let pdp = builder().function(function).root(xml).build().unwrap();
    let request = Request::new().with(category::SUBJECT, "name", [Value::string("ada")]);
    assert!(catch_unwind(AssertUnwindSafe(|| pdp.decide(&request))).is_err());
    assert_eq!(pdp.decide(&request).unwrap().decision, Decision::Deny);
    assert_eq!(calls.load(Ordering::Relaxed), 2);
}

/// A call costs steps in proportion to the size of its arguments and result.
#[test]
fn a_call_takes_steps() {
    let steps = |condition: &str, request: &Request| {
        let function = |name, body: fn(&str) -> String| {
            own(name, [one(DataType::String)], DataType::String, move |arguments| {
                Ok(body(arguments.string(0)?).as_str().into())
            })
        };
        let xml = policy("p", "deny-overrides", &rule("Permit", &apply("string-equal", &[condition, &string("x")])));
        let builder =
            builder().function(function("same", |_| "x".into())).function(function("long", |_| "y".repeat(40_000)));
        builder.root(xml).build().unwrap().decide(request).unwrap().steps
    };
    let name = apply("string-one-and-only", &[&subject("name", true)]);
    let named = |length: usize| Request::new().with(category::SUBJECT, "name", [Value::string(&"a".repeat(length))]);
    let (short, long) = (steps(&call("same", &[&name]), &named(10)), steps(&call("same", &[&name]), &named(160_000)));
    assert!((10_000..10_100).contains(&(long - short)), "{short} {long}");
    let gives = steps(&call("long", &[&name]), &named(10));
    assert!((10_000..10_200).contains(&(gives - short)), "{short} {gives}");

    // Each call of the function for a pair of values costs steps. These bags have
    // enough pairs to use up the budget.
    let near = over("any-of-all", &uri("near"), &[&places(false), &places(false)]);
    let far: Vec<Point> = (0..200).map(|index| Point(index * 100, 0)).collect();
    let xml = policy("p", "deny-overrides", &rule("Permit", &near));
    let pdp = builder().root(xml).budget(100_000).build().unwrap();
    assert_eq!(pdp.decide(&at(&far)).unwrap_err().limit, 100_000);
}

#[test]
fn a_pdp_with_functions_goes_between_threads() {
    let near = over(&format!("{V3}any-of"), &uri("near"), &[&literal("1,1"), &places(false)]);
    let pdp = load(&near).unwrap();
    std::thread::scope(|scope| {
        for x in [5, 50] {
            let pdp = &pdp;
            scope.spawn(move || {
                let expected = if x == 5 { Decision::Permit } else { Decision::NotApplicable };
                (0..100).for_each(|_| assert_eq!(pdp.decide(&at(&[Point(x, 1)])).unwrap().decision, expected));
            });
        }
    });
}

/// A provider that returns a policy for another place at each load.
#[derive(Default)]
struct Moving(AtomicUsize);

impl PolicyProvider for Moving {
    fn roots(&self, _: &Limits) -> Result<Vec<ProvidedPolicy>, LookupError> {
        let x = self.0.fetch_add(1, Ordering::Relaxed);
        let same = over(
            &format!("{V3}any-of"),
            "urn:example:function:point-equal",
            &[&call("mirrored", &[&literal(&format!("1,{x}"))]), &places(true)],
        );
        Ok(vec![policy("p", "deny-overrides", &rule("Permit", &same)).into()])
    }

    fn policy(&self, _: &PolicyReference) -> Result<Option<ProvidedPolicy>, LookupError> {
        Ok(None)
    }
}

#[test]
fn functions_and_types_stay_after_a_reload() {
    let pdp = ReloadablePdp::new(builder().policy_provider(Moving::default())).unwrap();
    for x in 0..5 {
        let current = pdp.current();
        for place in 0..5 {
            let expected = if place == x { Decision::Permit } else { Decision::NotApplicable };
            assert_eq!(current.decide(&at(&[Point(place, 1)])).unwrap().decision, expected, "{place} after {x}");
        }
        let text = format!(
            r#"<Request xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" CombinedDecision="false"
                ReturnPolicyIdList="false"><Attributes Category="{}"><Attribute AttributeId="place"
                IncludeInResult="false">{}</Attribute></Attributes></Request>"#,
            category::SUBJECT,
            literal(&format!("{x}, 1")),
        );
        let request = current.request_from_xml(&text).unwrap();
        assert_eq!(current.decide(&request).unwrap().decision, Decision::Permit);
        pdp.reload().unwrap();
    }
}
