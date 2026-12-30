//! The result of a decision, and its XML form (core spec 5.47 to 5.58).

use std::fmt::{self, Write as _};
use std::sync::Arc;

use crate::error::{InvalidValue, Status, StatusCode};
use crate::model::PolicyName;
use crate::request::Attributes;
use crate::text::Text;
use crate::value::Value;
use crate::xml::{XACML, escape, is_xml};

/// The decision for a request (section 5.53). Grant access only for `Permit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Decision {
    /// Access is permitted if you can enforce every obligation.
    Permit,
    /// Access is denied.
    Deny,
    /// The evaluation failed. See [`Outcome::status`].
    Indeterminate,
    /// No policy applies to the request.
    NotApplicable,
}

impl Decision {
    /// Returns the XACML name, such as `Permit`.
    pub fn name(self) -> &'static str {
        match self {
            Decision::Permit => "Permit",
            Decision::Deny => "Deny",
            Decision::Indeterminate => "Indeterminate",
            Decision::NotApplicable => "NotApplicable",
        }
    }
}

/// An argument of an obligation or advice (section 5.36).
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct AttributeAssignment {
    /// The `AttributeId`.
    pub id: Text,
    /// The `Category`, if the policy sets it.
    pub category: Option<Text>,
    /// The `Issuer`, if the policy sets it.
    pub issuer: Option<Text>,
    /// The value. An expression that returns several values becomes several
    /// assignments with the same ID.
    pub value: Value,
}

/// An obligation or advice (sections 5.34 and 5.35).
///
/// [`Outcome::obligations`] must be enforced. [`Outcome::advice`] can be ignored.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct Duty {
    /// The `ObligationId` or `AdviceId`.
    pub id: Text,
    /// The arguments.
    pub assignments: Vec<AttributeAssignment>,
}

/// The result of one decision.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Outcome {
    /// The decision. Grant access only for [`Decision::Permit`].
    pub decision: Decision,
    /// The error for [`Decision::Indeterminate`]. The code is
    /// [`StatusCode::Ok`] for every other decision.
    pub status: Status,
    /// The obligations to enforce with the decision. Deny access if you don't
    /// recognize one or can't enforce it (section 7.18).
    pub obligations: Vec<Duty>,
    /// The advice, which you can ignore.
    pub advice: Vec<Duty>,
    /// The request attributes with
    /// [`include_in_result`](crate::Attribute::include_in_result) set. Always
    /// empty for a combined decision.
    pub attributes: Vec<Attributes>,
    /// The policies that applied, if
    /// [`return_policy_ids`](crate::Request::return_policy_ids) is set. The
    /// decision of each can differ from [`Outcome::decision`] (section 5.48).
    pub policies: Vec<Arc<PolicyName>>,
    /// The first error that a combining algorithm covered, if any.
    ///
    /// It's `Some` if at least one rule, policy, or policy set was evaluated to
    /// `Indeterminate`, and [`Outcome::decision`] still isn't
    /// [`Decision::Indeterminate`]. For example, `permit-unless-deny` returns
    /// `Permit` when a `Deny` rule fails. The decision itself doesn't depend on
    /// this field. For [`Decision::Indeterminate`] it's `None`, because
    /// [`Outcome::status`] has the error. If several failed, it's the error of the
    /// rule or policy that became `Indeterminate` first, which isn't always the
    /// first error inside that rule or policy.
    ///
    /// To deny access after any such error, check this field in addition to the
    /// decision. It doesn't report:
    ///
    /// - Rules and policies that the algorithm didn't reach. `permit-overrides`,
    ///   `deny-unless-permit`, and `first-applicable` stop at the first `Permit`.
    ///   The rules after it aren't evaluated, so their errors aren't found, and the
    ///   order of the rules decides whether this field is `Some`. `deny-overrides`,
    ///   `permit-unless-deny`, and `first-applicable` stop at the first `Deny` in
    ///   the same way.
    /// - An error inside a target or condition whose result is the same without it,
    ///   such as one argument of `or` that fails when another is true. The same
    ///   applies to the target of a policy that fails when no rule of the policy
    ///   applies.
    ///
    /// The [guide](https://github.com/samuelwd/xacml-rust/blob/main/docs/guide.md#deny-access-after-any-error)
    /// lists the algorithms for which a `Permit` means that every rule was tried.
    /// [`Response::to_xml`] and the JSON format don't include this field.
    ///
    /// # Examples
    ///
    /// ```
    /// use xacml_rust::{Decision, Pdp, Request};
    ///
    /// // A Deny rule that needs the attribute `suspended`.
    /// let pdp = Pdp::builder().root(r#"
    ///     <Policy xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" PolicyId="p" Version="1.0"
    ///         RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:permit-unless-deny">
    ///       <Target/>
    ///       <Rule RuleId="suspended" Effect="Deny"><Target><AnyOf><AllOf>
    ///         <Match MatchId="urn:oasis:names:tc:xacml:1.0:function:string-equal">
    ///           <AttributeValue DataType="http://www.w3.org/2001/XMLSchema#string">yes</AttributeValue>
    ///           <AttributeDesignator AttributeId="suspended" MustBePresent="true"
    ///             Category="urn:oasis:names:tc:xacml:1.0:subject-category:access-subject"
    ///             DataType="http://www.w3.org/2001/XMLSchema#string"/>
    ///         </Match>
    ///       </AllOf></AnyOf></Target></Rule>
    ///     </Policy>"#).build()?;
    /// let outcome = pdp.decide(&Request::new())?;
    /// assert_eq!(outcome.decision, Decision::Permit);
    ///
    /// let is_granted = outcome.is_unconditional_permit() && outcome.covered_error.is_none();
    /// assert!(!is_granted);
    /// let missing = outcome.covered_error.unwrap().missing.unwrap();
    /// assert_eq!(missing.id, "suspended");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub covered_error: Option<Status>,
    /// The number of steps that the evaluation took. It doesn't count rules and
    /// policies that an index skipped, or the work to split a request into
    /// several decisions.
    pub steps: u64,
}

impl Outcome {
    /// Returns `true` for a [`Decision::Permit`] with no obligations.
    ///
    /// Use this if you don't enforce obligations. A PEP must deny access if it
    /// doesn't recognize an obligation or can't enforce it (section 7.2.1).
    ///
    /// This method doesn't check [`Outcome::covered_error`].
    pub fn is_unconditional_permit(&self) -> bool {
        self.decision == Decision::Permit && self.obligations.is_empty()
    }

    pub(crate) fn indeterminate(status: Status) -> Self {
        Outcome {
            decision: Decision::Indeterminate,
            status,
            obligations: Vec::new(),
            advice: Vec::new(),
            attributes: Vec::new(),
            policies: Vec::new(),
            covered_error: None,
            steps: 0,
        }
    }
}

/// The response to a request, with one result for each decision.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Response {
    /// The results, in the order of the request. There is at least one.
    pub results: Vec<Outcome>,
}

/// The error returned by [`Response::single`] if there isn't exactly one result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct NotOneResult {
    /// The number of results.
    pub count: usize,
}

impl fmt::Display for NotOneResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "one decision was expected, and the request asked for {}", self.count)
    }
}

impl std::error::Error for NotOneResult {}

impl Response {
    /// Creates a response with one [`Decision::Indeterminate`] result.
    ///
    /// Use it to serialize an error for which the PDP returns no `Response`: a
    /// [`Status`] of [`Request::from_xml`](crate::Request::from_xml), or
    /// [`BudgetExceeded`](crate::BudgetExceeded).
    ///
    /// # Examples
    ///
    /// ```
    /// use xacml_rust::{Limits, Request, Response};
    ///
    /// let error = Request::from_xml("not XML", &Limits::requests()).unwrap_err();
    /// let response = Response::indeterminate(error.code, error.message);
    /// assert!(response.to_xml()?.contains("<Decision>Indeterminate</Decision>"));
    /// # Ok::<(), xacml_rust::InvalidValue>(())
    /// ```
    pub fn indeterminate(code: StatusCode, message: impl Into<Text>) -> Self {
        Response { results: vec![Outcome::indeterminate(Status::new(code, message))] }
    }

    /// Returns the result of a response that must have exactly one.
    ///
    /// The client that writes the request chooses how many decisions it asks for.
    /// Don't use the first of several results: it can be a `Permit` when others
    /// aren't.
    ///
    /// # Errors
    ///
    /// Returns [`NotOneResult`] if there isn't exactly one result. Deny access.
    pub fn single(mut self) -> Result<Outcome, NotOneResult> {
        match (self.results.len(), self.results.pop()) {
            (1, Some(outcome)) => Ok(outcome),
            (count, _) => Err(NotOneResult { count }),
        }
    }

    /// Serializes the response as a XACML `<Response>` document.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidValue`] if:
    ///
    /// - The document would be longer than 16 MiB. A request can ask for many
    ///   results that each repeat its attributes.
    /// - A value created in Rust has a character that XML doesn't allow, such as
    ///   U+0001
    pub fn to_xml(&self) -> Result<String, InvalidValue> {
        let mut out = Writer::default();
        let _ = writeln!(out, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Response xmlns=\"{XACML}\">");
        for result in &self.results {
            write_result(result, &mut out);
            if out.is_too_long {
                break;
            }
        }
        out.push("</Response>\n");
        let out = out.finish()?;
        match out.chars().find(|character| !is_xml(*character)) {
            Some(wrong) => {
                Err(InvalidValue::new(format!("the response has the character {wrong:?}, which XML cannot hold")))
            }
            None => Ok(out),
        }
    }
}

/// Maximum length of a response document, in bytes. A short request can ask for
/// many results that each repeat the same long data.
const LONGEST: usize = 16 << 20;

/// Collects the text of a document. If the document becomes too long, further
/// text is ignored.
#[derive(Default)]
pub(crate) struct Writer {
    text: String,
    pub is_too_long: bool,
}

impl Writer {
    pub fn finish(self) -> Result<String, InvalidValue> {
        match self.is_too_long {
            true => Err(InvalidValue::new(format!("the response is longer than {LONGEST} bytes"))),
            false => Ok(self.text),
        }
    }

    pub fn push(&mut self, text: &str) {
        self.is_too_long |= self.text.len() + text.len() > LONGEST;
        if !self.is_too_long {
            self.text.push_str(text);
        }
    }

    fn escape(&mut self, text: &str) {
        escape(text, |piece| self.push(piece));
    }
}

impl fmt::Write for Writer {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.push(text);
        Ok(())
    }
}

/// Writes ` name="value"`.
fn attribute(name: &str, value: &str, out: &mut Writer) {
    out.push(" ");
    out.push(name);
    out.push("=\"");
    out.escape(value);
    out.push("\"");
}

fn write_result(result: &Outcome, out: &mut Writer) {
    // Writing to a `Writer` never returns an error.
    let _ = write!(out, "  <Result>\n    <Decision>{}</Decision>\n    <Status><StatusCode", result.decision.name());
    attribute("Value", result.status.code.uri(), out);
    out.push("/>");
    if !result.status.message.is_empty() {
        out.push("<StatusMessage>");
        // The message is only for people to read. A character that XML doesn't
        // allow must not make the rest of the response unreadable.
        let message: String = result
            .status
            .message
            .chars()
            .map(|one| if is_xml(one) { one } else { char::REPLACEMENT_CHARACTER })
            .collect();
        out.escape(&message);
        out.push("</StatusMessage>");
    }
    if let Some(missing) = &result.status.missing {
        out.push("<StatusDetail><MissingAttributeDetail");
        attribute("Category", &missing.category, out);
        attribute("AttributeId", &missing.id, out);
        attribute("DataType", missing.data_type.uri(), out);
        if let Some(issuer) = &missing.issuer {
            attribute("Issuer", issuer, out);
        }
        out.push("/></StatusDetail>");
    }
    out.push("</Status>\n");
    write_duties(&result.obligations, ["Obligations", "Obligation", "ObligationId"], out);
    write_duties(&result.advice, ["AssociatedAdvice", "Advice", "AdviceId"], out);
    for group in &result.attributes {
        write_attributes(group, out);
    }
    if !result.policies.is_empty() {
        out.push("    <PolicyIdentifierList>\n");
        // The schema puts policies before policy sets.
        for (is_set, element) in [(false, "PolicyIdReference"), (true, "PolicySetIdReference")] {
            for policy in result.policies.iter().filter(|policy| policy.is_set == is_set) {
                let _ = write!(out, "      <{element}");
                attribute("Version", &policy.version, out);
                out.push(">");
                out.escape(&policy.id);
                let _ = writeln!(out, "</{element}>");
            }
        }
        out.push("    </PolicyIdentifierList>\n");
    }
    out.push("  </Result>\n");
}

/// Writes the data type, any other attributes that the value needs, and its
/// text. Doesn't write the closing tag.
fn write_value(value: &Value, out: &mut Writer) {
    attribute("DataType", value.data_type().uri(), out);
    if let Value::XPathExpression(path) = value {
        attribute("XPathCategory", &path.category, out);
        for (prefix, uri) in &path.namespaces {
            attribute(&format!("xmlns:{prefix}"), uri, out);
        }
    }
    out.push(">");
    out.escape(&value.to_string());
}

fn write_duties(duties: &[Duty], [list, element, id]: [&str; 3], out: &mut Writer) {
    if duties.is_empty() {
        return;
    }
    let _ = writeln!(out, "    <{list}>");
    for duty in duties {
        let _ = write!(out, "      <{element}");
        attribute(id, &duty.id, out);
        out.push(">\n");
        for assignment in &duty.assignments {
            out.push("        <AttributeAssignment");
            attribute("AttributeId", &assignment.id, out);
            if let Some(category) = &assignment.category {
                attribute("Category", category, out);
            }
            if let Some(issuer) = &assignment.issuer {
                attribute("Issuer", issuer, out);
            }
            write_value(&assignment.value, out);
            out.push("</AttributeAssignment>\n");
        }
        let _ = writeln!(out, "      </{element}>");
    }
    let _ = writeln!(out, "    </{list}>");
}

fn write_attributes(group: &Attributes, out: &mut Writer) {
    out.push("    <Attributes");
    attribute("Category", &group.category, out);
    if let Some(reference) = &group.reference {
        attribute("xml:id", reference, out);
    }
    out.push(">\n");
    for named in &group.attributes {
        out.push("      <Attribute");
        attribute("AttributeId", &named.id, out);
        if let Some(issuer) = &named.issuer {
            attribute("Issuer", issuer, out);
        }
        let _ = write!(out, " IncludeInResult=\"{}\">", named.include_in_result);
        for value in named.values() {
            out.push("<AttributeValue");
            write_value(value, out);
            out.push("</AttributeValue>");
        }
        out.push("</Attribute>\n");
    }
    out.push("    </Attributes>\n");
}
