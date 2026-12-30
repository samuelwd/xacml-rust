//! Writes a response in JSON (section 5 of the profile).

use super::is_supported;
use crate::error::InvalidValue;
use crate::request::Attributes;
use crate::response::{Duty, Outcome, Response, Writer};
use crate::value::Value;

impl Response {
    /// Serializes the response in the format of the
    /// [JSON Profile](https://docs.oasis-open.org/xacml/xacml-json-http/v1.1/os/xacml-json-http-v1.1-os.html).
    /// It needs the feature `json`.
    ///
    /// Categories and data types have their full identifiers, and every value has
    /// its `DataType`.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidValue`] if:
    ///
    /// - The document would be longer than 16 MiB. A request can ask for many
    ///   results that each repeat its attributes.
    /// - An `xs:double` is `NaN`, infinite, or negative zero, which the profile
    ///   doesn't support (section 3.3.4)
    ///
    /// # Examples
    ///
    /// ```
    /// use xacml_rust::{Pdp, Request};
    ///
    /// let pdp = Pdp::builder().root(include_str!("../../tests/data/team.xml")).build()?;
    /// let json = pdp.respond(&Request::new())?.to_json()?;
    /// assert_eq!(
    ///     json,
    ///     r#"{"Response":[{"Decision":"Deny","Status":{"StatusCode":{"Value":"urn:oasis:names:tc:xacml:1.0:status:ok"}}}]}"#
    /// );
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn to_json(&self) -> Result<String, InvalidValue> {
        let mut out = Json::default();
        out.object(|out| {
            out.name("Response");
            out.array(&self.results, write_result);
        });
        match out.wrong {
            Some(number) => {
                let number = Value::Double(number);
                Err(InvalidValue::new(format!("the response has the double {number}, which JSON cannot hold")))
            }
            None => out.out.finish(),
        }
    }
}

/// Writes a JSON document. Once the document is too long, nothing more is
/// added.
#[derive(Default)]
struct Json {
    out: Writer,
    /// Whether a comma is needed before the next member or element.
    is_next: bool,
    /// A double that the profile doesn't support, if there was one.
    wrong: Option<f64>,
}

impl Json {
    fn begin(&mut self, bracket: &str) {
        self.separate();
        self.out.push(bracket);
        self.is_next = false;
    }

    fn end(&mut self, bracket: &str) {
        self.out.push(bracket);
        self.is_next = true;
    }

    fn separate(&mut self) {
        if self.is_next {
            self.out.push(",");
        }
        self.is_next = true;
    }

    fn object(&mut self, members: impl FnOnce(&mut Self)) {
        self.begin("{");
        members(self);
        self.end("}");
    }

    fn array<T>(&mut self, items: impl IntoIterator<Item = T>, mut write: impl FnMut(T, &mut Self)) {
        self.begin("[");
        for item in items {
            if self.out.is_too_long {
                break;
            }
            write(item, self);
        }
        self.end("]");
    }

    fn name(&mut self, name: &str) {
        self.text(name);
        self.out.push(":");
        self.is_next = false;
    }

    /// Writes text that is already valid JSON.
    fn plain(&mut self, text: &str) {
        self.separate();
        self.out.push(text);
    }

    /// Writes a string. Quotation marks, backslashes, and control characters
    /// must be escaped (RFC 8259, 7).
    fn text(&mut self, text: &str) {
        self.separate();
        self.out.push("\"");
        let mut from = 0;
        for (at, byte) in text.bytes().enumerate() {
            let escaped = match byte {
                b'"' => "\\\"",
                b'\\' => "\\\\",
                b'\n' => "\\n",
                b'\r' => "\\r",
                b'\t' => "\\t",
                0..0x20 => &format!("\\u{byte:04x}"),
                _ => continue,
            };
            self.out.push(&text[from..at]);
            self.out.push(escaped);
            from = at + 1;
        }
        self.out.push(&text[from..]);
        self.out.push("\"");
    }

    fn member(&mut self, name: &str, text: &str) {
        self.name(name);
        self.text(text);
    }

    fn optional(&mut self, name: &str, text: Option<&str>) {
        if let Some(text) = text {
            self.member(name, text);
        }
    }

    /// Writes a value (3.3): a number or a Boolean as in JSON, an XPath
    /// expression as an object, and any other value as a string.
    fn value(&mut self, value: &Value) {
        match value {
            Value::Double(number) if !is_supported(*number) => {
                self.wrong = Some(*number);
                self.plain("null");
            }
            // The canonical form of a double always has a fraction, so it can't
            // be read as an integer.
            Value::Boolean(_) | Value::Integer(_) | Value::Double(_) => self.plain(&value.to_string()),
            Value::XPathExpression(path) => self.object(|out| {
                out.member("XPathCategory", &path.category);
                if !path.namespaces.is_empty() {
                    out.name("Namespaces");
                    out.array(&path.namespaces, |(prefix, uri), out| {
                        out.object(|out| {
                            out.member("Prefix", prefix);
                            out.member("Namespace", uri);
                        });
                    });
                }
                out.member("XPath", &path.text);
            }),
            _ => match value.as_text() {
                Some(text) => self.text(text),
                None => self.text(&value.to_string()),
            },
        }
    }
}

/// Writes a Result object (5.2.1).
fn write_result(result: &Outcome, out: &mut Json) {
    out.object(|out| {
        out.member("Decision", result.decision.name());
        out.name("Status");
        out.object(|out| write_status(result, out));
        write_duties("Obligations", &result.obligations, out);
        write_duties("AssociatedAdvice", &result.advice, out);
        if !result.attributes.is_empty() {
            out.name("Category");
            out.array(&result.attributes, write_category);
        }
        if !result.policies.is_empty() {
            out.name("PolicyIdentifierList");
            out.object(|out| {
                for (is_set, name) in [(false, "PolicyIdReference"), (true, "PolicySetIdReference")] {
                    let mut policies = result.policies.iter().filter(|policy| policy.is_set == is_set).peekable();
                    if policies.peek().is_some() {
                        out.name(name);
                        out.array(policies, |policy, out| {
                            out.object(|out| {
                                out.member("Id", &policy.id);
                                out.member("Version", &policy.version);
                            });
                        });
                    }
                }
            });
        }
    });
}

/// Writes the members of a Status object (5.2.2 to 5.2.4).
fn write_status(result: &Outcome, out: &mut Json) {
    let status = &result.status;
    if !status.message.is_empty() {
        out.member("StatusMessage", &status.message);
    }
    out.name("StatusCode");
    out.object(|out| out.member("Value", status.code.uri()));
    if let Some(missing) = &status.missing {
        out.name("StatusDetail");
        out.array([missing], |missing, out| {
            out.object(|out| {
                out.member("Category", &missing.category);
                out.member("AttributeId", &missing.id);
                out.member("DataType", missing.data_type.uri());
                out.optional("Issuer", missing.issuer.as_deref());
            });
        });
    }
}

/// Writes obligations or advice (5.2.5 and 5.2.6).
fn write_duties(name: &str, duties: &[Duty], out: &mut Json) {
    if duties.is_empty() {
        return;
    }
    out.name(name);
    out.array(duties, |duty, out| {
        out.object(|out| {
            out.member("Id", &duty.id);
            if duty.assignments.is_empty() {
                return;
            }
            out.name("AttributeAssignment");
            out.array(&duty.assignments, |assignment, out| {
                out.object(|out| {
                    out.member("AttributeId", &assignment.id);
                    out.optional("Category", assignment.category.as_deref());
                    out.optional("Issuer", assignment.issuer.as_deref());
                    out.member("DataType", assignment.value.data_type().uri());
                    out.name("Value");
                    out.value(&assignment.value);
                });
            });
        });
    });
}

/// Writes a Category object with its attributes (4.2.2 and 4.2.4). The format
/// is the same in a response as in a request (5.2.1).
fn write_category(group: &Attributes, out: &mut Json) {
    out.object(|out| {
        out.member("CategoryId", &group.category);
        out.optional("Id", group.reference.as_deref());
        out.name("Attribute");
        out.array(&group.attributes, |attribute, out| {
            out.object(|out| {
                out.member("AttributeId", &attribute.id);
                out.optional("Issuer", attribute.issuer.as_deref());
                if attribute.include_in_result {
                    out.name("IncludeInResult");
                    out.plain("true");
                }
                out.member("DataType", attribute.data_type().uri());
                out.name("Value");
                out.array(attribute.values(), |value, out| out.value(value));
            });
        });
    });
}
