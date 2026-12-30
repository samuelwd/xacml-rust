//! Turns the body of a request into the body of a response.
//!
//! Every failure becomes an `Indeterminate` that is written like any other
//! response, so a failure can't be read as a `Permit`.

use std::sync::Arc;

use hyper::StatusCode;
use xacml_rust::{InvalidValue, Pdp, PolicyName, Request, Response, Status, StatusCode as XacmlCode, Text};

use crate::audit::{About, Audit};
use crate::media::Format;

/// The result of a request.
pub(crate) struct Decided {
    /// 400 for encoding or request syntax errors, and 200 for other outcomes,
    /// including processing errors (REST Profile, sections 2.2.2 and 4.2.3).
    pub status: StatusCode,
    pub response: Response,
    /// The policies that applied to each result, if `list_policies` was set.
    pub policies: Vec<Vec<Arc<PolicyName>>>,
    /// The data about each result for the audit log, if `audit` was given.
    pub about: Vec<About>,
}

/// Evaluates a request. With `list_policies`, also collects the policies that
/// applied, even if the request doesn't ask for them. The response has them only
/// if the request asks.
pub(crate) fn decide(pdp: &Pdp, body: &[u8], format: Format, list_policies: bool, audit: Option<&Audit>) -> Decided {
    let failed = |status, code, message: Text| Decided {
        status,
        response: Response::indeterminate(code, message),
        policies: Vec::new(),
        about: Vec::new(),
    };
    let Ok(text) = std::str::from_utf8(body) else {
        return failed(StatusCode::BAD_REQUEST, XacmlCode::SyntaxError, "the request isn't valid UTF-8".into());
    };
    if format == Format::Xml && declares_another_encoding(text) {
        let message = "the request declares another encoding than UTF-8";
        return failed(StatusCode::BAD_REQUEST, XacmlCode::SyntaxError, message.into());
    }
    let mut request = match read(pdp, text, format) {
        Ok(request) => request,
        Err(error) if error.code == XacmlCode::SyntaxError => {
            return failed(StatusCode::BAD_REQUEST, error.code, error.message);
        }
        // A request that is over a limit or uses an unsupported feature can still
        // be valid.
        Err(error) => return failed(StatusCode::OK, error.code, error.message),
    };
    let asks_for_policies = request.return_policy_ids;
    request.return_policy_ids |= list_policies;
    // The request is valid, so the REST Profile requires status 200 and a XACML
    // response. Core spec B.8 defines `processing-error` for an evaluation that
    // failed.
    let mut about = Vec::new();
    let result = match audit {
        None => pdp.respond(&request),
        Some(audit) => {
            let mut room = audit.room();
            pdp.respond_with(&request, |_, requests| about.push(audit.about_all(requests, &mut room)))
        }
    };
    let mut response = result.unwrap_or_else(|stopped| {
        about.extend(audit.map(|audit| audit.about_request(&request, &mut audit.room())));
        Response::indeterminate(XacmlCode::ProcessingError, stopped.to_string())
    });
    let mut policies = Vec::new();
    if list_policies {
        policies.extend(response.results.iter().map(|result| result.policies.clone()));
    }
    if !asks_for_policies {
        response.results.iter_mut().for_each(|result| result.policies.clear());
    }
    Decided { status: StatusCode::OK, response, policies, about }
}

fn read(pdp: &Pdp, text: &str, format: Format) -> Result<Request, Status> {
    match format {
        Format::Xml => pdp.request_from_xml(text),
        Format::Json => pdp.request_from_json(text),
    }
}

/// Returns whether the XML declaration names an encoding other than UTF-8. The
/// server reads every request as UTF-8, so a program that follows the declaration
/// would read different characters.
fn declares_another_encoding(text: &str) -> bool {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let declaration = text
        .strip_prefix("<?xml")
        .filter(|rest| rest.starts_with(|first: char| first.is_ascii_whitespace()))
        .and_then(|rest| rest.split_once("?>"));
    let Some((_, encoding)) = declaration.and_then(|(inside, _)| inside.split_once("encoding")) else { return false };
    let quoted = encoding.trim_start().strip_prefix('=').map(str::trim_start).unwrap_or_default();
    let name = quoted.get(1..).and_then(|rest| rest.split(['"', '\'']).next()).unwrap_or_default();
    !name.eq_ignore_ascii_case("UTF-8")
}

fn write(response: &Response, format: Format) -> Result<String, InvalidValue> {
    match format {
        Format::Xml => response.to_xml(),
        // JSON rejects nonfinite doubles and negative zero (JSON Profile 3.3.4).
        Format::Json => response.to_json(),
    }
}

/// Writes the response. If the text is over `most` bytes or can't be written,
/// replaces the response with an `Indeterminate`.
pub(crate) fn body(decided: &mut Decided, format: Format, most: usize) -> Result<String, InvalidValue> {
    match write(&decided.response, format) {
        Ok(text) if text.len() <= most => Ok(text),
        _ => {
            let message = "the response can't be written, or is over the limit";
            decided.response = Response::indeterminate(XacmlCode::ProcessingError, message);
            decided.policies.clear();
            // One `Indeterminate` replaces several results, so the data of no
            // single result fits it.
            if decided.about.len() > 1 {
                decided.about.clear();
            }
            write(&decided.response, format)
        }
    }
}
