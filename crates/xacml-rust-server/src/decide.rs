//! From the body of a request to the body of a response.
//!
//! What fails is an `Indeterminate` that is written like any other response, so
//! nothing here can be read as a `Permit`.

use std::sync::Arc;

use hyper::StatusCode;
use xacml_rust::{InvalidValue, Pdp, PolicyName, Request, Response, Status, StatusCode as XacmlCode, Text};

use crate::audit::{About, Audit};
use crate::media::Format;

/// What came of a request.
pub(crate) struct Decided {
    /// 400 if the body isn't a valid XACML request, and 200 for all others
    /// (REST Profile, sections 2.2.2 and 4.2.3).
    pub status: StatusCode,
    pub response: Response,
    /// The policies that applied, for each result, if `list_policies` was given.
    pub policies: Vec<Vec<Arc<PolicyName>>>,
    /// What each result is about, if `audit` was given.
    pub about: Vec<About>,
}

/// Evaluates a request. With `list_policies` the policies that applied are
/// found for a request that doesn't ask for them, and not put in its response.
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
        // One over a limit, or with a feature that isn't supported, can be valid.
        Err(error) => return failed(StatusCode::OK, error.code, error.message),
    };
    let asks_for_policies = request.return_policy_ids;
    request.return_policy_ids |= list_policies;
    // The request is valid, so the profile wants 200 and a XACML response. Core
    // spec B.8 has `processing-error` for an evaluation that failed.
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

/// Whether the XML declaration names another encoding than UTF-8, in which every
/// request is read. Whoever goes by the declaration would read other characters.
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
        // It can't have a double that isn't finite.
        Format::Json => response.to_json(),
    }
}

/// Writes the response, or an `Indeterminate` that takes its place if it's over
/// `most` bytes or can't be written.
pub(crate) fn body(decided: &mut Decided, format: Format, most: usize) -> Result<String, InvalidValue> {
    match write(&decided.response, format) {
        Ok(text) if text.len() <= most => Ok(text),
        _ => {
            let message = "the response can't be written, or is over the limit";
            decided.response = Response::indeterminate(XacmlCode::ProcessingError, message);
            decided.policies.clear();
            // Of several, it's about none.
            if decided.about.len() > 1 {
                decided.about.clear();
            }
            write(&decided.response, format)
        }
    }
}
