//! Content negotiation (REST Profile, section 2.3.3).

use hyper::HeaderMap;
use hyper::header::{ACCEPT, CONTENT_ENCODING, CONTENT_TYPE};

/// The representation of a XACML request or response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Format {
    /// The XML format of XACML. RFC 7061 defines its media type.
    Xml,
    /// The format of the JSON Profile of XACML 3.0 Version 1.1.
    Json,
}

pub(crate) const UNSUPPORTED: &str =
    "The Content-Type must be application/xacml+xml or application/xacml+json. No decision was made.\n";
pub(crate) const NOT_ACCEPTABLE: &str =
    "A response is application/xacml+xml or application/xacml+json. No decision was made.\n";

const FORMATS: [Format; 2] = [Format::Xml, Format::Json];

impl Format {
    /// The media type without parameters.
    fn name(self) -> &'static str {
        match self {
            Format::Xml => "application/xacml+xml",
            Format::Json => "application/xacml+json",
        }
    }

    pub fn content_type(self) -> &'static str {
        match self {
            Format::Xml => "application/xacml+xml; version=3.0",
            Format::Json => "application/xacml+json; version=3.0",
        }
    }
}

/// Returns the format of a request body, or `None` if its media type or
/// encoding isn't supported.
pub(crate) fn of_request(headers: &HeaderMap) -> Option<Format> {
    let mut types = headers.get_all(CONTENT_TYPE).iter();
    let (Some(one), None) = (types.next(), types.next()) else { return None };
    let is_plain =
        headers.get_all(CONTENT_ENCODING).iter().all(|coding| coding.as_bytes().eq_ignore_ascii_case(b"identity"));
    let media = Media::read(one.to_str().ok()?)?;
    let is_ours = is_plain && media.is_ours;
    FORMATS.into_iter().find(|format| is_ours && media.name.eq_ignore_ascii_case(format.name()))
}

/// Returns the format for the response, or `None` if the client accepts
/// neither. If the client accepts both equally, returns the format of the
/// request.
pub(crate) fn of_response(headers: &HeaderMap, request: Format) -> Option<Format> {
    let rank = |format: Format| (quality(headers, format.name()), format == request);
    FORMATS.into_iter().max_by_key(|format| rank(*format)).filter(|format| quality(headers, format.name()) > 0)
}

/// Returns the quality that `Accept` gives a media type, from 0 to 1000
/// (RFC 9110, section 12.5.1).
pub(crate) fn quality(headers: &HeaderMap, name: &str) -> u16 {
    if !headers.contains_key(ACCEPT) {
        return 1000;
    }
    let lines = headers.get_all(ACCEPT).iter().filter_map(|line| line.to_str().ok());
    let ranges = lines.flat_map(|line| line.split(',')).filter_map(Media::read).filter(|range| range.fits(name));
    // The most specific range decides.
    ranges.max_by_key(|range| (range.precedence(), range.quality)).map_or(0, |range| range.quality)
}

/// A media type or range, with the parameters that this server uses.
struct Media<'t> {
    name: &'t str,
    /// Whether all parameters other than `q` are ones that this server's types
    /// have.
    is_ours: bool,
    has_version: bool,
    quality: u16,
}

impl<'t> Media<'t> {
    fn read(text: &'t str) -> Option<Self> {
        let mut parts = text.split(';').map(str::trim);
        let name = parts.next().filter(|name| name.contains('/'))?;
        let mut media = Media { name, is_ours: true, has_version: false, quality: 1000 };
        for part in parts.filter(|part| !part.is_empty()) {
            let (key, value) = part.split_once('=')?;
            let value = value.trim_matches('"');
            if key.eq_ignore_ascii_case("q") {
                media.quality = weight(value)?;
            } else if key.eq_ignore_ascii_case("version") {
                media.has_version = true;
                media.is_ours &= value == "3.0";
            } else {
                media.is_ours &= key.eq_ignore_ascii_case("charset") && value.eq_ignore_ascii_case("utf-8");
            }
        }
        Some(media)
    }

    fn fits(&self, name: &str) -> bool {
        let is_range = match self.name.strip_suffix("/*") {
            Some("*") => true,
            Some(kind) => name.split('/').next().is_some_and(|own| own.eq_ignore_ascii_case(kind)),
            None => self.name.eq_ignore_ascii_case(name),
        };
        self.is_ours && is_range
    }

    fn precedence(&self) -> u8 {
        match self.name.strip_suffix("/*") {
            Some("*") => 0,
            Some(_) => 1,
            None if self.has_version => 3,
            None => 2,
        }
    }
}

/// Reads a `qvalue`, and returns it in thousandths.
fn weight(text: &str) -> Option<u16> {
    let number: f32 = text.parse().ok()?;
    // The result is between 0 and 1000, so it fits in `u16`.
    (0.0..=1.0).contains(&number).then(|| (number * 1000.0).round() as u16)
}
