//! Page tokens and pages (section 8.2).
//!
//! A token contains the position of the next page and the `page.limit` of the
//! first request. It also contains an HMAC-SHA256 of these two values, the PDP,
//! the API, the caller, and the request. So the server stores nothing between
//! two pages. A token isn't valid for a different PDP with the same key, a
//! different caller, or a different request, or if it was changed.

use std::cmp::Ordering;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use super::pdp::{Found, Next};
use super::primitives::{Digest, Failed, Mac};
use super::{Error, Limits};
use crate::{
    Action, ActionSearchRequest, Api, Context, EntityType, PageRequest, PageResponse, Resource,
    ResourceSearchRequest, SearchRequest, SearchResponse, Subject, SubjectSearchRequest,
};

const VERSION: u8 = 1;
const MAC_BYTES: usize = 32;

/// The API and the request that a token is bound to.
struct Binding {
    api: Api,
    request: [u8; 32],
}

/// The position at which a page starts.
#[derive(Debug, Clone, PartialEq)]
enum Place {
    /// The number of entities of [`Found::all`] to skip.
    Offset(u64),
    /// A cursor that the PDP returned.
    Cursor(String),
}

/// The checked `page` of a search request, with the values that its response
/// needs.
pub(super) struct Page {
    binding: Binding,
    /// The `page.limit` of the first request.
    limit: Option<u64>,
    size: usize,
    place: Place,
}

#[derive(Clone)]
pub(super) struct Pager {
    /// Overwritten when the last clone is dropped.
    key: Arc<Zeroizing<[u8; 32]>>,
    pdp: Arc<str>,
}

fn refused(why: &str) -> Error {
    Error::bad_request(format!("page: {why}"))
}

/// The error for a page token that the server can't verify or create because its
/// cryptography failed. The status is 500 and not 400, because the PEP's token
/// may be valid.
fn failed(why: Failed) -> Error {
    Error::internal("the server can't use page tokens").with_source(why)
}

impl Pager {
    /// Creates a pager. `pdp` is the identifier or path that distinguishes this
    /// PDP from others with the same key.
    pub(super) fn new(key: Zeroizing<[u8; 32]>, pdp: &str) -> Pager {
        Pager {
            key: Arc::new(key),
            pdp: pdp.into(),
        }
    }

    fn mac<C: Hash>(&self, caller: &C, binding: &Binding, payload: &[u8]) -> Result<Mac, Failed> {
        let mut mac = MacHasher(Mac::new(&self.key)?);
        mac.write(b"authzen-rust page token\0");
        mac.write(&(self.pdp.len() as u64).to_be_bytes());
        mac.write(self.pdp.as_bytes());
        mac.write(binding.api.default_path().as_bytes());
        mac.write(&binding.request);
        mac.write(&(payload.len() as u64).to_be_bytes());
        mac.write(payload);
        // The caller comes last, because its length isn't known.
        caller.hash(&mut mac);
        Ok(mac.0)
    }

    fn token<C: Hash>(&self, caller: &C, page: &Page, place: &Place) -> Result<String, Failed> {
        let payload = encode(page.limit, place);
        let mac = self.mac(caller, &page.binding, &payload)?.finish()?;
        Ok(URL_SAFE_NO_PAD.encode([&mac[..], &payload].concat()))
    }

    /// Checks the `page` of a request, and replaces it with the values for the
    /// PDP: the PDP's own cursor, if there is one, and the size of the page.
    ///
    /// Everything except the token must be the same as in the previous request
    /// (section 8.2, with the errata of 3 December 2026). A request that omits
    /// the `limit` of the first request is an error too, because the errata
    /// added the `limit` to the example of section 8.2.3.
    pub(super) fn open<C: Hash, R: Paged>(
        &self,
        caller: &C,
        request: &mut R,
        limits: &Limits,
    ) -> Result<Page, Error> {
        let binding = Binding {
            api: R::API,
            request: request.digest().map_err(failed)?,
        };
        let asked = request.page().clone();
        let (limit, place) = match &asked.token {
            None => (asked.limit, Place::Offset(0)),
            Some(token) => {
                let not_ours = || refused("the token isn't valid for this request");
                let token = URL_SAFE_NO_PAD.decode(token).map_err(|_| not_ours())?;
                let (mac, payload) = token.split_at_checked(MAC_BYTES).ok_or_else(not_ours)?;
                let made = self.mac(caller, &binding, payload);
                if !made.and_then(|made| made.verify(mac)).map_err(failed)? {
                    return Err(not_ours());
                }
                let (limit, place) = decode(payload).ok_or_else(not_ours)?;
                if asked.limit != limit {
                    return Err(refused("the limit must be that of the first request"));
                }
                (limit, place)
            }
        };
        let size = limit.map_or(limits.page_size, |limit| {
            usize::try_from(limit).unwrap_or(usize::MAX)
        });
        let size = size.min(limits.max_page_size);
        *request.page_mut() = PageRequest {
            token: match &place {
                Place::Offset(_) => None,
                Place::Cursor(cursor) => Some(cursor.clone()),
            },
            limit: Some(size as u64),
            properties: asked.properties,
        };
        Ok(Page {
            binding,
            limit,
            size,
            place,
        })
    }

    /// Creates the response from the results that the PDP returned.
    pub(super) fn close<C: Hash, R: Paged>(
        &self,
        caller: &C,
        request: &R,
        page: &Page,
        found: Found<R::Item>,
    ) -> Result<SearchResponse<R::Item>, Error> {
        let Found {
            mut results,
            next,
            total,
            context,
        } = found;
        if !results.iter().all(|item| request.accepts(item)) {
            return Err(Error::internal(
                "the PDP found an entity that isn't of the type of the search",
            ));
        }
        let (next, total) = match next {
            Next::Page(cursor) => {
                if results.len() > page.size {
                    return Err(Error::internal("the PDP found more than one page"));
                }
                (cursor.map(Place::Cursor), total)
            }
            Next::Everything => {
                results.sort_by(R::order);
                results.dedup_by(|a, b| R::order(a, b) == Ordering::Equal);
                let total = results.len();
                // If the token has a cursor but the PDP now returns all results
                // at once, the search starts again from the beginning.
                let offset = if let Place::Offset(offset) = page.place {
                    offset
                } else {
                    0
                };
                let start = usize::try_from(offset).unwrap_or(usize::MAX).min(total);
                let end = start.saturating_add(page.size).min(total);
                results.truncate(end);
                results.drain(..start);
                (
                    (end < total).then_some(Place::Offset(end as u64)),
                    Some(total as u64),
                )
            }
        };
        let page = PageResponse {
            next_token: next
                .map(|place| self.token(caller, page, &place))
                .transpose()
                .map_err(failed)?
                .unwrap_or_default(),
            count: Some(results.len() as u64),
            total,
            ..PageResponse::default()
        };
        Ok(SearchResponse {
            page: Some(page),
            context,
            results,
        })
    }
}

/// Encodes the version, a byte that says whether there is a limit, the limit, a
/// byte for the kind of place, and the place.
fn encode(limit: Option<u64>, place: &Place) -> Vec<u8> {
    let mut out = vec![VERSION, u8::from(limit.is_some())];
    out.extend(limit.unwrap_or_default().to_be_bytes());
    match place {
        Place::Offset(offset) => {
            out.push(0);
            out.extend(offset.to_be_bytes());
        }
        Place::Cursor(cursor) => {
            out.push(1);
            out.extend(cursor.as_bytes());
        }
    }
    out
}

fn decode(payload: &[u8]) -> Option<(Option<u64>, Place)> {
    let (&[VERSION, has_limit], rest) = payload.split_first_chunk()? else {
        return None;
    };
    let (limit, rest) = rest.split_first_chunk()?;
    let (&[kind], rest) = rest.split_first_chunk()?;
    let place = match kind {
        0 => Place::Offset(u64::from_be_bytes(rest.try_into().ok()?)),
        1 => Place::Cursor(String::from_utf8(rest.to_vec()).ok()?),
        _ => return None,
    };
    Some((
        (has_limit == 1).then_some(u64::from_be_bytes(*limit)),
        place,
    ))
}

/// Passes the bytes that a caller hashes to the MAC.
struct MacHasher(Mac);

impl Hasher for MacHasher {
    fn write(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }

    fn finish(&self) -> u64 {
        0
    }
}

/// The operations that differ between the three searches.
pub(super) trait Paged: SearchRequest {
    /// Returns a hash of everything except `page.token` and `page.limit`. The
    /// hash doesn't include members that the server ignores.
    fn digest(&self) -> Result<[u8; 32], Failed>;
    /// Returns whether `item` is allowed in the results.
    fn accepts(&self, item: &Self::Item) -> bool;
    fn order(a: &Self::Item, b: &Self::Item) -> Ordering;
}

impl Paged for SubjectSearchRequest {
    fn digest(&self) -> Result<[u8; 32], Failed> {
        let digest = Canonical::new()?
            .entity(&self.subject)
            .action(&self.action)
            .resource(&self.resource);
        digest.context(self.context.as_deref()).finish(&self.page)
    }
    fn accepts(&self, item: &Subject) -> bool {
        item.r#type == self.subject.r#type && !item.id.is_empty()
    }
    fn order(a: &Subject, b: &Subject) -> Ordering {
        a.id.cmp(&b.id)
    }
}

impl Paged for ResourceSearchRequest {
    fn digest(&self) -> Result<[u8; 32], Failed> {
        let digest = Canonical::new()?
            .subject(&self.subject)
            .action(&self.action)
            .entity(&self.resource);
        digest.context(self.context.as_deref()).finish(&self.page)
    }
    fn accepts(&self, item: &Resource) -> bool {
        item.r#type == self.resource.r#type && !item.id.is_empty()
    }
    fn order(a: &Resource, b: &Resource) -> Ordering {
        a.id.cmp(&b.id)
    }
}

impl Paged for ActionSearchRequest {
    fn digest(&self) -> Result<[u8; 32], Failed> {
        let digest = Canonical::new()?
            .subject(&self.subject)
            .resource(&self.resource);
        digest.context(self.context.as_deref()).finish(&self.page)
    }
    fn accepts(&self, item: &Action) -> bool {
        !item.name.is_empty()
    }
    fn order(a: &Action, b: &Action) -> Ordering {
        a.name.cmp(&b.name)
    }
}

/// A hash of JSON that doesn't depend on the order of members. Each value is
/// hashed with its kind first, and with its length if that can vary. So two
/// different sequences of values never give the hash function the same input.
struct Canonical(Digest);

impl Canonical {
    fn new() -> Result<Canonical, Failed> {
        Ok(Canonical(Digest::new()?))
    }

    fn text(&mut self, kind: u8, text: &str) {
        self.0.update(&[kind]);
        self.0.update(&(text.len() as u64).to_be_bytes());
        self.0.update(text.as_bytes());
    }

    fn object(&mut self, members: &Map<String, Value>) {
        self.0.update(b"{");
        self.0.update(&(members.len() as u64).to_be_bytes());
        // Sorts the members, because with serde_json's feature `preserve_order`,
        // the map keeps the order of the document.
        let mut members: Vec<_> = members.iter().collect();
        members.sort_unstable_by_key(|(name, _)| *name);
        for (name, value) in members {
            self.text(b'"', name);
            self.value(value);
        }
    }

    fn value(&mut self, value: &Value) {
        match value {
            Value::Null => self.0.update(b"n"),
            Value::Bool(true) => self.0.update(b"t"),
            Value::Bool(false) => self.0.update(b"f"),
            Value::Number(number) => self.text(b'0', &number.to_string()),
            Value::String(text) => self.text(b'"', text),
            Value::Array(items) => {
                self.0.update(b"[");
                self.0.update(&(items.len() as u64).to_be_bytes());
                items.iter().for_each(|item| self.value(item));
            }
            Value::Object(members) => self.object(members),
        }
    }

    fn part(mut self, names: &[&str], properties: &Map<String, Value>) -> Canonical {
        for name in names {
            self.text(b'"', name);
        }
        self.object(properties);
        self
    }

    fn entity(self, entity: &EntityType) -> Canonical {
        self.part(&[&entity.r#type], &entity.properties)
    }

    fn subject(self, subject: &Subject) -> Canonical {
        self.part(&[&subject.r#type, &subject.id], &subject.properties)
    }

    fn resource(self, resource: &Resource) -> Canonical {
        self.part(&[&resource.r#type, &resource.id], &resource.properties)
    }

    fn action(self, action: &Action) -> Canonical {
        self.part(&[&action.name], &action.properties)
    }

    fn context(mut self, context: Option<&Context>) -> Canonical {
        match context {
            Some(context) => self.object(context),
            None => self.0.update(b"-"),
        }
        self
    }

    fn finish(mut self, page: &PageRequest) -> Result<[u8; 32], Failed> {
        self.object(&page.properties);
        self.0.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn limits() -> Limits {
        Limits {
            page_size: 3,
            max_page_size: 4,
            ..Limits::default()
        }
    }

    fn request(page: Value) -> ResourceSearchRequest {
        ResourceSearchRequest::from_value(json!({
            "subject": { "type": "user", "id": "alice@example.com", "properties": { "a": 1, "b": [true, null] } },
            "action": { "name": "can_read" },
            "resource": { "type": "account" },
            "page": page
        }))
        .unwrap()
    }

    fn accounts(ids: &[&str]) -> Found<Resource> {
        Found::all(ids.iter().map(|id| Resource::new("account", *id)))
    }

    /// Opens and closes one page, for a PDP that finds `ids`. Returns the IDs
    /// on the page and the next token.
    fn page(
        pager: &Pager,
        caller: &str,
        mut request: ResourceSearchRequest,
        ids: &[&str],
    ) -> Result<(Vec<String>, String), Error> {
        let page = pager.open(&caller, &mut request, &limits())?;
        let response = pager.close(&caller, &request, &page, accounts(ids))?;
        let info = response.page.unwrap();
        assert_eq!(info.count, Some(response.results.len() as u64));
        Ok((
            response.results.into_iter().map(|r| r.id).collect(),
            info.next_token,
        ))
    }

    #[test]
    fn pages_follow_the_example_of_section_8_2_3() {
        let pager = Pager::new([1; 32].into(), "pdp");
        let ids = ["789", "123", "456", "123"];
        let (first, token) = page(&pager, "app", request(json!({ "limit": 2 })), &ids).unwrap();
        assert_eq!(first, ["123", "456"]);
        let again = request(json!({ "token": token, "limit": 2 }));
        assert_eq!(
            page(&pager, "app", again, &ids).unwrap(),
            (vec!["789".to_string()], String::new())
        );
    }

    #[test]
    fn a_token_is_only_for_its_request_caller_api_and_key() {
        let pager = Pager::new([1; 32].into(), "pdp");
        let ids = ["1", "2", "3"];
        let (_, token) = page(&pager, "app", request(json!({ "limit": 1 })), &ids).unwrap();
        let next = |limit: u64| request(json!({ "token": token, "limit": limit }));
        assert_eq!(page(&pager, "app", next(1), &ids).unwrap().0, ["2"]);

        let refused = |caller: &str, pager: &Pager, request: ResourceSearchRequest| {
            let error = page(pager, caller, request, &ids).unwrap_err();
            assert_eq!(error.code().status(), 400);
        };
        refused("other", &pager, next(1));
        refused("app", &Pager::new([2; 32].into(), "pdp"), next(1));
        refused("app", &Pager::new([1; 32].into(), "another"), next(1));
        refused("app", &pager, next(2));
        refused("app", &pager, request(json!({ "token": token })));
        refused(
            "app",
            &pager,
            request(json!({ "token": token, "properties": { "sort": "id" } })),
        );
        let changes: [fn(&mut ResourceSearchRequest); 6] = [
            |r| r.subject = Subject::new("user", "bob").into(),
            |r| {
                r.subject = Subject::new("user", "alice@example.com")
                    .with_property("a", 1)
                    .into()
            },
            |r| r.action = Action::new("can_write").into(),
            |r| r.action = Action::new("can_read").with_property("x", 1).into(),
            |r| r.resource = EntityType::new("document"),
            |r| r.context = Some(Arc::new(Map::new())),
        ];
        for change in changes {
            let mut request = next(1);
            change(&mut request);
            refused("app", &pager, request);
        }

        let mut other_api = SubjectSearchRequest::new(
            EntityType::new("user"),
            Action::new("x"),
            Resource::new("y", "z"),
        );
        other_api.page.token = Some(token.clone());
        assert!(pager.open(&"app", &mut other_api, &limits()).is_err());
    }

    #[test]
    fn no_changed_byte_of_a_token_is_accepted() {
        let pager = Pager::new([1; 32].into(), "pdp");
        let (_, token) = page(&pager, "app", request(json!({ "limit": 1 })), &["1", "2"]).unwrap();
        let get = |token: &str| {
            let again = request(json!({ "token": token, "limit": 1 }));
            page(&pager, "app", again, &["1", "2"])
        };
        assert!(get(&token).is_ok());
        let bytes = URL_SAFE_NO_PAD.decode(&token).unwrap();
        let mut forged: Vec<Vec<u8>> = (0..bytes.len())
            .map(|at| {
                let mut bytes = bytes.clone();
                bytes[at] ^= 1;
                bytes
            })
            .collect();
        forged.extend((1..bytes.len()).map(|len| bytes[..len].to_vec()));
        forged.push([&bytes[..], b"\0"].concat());
        for bytes in forged {
            assert!(get(&URL_SAFE_NO_PAD.encode(bytes)).is_err());
        }
        for token in ["x", "a3M9NDU2O3N6PTI=", "*", "é"] {
            assert!(get(token).is_err());
        }
    }

    #[test]
    fn the_order_of_members_doesn_t_matter_and_everything_else_does() {
        let digest = |text: &str| {
            let mut canonical = Canonical::new().unwrap();
            canonical.value(&serde_json::from_str(text).unwrap());
            canonical.finish(&PageRequest::default()).unwrap()
        };
        assert_eq!(
            digest(r#"{"a":1,"b":{"y":2,"x":3}}"#),
            digest(r#"{"b":{"x":3,"y":2},"a":1}"#)
        );
        let different = [
            "null",
            "false",
            "true",
            "0",
            r#""0""#,
            r#""""#,
            "[]",
            "{}",
            "[[]]",
            "[0]",
            "[0,0]",
            "[[0],0]",
            "[[0,0]]",
            r#"{"a":0}"#,
            r#"{"a":"0"}"#,
            r#"["a","0"]"#,
            r#"["a0"]"#,
            r#"{"a":{"b":0}}"#,
            r#"{"a":{},"b":0}"#,
        ];
        let digests: std::collections::HashSet<_> =
            different.iter().map(|text| digest(text)).collect();
        assert_eq!(digests.len(), different.len());
    }

    /// Compares with tokens that version 0.1.0 created: one for a page of
    /// `Found::all`, and one for a cursor.
    #[test]
    fn recorded_tokens_are_made_and_accepted() {
        let pager = Pager::new([1; 32].into(), "pdp");
        for (found, recorded) in [
            (
                accounts(&["1", "2", "3"]),
                "8PapeoCDw_nn3AE9YkO_IPqaGoZuAyNmgCEeUQURbt0BAQAAAAAAAAABAAAAAAAAAAAB",
            ),
            (
                Found::page([Resource::new("account", "1")], Some("row 7".into())),
                "f5n18E5arUmLu4lnEKogY3B-NB5YQTmzNLN_kZvtCUkBAQAAAAAAAAABAXJvdyA3",
            ),
        ] {
            let mut first = request(json!({ "limit": 1 }));
            let page = pager.open(&"app", &mut first, &limits()).unwrap();
            let response = pager.close(&"app", &first, &page, found).unwrap();
            assert_eq!(response.page.unwrap().next_token, recorded);
            let mut next = request(json!({ "token": recorded, "limit": 1 }));
            pager.open(&"app", &mut next, &limits()).unwrap();
        }
    }

    #[test]
    fn a_page_has_at_most_the_limit() {
        let pager = Pager::new([1; 32].into(), "pdp");
        let ids = ["1", "2", "3", "4", "5", "6"];
        let count = |page_member: Value| {
            page(&pager, "app", request(page_member), &ids)
                .unwrap()
                .0
                .len()
        };
        assert_eq!(count(json!({})), 3);
        assert_eq!(count(json!({ "limit": 1 })), 1);
        assert_eq!(count(json!({ "limit": 100 })), 4);
        assert_eq!(count(json!({ "limit": u64::MAX })), 4);
        // A limit of 0 returns no results, but a token shows that there are
        // some.
        let (none, token) = page(&pager, "app", request(json!({ "limit": 0 })), &ids).unwrap();
        assert!(none.is_empty() && !token.is_empty());
        assert_eq!(
            page(&pager, "app", request(json!({})), &[]).unwrap(),
            (vec![], String::new())
        );
    }

    #[test]
    fn a_pdp_s_own_cursor_comes_back_to_it() {
        let pager = Pager::new([1; 32].into(), "pdp");
        let mut first = request(json!({ "limit": 2, "properties": { "sort": "id" } }));
        let page = pager.open(&"app", &mut first, &limits()).unwrap();
        assert_eq!(
            (first.page.token.as_deref(), first.page.limit),
            (None, Some(2))
        );
        let found = Found::page(
            [Resource::new("account", "b"), Resource::new("account", "a")],
            Some("row 7".into()),
        );
        let response = pager
            .close(&"app", &first, &page, found.with_total(9))
            .unwrap();
        // The service keeps the PDP's order.
        assert_eq!(response.results[0].id, "b");
        let info = response.page.unwrap();
        assert_eq!(info.total, Some(9));

        let mut second = request(
            json!({ "token": info.next_token, "limit": 2, "properties": { "sort": "id" } }),
        );
        let page = pager.open(&"app", &mut second, &limits()).unwrap();
        assert_eq!(
            (second.page.token.as_deref(), second.page.limit),
            (Some("row 7"), Some(2))
        );
        let last = pager
            .close(&"app", &second, &page, Found::page([], None))
            .unwrap();
        assert_eq!(last.page.unwrap().next_token, "");
        let too_many = Found::page(["1", "2", "3"].map(|id| Resource::new("account", id)), None);
        assert_eq!(
            pager
                .close(&"app", &second, &page, too_many)
                .unwrap_err()
                .code()
                .status(),
            500
        );
    }

    #[test]
    fn results_of_another_type_are_an_error() {
        let pager = Pager::new([1; 32].into(), "pdp");
        let mut request = request(json!({}));
        let page = pager.open(&(), &mut request, &limits()).unwrap();
        for wrong in [Resource::new("document", "1"), Resource::new("account", "")] {
            let found = Found::all([Resource::new("account", "1"), wrong]);
            assert_eq!(
                pager
                    .close(&(), &request, &page, found)
                    .unwrap_err()
                    .code()
                    .status(),
                500
            );
        }
    }
}
