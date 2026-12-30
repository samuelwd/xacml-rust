//! Elasticsearch's bulk API.
//! <https://www.elastic.co/docs/api/doc/elasticsearch/operation/operation-bulk>

use std::path::PathBuf;
use std::time::Duration;

use serde_json::Value;

use super::http::{Client, Endpoint};
use crate::event::to_hex;
use crate::primitives::sha256;
use crate::{Delivery, Fate, Format, Item, Service, Transport, Trouble};

/// An Elasticsearch data stream, which gets each record as a document in the Elastic Common Schema
/// ([`Format::Ecs`](crate::Format::Ecs)).
///
/// A document's ID consists of the record's ID and the start of a hash of the content. A record
/// that is sent twice is therefore stored once, and a different record with the same ID is stored
/// too. The user needs the privileges `create_doc` and `auto_configure` for the data stream.
///
/// ```
/// use audit_log::{Destination, Elasticsearch, Endpoint};
///
/// let endpoint = Endpoint::new("https://elastic.example.com:9200").ca_file("/etc/ssl/elastic-ca.pem");
/// let elastic = Elasticsearch::new(endpoint)
///     .api_key_file("/run/secrets/elastic-api-key")
///     .data_stream("logs-payments.audit-production");
/// let destination = Destination::elasticsearch(elastic);
/// ```
#[derive(Debug, Clone)]
#[must_use = "it's used once it's in a destination"]
pub struct Elasticsearch {
    endpoint: Endpoint,
    stream: String,
}

impl Elasticsearch {
    /// Creates the settings for a cluster. The endpoint's URL is the one that `/_bulk` belongs
    /// under.
    pub fn new(endpoint: Endpoint) -> Self {
        Elasticsearch {
            endpoint,
            stream: "logs-audit_log-default".to_owned(),
        }
    }

    /// Signs in with an API key from a file, in the `encoded` form that Elasticsearch returns.
    pub fn api_key_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.endpoint = self.endpoint.credential("authorization", "ApiKey ", path);
        self
    }

    /// Sets the data stream (`logs-audit_log-default` by default). Name it
    /// `logs-<dataset>-<namespace>` so that Elasticsearch applies its default settings for logs.
    pub fn data_stream(mut self, name: impl Into<String>) -> Self {
        self.stream = name.into();
        self
    }
}

pub(crate) struct Sender {
    client: Client,
    path: String,
    stream: String,
}

impl Sender {
    pub fn new(settings: Elasticsearch) -> Self {
        let path = format!(
            "/{}/_bulk?filter_path=errors,items.*.status,items.*.error.type",
            settings.stream
        );
        Sender {
            client: Client::new(settings.endpoint, true),
            path,
            stream: settings.stream,
        }
    }
}

impl Transport for Sender {
    fn prepare(&mut self, _: &Service, format: Format) -> Result<(), String> {
        if format != Format::Ecs {
            return Err("Elasticsearch takes the format Ecs alone".to_owned());
        }
        let valid =
            |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_' | '.');
        if self.stream.is_empty()
            || !self.stream.chars().all(valid)
            || self.stream.starts_with(['-', '_', '.'])
        {
            return Err("the name of the data stream isn't valid".to_owned());
        }
        self.client.prepare()
    }

    fn send(&mut self, items: &[Item], timeout: Duration) -> Delivery {
        let mut body = Vec::with_capacity(items.iter().map(|item| item.bytes().len() + 90).sum());
        for item in items {
            // A data stream only accepts the action `create`. The ID includes a hash, because an
            // application may take record IDs from its callers. With the record's ID alone, a
            // different record with the same ID would count as a duplicate.
            let Ok(hash) = sha256(&[item.bytes()]) else {
                return Delivery::Again(Trouble::Fips, None);
            };
            let hash = to_hex(&hash[..8]);
            body.extend_from_slice(
                format!("{{\"create\":{{\"_id\":\"{}-{hash}\"}}}}\n", item.id()).as_bytes(),
            );
            body.extend_from_slice(item.bytes());
            body.push(b'\n');
        }
        let answer = match self.client.post(
            &self.path,
            "application/x-ndjson",
            body,
            items.len(),
            timeout,
        ) {
            Ok(answer) => answer,
            Err(delivery) => return delivery,
        };
        if let Some(failure) = answer.failure() {
            return failure;
        }
        let Some(result) = answer.json() else {
            return Delivery::Failed(Trouble::Answer);
        };
        if result["errors"] == false {
            return Delivery::Taken;
        }
        let results = result["items"]
            .as_array()
            .filter(|results| results.len() == items.len());
        let Some(results) = results else {
            return Delivery::Failed(Trouble::Answer);
        };
        Delivery::Each(
            results
                .iter()
                .map(|result| fate(&result["create"]))
                .collect(),
        )
    }
}

fn fate(result: &Value) -> Fate {
    let there = result["error"]["type"]
        .as_str()
        .is_none_or(|kind| kind == "version_conflict_engine_exception");
    match result["status"].as_u64() {
        Some(200..=299) => Fate::Taken,
        // An earlier attempt has already stored a document with this ID.
        Some(409) if there => Fate::Taken,
        // The document doesn't fit the mapping of the data stream, or is too large.
        Some(400 | 413 | 422) => Fate::Refused,
        // The cluster is overloaded, or no copy of the shard for this document is available, for
        // example because a node is down. Other documents can still be stored, and this document
        // isn't the cause.
        Some(429 | 503) => Fate::Again(Trouble::Busy),
        Some(401 | 403) => Fate::Failed(Trouble::Unauthorized),
        Some(404) => Fate::Failed(Trouble::Settings),
        _ => Fate::Failed(Trouble::Busy),
    }
}
