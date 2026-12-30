//! Splunk's HTTP Event Collector.
//! <https://help.splunk.com/en/splunk-enterprise/get-data-in/collect-http-event-data/format-events-for-http-event-collector>

use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Map, Value, json};

use super::http::{Answer, Client, Endpoint};
use crate::event::Ids;
use crate::time::after;
use crate::{Delivery, Format, Item, RecordId, Service, Transport, Trouble};

/// Splunk's HTTP Event Collector, at `<url>/services/collector/event`.
///
/// If indexer acknowledgment is on for the token, a record counts as sent once
/// Splunk acknowledges it. Splunk doesn't drop doubles: search with
/// `dedup id` for a record that was sent twice.
///
/// ```
/// use audit_log::{Destination, Endpoint, Splunk};
///
/// let endpoint = Endpoint::new("https://splunk.example.com:8088");
/// let splunk = Splunk::new(endpoint, "/run/secrets/splunk-hec-token").index("audit");
/// let destination = Destination::splunk(splunk);
/// ```
#[derive(Debug, Clone)]
#[must_use = "it's used once it's in a destination"]
pub struct Splunk {
    endpoint: Endpoint,
    index: Option<String>,
    source: Option<String>,
    source_type: String,
}

impl Splunk {
    /// An event collector, and the file that has its token.
    pub fn new(endpoint: Endpoint, token_file: impl Into<PathBuf>) -> Self {
        Splunk {
            endpoint: endpoint.credential("authorization", "Splunk ", token_file),
            index: None,
            source: None,
            source_type: "_json".to_owned(),
        }
    }

    /// Sets the index. Without it, the token's setting holds.
    pub fn index(mut self, index: impl Into<String>) -> Self {
        self.index = Some(index.into());
        self
    }

    /// Sets the source. Without it, that's the name of the service.
    pub fn source(mut self, source: impl Into<String>) -> Self {
        self.source = Some(source.into());
        self
    }

    /// Sets the source type (`_json` without it).
    pub fn source_type(mut self, source_type: impl Into<String>) -> Self {
        self.source_type = source_type.into();
        self
    }
}

/// How long to wait for an acknowledgment before the records are sent again, as
/// Splunk recommends.
const PATIENCE: Duration = Duration::from_secs(300);

/// A batch that Splunk took and hasn't acknowledged yet.
struct Pending {
    ack: u64,
    first: RecordId,
    records: usize,
    since: Instant,
    wait: Duration,
}

pub(crate) struct Sender {
    client: Client,
    settings: Splunk,
    json: bool,
    /// The members beside the time and the event.
    metadata: Map<String, Value>,
    /// Splunk tells the acknowledgments of one sender from another's by this.
    channel: String,
    pending: Option<Pending>,
}

impl Sender {
    pub fn new(settings: Splunk) -> Self {
        Sender {
            client: Client::new(settings.endpoint.clone(), true),
            settings,
            json: true,
            metadata: Map::new(),
            channel: Ids::new()
                .unwrap_or_else(|unready| unready.never())
                .next()
                .to_string(),
            pending: None,
        }
    }

    /// What an answer that isn't a success means, by the code in it.
    fn failure(answer: &Answer) -> Option<Delivery> {
        let body: Value = answer.json().unwrap_or_default();
        let failed = |trouble| Some(Delivery::Failed(trouble));
        match (answer.status, body["code"].as_u64()) {
            // The token, the index, the channel, or the address is wrong, which is no
            // fault of the records.
            (400, Some(7 | 10 | 11 | 14)) => failed(Trouble::Settings),
            // Splunk always gives a text and a code, 0 or that of a warning such as 24 (its
            // queue is nearly full). The page of a proxy that answers in its place doesn't.
            (200..=299, code) if code.is_none() || !body["text"].is_string() => {
                failed(Trouble::Answer)
            }
            _ => answer.failure(),
        }
    }

    /// Asks until the batch is acknowledged or the time is over.
    fn confirm(&mut self, mut pending: Pending, timeout: Duration) -> Delivery {
        let end = after(timeout);
        let left = || end.saturating_duration_since(Instant::now());
        let path = format!("/services/collector/ack?channel={}", self.channel);
        while !left().is_zero() {
            thread::sleep(pending.wait.min(left()));
            pending.wait = (pending.wait * 2).min(Duration::from_secs(10));
            let body = json!({"acks": [pending.ack]}).to_string().into_bytes();
            let timeout = left().max(Duration::from_millis(100));
            match self
                .client
                .post(&path, "application/json", body, 1, timeout)
            {
                Ok(answer) if answer.failure().is_none() => {
                    let body: Value = answer.json().unwrap_or_default();
                    if body["acks"][pending.ack.to_string()] == true {
                        return Delivery::Taken;
                    }
                }
                // The question can be asked again.
                Ok(_) | Err(_) => {}
            }
            if pending.since.elapsed() >= PATIENCE {
                return Delivery::Again(Trouble::Unconfirmed, None);
            }
        }
        self.pending = Some(pending);
        Delivery::Again(Trouble::Unconfirmed, None)
    }
}

impl Transport for Sender {
    fn prepare(&mut self, service: &Service, format: Format) -> Result<(), String> {
        self.json = format.is_json();
        let source = self.settings.source.as_deref().unwrap_or(service.name());
        let members = [
            (
                "host",
                Some(service.hostname()).filter(|host| !host.is_empty()),
            ),
            ("source", Some(source)),
            ("sourcetype", Some(self.settings.source_type.as_str())),
            ("index", self.settings.index.as_deref()),
        ];
        let members = members
            .into_iter()
            .filter_map(|(name, value)| Some((name.to_owned(), value?.into())));
        self.metadata = members.collect();
        self.client.prepare()
    }

    fn send(&mut self, items: &[Item], timeout: Duration) -> Delivery {
        // The same batch again: Splunk has it, and only its answer is missing.
        if let Some(pending) = self.pending.take()
            && items.len() == pending.records
            && items.first().map(Item::id) == Some(pending.first)
        {
            return self.confirm(pending, timeout);
        }
        let mut metadata = Vec::new();
        crate::json::object(
            &mut metadata,
            self.metadata
                .iter()
                .map(|(name, value)| (name.as_str(), value)),
            crate::json::Charset::Utf8,
        );
        let metadata = metadata.strip_suffix(b"}").unwrap_or_default();
        let mut body = Vec::with_capacity(items.iter().map(|item| item.bytes().len() + 200).sum());
        for item in items {
            let millis = crate::time::since_epoch(item.time()).as_millis();
            body.extend_from_slice(metadata);
            body.extend_from_slice(
                format!(
                    ",\"time\":{}.{:03},\"event\":",
                    millis / 1000,
                    millis % 1000
                )
                .as_bytes(),
            );
            if self.json {
                body.extend_from_slice(item.bytes());
            } else {
                let text = String::from_utf8_lossy(item.bytes());
                crate::json::string(&mut body, &text, crate::json::Charset::Utf8);
            }
            body.extend_from_slice(b"}\n");
        }
        let path = format!("/services/collector/event?channel={}", self.channel);
        let started = Instant::now();
        let answer = match self
            .client
            .post(&path, "application/json", body, items.len(), timeout)
        {
            Ok(answer) => answer,
            Err(delivery) => return delivery,
        };
        if let Some(failure) = Self::failure(&answer) {
            return failure;
        }
        let body: Value = answer.json().unwrap_or_default();
        // A number or a text, by either name.
        let ack = [&body["ackId"], &body["ackID"]]
            .into_iter()
            .find(|ack| !ack.is_null());
        let ack = ack.and_then(|ack| ack.as_u64().or_else(|| ack.as_str()?.parse().ok()));
        let (Some(ack), Some(first)) = (ack, items.first()) else {
            return Delivery::Taken;
        };
        let pending = Pending {
            ack,
            first: first.id(),
            records: items.len(),
            since: started,
            wait: Duration::from_millis(250),
        };
        self.confirm(pending, timeout.saturating_sub(started.elapsed()))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::LazyLock;

    use super::*;
    use crate::{Severity, Text};

    fn item(number: u8) -> Item {
        Item {
            id: RecordId::from_bytes([number; 16]),
            kind: Text::from("door.lock.open"),
            time: std::time::UNIX_EPOCH,
            severity: Severity::Info,
            trace: None,
            bytes: b"{}".to_vec().into(),
            ack: None,
            promised: false,
            tells: 0,
        }
    }

    /// A sender that waits for the acknowledgment of the record 1, with nothing at the address.
    fn waiting(since: Instant) -> Sender {
        // Written once: another test would read it empty while this one writes it.
        static TOKEN: LazyLock<std::path::PathBuf> = LazyLock::new(|| {
            let name = format!("audit-log-token-{}", std::process::id());
            let token = std::env::temp_dir().join(name);
            std::fs::write(&token, "x").unwrap();
            token
        });
        let token = &*TOKEN;
        let mut sender = Sender::new(Splunk::new(Endpoint::new("http://127.0.0.1:1"), token));
        sender.client.prepare().unwrap();
        sender.pending = Some(Pending {
            ack: 1,
            first: item(1).id(),
            records: 1,
            since,
            wait: Duration::from_millis(1),
        });
        sender
    }

    #[test]
    fn an_acknowledgment_is_for_its_own_batch() {
        let time = Duration::from_millis(100);
        let unconfirmed = Delivery::Again(Trouble::Unconfirmed, None);
        let mut sender = waiting(Instant::now());
        // It asks again, and sends nothing.
        assert_eq!(sender.send(&[item(1)], time), unconfirmed);
        assert!(sender.pending.is_some());
        // Another batch is sent.
        assert_ne!(sender.send(&[item(2)], time), unconfirmed);
        assert_ne!(
            waiting(Instant::now()).send(&[item(1), item(2)], time),
            unconfirmed
        );
    }

    #[test]
    fn a_batch_without_an_acknowledgment_is_sent_again() {
        let Some(long_ago) = Instant::now().checked_sub(PATIENCE) else {
            return;
        };
        let time = Duration::from_millis(100);
        let mut sender = waiting(long_ago);
        let unconfirmed = Delivery::Again(Trouble::Unconfirmed, None);
        assert_eq!(sender.send(&[item(1)], time), unconfirmed);
        // The next attempt sends it.
        assert_ne!(sender.send(&[item(1)], time), unconfirmed);
    }
}
