//! Splunk's HTTP Event Collector.
//! <https://help.splunk.com/en/splunk-enterprise/get-data-in/collect-http-event-data/format-events-for-http-event-collector>

use std::path::PathBuf;
use std::sync::Arc;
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
/// Splunk acknowledges it. Splunk stores a record twice if it's sent twice. Add
/// `dedup id` to a search to remove the copies.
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
    /// Creates the settings for an event collector whose token is in a file.
    pub fn new(endpoint: Endpoint, token_file: impl Into<PathBuf>) -> Self {
        Splunk {
            endpoint: endpoint.credential("authorization", "Splunk ", token_file),
            index: None,
            source: None,
            source_type: "_json".to_owned(),
        }
    }

    /// Sets the index. By default, the token's settings determine it.
    pub fn index(mut self, index: impl Into<String>) -> Self {
        self.index = Some(index.into());
        self
    }

    /// Sets the source (the name of the service by default).
    pub fn source(mut self, source: impl Into<String>) -> Self {
        self.source = Some(source.into());
        self
    }

    /// Sets the source type (`_json` by default).
    pub fn source_type(mut self, source_type: impl Into<String>) -> Self {
        self.source_type = source_type.into();
        self
    }
}

/// How long to wait for an acknowledgment before the records are sent again. Splunk recommends this
/// time.
const PATIENCE: Duration = Duration::from_secs(300);

/// A batch that Splunk received but hasn't acknowledged yet.
struct Pending {
    ack: u64,
    /// The ID and the bytes of each record. An ID alone doesn't identify a record, because the
    /// application can give two records the same one.
    records: Vec<(RecordId, Arc<[u8]>)>,
    since: Instant,
    wait: Duration,
}

impl Pending {
    fn is_for(&self, items: &[Item]) -> bool {
        let own = self.records.iter().map(|(id, bytes)| (*id, &**bytes));
        own.eq(items.iter().map(|item| (item.id(), item.bytes())))
    }
}

/// The time that is kept for the last request before a timeout.
const LAST_REQUEST: Duration = Duration::from_millis(100);

pub(crate) struct Sender {
    client: Client,
    settings: Splunk,
    json: bool,
    /// The members of each event other than `time` and `event`.
    metadata: Map<String, Value>,
    /// The ID by which Splunk keeps the acknowledgments of different senders apart. `prepare`
    /// sets it.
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
            channel: String::new(),
            pending: None,
        }
    }

    /// Returns what an answer means if it isn't a success, based on its status and the code in its
    /// body.
    fn failure(answer: &Answer) -> Option<Delivery> {
        let body: Value = answer.json().unwrap_or_default();
        let failed = |trouble| Some(Delivery::Failed(trouble));
        match (answer.status, body["code"].as_u64()) {
            // The token, the index, the channel, or the address is wrong. The records aren't the
            // cause.
            (400, Some(7 | 10 | 11 | 14)) => failed(Trouble::Settings),
            // An answer that Splunk has taken the records always has a text and a code. The code is
            // 0, or that of a warning such as 24 (the queue is nearly full). A web page from a
            // proxy has neither.
            (200..=299, code) if code.is_none() || !body["text"].is_string() => {
                failed(Trouble::Answer)
            }
            _ => answer.failure(),
        }
    }

    /// Asks Splunk until it has acknowledged the batch or the time is up.
    fn confirm(&mut self, mut pending: Pending, timeout: Duration) -> Delivery {
        let end = after(timeout);
        let left = || end.saturating_duration_since(Instant::now());
        let path = format!("/services/collector/ack?channel={}", self.channel);
        while !left().is_zero() {
            // The wait ends early enough for one more request, even if the timeout is short.
            let longest = left().saturating_sub(LAST_REQUEST.min(left() / 2));
            let is_last = pending.wait >= longest;
            thread::sleep(pending.wait.min(longest));
            pending.wait = (pending.wait * 2).min(Duration::from_secs(10));
            let timeout = left();
            if timeout.is_zero() {
                break;
            }
            let body = json!({"acks": [pending.ack]}).to_string().into_bytes();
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
                // A failed request doesn't matter, because Splunk can be asked again.
                Ok(_) | Err(_) => {}
            }
            if pending.since.elapsed() >= PATIENCE {
                return Delivery::Again(Trouble::Unconfirmed, None);
            }
            if is_last {
                break;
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
        let ids = Ids::new().map_err(|unready| unready.to_string())?;
        self.channel = ids.next().to_string();
        self.client.prepare()
    }

    fn send(&mut self, items: &[Item], timeout: Duration) -> Delivery {
        // If this is the same batch again, Splunk has it, and only the acknowledgment is missing.
        if let Some(pending) = self.pending.take()
            && pending.is_for(items)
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
        // Splunk returns the ID under one of two names, as a number or a text.
        let ack = [&body["ackId"], &body["ackID"]]
            .into_iter()
            .find(|ack| !ack.is_null());
        // Splunk only returns an ID if indexer acknowledgment is on for the token.
        // <https://help.splunk.com/en/splunk-cloud-platform/get-started/get-data-in/10.5.2605/get-data-with-http-event-collector/about-http-event-collector-indexer-acknowledgment>
        let Some(ack) = ack else {
            return Delivery::Taken;
        };
        let Some(ack) = ack.as_u64().or_else(|| ack.as_str()?.parse().ok()) else {
            // Without a usable ID, Splunk can't be asked whether it stored the records.
            return Delivery::Again(Trouble::Answer, None);
        };
        let records = items
            .iter()
            .map(|item| (item.id(), Arc::clone(&item.bytes)));
        let pending = Pending {
            ack,
            records: records.collect(),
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

    /// Creates a sender that waits for the acknowledgment of record 1. Nothing listens at its
    /// address.
    fn waiting(since: Instant) -> Sender {
        // The file is written once for all tests. If each test wrote it, another test could read
        // the file while it's empty.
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
            records: vec![(item(1).id(), item(1).bytes)],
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
        // The sender asks for the acknowledgment again, and doesn't send the record.
        assert_eq!(sender.send(&[item(1)], time), unconfirmed);
        assert!(sender.pending.is_some());
        // A different batch is sent.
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
        // The next attempt sends the record.
        assert_ne!(sender.send(&[item(1)], time), unconfirmed);
    }

    #[test]
    fn a_record_with_the_id_of_an_unconfirmed_one_is_sent() {
        let time = Duration::from_millis(100);
        let unconfirmed = Delivery::Again(Trouble::Unconfirmed, None);
        let mut sender = waiting(Instant::now());
        // The application can give two records the same ID.
        let other = Item {
            bytes: b"{\"a\":1}".to_vec().into(),
            ..item(1)
        };
        assert_ne!(sender.send(&[other], time), unconfirmed);
    }

    #[test]
    fn waiting_for_an_acknowledgment_ends_in_time() {
        // Connections succeed, but no request is answered.
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        silent.set_nonblocking(true).unwrap();
        let url = format!("http://{}", silent.local_addr().unwrap());
        let time = Duration::from_millis(20);
        // On a busy machine, an attempt can take longer, so only the quickest counts.
        let attempt = || {
            let mut sender = waiting(Instant::now());
            sender.client = Client::new(Endpoint::new(&url), true);
            sender.client.prepare().unwrap();
            // The timeout is shorter than the wait before the first request.
            sender.pending.as_mut().unwrap().wait = Duration::from_secs(1);
            let begun = Instant::now();
            let unconfirmed = Delivery::Again(Trouble::Unconfirmed, None);
            assert_eq!(sender.send(&[item(1)], time), unconfirmed);
            begun.elapsed()
        };
        let quickest = (0..20).map(|_| attempt()).min().unwrap();
        assert!(quickest < Duration::from_millis(80), "{quickest:?}");
        // The sender still asked for the acknowledgment.
        assert!(silent.accept().is_ok());
    }
}
