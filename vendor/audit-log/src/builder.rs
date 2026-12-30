//! The settings of a log, and its start.

use std::collections::HashSet;
use std::fmt;
use std::io;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::sync::mpsc::channel;
use std::thread::{self, JoinHandle};

use crate::destination::{Destination, Kind};
use crate::log::{Logger, Shared};
use crate::primitives::{self, Unready, unready};
use crate::privacy::Limits;
use crate::record::Recorder;
use crate::sink::{self, Told};
use crate::status::Guard;
use crate::worker::Worker;
use crate::{AuditLog, Catalog, CatalogError, Format, Privacy, Service};

/// The settings of a log. See
/// [Settings](https://github.com/samuelwd/audit-log-rust/blob/main/docs/audit-log.md#settings).
#[must_use = "a log begins with `start`"]
pub struct Builder {
    service: Service,
    catalog: Catalog,
    privacy: Privacy,
    destinations: Vec<Destination>,
    queue: usize,
    queue_bytes: usize,
    record: usize,
    text: usize,
}

/// Why a log can't start.
#[derive(Debug)]
#[non_exhaustive]
pub enum StartError {
    /// There's no destination.
    NoDestination,
    /// Two destinations have the same name.
    SameName(String),
    /// [`Privacy`] has a path to hash and no key.
    NoHashKey,
    /// A path in [`Privacy`] names nothing that a record has, or something that no
    /// setting changes, such as `/time`.
    UnknownPath(String),
    /// A file has a hash chain and a format other than [`Format::Json`].
    ChainFormat(String),
    /// The catalog.
    Catalog(CatalogError),
    /// The settings of a destination, and what is wrong with them.
    Settings(String, String),
    /// A destination can't be opened.
    Open(String, io::Error),
    /// A thread can't be started.
    Thread(io::Error),
    /// The OpenSSL FIPS module can't be used, and why. Only a build with the feature
    /// `fips` returns it.
    Fips(String),
}

impl StartError {
    /// Why a destination can't be opened, which may be the FIPS module and not a file.
    pub(crate) fn open(name: String, error: io::Error) -> Self {
        match unready(&error) {
            Some(unready) => unready.into(),
            None => StartError::Open(name, error),
        }
    }
}

impl From<Unready> for StartError {
    fn from(unready: Unready) -> Self {
        StartError::Fips(unready.to_string())
    }
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StartError::NoDestination => f.write_str("the log has no destination"),
            StartError::SameName(name) => write!(f, "two destinations have the name {name:?}"),
            StartError::NoHashKey => f.write_str("a path to hash needs a hash key"),
            StartError::UnknownPath(path) => write!(
                f,
                "the path {path:?} names nothing that the privacy settings can change"
            ),
            StartError::ChainFormat(name) => write!(
                f,
                "destination {name:?}: a hash chain needs the format Json"
            ),
            StartError::Catalog(error) => error.fmt(f),
            StartError::Settings(name, problem) => write!(f, "destination {name:?}: {problem}"),
            StartError::Open(name, error) => write!(f, "destination {name:?}: {error}"),
            StartError::Thread(error) => write!(f, "no thread for the log: {error}"),
            StartError::Fips(problem) => f.write_str(problem),
        }
    }
}

impl std::error::Error for StartError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            StartError::Catalog(error) => Some(error),
            StartError::Open(_, error) | StartError::Thread(error) => Some(error),
            _ => None,
        }
    }
}

impl Builder {
    pub(crate) fn new(service: Service) -> Self {
        Builder {
            service,
            catalog: Catalog::default(),
            privacy: Privacy::new(),
            destinations: Vec::new(),
            queue: 8192,
            queue_bytes: 32 << 20,
            record: 64 << 10,
            text: 1024,
        }
    }

    /// Sets the types of events that the application writes. An event of any other
    /// type is [`Refused::Undeclared`](crate::Refused::Undeclared), and written as `audit_log.type.refuse`, without
    /// its content.
    pub fn catalog(mut self, catalog: Catalog) -> Self {
        self.catalog = catalog;
        self
    }

    /// Sets which values are written, and in what form.
    pub fn privacy(mut self, privacy: Privacy) -> Self {
        self.privacy = privacy;
        self
    }

    /// Adds a destination.
    pub fn to(mut self, destination: Destination) -> Self {
        self.destinations.push(destination);
        self
    }

    /// Sets how many events (8192 without it) and roughly how many bytes (32 MiB)
    /// can wait to be made into records.
    pub fn queue(mut self, events: usize, bytes: usize) -> Self {
        self.queue = events.clamp(1, 1 << 20);
        self.queue_bytes = bytes.clamp(64 << 10, 1 << 32);
        self
    }

    /// Sets the longest record in its own JSON form (64 KiB without it, from 4 KiB
    /// to 1 MiB). A longer one loses its input, then its result, its details, and
    /// so on, and says so in `cut`. The type, time, ID, outcome, and trace always stay.
    pub fn longest_record(mut self, bytes: usize) -> Self {
        self.record = bytes.clamp(4 << 10, 1 << 20);
        self
    }

    /// Sets the longest text in an input or a result (1024 bytes without it, up to
    /// 64 KiB). A longer one is cut.
    pub fn longest_text(mut self, bytes: usize) -> Self {
        self.text = bytes.clamp(1, 64 << 10);
        self
    }

    /// Opens the destinations and starts the log.
    ///
    /// # Errors
    ///
    /// The settings contradict each other, or a file can't be opened or its hash
    /// chain can't be continued. A receiver that can't be reached is no error. With the
    /// feature `fips`, also [`StartError::Fips`], before anything is opened if the module
    /// isn't there.
    pub fn start(self) -> Result<AuditLog, StartError> {
        primitives::ready()?;
        if self.destinations.is_empty() {
            return Err(StartError::NoDestination);
        }
        if self.privacy.lacks_key() {
            return Err(StartError::NoHashKey);
        }
        let (mut names, mut paths) = (HashSet::new(), HashSet::new());
        for destination in &self.destinations {
            if !names.insert(destination.name.as_str()) {
                return Err(StartError::SameName(destination.name.clone()));
            }
            let problem = destination.problem(self.record).or_else(|| {
                let twice = destination.paths().any(|path| !paths.insert(path));
                twice.then_some("another setting of the log has the same path")
            });
            if let Some(problem) = problem {
                return Err(StartError::Settings(
                    destination.name.clone(),
                    problem.to_owned(),
                ));
            }
            if destination.is_chained() && destination.format != Format::Json {
                return Err(StartError::ChainFormat(destination.name.clone()));
            }
        }
        let catalog = self.catalog.complete().map_err(StartError::Catalog)?;
        if let Some(path) = self.privacy.unknown(&catalog) {
            return Err(StartError::UnknownPath(path));
        }
        let limits = Limits {
            text: self.text,
            items: 256,
            depth: 16,
            values: 10_000,
        };
        let shared = Arc::new(Shared::new(
            &catalog,
            &self.privacy,
            (self.queue, self.queue_bytes),
            &self.destinations,
        )?);
        // Everything that can fail comes before the first thread.
        let recorder = Recorder::new(self.service, catalog, self.privacy, limits, self.record);
        let mut opened = Vec::new();
        for destination in self.destinations {
            opened.push(Opened::open(destination, &recorder.service)?);
        }
        let (sender, receiver) = channel();
        let logger = Logger::new(Arc::clone(&shared), sender);
        let mut threads = Vec::new();
        for (index, opened) in opened.into_iter().enumerate() {
            opened
                .start(index, &logger, &mut threads)
                .map_err(StartError::Thread)?;
        }
        let own = Arc::clone(&shared);
        let run = move || Worker::new(own, recorder).run(&receiver);
        let worker = thread::Builder::new()
            .name("audit-log".to_owned())
            .spawn(run)
            .map_err(StartError::Thread)?;
        shared.woken_by(worker.thread().clone());
        threads.push(worker);
        Ok(AuditLog::new(logger, threads))
    }
}

/// A destination that was opened and waits for its thread.
enum Opened {
    Local(Box<dyn sink::Sink>),
    #[cfg(feature = "forward")]
    Remote(Box<crate::forward::Forwarder>),
}

impl Opened {
    fn open(destination: Destination, service: &Service) -> Result<Self, StartError> {
        // Read by the destinations that name the service.
        let _ = service;
        let name = destination.name.clone();
        match destination.kind {
            #[cfg(feature = "forward")]
            Kind::Remote(remote) => {
                crate::forward::Forwarder::open(*remote, &name, destination.format, service)
                    .map(|forwarder| Opened::Remote(Box::new(forwarder)))
            }
            kind => match Destination::sink(kind) {
                Ok(sink) => Ok(Opened::Local(sink)),
                Err(error) => Err(StartError::open(name, error)),
            },
        }
    }

    fn start(
        self,
        index: usize,
        logger: &Logger,
        threads: &mut Vec<JoinHandle<()>>,
    ) -> io::Result<()> {
        let shared = Arc::clone(&logger.shared);
        let name = format!("audit-log-{index}");
        match self {
            Opened::Local(mut sink) => {
                let sender = logger.sender.clone();
                let tell = move |shared: &Shared, told| {
                    let state = &shared.destinations[index].state;
                    let name = state.name.clone();
                    match told {
                        Told::Recovered(recovery) => {
                            if !shared.tell(&sender, recovery.event(name), None) {
                                // The log ends, and nobody makes a record of it any more.
                                state.untold.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        // The file itself has no use for it.
                        Told::Checkpoint(checkpoint) => {
                            if shared.destinations.len() > 1 {
                                shared.tell(&sender, checkpoint.event(name), Some(index));
                            }
                        }
                    }
                };
                // Here and not on its own thread: the log could be over before that runs.
                sink::begin(&mut *sink, &shared.destinations[index].state, &|told| {
                    tell(&shared, told);
                });
                let run = move || {
                    let line = &shared.destinations[index];
                    let _guard = Guard(&line.state);
                    sink::run(sink, &line.queue, &line.state, &|told| tell(&shared, told));
                };
                threads.push(thread::Builder::new().name(name).spawn(run)?);
            }
            #[cfg(feature = "forward")]
            Opened::Remote(forwarder) => forwarder.start(&name, index, &shared, threads)?,
        }
        Ok(())
    }
}
