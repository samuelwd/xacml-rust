//! A scripted server for one case, and a call of the client to it.

use std::{
    io,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use serde_json::Value;

use super::{Client, Got, Stage, Target};
use crate::{
    report::Weight,
    wire::{Line, Listener, Request, head},
};

/// What the client is given to send as its credentials.
pub(super) const CREDENTIALS: &str = "Bearer conformance-secret";
/// The most that an endless answer sends.
pub(super) const FLOOD: usize = 48 << 20;

/// An answer on the wire.
pub(super) enum Wire {
    /// A proper answer: 200, `application/json`.
    Json(Value),
    /// The same, with this text for a body.
    Text(String),
    /// A whole answer.
    Full(u16, Vec<(String, String)>, Vec<u8>),
    /// These bytes, and then the end of the connection. A head that
    /// [`head`] wrote gets the request's identifier (Section 10.1.3), unless it
    /// has one.
    Bytes(Vec<u8>),
    /// A proper head, this start, and then more and more, up to [`FLOOD`].
    Flood(String),
    /// A proper head, this start, and then a space at a time.
    Drip(String),
    /// A proper head, and then more and more headers, up to [`FLOOD`].
    Heads,
    /// Proper answers with these bodies, one after the other, on a connection
    /// that is said to stay. It does so until the client speaks or leaves, or
    /// ends at once.
    Kept(Vec<String>, bool),
    /// Nothing, for a while.
    Silence,
}

impl Wire {
    pub(super) fn status(status: u16, body: &str) -> Wire {
        Wire::typed(status, "application/json", body)
    }

    pub(super) fn typed(status: u16, kind: &str, body: &str) -> Wire {
        let headers = vec![("Content-Type".to_owned(), kind.to_owned())];
        Wire::Full(status, headers, body.as_bytes().to_vec())
    }
}

/// Which request this is, and to whom.
pub(super) struct Turn<'a> {
    /// 0 for the first.
    pub(super) number: usize,
    /// The scene's own address.
    pub(super) base: &'a str,
}

pub(super) type Script = Box<dyn Fn(&Request, &Turn<'_>) -> Wire + Send + Sync>;

/// A server that plays one script.
pub(super) struct Scene {
    pub(super) url: String,
    seen: Arc<Mutex<Vec<Request>>>,
    sent: Arc<AtomicUsize>,
    _listener: Listener,
}

impl Scene {
    /// What has been asked so far.
    pub(super) fn seen(&self) -> Vec<Request> {
        self.seen
            .lock()
            .map(|seen| seen.clone())
            .unwrap_or_default()
    }

    /// How much of an endless answer went out.
    pub(super) fn sent(&self) -> usize {
        self.sent.load(Ordering::SeqCst)
    }
}

/// What a case has after a call.
pub(super) struct Played<T> {
    /// `None` if there was no outcome to judge; the check says why.
    pub(super) got: Option<Got<T>>,
    pub(super) scene: Scene,
}

fn write(wire: Wire, request: &Request, line: &mut dyn Line, sent: &AtomicUsize) -> io::Result<()> {
    let id = request.header("x-request-id").map(str::to_owned);
    let with_id = |mut headers: Vec<(String, String)>| {
        if let Some(id) = &id {
            headers.push(("X-Request-ID".to_owned(), id.clone()));
        }
        headers
    };
    let plain = || {
        with_id(vec![(
            "Content-Type".to_owned(),
            "application/json".to_owned(),
        )])
    };
    let whole = |status: u16, headers: Vec<(String, String)>, length: Option<usize>| {
        let headers: Vec<(&str, &str)> = headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        head(status, &headers, length)
    };
    let limit = Duration::from_secs(60);
    match wire {
        Wire::Json(value) => {
            let body = value.to_string();
            line.write_all(&whole(200, plain(), Some(body.len())))?;
            line.write_all(body.as_bytes())
        }
        Wire::Text(body) => {
            line.write_all(&whole(200, plain(), Some(body.len())))?;
            line.write_all(body.as_bytes())
        }
        Wire::Full(status, headers, body) => {
            line.write_all(&whole(status, with_id(headers), Some(body.len())))?;
            line.write_all(&body)
        }
        Wire::Bytes(bytes) => line.write_all(&identified(bytes, id.as_deref())),
        Wire::Flood(start) => {
            line.write_all(&whole(200, plain(), None))?;
            line.write_all(start.as_bytes())?;
            let part = [b'a'; 64 << 10];
            while sent.load(Ordering::SeqCst) < FLOOD {
                line.write_all(&part)?;
                sent.fetch_add(part.len(), Ordering::SeqCst);
            }
            Ok(())
        }
        Wire::Heads => {
            line.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n")?;
            let part = format!("X-More: {}\r\n", "a".repeat(1000)).repeat(64);
            while sent.load(Ordering::SeqCst) < FLOOD {
                line.write_all(part.as_bytes())?;
                sent.fetch_add(part.len(), Ordering::SeqCst);
            }
            Ok(())
        }
        Wire::Kept(bodies, stays) => {
            let mut bytes = Vec::new();
            for body in bodies {
                let length = Some(body.len());
                let head = String::from_utf8_lossy(&whole(200, plain(), length)).into_owned();
                bytes.extend(head.replace("Connection: close\r\n", "").into_bytes());
                bytes.extend(body.into_bytes());
            }
            line.write_all(&bytes)?;
            line.flush()?;
            if stays {
                let _ = line.read(&mut [0; 1])?;
            }
            Ok(())
        }
        Wire::Drip(start) => {
            line.write_all(&whole(200, plain(), None))?;
            line.write_all(start.as_bytes())?;
            let begun = Instant::now();
            while begun.elapsed() < limit {
                line.write_all(b" ")?;
                line.flush()?;
                thread::sleep(Duration::from_millis(100));
            }
            Ok(())
        }
        Wire::Silence => {
            thread::sleep(limit);
            Ok(())
        }
    }
}

fn identified(mut bytes: Vec<u8>, id: Option<&str>) -> Vec<u8> {
    let position = |bytes: &[u8], text: &str| {
        let mut windows = bytes.windows(text.len());
        windows.position(|part| part.eq_ignore_ascii_case(text.as_bytes()))
    };
    let written = "\r\nConnection: close\r\n";
    if let Some(id) = id
        && position(&bytes, "\r\nX-Request-ID:").is_none()
        && let Some(at) = position(&bytes, written)
    {
        let at = at + written.len();
        bytes.splice(at..at, format!("X-Request-ID: {id}\r\n").into_bytes());
    }
    bytes
}

/// The requests after which a call has no end. A client that stops earlier has
/// a limit of its own.
const ENDLESS: usize = 3_000;

impl Stage<'_> {
    /// Starts a server that plays this script.
    pub(super) fn scene(&self, script: Script) -> Result<Scene, String> {
        let tls = self.settings.tls.then(|| self.authority.server());
        self.scene_with(tls, script)
    }

    /// One whose certificate the client has no reason to trust.
    pub(super) fn stranger(&self, script: Script) -> Result<Scene, String> {
        self.scene_with(Some(self.stranger.server()), script)
    }

    /// One without TLS.
    pub(super) fn plain(&self, script: Script) -> Result<Scene, String> {
        self.scene_with(None, script)
    }

    pub(super) fn scene_with(
        &self,
        tls: Option<Arc<rustls::ServerConfig>>,
        script: Script,
    ) -> Result<Scene, String> {
        let seen: Arc<Mutex<Vec<Request>>> = Arc::default();
        let sent: Arc<AtomicUsize> = Arc::default();
        let base: Arc<Mutex<String>> = Arc::default();
        let (all, own, count) = (seen.clone(), base.clone(), sent.clone());
        let listener = Listener::start(
            tls,
            Arc::new(move |request: &Request, line: &mut dyn Line| {
                let number = {
                    let mut all = all.lock().map_err(|_| io::Error::other("poisoned"))?;
                    all.push(request.clone());
                    all.len() - 1
                };
                let base = own.lock().map(|base| base.clone()).unwrap_or_default();
                let wire = script(
                    request,
                    &Turn {
                        number,
                        base: &base,
                    },
                );
                write(wire, request, line, &count)
            }),
        )
        .map_err(|error| error.to_string())?;
        let url = listener.url();
        if let Ok(mut base) = base.lock() {
            base.clone_from(&url);
        }
        Ok(Scene {
            url,
            seen,
            sent,
            _listener: listener,
        })
    }

    pub(super) fn target(&self, base_url: &str) -> Target {
        Target {
            base_url: base_url.to_owned(),
            ca_pem: self.settings.tls.then(|| self.authority.pem().to_owned()),
            authorization: CREDENTIALS.to_owned(),
            timeout: self.settings.timeout,
        }
    }

    /// Calls a client that is given its address.
    pub(super) fn call<T: Send + 'static>(
        &mut self,
        target: Target,
        slow: Weight,
        act: impl FnOnce(&mut dyn Client) -> Option<Got<T>> + Send + 'static,
    ) -> Option<Got<T>> {
        let connect = self.connect.clone();
        self.within(slow, move || match connect.connect(&target) {
            Ok(mut client) => act(client.as_mut()),
            Err(why) => Some(Err(why)),
        })
    }

    /// Calls a client that asks for the metadata first.
    pub(super) fn call_discovered<T: Send + 'static>(
        &mut self,
        target: Target,
        slow: Weight,
        act: impl FnOnce(&mut dyn Client) -> Option<Got<T>> + Send + 'static,
    ) -> Option<Got<T>> {
        let connect = self.connect.clone();
        self.within(slow, move || match connect.discover(&target)? {
            Ok(mut client) => act(client.as_mut()),
            Err(why) => Some(Err(why)),
        })
    }

    /// Runs a call in a thread of its own, for no longer than four times the
    /// client's own limit and a little: `slow` says how much more matters.
    pub(super) fn within<T: Send + 'static>(
        &mut self,
        slow: Weight,
        act: impl FnOnce() -> Option<Got<T>> + Send + 'static,
    ) -> Option<Got<T>> {
        self.within_requests(slow, || 0, act)
    }

    /// The same for a call that sends many requests, each with a limit of its
    /// own: it goes on as long as `sent` grows, up to `ENDLESS`. On a busy
    /// machine the time alone doesn't tell a slow client from an endless one.
    fn within_requests<T: Send + 'static>(
        &mut self,
        slow: Weight,
        sent: impl Fn() -> usize,
        act: impl FnOnce() -> Option<Got<T>> + Send + 'static,
    ) -> Option<Got<T>> {
        let (tell, told) = mpsc::channel();
        thread::spawn(move || {
            let got = catch_unwind(AssertUnwindSafe(act));
            drop(tell.send(got));
        });
        let limit = self.settings.timeout * 4 + Duration::from_secs(3);
        let mut before = 0;
        let told = loop {
            let told = told.recv_timeout(limit);
            let now = sent();
            if told.is_ok() || now <= before || now >= ENDLESS {
                break told;
            }
            before = now;
        };
        match told {
            Ok(Ok(Some(got))) => Some(got),
            Ok(Ok(None)) => {
                self.check.skip("the client has no such call");
                None
            }
            Ok(Err(_)) => {
                self.check.say(Weight::Must, "the client panicked");
                None
            }
            Err(_) => {
                self.check.say(
                    slow,
                    format!(
                        "no end within {limit:?}, for a client told to wait {:?}",
                        self.settings.timeout
                    ),
                );
                None
            }
        }
    }

    /// Starts a scene without an end, and calls a client that has to find one.
    pub(super) fn play_endless<T: Send + 'static>(
        &mut self,
        script: Script,
        act: impl FnOnce(&mut dyn Client) -> Option<Got<T>> + Send + 'static,
    ) -> Option<Played<T>> {
        let scene = self.scene(script);
        self.played(scene, |stage, scene| {
            let (connect, target) = (stage.connect.clone(), stage.target(&scene.url));
            let sent = || scene.seen().len();
            stage.within_requests(Weight::Should, sent, move || {
                match connect.connect(&target) {
                    Ok(mut client) => act(client.as_mut()),
                    Err(why) => Some(Err(why)),
                }
            })
        })
    }

    /// Starts a scene and calls a client that is given its address.
    pub(super) fn play<T: Send + 'static>(
        &mut self,
        script: Script,
        act: impl FnOnce(&mut dyn Client) -> Option<Got<T>> + Send + 'static,
    ) -> Option<Played<T>> {
        self.play_slowly(script, Weight::Must, act)
    }

    pub(super) fn play_slowly<T: Send + 'static>(
        &mut self,
        script: Script,
        slow: Weight,
        act: impl FnOnce(&mut dyn Client) -> Option<Got<T>> + Send + 'static,
    ) -> Option<Played<T>> {
        let scene = self.scene(script);
        self.played(scene, |stage, scene| {
            stage.call(stage.target(&scene.url), slow, act)
        })
    }

    fn played<T>(
        &mut self,
        scene: Result<Scene, String>,
        call: impl FnOnce(&mut Self, &Scene) -> Option<Got<T>>,
    ) -> Option<Played<T>> {
        match scene {
            Ok(scene) => Some(Played {
                got: call(self, &scene),
                scene,
            }),
            Err(why) => {
                self.check
                    .skip(format!("the scripted server didn't start: {why}"));
                None
            }
        }
    }
}
