//! A scripted server for one case, and the client's calls to that server.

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

/// The credentials that the client must send in the `Authorization` header.
pub(super) const CREDENTIALS: &str = "Bearer conformance-secret";
/// The number of bytes after which an endless response ends. The count doesn't
/// include the start of the response.
pub(super) const FLOOD: usize = 48 << 20;

/// A response to send to the client.
pub(super) enum Wire {
    /// Sends status 200, `application/json`, and this value as the body.
    Json(Value),
    /// Like `Json`, with this text as the body.
    Text(String),
    /// A complete response: status, headers, and body.
    Full(u16, Vec<(String, String)>, Vec<u8>),
    /// Sends these bytes and closes the connection. If [`head`] wrote the
    /// response head, the server adds the request's identifier (Section
    /// 10.1.3), unless the head already has an identifier.
    Bytes(Vec<u8>),
    /// Sends a valid head and this text, and then more bytes, up to [`FLOOD`].
    Flood(String),
    /// Sends a valid head and this text, and then one space at a time.
    Drip(String),
    /// Sends a valid start of a head and then more and more headers, up to
    /// [`FLOOD`].
    Heads,
    /// Sends a response with status 200 for each of these bodies, one after the
    /// other, without `Connection: close`. If the flag is `true`, the server
    /// keeps the connection open until the client sends something or
    /// disconnects, but at most for 60 seconds. If it is `false`, the server
    /// closes the connection immediately.
    Kept(Vec<String>, bool),
    /// Sends nothing, and closes the connection after 60 seconds.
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

/// The position of a request in the scene, and the scene's address.
pub(super) struct Turn<'a> {
    /// The number of requests before this one: 0 for the first.
    pub(super) number: usize,
    /// The address of the scene that received the request.
    pub(super) base: &'a str,
}

pub(super) type Script = Box<dyn Fn(&Request, &Turn<'_>) -> Wire + Send + Sync>;

/// A server that follows one script.
pub(super) struct Scene {
    pub(super) url: String,
    seen: Arc<Mutex<Vec<Request>>>,
    sent: Arc<AtomicUsize>,
    _listener: Listener,
}

impl Scene {
    /// Returns the requests received so far.
    pub(super) fn seen(&self) -> Vec<Request> {
        self.seen
            .lock()
            .map(|seen| seen.clone())
            .unwrap_or_default()
    }

    /// Returns the number of bytes that endless responses have sent, counted as
    /// for [`FLOOD`].
    pub(super) fn sent(&self) -> usize {
        self.sent.load(Ordering::SeqCst)
    }
}

/// The result of a client's call, and the scene that the client called.
pub(super) struct Played<T> {
    /// `None` if there is no result to check. In that case, `check` contains
    /// the reason.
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

/// The number of requests after which a call counts as endless, so that the
/// suite stops waiting for it at the next timeout. A client that stops earlier
/// has its own limit.
const ENDLESS: usize = 3_000;

fn start(tls: Option<Arc<rustls::ServerConfig>>, script: Script) -> Result<Scene, String> {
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

impl Stage<'_> {
    /// Starts a server that follows this script. If it can't start, marks the case
    /// as skipped, and returns `None`. The other functions that start a server
    /// do the same.
    pub(super) fn scene(&mut self, script: Script) -> Option<Scene> {
        let tls = self.settings.tls.then(|| self.authority.server());
        self.scene_with(tls, script)
    }

    /// Starts a server whose certificate the client has no reason to trust.
    pub(super) fn stranger(&mut self, script: Script) -> Option<Scene> {
        self.scene_with(Some(self.stranger.server()), script)
    }

    /// Starts a server without TLS.
    pub(super) fn plain(&mut self, script: Script) -> Option<Scene> {
        self.scene_with(None, script)
    }

    pub(super) fn scene_with(
        &mut self,
        tls: Option<Arc<rustls::ServerConfig>>,
        script: Script,
    ) -> Option<Scene> {
        match start(tls, script) {
            Ok(scene) => Some(scene),
            Err(why) => {
                self.check
                    .skip(format!("the scripted server didn't start: {why}"));
                None
            }
        }
    }

    pub(super) fn target(&self, base_url: &str) -> Target {
        Target {
            base_url: base_url.to_owned(),
            ca_pem: self.settings.tls.then(|| self.authority.pem().to_owned()),
            authorization: CREDENTIALS.to_owned(),
            timeout: self.settings.timeout,
        }
    }

    /// Creates a client with the PDP's address, and calls it.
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

    /// Creates a client that first requests the PDP's metadata, and calls it.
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

    /// Runs a call in its own thread, and waits for at most four times the
    /// client's own time limit plus 3 seconds. `slow` is the weight of the
    /// finding if the call takes longer.
    pub(super) fn within<T: Send + 'static>(
        &mut self,
        slow: Weight,
        act: impl FnOnce() -> Option<Got<T>> + Send + 'static,
    ) -> Option<Got<T>> {
        self.within_requests(slow, || 0, act)
    }

    /// Like [`within`](Stage::within), but for a call that sends many requests,
    /// each with its own time limit. Keeps waiting as long as `sent` grows, up
    /// to [`ENDLESS`]. On a busy machine, the elapsed time alone doesn't
    /// distinguish a slow client from one that never stops.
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

    /// Starts a scene whose responses never end the search, and calls a client
    /// that must stop by itself.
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

    /// Starts a scene, and calls a client with the scene's address.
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
        scene: Option<Scene>,
        call: impl FnOnce(&mut Self, &Scene) -> Option<Got<T>>,
    ) -> Option<Played<T>> {
        let scene = scene?;
        Some(Played {
            got: call(self, &scene),
            scene,
        })
    }
}
