//! Starts the program, and exchanges HTTP messages with it over plain sockets.

use std::io::{self, BufRead as _, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const XML: &str = "application/xacml+xml";
pub const JSON: &str = "application/xacml+json";
pub const XACML: &str = "urn:oasis:names:tc:xacml:3.0:core:schema:wd-17";
const PROGRAM: &str = env!("CARGO_BIN_EXE_xacml-rust-server");
/// The time limit for anything that should happen soon. It's long, because the
/// machine may be busy.
pub const PATIENCE: Duration = Duration::from_secs(60);

/// Returns a new, empty folder.
pub fn folder() -> PathBuf {
    static NUMBER: AtomicU32 = AtomicU32::new(0);
    let name = format!("{}-{}", std::process::id(), NUMBER.fetch_add(1, Ordering::Relaxed));
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).expect("a folder");
    folder
}

/// Returns a folder with one root policy.
pub fn folder_with(policy: &str) -> PathBuf {
    let folder = folder();
    std::fs::write(folder.join("root.xml"), policy).expect("a file");
    folder
}

/// Returns a policy with one rule. `body` is the content of the rule.
pub fn policy(id: &str, effect: &str, body: &str) -> String {
    format!(
        "<Policy xmlns=\"{XACML}\" PolicyId=\"{id}\" Version=\"1.0\" \
         RuleCombiningAlgId=\"urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-overrides\">\
         <Target/><Rule RuleId=\"r\" Effect=\"{effect}\">{body}</Rule></Policy>"
    )
}

pub fn permits() -> String {
    policy("permits", "Permit", "")
}

/// Returns a policy whose condition compares each `n` of the subject with every
/// `n`, four times. For equal integers, none is greater than another, so every
/// comparison runs, and the steps grow with the square of their number.
pub fn slow_policy() -> String {
    let integers = "<AttributeDesignator Category=\"urn:oasis:names:tc:xacml:1.0:subject-category:access-subject\" \
        AttributeId=\"n\" DataType=\"http://www.w3.org/2001/XMLSchema#integer\" MustBePresent=\"false\"/>";
    let pairs = format!(
        "<Apply FunctionId=\"urn:oasis:names:tc:xacml:3.0:function:any-of-any\">\
         <Function FunctionId=\"urn:oasis:names:tc:xacml:1.0:function:integer-greater-than\"/>{integers}{integers}</Apply>"
    );
    let either = format!(
        "<Condition><Apply FunctionId=\"urn:oasis:names:tc:xacml:1.0:function:not\">\
         <Apply FunctionId=\"urn:oasis:names:tc:xacml:1.0:function:or\">{}</Apply></Apply></Condition>",
        pairs.repeat(4)
    );
    policy("slow", "Permit", &either)
}

/// Returns a request with `count` equal integers.
pub fn with_integers(count: usize) -> String {
    let value = "<AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#integer\">7</AttributeValue>";
    request("access-subject", "n", false, &value.repeat(count))
}

/// Returns a request with a string attribute of the subject. The response
/// includes the attribute if `included`.
pub fn with_string(value: &str, included: bool) -> String {
    let value =
        format!("<AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#string\">{value}</AttributeValue>");
    request("access-subject", "s", included, &value)
}

fn request(category: &str, id: &str, included: bool, values: &str) -> String {
    format!(
        "<Request xmlns=\"{XACML}\" ReturnPolicyIdList=\"false\" CombinedDecision=\"false\">\
         <Attributes Category=\"urn:oasis:names:tc:xacml:1.0:subject-category:{category}\">\
         <Attribute AttributeId=\"{id}\" IncludeInResult=\"{included}\">{values}</Attribute></Attributes></Request>"
    )
}

/// Returns the decisions of an XML response, with their status codes.
pub fn decisions(body: &str) -> Vec<(String, String)> {
    let between = |text: &str, start: &str, end: &str| {
        let from = text.find(start).expect(start) + start.len();
        text[from..from + text[from..].find(end).expect(end)].to_owned()
    };
    let read = |result: &str| {
        let status = between(result, "Value=\"urn:oasis:names:tc:xacml:1.0:status:", "\"");
        (between(result, "<Decision>", "<"), status)
    };
    body.split("<Result>").skip(1).map(read).collect()
}

/// Returns whether a response has exactly one result, with this decision and
/// status code.
pub fn is(body: &str, decision: &str, status: &str) -> bool {
    decisions(body) == [(decision.to_owned(), status.to_owned())]
}

fn command(arguments: &[&str]) -> Command {
    let mut command = Command::new(PROGRAM);
    // Ignores settings in the environment of whoever runs the tests.
    command.env_clear().args(arguments).stdin(Stdio::null());
    command
}

/// Runs the program until it ends, and returns its output.
pub fn run(arguments: &[&str], variables: &[(&str, &str)]) -> Output {
    let mut command = command(arguments);
    command.envs(variables.iter().copied()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command.spawn().expect("the program runs");
    let start = Instant::now();
    while child.try_wait().expect("its state").is_none() {
        if start.elapsed() > PATIENCE {
            // A program that was killed has no exit code.
            child.kill().expect("it runs");
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    child.wait_with_output().expect("its output")
}

/// A running server, stopped when it's dropped.
pub struct Server {
    child: Child,
    pub address: SocketAddr,
    pub admin: SocketAddr,
    log: Arc<Mutex<String>>,
}

impl Server {
    /// Starts a server with a folder of policies, on two free ports.
    pub fn start(folder: &Path, arguments: &[&str]) -> Self {
        let folder = folder.to_str().expect("a name");
        let mut all = vec!["--policies", folder, "--listen", "127.0.0.1:0", "--admin-listen", "127.0.0.1:0"];
        all.extend(arguments);
        let mut server = Self::spawn(&mut command(&all));
        server.admin = server.logged_address("listening for admin");
        server
    }

    /// Starts a server with settings from the environment. Reads only the
    /// address of the decision listener from the log.
    pub fn start_by_environment(variables: &[(&str, &str)]) -> Self {
        Self::spawn(command(&[]).envs(variables.iter().copied()))
    }

    fn spawn(command: &mut Command) -> Self {
        let mut child = command.stderr(Stdio::piped()).spawn().expect("the program runs");
        let log = Arc::new(Mutex::new(String::new()));
        let lines = BufReader::new(child.stderr.take().expect("its standard error"));
        let copy = Arc::clone(&log);
        std::thread::spawn(move || {
            for line in lines.lines().map_while(Result::ok) {
                let mut log = copy.lock().expect("the log");
                log.push_str(&line);
                log.push('\n');
            }
        });
        let unknown = SocketAddr::from(([127, 0, 0, 1], 0));
        let mut server = Server { child, address: unknown, admin: unknown, log };
        server.address = server.logged_address("listening for decisions");
        server
    }

    /// Waits for the log line with `text`, and returns its address. For a Unix
    /// socket, returns `self.address` unchanged.
    fn logged_address(&mut self, text: &str) -> SocketAddr {
        until("the server listens", || {
            assert!(self.child.try_wait().expect("its state").is_none(), "it ended: {}", self.log());
            let log = self.log();
            let line = log.lines().find(|line| line.contains(text))?;
            let Some((_, address)) = line.split_once("://") else {
                assert!(line.contains("unix:"), "{line}");
                return Some(self.address);
            };
            address.split(['/', '"', ' ']).next()?.parse().ok()
        })
    }

    /// Returns the peak memory of the process in MiB.
    pub fn peak_memory(&self) -> u64 {
        self.memory("VmHWM:")
    }

    pub fn threads(&self) -> usize {
        std::fs::read_dir(format!("/proc/{}/task", self.child.id())).expect("its threads").count()
    }

    /// Returns a memory value from `/proc` in MiB, such as `VmRSS:` for the
    /// current memory.
    pub fn memory(&self, name: &str) -> u64 {
        let status = std::fs::read_to_string(format!("/proc/{}/status", self.child.id())).expect("its status");
        let line = status.lines().find_map(|line| line.strip_prefix(name)).expect("its memory");
        line.trim().trim_end_matches(" kB").parse::<u64>().expect("a number") / 1024
    }

    pub fn log(&self) -> String {
        self.log.lock().expect("the log").clone()
    }

    pub fn wait_for_log(&self, text: &str) {
        until(text, || self.log().contains(text).then_some(()));
    }

    pub fn signal(&self, name: &str) {
        let kill = format!("kill -{name} {}", self.child.id());
        assert!(Command::new("sh").args(["-c", &kill]).status().expect("sh runs").success());
    }

    /// Waits until the process ends.
    pub fn end(&mut self) -> ExitStatus {
        until("the end of the server", || self.child.try_wait().expect("its state"))
    }

    /// Returns whether the process still runs.
    pub fn runs(&mut self) -> bool {
        self.child.try_wait().expect("its state").is_none()
    }

    pub fn connect(&self) -> TcpStream {
        connect(self.address)
    }

    /// Requests a decision on a new connection.
    pub fn decide(&self, body: &str) -> Answer {
        self.post(&[("Content-Type", XML)], body.as_bytes())
    }

    pub fn post(&self, headers: &[(&str, &str)], body: &[u8]) -> Answer {
        exchange(&mut self.connect(), &message("POST", "/pdp", headers, body)).expect("an answer")
    }

    pub fn ask(&self, address: SocketAddr, method: &str, path: &str, headers: &[(&str, &str)]) -> Answer {
        exchange(&mut connect(address), &message(method, path, headers, b"")).expect("an answer")
    }

    pub fn reload(&self) -> Answer {
        self.ask(self.admin, "POST", "/reload", &[])
    }

    /// Returns the value of a metric.
    pub fn metric(&self, name: &str) -> u64 {
        let text = self.ask(self.admin, "GET", "/metrics", &[]).body;
        let value = text.lines().find_map(|line| line.strip_prefix(name)?.strip_prefix(' '));
        value.unwrap_or_else(|| panic!("{name} isn't in {text}")).parse().expect("a number")
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Repeats `attempt` until it returns a value, and returns that value.
pub fn until<T>(what: &str, mut attempt: impl FnMut() -> Option<T>) -> T {
    let start = Instant::now();
    loop {
        if let Some(value) = attempt() {
            return value;
        }
        assert!(start.elapsed() < PATIENCE, "waited too long: {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

pub fn connect(address: SocketAddr) -> TcpStream {
    let stream = TcpStream::connect(address).expect("a connection");
    stream.set_read_timeout(Some(PATIENCE)).expect("a timeout");
    stream
}

#[derive(Debug)]
pub struct Answer {
    pub status: u16,
    pub head: String,
    pub body: String,
}

impl Answer {
    pub fn header(&self, name: &str) -> Option<&str> {
        let mut lines = self.head.lines().filter_map(|line| line.split_once(": "));
        lines.find(|(own, _)| own.eq_ignore_ascii_case(name)).map(|(_, value)| value)
    }
}

pub fn message(method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut message = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\n");
    for (name, value) in headers {
        message += &format!("{name}: {value}\r\n");
    }
    if method == "POST" {
        message += &format!("Content-Length: {}\r\n", body.len());
    }
    let mut message = (message + "\r\n").into_bytes();
    message.extend(body);
    message
}

/// Sends a message and reads the answer. Leaves the connection open.
pub fn exchange(stream: &mut (impl Read + Write), message: &[u8]) -> io::Result<Answer> {
    stream.write_all(message)?;
    stream.flush()?;
    read_answer(stream, message.starts_with(b"HEAD"))
}

pub fn read_answer(stream: &mut impl Read, has_no_body: bool) -> io::Result<Answer> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        stream.read_exact(&mut byte)?;
        head.push(byte[0]);
    }
    let head = String::from_utf8(head).expect("text");
    let status = head.split(' ').nth(1).and_then(|status| status.parse().ok()).expect("a status");
    let mut answer = Answer { status, head, body: String::new() };
    let length: usize = answer.header("content-length").map_or(0, |length| length.parse().expect("a number"));
    let mut body = vec![0; if has_no_body { 0 } else { length }];
    stream.read_exact(&mut body)?;
    answer.body = String::from_utf8(body).expect("text");
    Ok(answer)
}
