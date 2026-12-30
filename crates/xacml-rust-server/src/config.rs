//! Reads the settings from the command line, the environment, and a file.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use tracing::Level;
use xacml_rust::{Combining, CurrentTime, DEFAULT_BUDGET, Limits};

use crate::audit;
use crate::files;
use crate::log::Format;
use crate::mapping::Obligations;
use crate::server::authzen;
use crate::socket::Address;

/// The maximum bytes of the file of `audit-config`.
const MOST_AUDIT_BYTES: usize = 1 << 20;

/// The prefix of each setting's environment variable.
const PREFIX: &str = "XACML_SERVER_";

enum Kind {
    One,
    /// Can be repeated on the command line and in the file. Environment variables use
    /// `:` between values except for `audit-attribute`, which uses `,`.
    Many,
    /// Has no value on the command line, and `true` or `false` in the environment and the
    /// file.
    Switch,
}

struct Setting {
    name: &'static str,
    kind: Kind,
    value: &'static str,
    default: &'static str,
    help: &'static str,
}

const fn setting(name: &'static str, value: &'static str, default: &'static str, help: &'static str) -> Setting {
    Setting { name, kind: Kind::One, value, default, help }
}

const SETTINGS: [Setting; 41] = [
    setting("config", "<file>", "", "File with settings, a line for each: listen = 127.0.0.1:8080"),
    setting("policies", "<folder>", "", "Folder of policies: *.xml are roots, references/*.xml are for references"),
    Setting { kind: Kind::Many, ..setting("policy", "<file>", "", "Root policy; can be repeated") },
    Setting { kind: Kind::Many, ..setting("reference", "<file>", "", "Policy for references; can be repeated") },
    setting("combine", "<algorithm>", "", "Combining algorithm for several root policies"),
    setting(
        "current-time",
        "<source>",
        "system",
        "Source of the current time: system, or request to let clients set it",
    ),
    setting("watch-interval", "<seconds>", "", "Time between checks for changed files, to reload them; off if not set"),
    setting("listen", "<address>", "127.0.0.1:8080", "Address for decisions: <IP address>:<port> or unix:<path>"),
    Setting { kind: Kind::Switch, ..setting("insecure-listen", "", "", "Let other machines reach listen without TLS") },
    setting("admin-listen", "<address>", "", "Address for reload, metrics, and health; off if not set"),
    Setting {
        kind: Kind::Switch,
        ..setting("insecure-admin-listen", "", "", "Let other machines reach admin-listen, which has no authentication")
    },
    setting("socket-mode", "<octal>", "600", "File mode of the Unix socket for decisions"),
    setting("admin-socket-mode", "<octal>", "600", "File mode of the Unix socket for admin"),
    Setting {
        kind: Kind::Many,
        ..setting("allowed-host", "<name>", "", "Host name that requests can have; can be repeated")
    },
    setting("tls-cert", "<file>", "", "Certificate chain of the server, PEM"),
    setting("tls-key", "<file>", "", "Private key of the server, PEM"),
    setting("client-ca", "<file>", "", "CA certificates of clients, PEM"),
    setting("tokens", "<file>", "", "Bearer tokens of clients: a name and a token on each line"),
    Setting {
        kind: Kind::Switch,
        ..setting("authzen", "", "", "Answer the OpenID AuthZEN Authorization API too, at /access/v1/evaluation(s)")
    },
    setting("authzen-identifier", "<url>", "", "URL of this server in the AuthZEN metadata; no metadata if not set"),
    setting(
        "authzen-obligations",
        "<what>",
        "deny",
        "AuthZEN decision for a Permit with obligations: deny, or context to permit it with them in the context",
    ),
    setting("threads", "<number>", "", "Decisions evaluated at once; the number of cores if not set, and at most 4"),
    setting("queue", "<number>", "256", "Requests that wait for a thread; more get status 503"),
    setting("connections", "<number>", "256", "Open connections"),
    setting(
        "connections-per-address",
        "<number>",
        "",
        "Open connections of one client address; half of --connections if not set",
    ),
    setting(
        "header-timeout",
        "<seconds>",
        "30",
        "Time to receive the next request's headers, or finish a TLS handshake",
    ),
    setting("body-timeout", "<seconds>", "10", "Time to receive a request body, and to send a response"),
    setting("shutdown-delay", "<seconds>", "0", "Time after SIGTERM in which new connections are still accepted"),
    setting("shutdown-timeout", "<seconds>", "5", "Time to finish open requests after that"),
    setting("budget", "<steps>", "10000000", "Evaluation steps per request"),
    setting("request-limits", "<name=number,...>", "document_bytes=1048576", "Limits on a request"),
    setting("policy-limits", "<name=number,...>", "", "Limits on a policy document"),
    setting("response-bytes", "<bytes>", "1048576", "Size of a response"),
    setting(
        "audit-log",
        "<format>",
        "",
        "Audit log on standard output: json, opa, ocsf, ecs, cef, or leef; off if not set",
    ),
    Setting {
        kind: Kind::Many,
        ..setting("audit-include", "<path>", "", "Path of a private value to write to the audit log; can be repeated")
    },
    Setting {
        kind: Kind::Many,
        ..setting(
            "audit-attribute",
            "<category id>",
            "",
            "Attribute to write to the audit log with its values; can be repeated",
        )
    },
    setting("audit-config", "<file>", "", "JSON file with the destinations of the audit log, and all else of it"),
    setting("log-format", "<format>", "text", "Lines of the log: text or json"),
    setting("log-level", "<level>", "info", "Least important lines in the log: error, warn, info, or debug"),
    Setting {
        kind: Kind::Switch,
        ..setting("log-policy-errors", "", "", "Log the text of load errors, which can quote a policy")
    },
    setting("health-check", "<what>", "", "Ask the running server if it's live or ready, and exit with 0 or 1"),
];

/// The settings of a running server.
#[derive(Debug)]
pub(crate) struct Config {
    pub folder: Option<PathBuf>,
    pub roots: Vec<PathBuf>,
    pub references: Vec<PathBuf>,
    pub combine: Option<Combining>,
    pub current_time: CurrentTime,
    pub watch_interval: Option<Duration>,
    pub listen: Address,
    pub admin: Option<Address>,
    pub socket_mode: u32,
    pub admin_socket_mode: u32,
    /// The host names that requests can use, in addition to IP addresses and `localhost`.
    pub allowed_hosts: Vec<String>,
    pub tls: Option<TlsFiles>,
    pub tokens: Option<PathBuf>,
    /// `None` if the AuthZEN API is off.
    pub authzen: Option<AuthzenSettings>,
    pub threads: usize,
    pub queue: usize,
    pub connections: usize,
    pub connections_per_address: usize,
    pub header_timeout: Duration,
    pub body_timeout: Duration,
    pub shutdown_delay: Duration,
    pub shutdown_timeout: Duration,
    pub budget: u64,
    pub request_limits: Limits,
    pub policy_limits: Limits,
    pub response_bytes: usize,
    /// `None` if there's no audit log.
    pub audit: Option<AuditSettings>,
    /// The names of the settings that were given, without switches that are off.
    pub given: Vec<&'static str>,
    pub log_format: Format,
    pub log_level: Level,
    pub log_policy_errors: bool,
}

impl Config {
    /// Returns how many of the available places one client can have, so that others also
    /// find a place. With both tokens and client certificates, a client can have two names,
    /// and therefore two shares.
    pub fn share(&self, places: usize) -> usize {
        let has_two_names = self.tokens.is_some() && self.tls.as_ref().is_some_and(|files| files.client_ca.is_some());
        (places / if has_two_names { 3 } else { 2 }).max(1)
    }
}

#[derive(Debug)]
pub(crate) struct TlsFiles {
    pub certificate: PathBuf,
    pub key: PathBuf,
    pub client_ca: Option<PathBuf>,
}

#[derive(Debug)]
pub(crate) struct AuthzenSettings {
    pub identifier: Option<String>,
    pub obligations: Obligations,
}

/// The audit log's settings, from the options or in a file.
#[derive(Debug)]
pub(crate) enum AuditSettings {
    Stdout {
        format: String,
        /// The paths of the values to include in records.
        include: Vec<String>,
        attributes: Vec<audit::Chosen>,
    },
    File(PathBuf),
}

impl AuditSettings {
    /// Reads the settings, from the file if there is one.
    pub fn read(&self) -> Result<audit::Settings, String> {
        // A chosen attribute implies that its values are included.
        let with_input = |mut settings: audit::Settings| {
            settings.check_input()?;
            if !settings.attributes.is_empty() {
                settings.include("/decision/input")?;
            }
            Ok(settings)
        };
        match self {
            AuditSettings::Stdout { format, include, attributes } => {
                let settings = audit::Settings::stdout(format, include.clone()).and_then(|mut settings| {
                    settings.attributes.clone_from(attributes);
                    with_input(settings)
                });
                settings.map_err(|error| format!("audit-log: {error}"))
            }
            AuditSettings::File(path) => {
                let text = files::read(path, MOST_AUDIT_BYTES).map_err(|failure| format!("audit-config: {failure}"))?;
                let settings = audit::Settings::read(&text).and_then(with_input);
                settings.map_err(|error| format!("audit-config: {path:?}: {error}"))
            }
        }
    }
}

/// The action that the command line requests.
#[derive(Debug)]
pub(crate) enum Command {
    Run(Config),
    CheckHealth(Config, Health),
    /// Print this text and exit.
    Print(String),
}

/// The state that `health-check` asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Health {
    /// Whether the process answers. If it doesn't, a restart helps.
    Live,
    /// Whether the server can make decisions now.
    Ready,
}

impl Health {
    pub fn path(self) -> &'static str {
        match self {
            Health::Live => "/health/live",
            Health::Ready => "/health/ready",
        }
    }
}

fn is_switch(name: &str) -> bool {
    SETTINGS.iter().any(|one| one.name == name && matches!(one.kind, Kind::Switch))
}

/// Returns the separator between the values of a list in an environment variable.
fn separator(name: &str) -> char {
    if name == "audit-attribute" { ',' } else { ':' }
}

fn variable(name: &str) -> String {
    format!("{PREFIX}{}", name.to_uppercase().replace('-', "_"))
}

fn help() -> String {
    let mut text = String::from(
        "xacml-rust-server: XACML 3.0 decisions over HTTP\n\n\
         Usage: xacml-rust-server --policies <folder> [options]\n\n\
         Each option has an environment variable: XACML_SERVER_LISTEN for --listen.\n\
         The command line takes precedence over it, and it over the file of --config.\n\nOptions:\n",
    );
    for one in &SETTINGS {
        let _ = write!(text, "  --{} {}\n      {}", one.name, one.value, one.help);
        if !one.default.is_empty() {
            let _ = write!(text, " [default: {}]", one.default);
        }
        text.push('\n');
    }
    text.push_str("  --version\n  --help\n");
    text
}

/// The values of each setting that was given.
#[derive(Default)]
struct Given(BTreeMap<&'static str, Vec<String>>);

impl Given {
    fn from_environment(variables: impl Iterator<Item = (OsString, OsString)>) -> Result<Self, String> {
        let mut given = Given::default();
        for (name, value) in variables {
            let Some(name) = name.to_str().filter(|name| name.starts_with(PREFIX)) else { continue };
            let Some(one) = SETTINGS.iter().find(|one| variable(one.name) == name) else {
                // Kubernetes sets these for a service named `xacml-server`.
                let rest = &name[PREFIX.len()..];
                if rest.starts_with("SERVICE_") || rest == "PORT" || rest.starts_with("PORT_") {
                    continue;
                }
                return Err(format!("unknown environment variable {name}"));
            };
            let value = value.into_string().map_err(|_| format!("{name} isn't valid UTF-8"))?;
            let values: Vec<String> = match one.kind {
                Kind::Many => value.split(separator(one.name)).map(str::to_owned).collect(),
                Kind::Switch if value != "true" && value != "false" => {
                    return Err(format!("{name} must be true or false"));
                }
                _ => vec![value],
            };
            // An empty variable is an error. `XACML_SERVER_TOKENS=`, for example, must not
            // start a server without tokens.
            if values.iter().any(|value| value.trim().is_empty()) {
                return Err(format!("{name} is empty, or has an empty value: remove it, or give it a value"));
            }
            given.0.insert(one.name, values);
        }
        Ok(given)
    }

    /// Reads the text of a settings file. Errors give the line number without quoting the
    /// line, because the line may contain a secret.
    fn from_file(text: &str) -> Result<Self, String> {
        let mut given = Given::default();
        for (line, number) in text.lines().map(str::trim).zip(1..) {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let wrong = |what: &str| format!("line {number}: {what}");
            let (name, value) = line.split_once('=').ok_or_else(|| wrong("a line must be <name> = <value>"))?;
            let (name, value) = (name.trim(), value.trim());
            let one = SETTINGS.iter().find(|one| one.name == name && !["config", "health-check"].contains(&name));
            let one = one.ok_or_else(|| wrong("there's no such setting"))?;
            if matches!(one.kind, Kind::Switch) && value != "true" && value != "false" {
                return Err(wrong("the value must be true or false"));
            }
            if value.is_empty() {
                return Err(wrong("the value is empty"));
            }
            let values = given.0.entry(one.name).or_default();
            if !values.is_empty() && !matches!(one.kind, Kind::Many) {
                return Err(wrong("the setting is given twice"));
            }
            values.push(value.into());
        }
        Ok(given)
    }

    fn read_arguments(&mut self, arguments: impl Iterator<Item = OsString>) -> Result<Option<String>, String> {
        let mut found: BTreeMap<&'static str, Vec<String>> = BTreeMap::new();
        let mut arguments = arguments
            .map(|argument| argument.into_string().map_err(|argument| format!("{argument:?} isn't valid UTF-8")));
        while let Some(argument) = arguments.next().transpose()? {
            match argument.as_str() {
                "--help" | "-h" => return Ok(Some(help())),
                "--version" | "-V" => {
                    return Ok(Some(concat!("xacml-rust-server ", env!("CARGO_PKG_VERSION"), "\n").into()));
                }
                _ => {}
            }
            let unknown = || format!("unknown argument {argument:?}; --help lists all options");
            let written = argument.strip_prefix("--").ok_or_else(unknown)?;
            let (name, attached) = match written.split_once('=') {
                Some((name, value)) => (name, Some(value.to_owned())),
                None => (written, None),
            };
            let one = SETTINGS.iter().find(|one| one.name == name).ok_or_else(unknown)?;
            let value = match (&one.kind, attached) {
                (Kind::Switch, None) => String::from("true"),
                (Kind::Switch, Some(_)) => return Err(format!("--{name} takes no value")),
                (_, Some(value)) => value,
                (_, None) => arguments.next().transpose()?.ok_or_else(|| format!("--{name} needs a value"))?,
            };
            if value.trim().is_empty() {
                return Err(format!("--{name} is empty"));
            }
            let values = found.entry(one.name).or_default();
            if !values.is_empty() && !matches!(one.kind, Kind::Many) {
                return Err(format!("--{name} is given twice"));
            }
            values.push(value);
        }
        self.0.extend(found);
        Ok(None)
    }

    fn many(&self, name: &str) -> Vec<PathBuf> {
        self.0.get(name).into_iter().flatten().map(PathBuf::from).collect()
    }

    fn is_on(&self, name: &str) -> bool {
        self.0.get(name).is_some_and(|values| values.iter().any(|value| value == "true"))
    }

    /// Returns the value, or the default from the table if there is one.
    fn text(&self, name: &str) -> Option<&str> {
        let given = self.0.get(name).and_then(|values| values.first()).map(String::as_str);
        let default = || SETTINGS.iter().find(|one| one.name == name).map(|one| one.default);
        given.or_else(default).filter(|value| !value.is_empty())
    }

    fn has(&self, name: &str) -> bool {
        self.0.contains_key(name)
    }

    fn path(&self, name: &str) -> Option<PathBuf> {
        self.text(name).map(PathBuf::from)
    }

    fn read<T: FromStr>(&self, name: &str, what: &str) -> Result<Option<T>, String> {
        self.text(name).map(|text| text.parse().map_err(|_| format!("{name} must be {what}, not {text:?}"))).transpose()
    }

    fn number(&self, name: &str) -> Result<usize, String> {
        let number = self.read(name, "a number")?.ok_or_else(|| format!("{name} has no value"))?;
        if number == 0 && !["queue", "shutdown-delay"].contains(&name) {
            Err(format!("{name} must be at least 1"))
        } else {
            Ok(number)
        }
    }

    fn seconds(&self, name: &str) -> Result<Duration, String> {
        let seconds = self.number(name)?;
        // A longer time could overflow the clock.
        match u32::try_from(seconds) {
            Ok(seconds) => Ok(Duration::from_secs(seconds.into())),
            Err(_) => Err(format!("{name} is too long")),
        }
    }

    fn mode(&self, name: &str) -> Result<u32, String> {
        match self.text(name).map(|mode| u32::from_str_radix(mode, 8)) {
            Some(Ok(mode)) if mode <= 0o777 => Ok(mode),
            _ => Err(format!("{name} must be a file mode such as 660")),
        }
    }

    /// Returns host names as in a `Host` header, without a port.
    fn hosts(&self, name: &str) -> Result<Vec<String>, String> {
        let hosts = self.0.get(name).cloned().unwrap_or_default();
        let is_name = |host: &String| host.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"-._".contains(&byte));
        match hosts.iter().find(|host| !is_name(host)) {
            Some(wrong) => Err(format!("{name} must be a host name without a port, not {wrong:?}")),
            None => Ok(hosts),
        }
    }

    /// Applies the table's default for this setting to the limits, and then the values that
    /// were given.
    fn limits(&self, name: &str, mut limits: Limits) -> Result<Limits, String> {
        let default = SETTINGS.iter().find(|one| one.name == name).map_or("", |one| one.default);
        for text in [default, self.text(name).unwrap_or_default()] {
            let mut seen = Vec::new();
            for part in text.split(',').filter(|_| !text.is_empty()) {
                let wrong = || format!("{name} must be a list such as nodes=1000,depth=20, not {part:?}");
                let (field, number) = part.trim().split_once('=').ok_or_else(wrong)?;
                let number: u32 = number.parse().map_err(|_| wrong())?;
                if number == 0 {
                    return Err(format!("{name}: {field} must be at least 1"));
                }
                if seen.contains(&field) {
                    return Err(format!("{name} has {field} twice"));
                }
                seen.push(field);
                let size = number as usize;
                match field {
                    "document_bytes" => limits.document_bytes = size,
                    "nodes" => limits.nodes = number,
                    "depth" => limits.depth = size,
                    "expression_depth" => limits.expression_depth = size,
                    "attributes" => limits.attributes = size,
                    "namespaces" => limits.namespaces = size,
                    _ => return Err(format!("{name} has an unknown limit {field:?}")),
                }
            }
        }
        Ok(limits)
    }
}

fn algorithm(name: &str) -> Option<Combining> {
    Some(match name {
        "deny-overrides" => Combining::DenyOverrides,
        "permit-overrides" => Combining::PermitOverrides,
        "deny-unless-permit" => Combining::DenyUnlessPermit,
        "permit-unless-deny" => Combining::PermitUnlessDeny,
        "first-applicable" => Combining::FirstApplicable,
        "only-one-applicable" => Combining::OnlyOneApplicable,
        _ => return None,
    })
}

fn config(given: &Given) -> Result<Config, String> {
    let combine = match given.text("combine") {
        None => None,
        Some(name) => Some(algorithm(name).ok_or_else(|| format!("combine has an unknown algorithm {name:?}"))?),
    };
    let address = "an IP address and a port, such as 127.0.0.1:8080, or unix: and a path";
    let tls = match (given.path("tls-cert"), given.path("tls-key"), given.path("client-ca")) {
        (Some(certificate), Some(key), client_ca) => Some(TlsFiles { certificate, key, client_ca }),
        (None, None, None) => None,
        _ => return Err("tls-cert and tls-key must be given together, and client-ca only with them".into()),
    };
    let config = Config {
        folder: given.path("policies"),
        roots: given.many("policy"),
        references: given.many("reference"),
        combine,
        current_time: match given.text("current-time") {
            Some("system") => CurrentTime::System,
            Some("request") => CurrentTime::RequestOrSystem,
            _ => return Err("current-time must be system or request".into()),
        },
        watch_interval: match given.path("watch-interval") {
            Some(_) => Some(given.seconds("watch-interval")?),
            None => None,
        },
        listen: given.read("listen", address)?.ok_or("listen has no value")?,
        admin: given.read("admin-listen", address)?,
        socket_mode: given.mode("socket-mode")?,
        admin_socket_mode: given.mode("admin-socket-mode")?,
        allowed_hosts: given.hosts("allowed-host")?,
        tls,
        tokens: given.path("tokens"),
        authzen: authzen(given)?,
        threads: match given.text("threads") {
            Some(_) => given.number("threads")?,
            // Each thread can use much memory, so more than 4 must be requested.
            None => std::thread::available_parallelism().map_or(1, usize::from).min(4),
        },
        queue: given.number("queue")?,
        connections: given.number("connections")?,
        connections_per_address: match given.text("connections-per-address") {
            Some(_) => given.number("connections-per-address")?,
            None => (given.number("connections")? / 2).max(1),
        },
        header_timeout: given.seconds("header-timeout")?,
        body_timeout: given.seconds("body-timeout")?,
        shutdown_delay: given.seconds("shutdown-delay")?,
        shutdown_timeout: given.seconds("shutdown-timeout")?,
        budget: match given.read("budget", "a number")?.unwrap_or(DEFAULT_BUDGET) {
            0 => return Err("budget must be at least 1".into()),
            budget => budget,
        },
        request_limits: given.limits("request-limits", Limits::requests())?,
        policy_limits: given.limits("policy-limits", Limits::policies())?,
        response_bytes: given.number("response-bytes")?,
        audit: audit(given)?,
        given: given.0.keys().copied().filter(|name| given.is_on(name) || !is_switch(name)).collect(),
        log_format: match given.text("log-format") {
            Some("text") => Format::Text,
            Some("json") => Format::Json,
            _ => return Err("log-format must be text or json".into()),
        },
        log_level: match given.text("log-level") {
            Some("error") => Level::ERROR,
            Some("warn") => Level::WARN,
            Some("info") => Level::INFO,
            Some("debug") => Level::DEBUG,
            _ => return Err("log-level must be error, warn, info, or debug".into()),
        },
        log_policy_errors: given.is_on("log-policy-errors"),
    };
    check_exposure(&config, given)?;
    check_effect(&config, given)?;
    // Keep the thread, queue, and connection limits below the semaphore's capacity.
    if config.threads > 1024 || config.queue > 1 << 20 || config.connections > 1 << 20 {
        return Err("threads must be at most 1024, and queue and connections at most 1048576".into());
    }
    let any_port = matches!(config.listen, Address::Tcp(address) if address.port() == 0);
    if config.admin.as_ref() == Some(&config.listen) && !any_port {
        return Err("admin-listen must differ from listen".into());
    }
    Ok(config)
}

fn audit(given: &Given) -> Result<Option<AuditSettings>, String> {
    let texts = |name: &str| given.0.get(name).cloned().unwrap_or_default();
    let (include, attributes) = (texts("audit-include"), texts("audit-attribute"));
    let has_options = !include.is_empty() || !attributes.is_empty();
    match (given.read::<String>("audit-log", "a format")?, given.path("audit-config")) {
        (Some(_), Some(_)) => Err("audit-config takes the place of audit-log, so give one of them".into()),
        (None, _) if has_options => {
            Err("audit-include and audit-attribute need audit-log; the file of audit-config has its own".into())
        }
        (None, path) => Ok(path.map(AuditSettings::File)),
        (Some(format), None) => {
            let attribute = |text: &String| {
                let (category, id) = text.trim().split_once(' ')?;
                let (category, id) = (category.to_owned(), id.trim().to_owned());
                (!id.is_empty() && !id.contains(' ')).then_some(audit::Chosen { category, id })
            };
            let attributes: Option<Vec<_>> = attributes.iter().map(attribute).collect();
            let attributes = attributes.ok_or("audit-attribute must be a category and an ID with a space between")?;
            let settings = AuditSettings::Stdout { format, include, attributes };
            settings.read()?;
            Ok(Some(settings))
        }
    }
}

fn authzen(given: &Given) -> Result<Option<AuthzenSettings>, String> {
    let identifier = given.read::<String>("authzen-identifier", "a URL")?;
    if let Some(url) = &identifier {
        authzen::identifier(url)?;
    }
    let obligations = match given.text("authzen-obligations") {
        Some("deny") => Obligations::Deny,
        Some("context") => Obligations::InContext,
        _ => return Err("authzen-obligations must be deny or context".into()),
    };
    if !given.is_on("authzen") {
        return match identifier.is_some() || given.0.contains_key("authzen-obligations") {
            true => Err("authzen-identifier and authzen-obligations need authzen".into()),
            false => Ok(None),
        };
    }
    Ok(Some(AuthzenSettings { identifier, obligations }))
}

/// Refuses an address that other machines can reach without protection, unless the settings
/// explicitly allow it.
fn check_exposure(config: &Config, given: &Given) -> Result<(), String> {
    if !config.listen.is_local() && config.tls.is_none() {
        if config.tokens.is_some() {
            return Err("tokens need TLS, or whoever is on the way can read them: give tls-cert and tls-key, \
                        or listen on a loopback address or a Unix socket"
                .into());
        }
        if !given.is_on("insecure-listen") {
            return Err(format!(
                "other machines can reach {}, so tls-cert and tls-key are required, or insecure-listen",
                config.listen
            ));
        }
    }
    match &config.admin {
        Some(address) if !address.is_local() && !given.is_on("insecure-admin-listen") => Err(format!(
            "other machines can reach {address}, and admin-listen has no authentication, so insecure-admin-listen \
             is required"
        )),
        _ => Ok(()),
    }
}

/// Refuses settings that have no effect in combination with the others, because whoever
/// gives a setting expects an effect.
fn check_effect(config: &Config, given: &Given) -> Result<(), String> {
    let is_unix = |address: Option<&Address>| matches!(address, Some(Address::Unix(_)));
    let (listens_at_path, admin) = (is_unix(Some(&config.listen)), config.admin.as_ref());
    let is_exposed = |address: Option<&Address>| address.is_some_and(|address| !address.is_local());
    for (name, has_effect, needs) in [
        ("socket-mode", listens_at_path, "listen with a Unix socket"),
        ("admin-socket-mode", is_unix(admin), "admin-listen with a Unix socket"),
        ("connections-per-address", !listens_at_path, "listen with an IP address"),
        ("allowed-host", !listens_at_path || (admin.is_some() && !is_unix(admin)), "an IP address to listen on"),
    ] {
        if given.has(name) && !has_effect {
            return Err(format!("{name} has no effect: it needs {needs}"));
        }
    }
    if given.is_on("insecure-listen") && (!is_exposed(Some(&config.listen)) || config.tls.is_some()) {
        return Err("insecure-listen has no effect: it's for an address that other machines reach, without TLS".into());
    }
    if given.is_on("insecure-admin-listen") && !is_exposed(admin) {
        return Err("insecure-admin-listen has no effect: it's for an admin-listen that other machines reach".into());
    }
    if config.connections_per_address > config.connections {
        return Err("connections-per-address is more than connections".into());
    }
    Ok(())
}

/// Reads the settings of a process.
pub(crate) fn read(
    arguments: impl Iterator<Item = OsString>,
    variables: impl Iterator<Item = (OsString, OsString)>,
) -> Result<Command, String> {
    let mut own = Given::from_environment(variables)?;
    if let Some(text) = own.read_arguments(arguments)? {
        return Ok(Command::Print(text));
    }
    let mut given = match own.path("config") {
        None => Given::default(),
        Some(path) => std::fs::read_to_string(&path)
            .map_err(|error| error.to_string())
            .and_then(|text| Given::from_file(&text))
            .map_err(|error| format!("{path:?}: {error}"))?,
    };
    given.0.extend(own.0);
    let config = config(&given)?;
    match given.text("health-check") {
        None => {}
        Some("live") => return Ok(Command::CheckHealth(config, Health::Live)),
        Some("ready") => return Ok(Command::CheckHealth(config, Health::Ready)),
        Some(_) => return Err("health-check must be live or ready".into()),
    }
    if config.folder.is_none() && config.roots.is_empty() {
        return Err("no policies: give --policies <folder> or --policy <file>".into());
    }
    Ok(Command::Run(config))
}

#[cfg(test)]
mod tests;
