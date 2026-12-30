//! An HTTP server for XACML 3.0 decisions, as defined in OASIS's [REST Profile of XACML 3.0 Version
//! 1.1](https://docs.oasis-open.org/xacml/xacml-rest/v1.1/os/xacml-rest-v1.1-os.html).
//! `docs/server.md` describes the settings and the paths.

mod audit;
mod auth;
mod changes;
mod config;
mod connections;
mod decide;
mod events;
mod files;
mod fips;
mod hosts;
mod listen;
mod load;
mod loads;
mod log;
mod mapping;
mod media;
mod metrics;
mod policies;
mod server;
mod socket;
mod tls;
mod turns;

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpStream};
use std::os::unix::net::UnixStream;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

use crate::audit::Audit;
use crate::changes::Seen;
use crate::config::{AuditSettings, Command, Config, Health};
use crate::connections::Connections;
use crate::events::Event;
use crate::load::{Files, Part};
use crate::server::{Server, Side};
use crate::socket::{Address, UnixSocket};

/// The maximum number of open connections to the admin listener.
const ADMIN_CONNECTIONS: usize = 32;
/// The number of open files, in addition to the connections of clients, that the process's limit
/// must allow for.
const OTHER_FILES: usize = 100;

fn main() -> ExitCode {
    log::quiet_panics();
    let result = match config::read(std::env::args_os().skip(1), std::env::vars_os()) {
        Err(error) => {
            log::plain(error);
            return ExitCode::from(2);
        }
        Ok(Command::Print(text)) => {
            let _ = io::stdout().write_all(text.as_bytes());
            Ok(())
        }
        Ok(Command::CheckHealth(config, health)) => check_health(&config, health).map_err(log::plain),
        Ok(Command::Run(config)) => {
            log::start(config.log_format, config.log_level);
            run(config).map_err(|error| tracing::error!("{error}"))
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(()) => ExitCode::FAILURE,
    }
}

fn run(config: Config) -> Result<(), String> {
    fips::check()?;
    // This file exists only on Linux.
    check_open_files(&std::fs::read_to_string("/proc/self/limits").unwrap_or_default(), config.connections)?;
    let cores = std::thread::available_parallelism().map_or(1, usize::from);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        // Uses no more threads for the network than for decisions. The allocator keeps memory for
        // each thread, so a thread for each of 64 cores would take much more.
        .worker_threads(config.threads.min(cores))
        // One thread for each decision, and two for each part: one for a load, and one to check for
        // changes, because both can hang.
        .max_blocking_threads(config.threads + 2 * Part::ALL.len())
        // The limit on the nesting of policies assumes a stack of at least 2 MiB.
        .thread_stack_size(4 << 20)
        .build()
        .map_err(|error| format!("the threads can't be started: {error}"))?;
    // The audit log starts before the policies are loaded, because the load is an event too.
    let settings = config.audit.as_ref().map(AuditSettings::read).transpose()?;
    let (audit, log) = settings.map(|settings| audit::start(settings, &config)).transpose()?.unzip();
    let result = runtime.block_on(serve(config, audit));
    // The clients of decisions that still run are gone.
    runtime.shutdown_background();
    if let Some(log) = log {
        log.end();
    }
    result
}

/// Refuses a limit on open files that is too low for the connections. Otherwise, clients could keep
/// a removed token valid by holding all files open, because the admin listener and a reload need
/// files too.
fn check_open_files(limits: &str, connections: usize) -> Result<(), String> {
    let line = limits.lines().find_map(|line| line.strip_prefix("Max open files"));
    // The first number is the current limit. It can be `unlimited`.
    let limit = line.and_then(|line| line.split_whitespace().next()?.parse::<usize>().ok());
    let needed = connections + OTHER_FILES;
    match limit.filter(|limit| *limit < needed) {
        Some(limit) => Err(format!(
            "connections = {connections} needs a limit of {needed} open files, but this process has {limit}. \
             Raise it, such as with ulimit -n, or lower connections"
        )),
        None => Ok(()),
    }
}

async fn serve(config: Config, audit: Option<Audit>) -> Result<(), String> {
    let on = |kind| signal(kind).map_err(|error| format!("a signal can't be handled: {error}"));
    // Signals are handled from before the load. Otherwise, a SIGHUP during the load would end the
    // process.
    let (mut hangup, mut terminate, mut interrupt) =
        (on(SignalKind::hangup())?, on(SignalKind::terminate())?, on(SignalKind::interrupt())?);
    let (config, seen, files) = tokio::task::spawn_blocking(move || {
        // The state of the files is taken before the load, so that a change during the load is
        // noticed.
        let seen: Vec<_> = Part::of(&config).map(|part| Seen::now(&config, part)).collect();
        let files = Files::load(&config);
        (config, seen, files)
    })
    .await
    .map_err(|_| "the policies can't be loaded".to_owned())?;
    let files = files.map_err(|(part, failure)| {
        audit::report_failed_start(audit.as_ref(), part, &failure);
        failure.to_string()
    })?;
    // Clients behind a proxy or NAT share one address, so they must share the connections of that
    // address.
    let of_address = match config.listen {
        Address::Tcp(_) => config.connections.min(config.connections_per_address),
        Address::Unix(_) => config.connections,
    };
    let connections =
        Connections::new(config.connections, Some(config.connections_per_address), config.share(of_address));
    let server = Arc::new(Server::new(config, files, audit)?);
    for part in Part::of(&server.config) {
        server.events.report(&Event::Loaded(server.files.loaded(part)));
    }
    let config = &server.config;
    if fips::ON {
        server.events.report(&Event::Fips);
    }
    warn_of_exposure(config);

    let (stop, stopped) = watch::channel(false);
    let decisions = start(&server, Side::Decisions, &config.listen, Arc::clone(&connections), stopped).await?;
    // Keep the admin listener available to report shutdown while decision connections drain.
    let (stop_admin, admin_stopped) = watch::channel(false);
    let admin = match &config.admin {
        Some(address) => {
            // The admin listener has no per-address limit. When full, it displaces the oldest
            // unprotected connection from the address with the most unprotected connections.
            // A connection waiting for a reload is protected.
            let connections = Connections::new(ADMIN_CONNECTIONS, None, ADMIN_CONNECTIONS);
            Some(start(&server, Side::Admin, address, connections, admin_stopped).await?)
        }
        None => None,
    };
    if let Some(audit) = &server.events.audit {
        tokio::spawn(Arc::clone(audit).watch());
    }
    if let Some(every) = config.watch_interval {
        for (loads, seen) in server.loads.iter().zip(seen) {
            tokio::spawn(changes::watch(Arc::clone(&server), Arc::clone(loads), seen, every));
        }
    }

    loop {
        tokio::select! {
            _ = hangup.recv() => {
                // The load runs in the background and reports its own result, so this loop can
                // receive the next signal.
                tokio::spawn(Arc::clone(&server).reload());
            }
            _ = terminate.recv() => break,
            _ = interrupt.recv() => break,
        }
    }
    // From here on, the server reports that it isn't ready. The delay gives clients and load
    // balancers time to notice.
    server.is_stopping.store(true, Relaxed);
    server.events.report(&Event::Stops);
    tokio::select! {
        _ = sleep(config.shutdown_delay) => {}
        _ = terminate.recv() => {}
        _ = interrupt.recv() => {}
    }
    let _ = stop.send(true);
    // After this, the decision listener accepts no new connection.
    let _ = decisions.await;
    if timeout(config.shutdown_timeout, connections.end()).await.is_err() {
        server.events.report(&Event::CutOff { connections: connections.running() });
    }
    let _ = stop_admin.send(true);
    if let Some(admin) = admin {
        let _ = admin.await;
    }
    Ok(())
}

/// Starts to listen on an address, and reports the address.
async fn start(
    server: &Arc<Server>,
    side: Side,
    address: &Address,
    connections: Arc<Connections>,
    stop: watch::Receiver<bool>,
) -> Result<JoinHandle<()>, String> {
    let cannot = |error| format!("can't listen on {address}: {error}");
    let scheme = if side == Side::Decisions && server.config.tls.is_some() { "https" } else { "http" };
    let (what, path) = if side == Side::Decisions { ("decisions", "/pdp") } else { ("admin", "") };
    let says = |at: String| server.events.report(&Event::Listens { what, at: &at });
    Ok(match address {
        Address::Tcp(wanted) => {
            let listener = TcpListener::bind(wanted).await.map_err(cannot)?;
            // Reports the actual port, in case the settings asked for any free port.
            says(format!("{scheme}://{}{path}", listener.local_addr().map_err(cannot)?));
            tokio::spawn(listen::listen(Arc::clone(server), side, listener, connections, stop))
        }
        Address::Unix(file) => {
            let mode = match side {
                Side::Decisions => server.config.socket_mode,
                Side::Admin => server.config.admin_socket_mode,
            };
            let listener = UnixSocket::bind(file, mode).map_err(cannot)?;
            says(address.to_string());
            tokio::spawn(listen::listen(Arc::clone(server), side, listener, connections, stop))
        }
    })
}

/// Logs a warning for each protection that the settings leave out.
fn warn_of_exposure(config: &Config) {
    let address = &config.listen;
    let asks_who = config.tokens.is_some() || config.tls.as_ref().is_some_and(|files| files.client_ca.is_some());
    if !address.is_local() && !asks_who {
        tracing::warn!(%address, "clients aren't authenticated: whoever reaches this can ask for decisions");
    }
    if !address.is_local() && config.tls.is_none() {
        tracing::warn!(%address, "there's no TLS: whoever is on the way can read and change decisions");
    }
    if let Some(address) = config.admin.as_ref().filter(|address| !address.is_local()) {
        tracing::warn!(%address, "admin-listen has no authentication: whoever reaches this can reload the policies");
    }
}

/// Asks a running server with the same settings for its health. Containers use this.
fn check_health(config: &Config, health: Health) -> Result<(), String> {
    let address = match &config.admin {
        Some(address) => address,
        None if config.tls.is_some() => return Err("with TLS, the health check needs admin-listen".into()),
        None => &config.listen,
    };
    let answer = ask_for_health(address, health.path()).map_err(|error| format!("{address}: {error}"))?;
    if answer.starts_with("HTTP/1.1 200 ") {
        return Ok(());
    }
    let status = answer.split(' ').nth(1).unwrap_or("none");
    Err(format!("{address}{} has the status {status}", health.path()))
}

fn ask_for_health(address: &Address, path: &str) -> io::Result<String> {
    let most = Duration::from_secs(3);
    match address {
        Address::Unix(file) => {
            let stream = UnixStream::connect(file)?;
            stream.set_read_timeout(Some(most))?;
            stream.set_write_timeout(Some(most))?;
            ask(stream, path)
        }
        Address::Tcp(address) => {
            let mut address = *address;
            match address.ip() {
                IpAddr::V4(ip) if ip.is_unspecified() => address.set_ip(Ipv4Addr::LOCALHOST.into()),
                IpAddr::V6(ip) if ip.is_unspecified() => address.set_ip(Ipv6Addr::LOCALHOST.into()),
                _ => {}
            }
            let stream = TcpStream::connect_timeout(&address, most)?;
            stream.set_read_timeout(Some(most))?;
            stream.set_write_timeout(Some(most))?;
            ask(stream, path)
        }
    }
}

fn ask(mut stream: impl Read + Write, path: &str) -> io::Result<String> {
    write!(stream, "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    let mut answer = String::new();
    stream.take(4096).read_to_string(&mut answer)?;
    Ok(answer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn there_are_files_for_all_connections() {
        let limits =
            |soft: &str| format!("Limit   Soft Limit  Hard Limit  Units\nMax open files     {soft}   524288   files\n");
        assert!(check_open_files(&limits("356"), 256).is_ok());
        assert!(check_open_files(&limits("355"), 256).unwrap_err().contains("356 open files"));
        assert!(check_open_files(&limits("unlimited"), 1 << 20).is_ok());
        assert!(check_open_files("", 256).is_ok());
    }
}
