use super::*;

fn of(arguments: &str, variables: &[(&str, &str)]) -> Result<Command, String> {
    let variables: Vec<(OsString, OsString)> =
        variables.iter().map(|(name, value)| (name.into(), value.into())).collect();
    read(arguments.split_whitespace().map(OsString::from), variables.into_iter())
}

fn config(arguments: &str, variables: &[(&str, &str)]) -> Config {
    match of(arguments, variables) {
        Ok(Command::Run(config)) => config,
        other => panic!("{arguments}: {other:?}"),
    }
}

#[test]
fn the_defaults_are_those_of_the_table() {
    let config = config("--policies /p", &[]);
    assert!(config.listen.is_local());
    assert_eq!((config.socket_mode, config.admin_socket_mode), (0o600, 0o600));
    assert_eq!((config.connections_per_address, config.shutdown_delay), (128, Duration::ZERO));
    assert!(config.allowed_hosts.is_empty() && (1..=4).contains(&config.threads));
    assert_eq!((config.log_format, config.log_level), (Format::Text, Level::INFO));
    assert_eq!(config.watch_interval, None);
    assert_eq!(config.admin, None);
    assert_eq!((config.queue, config.connections, config.response_bytes), (256, 256, 1 << 20));
    assert_eq!(config.budget, DEFAULT_BUDGET);
    let mut limits = Limits::requests();
    limits.document_bytes = 1 << 20;
    assert_eq!(config.request_limits, limits);
    assert_eq!(config.policy_limits, Limits::policies());
    assert!(!config.log_policy_errors);
    assert_eq!(config.current_time, CurrentTime::System);
}

#[test]
fn the_command_line_comes_before_the_environment() {
    let variables = [
        ("XACML_SERVER_POLICY", "/a.xml:/b.xml"),
        ("XACML_SERVER_LISTEN", "[::]:1"),
        ("XACML_SERVER_INSECURE_LISTEN", "true"),
        ("XACML_SERVER_LOG_POLICY_ERRORS", "true"),
        ("XACML_SERVER_SERVICE_HOST", "10.0.0.1"),
        ("XACML_SERVER_PORT", "tcp://10.0.0.1:80"),
        ("XACML_SERVER_ALLOWED_HOST", "pdp:pdp.example"),
        ("PATH", "/bin"),
    ];
    let from_environment = config("", &variables);
    assert_eq!(from_environment.roots, [PathBuf::from("/a.xml"), PathBuf::from("/b.xml")]);
    assert_eq!(from_environment.listen.to_string(), "[::]:1");
    assert!(from_environment.log_policy_errors);
    assert_eq!(from_environment.allowed_hosts, ["pdp", "pdp.example"]);
    let both = config("--policy=/c.xml --listen 0.0.0.0:2 --request-limits nodes=9,depth=3", &variables);
    assert_eq!(both.roots, [PathBuf::from("/c.xml")]);
    assert_eq!(both.listen.to_string(), "0.0.0.0:2");
    assert_eq!((both.request_limits.nodes, both.request_limits.depth), (9, 3));
    assert_eq!(both.request_limits.document_bytes, 1 << 20);
}

/// The audit log lists these names when the server starts. Only a switch is off if its
/// value is `false`; a file can have that name.
#[test]
fn the_given_settings_leave_out_only_switches_that_are_off() {
    let variables = [("XACML_SERVER_LOG_POLICY_ERRORS", "false"), ("XACML_SERVER_AUTHZEN", "true")];
    assert_eq!(config("--policy false --tokens false", &variables).given, ["authzen", "policy", "tokens"]);
}

#[test]
fn what_other_machines_reach_is_protected_or_said_not_to_be() {
    for good in [
        "--tokens /t --listen [::1]:80",
        "--tokens /t --listen unix:/s --socket-mode 660",
        "--tokens /t --listen 0.0.0.0:80 --tls-cert /c --tls-key /k",
        "--listen 0.0.0.0:80 --insecure-listen",
        "--admin-listen 0.0.0.0:80 --insecure-admin-listen",
    ] {
        config(&format!("--policies /p {good}"), &[]);
    }
}

#[test]
fn a_file_comes_last() {
    let text = "# The server\n\n listen = 127.0.0.1:1\npolicy=/a = b.xml\n policy = /c.xml\n\
                log-policy-errors = true\nqueue = 7\n";
    let path = std::env::temp_dir().join(format!("xacml-rust-server-{}.conf", std::process::id()));
    std::fs::write(&path, text).unwrap();
    let named = path.to_str().unwrap();
    let variables = [("XACML_SERVER_LOG_POLICY_ERRORS", "false"), ("XACML_SERVER_CONFIG", named)];
    let read = config("--listen 127.0.0.1:2", &variables);
    assert_eq!(read.roots, [PathBuf::from("/a = b.xml"), PathBuf::from("/c.xml")]);
    assert_eq!((read.listen.to_string().as_str(), read.queue), ("127.0.0.1:2", 7));
    assert!(!read.log_policy_errors);
    for wrong in ["listen", "= 1", "lisen = secret", "queue = 1\nqueue = 2", "health-check = true", "config = /c"] {
        std::fs::write(&path, wrong).unwrap();
        let error = of(&format!("--policies /p --config {named}"), &[]).unwrap_err();
        assert!(error.contains("line ") && !error.contains("secret"), "{wrong}: {error}");
    }
    std::fs::remove_file(&path).unwrap();
    assert!(of(&format!("--policies /p --config {named}"), &[]).is_err());
}

/// The environment takes precedence over a file. A variable in the image would silently override
/// the file that a user mounts.
#[test]
fn the_image_has_its_settings_in_a_file_alone() {
    let dockerfile = include_str!("../../Dockerfile");
    let variables: Vec<&str> = dockerfile.lines().filter(|line| line.contains("XACML_SERVER_")).collect();
    assert_eq!(variables, ["ENV XACML_SERVER_CONFIG=/etc/xacml-rust-server.conf"]);
    let copy = "COPY --from=build /src/crates/xacml-rust-server/image.conf /etc/xacml-rust-server.conf";
    assert!(dockerfile.lines().any(|line| line == copy));
    let mut given = Given::from_file(include_str!("../../image.conf")).unwrap();
    // The image starts only with TLS, or with a setting that says that TLS isn't needed.
    assert!(super::config(&given).unwrap_err().contains("insecure-listen"));
    given.0.insert("insecure-listen", vec!["true".into()]);
    let config = super::config(&given).unwrap();
    assert_eq!(config.folder, Some(PathBuf::from("/policies")));
    assert_eq!(config.listen.to_string(), "0.0.0.0:8080");
    assert_eq!(config.admin.unwrap().to_string(), "127.0.0.1:8181");
}

#[test]
fn one_address_and_one_client_leave_room_for_others() {
    let config = |arguments: &str| config(&format!("--policies /p {arguments}"), &[]);
    assert_eq!(config("").connections_per_address, 128);
    assert_eq!(config("--connections 64").connections_per_address, 32);
    assert_eq!(config("--connections 1").connections_per_address, 1);
    assert_eq!(config("--connections 64 --connections-per-address 60").connections_per_address, 60);
    let (tls, tokens) = ("--tls-cert /c --tls-key /k", "--tokens /t");
    assert_eq!(config(tokens).share(128), 64);
    assert_eq!(config(&format!("{tls} --client-ca /ca")).share(128), 64);
    assert_eq!(config(&format!("{tls} {tokens}")).share(128), 64);
    // A client can have two of these shares, which leaves a third for others.
    assert_eq!(config(&format!("{tls} {tokens} --client-ca /ca")).share(128), 42);
    assert_eq!(config(tokens).share(1), 1);
}

#[test]
fn what_is_wrong_is_refused() {
    for wrong in [
        "",
        "--combine deny-overrides",
        "--policies",
        "--policies /p extra",
        "--policies /p --polices /q",
        "--policies /p --policies /q",
        "--policies /p --combine deny",
        "--policies /p --current-time client",
        "--policies /p --listen localhost:80",
        "--policies /p --listen 127.0.0.1:80 --admin-listen 127.0.0.1:80",
        "--policies /p --client-ca /ca",
        "--policies /p --tls-cert /c",
        "--policies /p --tls-cert /c --tls-key /k --client-ca=",
        "--policies /p --listen unix:",
        "--policies /p --listen unix:/s --admin-listen unix:/s",
        "--policies /p --socket-mode 1777",
        "--policies /p --socket-mode rw",
        "--policies /p --admin-socket-mode rw",
        "--policies /p --allowed-host=",
        "--policies /p --allowed-host pdp.example:8080",
        "--policies /p --allowed-host https://pdp.example",
        "--policies /p --connections-per-address 0",
        "--policies /p --log-format xml",
        "--policies /p --log-level trace",
        "--policies /p --watch-interval 0",
        "--policies /p --watch-interval=",
        // Any machine could ask for decisions, or reload the policies.
        "--policies /p --listen 0.0.0.0:80",
        "--policies /p --listen 10.0.0.1:80 --insecure-admin-listen",
        "--policies /p --admin-listen 0.0.0.0:80 --insecure-listen",
        "--policies /p --admin-listen 0.0.0.0:80 --tls-cert /c --tls-key /k",
        // Anyone on the network path could read a token.
        "--policies /p --tokens /t --listen 0.0.0.0:80 --insecure-listen",
        "--policies /p --threads 0",
        "--policies /p --connections 0",
        "--policies /p --body-timeout 0",
        "--policies /p --body-timeout 99999999999999",
        "--policies /p --budget many",
        "--policies /p --request-limits nodes",
        "--policies /p --request-limits node=1",
        "--policies /p --log-policy-errors=false",
        "--policies /p --health-check",
        "--policies /p --health-check alive",
        "--policies /p --budget 0",
        "--policies /p --request-limits nodes=0",
        "--policies /p --policy-limits depth=0",
        "--policies /p --request-limits nodes=1,nodes=1000",
        "--policies /p --request-limits nodes=1,",
        "--policies /p --audit-log json --audit-include /decision/input",
        // These settings would have no effect.
        "--policies /p --socket-mode 660",
        "--policies /p --listen unix:/s --admin-listen 127.0.0.1:1 --admin-socket-mode 660",
        "--policies /p --admin-socket-mode 660",
        "--policies /p --insecure-admin-listen",
        "--policies /p --admin-listen 127.0.0.1:1 --insecure-admin-listen",
        "--policies /p --insecure-listen",
        "--policies /p --listen 0.0.0.0:1 --insecure-listen --tls-cert /c --tls-key /k",
        "--policies /p --listen unix:/s --connections-per-address 5",
        "--policies /p --connections 5 --connections-per-address 6",
        "--policies /p --listen unix:/s --allowed-host pdp",
        "--policies /p --listen unix:/s --admin-listen unix:/t --allowed-host pdp",
    ] {
        assert!(of(wrong, &[]).is_err(), "{wrong}");
    }
    for wrong in [
        ("XACML_SERVER_CLINET_CA", "/ca"),
        ("XACML_SERVER_LOG_POLICY_ERRORS", "yes"),
        ("XACML_SERVER_ALLOWED_HOST", "a::b"),
        ("XACML_SERVER_POLICY", "/a:"),
    ] {
        assert!(of("--policies /p", &[wrong]).is_err(), "{wrong:?}");
    }
}

/// An empty value can come from an unset variable in a script. Ignoring it could turn off a setting
/// that protects the server.
#[test]
fn an_empty_value_is_never_no_value() {
    for one in &SETTINGS {
        let name = variable(one.name);
        for value in ["", " "] {
            let error = of("--policies /p", &[(&name, value)]).unwrap_err();
            assert!(error.contains(&name), "{error}");
        }
        assert!(Given::from_file(&format!("{} =", one.name)).is_err(), "{name}");
        assert!(of(&format!("--{}=", one.name), &[]).is_err(), "{name}");
    }
}

#[test]
fn a_setting_with_an_effect_is_taken() {
    for good in [
        "--listen unix:/s --admin-listen 127.0.0.1:1 --allowed-host pdp --socket-mode 660",
        "--admin-listen unix:/s --admin-socket-mode 660 --allowed-host pdp",
        "--connections 6 --connections-per-address 6",
        // With one root policy, this algorithm still determines the decision for requests that the
        // policy doesn't apply to.
        "--combine deny-unless-permit",
    ] {
        config(&format!("--policies /p {good}"), &[]);
    }
    for (what, health) in [("live", Health::Live), ("ready", Health::Ready)] {
        let command = of(&format!("--health-check {what}"), &[]);
        assert!(matches!(command, Ok(Command::CheckHealth(_, asked)) if asked == health), "{what}");
    }
}

/// A table in `docs/server.md` must have every setting, its variable, and its default.
#[test]
fn the_documentation_lists_every_setting() {
    let document = include_str!("../../../../docs/server.md");
    for one in &SETTINGS {
        let start = format!("| `--{}", one.name);
        let row =
            document.lines().find(|line| line.strip_prefix(&start).is_some_and(|rest| rest.starts_with(['`', ' '])));
        let row = row.unwrap_or_else(|| panic!("docs/server.md has no row for --{}", one.name));
        assert!(row.contains(&format!("`{}`", variable(one.name))), "{row}");
        assert!(one.default.is_empty() || row.contains(&format!("`{}`", one.default)), "{row}");
    }
}

/// The chart refuses a setting that isn't in its lists, so the lists must be complete.
#[test]
fn the_chart_knows_every_setting() {
    let chart = include_str!("../../../../deploy/helm/xacml-rust-server/templates/_helpers.tpl");
    let starts = ["{{- $numbers :=", "{{- $others :=", "{{- range list \"admin-listen\""];
    let lists = chart.lines().filter(|line| starts.iter().any(|start| line.starts_with(start)));
    let named: Vec<&str> = lists.flat_map(|line| line.split('"').skip(1).step_by(2)).collect();
    for one in &SETTINGS {
        let is_for_a_socket = one.name.ends_with("socket-mode");
        let count = named.iter().filter(|name| **name == one.name).count();
        assert_eq!(count, usize::from(!is_for_a_socket), "{}", one.name);
    }
    assert_eq!(named.len(), SETTINGS.len() - 2);
}

/// Returns the last value after a name, such as `memory:`, in a file from `deploy`.
fn said<'t>(text: &'t str, name: &str) -> Option<&'t str> {
    text.lines().rev().find_map(|line| Some(line.trim().strip_prefix(name)?.trim().trim_matches('"')))
}

/// The settings for each size must be the same in the chart and for a container. The memory that
/// `docs/server.md` says to plan for the settings must leave room for the policies.
#[test]
fn each_size_has_the_memory_for_its_settings() {
    let chart = include_str!("../../../../deploy/helm/xacml-rust-server/values.yaml");
    let compose = include_str!("../../../../deploy/compose/compose.yaml");
    let page = include_str!("../../../../docs/deployment.md");
    assert_eq!(said(chart, "memory:"), Some("2Gi"));
    assert_eq!(said(chart, "cpu:"), Some("2"));
    assert!(compose.contains("mem_limit: ${SERVER_MEMORY:-2g}"));
    assert!(compose.contains("cpus: ${SERVER_CPUS:-2}"));
    let sizes = [
        (
            1,
            include_str!("../../../../deploy/helm/xacml-rust-server/sizes/1g.yaml"),
            include_str!("../../../../deploy/sizes/1g.env"),
        ),
        // The defaults for 2 CPUs, which have no files.
        (2, "threads: 2", "XACML_SERVER_THREADS=2"),
        (
            4,
            include_str!("../../../../deploy/helm/xacml-rust-server/sizes/4g.yaml"),
            include_str!("../../../../deploy/sizes/4g.env"),
        ),
    ];
    assert!(compose.lines().any(|line| line.trim() == "MALLOC_ARENA_MAX:"));
    for (gib, values, container) in sizes {
        if gib != 2 {
            assert_eq!(said(values, "memory:"), Some(format!("{gib}Gi").as_str()));
            assert_eq!(said(container, "SERVER_MEMORY="), Some(format!("{gib}g").as_str()));
            assert_eq!(said(values, "cpu:"), said(container, "SERVER_CPUS="));
            // Without this variable, the server was killed in a container with 1 GiB.
            let arenas = (gib == 1).then_some("2");
            assert_eq!(said(values, "mallocArenaMax:"), arenas);
            assert_eq!(said(container, "MALLOC_ARENA_MAX="), arenas);
        }
        let variables: Vec<(&str, &str)> = container
            .lines()
            .filter(|line| line.starts_with("XACML_SERVER_"))
            .filter_map(|line| line.split_once('='))
            .collect();
        for one in &SETTINGS {
            let name = variable(one.name);
            let of_container = variables.iter().find(|(other, _)| *other == name).map(|(_, value)| *value);
            assert_eq!(said(values, &format!("{}:", one.name)), of_container, "{gib}g: {name}");
            let passed_on = compose.lines().any(|line| line.trim() == format!("{name}:"));
            assert!(of_container.is_none() || passed_on, "compose.yaml doesn't pass {name} on");
            let in_the_table = |value: &str| {
                let row = page.lines().find(|line| line.starts_with(&format!("| {gib} GiB")));
                row.is_some_and(|row| row.contains(&format!("`{}={value}`", one.name)))
            };
            assert!(gib == 2 || of_container.is_none_or(in_the_table), "the table for {gib} GiB has another {name}");
        }
        let config = config("--policies /p", &variables);
        let request = config.request_limits.document_bytes;
        let planned = config.connections * (request + (128 << 10) + config.response_bytes)
            // For each thread. The limits on nodes and steps determine this number, not the limit
            // on bytes.
            + config.threads * (200 << 20)
            // The events of the audit log and of one destination.
            + (64 << 20);
        // Without the variable, glibc's allocator keeps about 50% more memory.
        let taken = if said(container, "MALLOC_ARENA_MAX=").is_some() { planned } else { planned / 2 * 3 };
        assert!(taken < gib << 30, "{gib}g: {} MiB", taken >> 20);
        // Otherwise, some requests would get status 503 even if each connection has only one
        // request.
        assert!(config.queue >= config.connections, "{gib}g");
    }
}
