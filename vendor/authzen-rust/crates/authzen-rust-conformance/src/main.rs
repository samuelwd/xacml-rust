//! The server suite as a program. `authzen-conformance --help` describes its
//! options.

use std::{collections::BTreeSet, env, fs, process::ExitCode, time::Duration};

use authzen_rust_conformance::{
    client,
    server::{self, Area, Fixture, Settings},
};

const HELP: &str = "\
Tests a server of the OpenID AuthZEN Authorization API 1.0.

  authzen-conformance server <base-url> [options]
  authzen-conformance table [certification]   the data the server must answer from
  authzen-conformance cases                   every case, its section and its title

The server must answer from the table: load it before the run.

  --fixture certification   it holds the working group's fixture alone
  --only <areas>            of basic, batch, search and discovery, with commas
  --core                    without the cases that need properties
  --identifier <url>        the policy_decision_point its metadata should name,
                            if that is not the base URL
  --authorization-env <var> the environment variable with the Authorization
                            header's value; the server must then refuse others
  --header <name: value>    a header for every request; may be repeated
  --ca <file>               the authority of an https server, in PEM
  --timeout <seconds>       for one answer (30)
  --strict                  fail on what is recommended too
  --json <file>             write the report there as well

It ends with 0 if the server passed, 1 if not, and 2 if it couldn't run.";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("server") => match serve(&args[1..]) {
            Ok(true) => ExitCode::SUCCESS,
            Ok(false) => ExitCode::FAILURE,
            Err(why) => {
                eprintln!("{why}");
                ExitCode::from(2)
            }
        },
        Some("table") => {
            let whole = args.get(1).map(String::as_str) != Some("certification");
            print!(
                "{}",
                if whole {
                    include_str!("../data/reference.json")
                } else {
                    include_str!("../data/certification.json")
                }
            );
            ExitCode::SUCCESS
        }
        Some("cases") => {
            for one in server::descriptions()
                .into_iter()
                .chain(client::descriptions())
            {
                println!(
                    "{}\t{}\t{}\t{}",
                    one.id,
                    one.section,
                    one.title,
                    one.requirements.join(" ")
                );
            }
            ExitCode::SUCCESS
        }
        Some("--help" | "-h") => {
            println!("{HELP}");
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("{HELP}");
            ExitCode::from(2)
        }
    }
}

fn serve(args: &[String]) -> Result<bool, String> {
    let mut args = args.iter();
    let base = args.next().ok_or("which server? Give its base URL")?;
    let mut settings = Settings::new(base);
    let (mut strict, mut core, mut file) = (false, false, None);
    while let Some(option) = args.next() {
        let mut value = || {
            args.next()
                .cloned()
                .ok_or_else(|| format!("{option} needs a value"))
        };
        match option.as_str() {
            "--fixture" => {
                settings.fixture = match value()?.as_str() {
                    "certification" => Fixture::Certification,
                    "reference" => Fixture::Reference,
                    other => return Err(format!("no such fixture: {other}")),
                }
            }
            "--only" => settings.areas = areas(&value()?)?,
            "--core" => core = true,
            "--identifier" => settings.identifier = Some(value()?),
            "--authorization-env" => {
                let name = value()?;
                settings.authorization =
                    Some(env::var(&name).map_err(|_| format!("{name} is not set"))?);
            }
            "--header" => {
                let header = value()?;
                let (name, value) = header
                    .split_once(':')
                    .ok_or("a header is written name: value")?;
                settings
                    .headers
                    .push((name.trim().to_owned(), value.trim().to_owned()));
            }
            "--ca" => {
                let path = value()?;
                settings.ca_pem =
                    Some(fs::read_to_string(&path).map_err(|error| format!("{path}: {error}"))?);
            }
            "--timeout" => {
                let seconds = value()?;
                settings.timeout = Duration::from_secs(
                    seconds
                        .parse()
                        .map_err(|_| format!("no number of seconds: {seconds}"))?,
                );
            }
            "--strict" => strict = true,
            "--json" => file = Some(value()?),
            other => return Err(format!("no such option: {other}")),
        }
    }
    if core {
        for area in [
            Area::BasicProperties,
            Area::BatchProperties,
            Area::SearchProperties,
        ] {
            settings.areas.remove(&area);
        }
    }
    let report = server::run(&settings)?;
    print!("{report}");
    if let Some(path) = file {
        fs::write(&path, format!("{:#}\n", report.to_json()))
            .map_err(|error| format!("{path}: {error}"))?;
    }
    Ok(report.passed(strict))
}

fn areas(names: &str) -> Result<BTreeSet<Area>, String> {
    let mut areas = BTreeSet::new();
    for name in names.split(',') {
        areas.extend(match name.trim() {
            "basic" => vec![Area::BasicCore, Area::BasicProperties],
            "batch" => vec![Area::BatchCore, Area::BatchProperties],
            "search" => vec![Area::SearchCore, Area::SearchProperties],
            "discovery" => vec![Area::Discovery],
            other => return Err(format!("no such area: {other}")),
        });
    }
    Ok(areas)
}
