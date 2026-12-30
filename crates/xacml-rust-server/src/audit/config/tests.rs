use super::*;

/// Returns the error for one destination with these members.
fn refused(members: &str) -> String {
    let text = format!("{{\"destinations\":[{{{members}}}]}}");
    Settings::read(&text).expect_err(members)
}

fn lines(members: &str) -> Vec<Line> {
    let text = format!("{{\"destinations\":[{{{members}}}]}}");
    Settings::read(&text).expect(members).lines
}

/// Returns the quoted path of a file that exists.
fn file() -> String {
    format!("{:?}", concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"))
}

#[test]
fn each_type_takes_its_members() {
    let file = file();
    let http = format!("\"token\":{file},\"ca\":{file},\"cert\":{file},\"cert_key\":{file}");
    let remote = "\"spool\":\"s\",\"spool_bytes\":1048576,\"sync_seconds\":0,\
                  \"batch_records\":1,\"batch_bytes\":1,\"timeout_seconds\":1,\
                  \"refused_records\":\"r\",\"refused_bytes\":1";
    let common = "\"format\":\"json\",\"on_full\":\"stop\",\"queue_records\":5,\"queue_bytes\":1024";
    for members in [
        "\"type\":\"stdout\"".to_owned(),
        "\"type\":\"file\",\"path\":\"a\",\"rotate_bytes\":65536,\"rotate_seconds\":1,\
         \"keep\":0,\"sync_seconds\":2,\"chain\":true"
            .into(),
        format!("\"type\":\"opa\",\"url\":\"https://a/b\",{http},{remote}"),
        format!("\"type\":\"http\",\"url\":\"https://a\",\"lines\":true,{http},{remote}"),
        format!(
            "\"type\":\"otlp\",\"url\":\"http://a:1\",\"insecure\":true,\
             \"header_files\":{{\"x-key\":{file}}},{remote}"
        ),
        format!(
            "\"type\":\"splunk\",\"url\":\"http://[::1]:8088\",\"index\":\"i\",\"source\":\"s\",\
             \"source_type\":\"t\",{http},{remote}"
        ),
        format!(
            "\"type\":\"elasticsearch\",\"url\":\"http://localhost:1\",\"data_stream\":\"d\",\
             {http},{remote}"
        ),
        format!(
            "\"type\":\"syslog\",\"address\":\"tls://a:6514\",\"facility\":0,\
             \"message_bytes\":2048,\"server_name\":\"b\",\"ca\":{file},\"cert\":{file},\
             \"cert_key\":{file},{remote}"
        ),
        "\"type\":\"syslog\",\"address\":\"tcp://127.0.0.1:514\"".into(),
        "\"type\":\"syslog\",\"address\":\"tcp://a:514\",\"insecure\":true".into(),
        "\"type\":\"syslog\",\"address\":\"unix:/dev/log\"".into(),
    ] {
        let has_spool = members.contains("spool");
        let line = lines(&format!("\"name\":\"n\",{common},{members}"));
        let queue = (!has_spool).then_some(5);
        let line = &line[..];
        assert!(matches!(line, [Line { name, stops: true, .. }] if name == "n"), "{members}");
        assert_eq!(line[0].queue, queue, "{members}");
        assert_eq!(line[0].bytes.is_none(), has_spool, "{members}");
    }
    let file = lines("\"type\":\"file\",\"path\":\"a\"");
    assert_eq!((&*file[0].name, file[0].stops), ("file", false));
}

#[test]
fn what_is_wrong_is_named() {
    let http = "\"type\":\"http\",\"url\":";
    for (members, error) in [
        ("", "type is missing"),
        ("\"type\":\"kafka\"", "type must be"),
        ("\"type\":\"stdout\",\"path\":\"a\"", "path isn't for this"),
        ("\"type\":\"stdout\",\"spool\":\"a\"", "spool isn't for this"),
        ("\"type\":\"file\"", "path is missing"),
        ("\"type\":\"file\",\"path\":\"a\",\"url\":\"b\"", "url isn't"),
        ("\"type\":\"file\",\"path\":\"a\",\"rotate_bytes\":1", "rotate_bytes must be from 65536"),
        ("\"type\":\"file\",\"path\":\"a\",\"format\":\"xml\"", "the format must be"),
        ("\"type\":\"file\",\"path\":\"a\",\"on_full\":\"wait\"", "on_full must be"),
        ("\"type\":\"file\",\"path\":\"a\",\"name\":\"a b\"", "name must have"),
        ("\"type\":\"file\",\"path\":null", "expected path string"),
        ("\"type\":\"file\",\"path\":\"a\",\"path\":\"b\"", "duplicate field `path`"),
        ("\"type\":\"file\",\"pfad\":\"a\"", "the name of a member is wrong: expected one of `type`, "),
        ("\"type\":\"http\"", "url is missing"),
        (&format!("{http}\"a.example\""), "url must be"),
        (&format!("{http}\"ftp://a\""), "url must be"),
        (&format!("{http}\"https://u:p@a\""), "url must be"),
        (&format!("{http}\"http://a\""), "whoever is on the way"),
        (&format!("{http}\"http://127.0.0.1.a.example\""), "whoever is on the way"),
        (&format!("{http}\"https://a\",\"insecure\":true"), "insecure is for"),
        (&format!("{http}\"https://a\",\"token\":\"/none\""), "token must be the name of a file: No such"),
        (&format!("{http}\"https://a\",\"ca\":\"/\""), "ca: \"/\" isn't a file"),
        (&format!("{http}\"https://a\",\"cert\":{}", file()), "go together"),
        (&format!("{http}\"https://a\",\"spool_bytes\":9"), "spool_bytes needs a spool"),
        (&format!("{http}\"https://a\",\"sync_seconds\":9"), "sync_seconds needs a spool"),
        (&format!("{http}\"https://a\",\"refused_bytes\":9"), "needs refused_records"),
        (&format!("{http}\"https://a\",\"index\":\"i\""), "index isn't for this"),
        (&format!("{http}\"https://a\",\"format\":\"cef\""), "it needs lines: true"),
        ("\"type\":\"opa\",\"url\":\"https://a\",\"format\":\"leef\"", "isn't JSON, which opa needs"),
        ("\"type\":\"splunk\",\"url\":\"https://a\"", "token is missing"),
        ("\"type\":\"syslog\"", "address is missing"),
        ("\"type\":\"syslog\",\"address\":\"a:1\"", "address must be"),
        ("\"type\":\"syslog\",\"address\":\"tls://a\"", "address must be"),
        ("\"type\":\"syslog\",\"address\":\"tcp://a:1\"", "whoever is on the way"),
        ("\"type\":\"syslog\",\"address\":\"tcp://127.0.0.1:1\",\"ca\":\"a\"", "ca isn't for this"),
        ("\"type\":\"syslog\",\"address\":\"unix:/a\",\"facility\":24", "facility must be from 0 to 23"),
    ] {
        let found = refused(members);
        assert!(found.contains(error), "{members}: {found}");
    }
    // Errors must not quote a secret that is in the wrong place, because they
    // are written to a log.
    for secret in [
        &format!("{http}\"https://user:hunter2@a\""),
        &format!("{http}\"https://a\",\"token\":\"hunter2\""),
        &format!("{http}\"https://a\",\"token\":{{\"hunter2\":1}}"),
        &format!("{http}\"https://a\",\"header_files\":{{\"x-key\":\"hunter2\"}}"),
        &format!("{http}\"https://a\",\"cert\":{},\"cert_key\":\"hunter2\"", file()),
        &format!("{http}\"https://a\",\"insecure\":\"hunter2, expected 1\""),
        "\"type\":\"file\",\"path\":\"a\",\"keep\":\"hunter2\"",
        "\"type\":\"hunter2\"",
        "\"type\":\"stdout\",\"hunter2`, expected 1\":2",
        "\"type\":\"file\",\"path\":\"a\",\"format\":\"hunter2\"",
        "\"type\":\"file\",\"path\":\"a\",\"on_full\":\"hunter2\"",
        "\"type\":\"file\",\"path\":\"a\",\"name\":\"hunter 2\"",
        "\"type\":\"syslog\",\"address\":\"hunter2\"",
        "\"type\":\"syslog\",\"address\":\"tls://hunter2\"",
    ] {
        let error = refused(secret);
        assert!(!error.contains("hunter"), "{secret}: {error}");
    }
    for member in
        ["hash\":[\"/actor/name\"],\"hash_key\":\"hunter2\"", "hash_key\":[\"hunter2\"]", "labels\":\"hunter2\""]
    {
        let error =
            Settings::read(&format!("{{\"destinations\":[{{\"type\":\"stdout\"}}],\"{member}}}")).expect_err(member);
        assert!(!error.contains("hunter"), "{member}: {error}");
    }
    for (text, error) in [
        ("", "EOF"),
        ("{}", "destinations is missing"),
        ("{\"destinations\":[]}", "destinations is missing"),
        ("{\"destinations\":[{\"type\":\"stdout\"},{\"type\":\"stdout\"}]}", "destination 2: another"),
        ("{\"destinations\":[{\"type\":\"stdout\"}],\"include\":[\"input\"]}", "include: "),
        ("{\"destinations\":[{\"type\":\"stdout\"}],\"text_bytes\":0}", "text_bytes must be"),
        (
            "{\"destinations\":[{\"type\":\"stdout\"}],\"hash\":[\"/actor/name\"],\"hash_key\":\"/none\"}",
            "hash_key must be the name of a file",
        ),
        ("{\"destinations\":[{\"type\":\"stdout\"}],\"hash_key\":\"/none\"}", "no effect without hash"),
        (
            "{\"destinations\":[{\"type\":\"stdout\"}],\"attributes\":[{\"category\":\"\",\"id\":\"a\"}]}",
            "empty category",
        ),
        (
            "{\"destinations\":[{\"type\":\"stdout\"}],\"attributes\":[{\"category\":\"a\",\"id\":\" \"}]}",
            "empty category",
        ),
    ] {
        let found = Settings::read(text).expect_err(text);
        assert!(found.contains(error), "{text}: {found}");
    }
}

#[test]
fn it_is_known_what_is_wanted() {
    let settings = |include: &[&str]| {
        let include = include.iter().map(|path| (*path).into()).collect();
        Settings::stdout("json", include).expect("settings")
    };
    let wants = |include: &[&str]| settings(include).wants("/decision/input");
    assert!(wants(&["/decision/input"]) && wants(&["/decision/input/user/id"]));
    assert!(wants(&["/decision"]) && wants(&["/actor", "/decision/*"]));
    assert!(!wants(&[]) && !wants(&["/decision/result", "/decision/inputs"]));
    assert!(Settings::stdout("xml", Vec::new()).is_err());
    for (more, is_right) in [("", false), (",\"attributes\":[{\"category\":\"a\",\"id\":\"b\"}]", true)] {
        for path in ["/decision/input", "/decision/input/a"] {
            let text = format!("{{\"destinations\":[{{\"type\":\"stdout\"}}],\"include\":[\"{path}\"]{more}}}");
            assert_eq!(Settings::read(&text).expect("settings").check_input().is_ok(), is_right, "{text}");
        }
    }
    let hashed = "{\"destinations\":[{\"type\":\"stdout\"}],\"hash\":[\"/decision/input/a\"]}";
    assert!(Settings::read(hashed).expect("settings").wants("/decision/input"));
}

#[test]
fn a_log_starts_from_its_settings() {
    let folder = std::env::temp_dir().join(format!("audit-config-{}", std::process::id()));
    std::fs::create_dir_all(&folder).expect("a folder");
    let text = format!(
        "{{\"destinations\":[{{\"type\":\"file\",\"path\":{:?}}}],\"labels\":{{\"a\":\"b\"}},\
         \"include\":[\"/decision/action\"]}}",
        folder.join("audit.log")
    );
    let start = |text: &str| {
        let catalog = Catalog::new(audit_log::decision_server_events()).expect("a catalog");
        let settings = Settings::read(text).expect("settings");
        settings.start(Service::new("s", "1"), catalog, "one".into())
    };
    let log = start(&text).expect("a log");
    log.logger().record(audit_log::Event::new(audit_log::STARTED)).expect("a record");
    assert_eq!(log.shutdown(Duration::from_secs(20)).records, 0);
    let written = std::fs::read_to_string(folder.join("audit.log")).expect("a file");
    assert!(written.contains("\"instance\":\"one\"") && written.contains("{\"a\":\"b\"}"));
    // The crate checks whether a path exists in a record.
    let error = start(&text.replace("/decision/action", "/decision/actoin")).err();
    assert!(error.expect("an error").contains("actoin"));
    let hash = text.replace("include", "hash");
    assert!(start(&hash).is_err_and(|error| error.contains("hash key")));
    std::fs::remove_dir_all(&folder).expect("the folder");
}
