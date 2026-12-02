//! The interop peer's startup line and optional guest contract.
use std::{
    io::{BufRead, BufReader, Read},
    process::{Child, Command, Stdio},
    sync::mpsc,
    time::Duration,
};

struct Peer(Child);
impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn invalid_flags_match_go_exit_status_and_diagnostics() {
    for (args, message) in [
        (vec!["-unknown"], "flag provided but not defined: -unknown"),
        (vec!["-allow"], "flag needs an argument: -allow"),
        (
            vec!["-inflate-oracle=bad"],
            "invalid boolean value \"bad\" for -inflate-oracle: parse error",
        ),
        (vec!["---bad"], "bad flag syntax: ---bad"),
        (vec!["-=bad"], "bad flag syntax: -=bad"),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_keywire-peer"))
            .args(args)
            .stdin(Stdio::null())
            .output()
            .expect("run interop peer");
        assert_eq!(output.status.code(), Some(2));
        let stderr = String::from_utf8(output.stderr).expect("UTF-8 diagnostics");
        assert_eq!(stderr.lines().next(), Some(message));
        assert!(
            stderr
                .lines()
                .nth(1)
                .is_some_and(|line| line.starts_with("Usage of "))
        );
    }
    let valid_key = format!("-allow={}", "42".repeat(32));
    for (args, message) in [
        (
            vec!["-allow=bad", "-invite=bad"],
            "-allow must be a 32-byte hex key",
        ),
        (
            vec![valid_key.as_str(), "-invite=bad"],
            "-invite must be a 32-byte hex secret",
        ),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_keywire-peer"))
            .args(args)
            .stdin(Stdio::null())
            .output()
            .expect("run interop peer");
        assert_eq!(output.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&output.stderr).contains(message));
    }
}

fn startup(guest: bool) -> serde_json::Value {
    let key = "42".repeat(32);
    let invite = "17".repeat(32);
    let mut command = Command::new(env!("CARGO_BIN_EXE_keywire-peer"));
    command
        .args(["-allow", &key, "-invite", &invite])
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    if guest {
        command.args(["-guest", &key]);
    }
    let mut child = Peer(command.spawn().expect("start interop peer"));
    let stdout = child.0.stdout.take().expect("peer stdout");
    let (send, receive) = mpsc::sync_channel(1);
    let reader = std::thread::spawn(move || {
        let mut line = String::new();
        let result = BufReader::new(stdout).take(1 << 20).read_line(&mut line);
        let _ = send.send((result, line));
    });
    let (result, line) = receive
        .recv_timeout(Duration::from_secs(30))
        .expect("peer did not report ready within thirty seconds");
    result.expect("read peer output");
    assert!(
        line.ends_with('\n'),
        "peer did not emit a bounded JSON line"
    );
    reader.join().expect("join peer output reader");
    serde_json::from_str(&line).expect("parse peer output")
}

#[test]
fn startup_fields_match_the_go_peer_with_and_without_a_guest() {
    let required = [
        "clientCredentials",
        "courierRecord",
        "discoveryURL",
        "domain",
        "domainCredentials",
        "domainGenesisKey",
        "domainInvite",
        "domainInviteSeed",
        "domainKey",
        "domainNetwork",
        "domainURL",
        "forwardKey",
        "forwardNode",
        "freshURL",
        "key",
        "memberKey",
        "memberURL",
        "network",
        "ownerProof",
        "ownerStatement",
        "plainURL",
        "reachCode",
        "relayURL",
        "revocationInvite",
        "revocationInviteSeed",
        "revocationKey",
        "revocationNetwork",
        "revocationURL",
        "url",
    ];
    for guest in [false, true] {
        let output = startup(guest);
        let fields = output.as_object().expect("JSON object");
        assert_eq!(fields.len(), required.len() + usize::from(guest));
        for field in required {
            assert!(
                fields.get(field).is_some_and(serde_json::Value::is_string),
                "missing string field {field}"
            );
        }
        assert_eq!(fields.contains_key("guestShare"), guest);
        for (field, bytes) in [
            ("key", 32),
            ("network", 32),
            ("forwardKey", 32),
            ("forwardNode", 16),
            ("memberKey", 32),
            ("domainKey", 32),
            ("domainNetwork", 32),
            ("domainGenesisKey", 32),
            ("domainInviteSeed", 32),
            ("revocationKey", 32),
            ("revocationNetwork", 32),
            ("revocationInviteSeed", 32),
        ] {
            let value = fields[field].as_str().expect("identifier string");
            assert_eq!(value.len(), bytes * 2, "{field}");
            assert!(
                value
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
                "{field}"
            );
        }
        for field in [
            "url",
            "freshURL",
            "plainURL",
            "relayURL",
            "discoveryURL",
            "memberURL",
            "domainURL",
            "revocationURL",
        ] {
            assert!(
                fields[field]
                    .as_str()
                    .expect("URL string")
                    .starts_with("ws://127.0.0.1:"),
                "{field}"
            );
        }
        if guest {
            let value = fields["guestShare"].as_str().expect("guest share string");
            assert!(!value.is_empty());
            assert!(
                value
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            );
        }
    }
}
