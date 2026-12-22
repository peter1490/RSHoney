//! The rules the factory writes, given to the tools that load them: `suricata -T` and `yara`,
//! each in a container without network. Skips (saying so) without Docker or the image; tests
//! do not pull. Sigma has no check here.

use std::io::Write as _;
use std::process::{Command, Stdio};

use rsh_api::modules::detection::drafts::{DraftFormat, DraftSpec};
use rsh_api::modules::detection::render::{RenderCtx, render};
use rsh_core::Timestamp;
use serde_json::{Value, json};

const SURICATA: &str = "jasonish/suricata:8.0";
const YARA: &str = "blacktop/yara:latest";

fn available(image: &str) -> bool {
    if std::env::var_os("RSH_API_SKIP_DOCKER").is_some() {
        eprintln!("skipping: RSH_API_SKIP_DOCKER is set");
        return false;
    }
    let present = Command::new("docker")
        .args(["image", "inspect", image])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !present {
        eprintln!("skipping: image {image} is not present locally (tests do not pull)");
    }
    present
}

/// Gives `rules` on standard input to `script` inside `image`; whether it succeeded, and what
/// it said. No network, nothing mounted.
fn check(image: &str, name: &str, script: &str, rules: &str) -> (bool, String) {
    let name = format!("rsh-api-{name}-{}", std::process::id());
    let mut child = Command::new("docker")
        .args(["run", "--rm", "-i", "--network", "none", "--memory", "2g"])
        .args(["--name", &name, "--entrypoint", "sh", image, "-c"])
        .arg(format!("cat > /tmp/in.rules && timeout 240 {script}"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("docker run");
    child
        .stdin
        .take()
        .expect("a pipe")
        .write_all(rules.as_bytes())
        .expect("the rules are read");
    let out = child.wait_with_output().expect("docker run");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), said)
}

fn draft(format: DraftFormat, conditions: &[Value]) -> Option<DraftSpec> {
    serde_json::from_value(json!({
        "name": "Lint \"quoted\"; with | bars \\ and é",
        "format": format,
        "conditions": conditions,
    }))
    .ok()
}

/// Every single condition the format can express, and a few conditions together.
fn rules(format: DraftFormat) -> Vec<String> {
    let fields = [
        "http.uri",
        "http.method",
        "http.user_agent",
        "http.host",
        "http.request_body",
        "file.content",
    ];
    let values = [
        json!({"value": "Example.COM"}),
        json!({"value": "/a?B=c d;\"e\"|f\\g(h)"}),
        json!({"value_hex": "00 41 ff 7c 22 3b 5c"}),
    ];
    let mut sets = Vec::new();
    for field in fields {
        for op in ["contains", "equals", "starts_with", "ends_with"] {
            for nocase in [false, true] {
                for value in &values {
                    let mut c = value.clone();
                    c["field"] = json!(field);
                    c["op"] = json!(op);
                    c["nocase"] = json!(nocase);
                    sets.push(vec![c]);
                }
            }
        }
    }
    let of = |field: &str, value: &str| json!({"field": field, "value": value, "op": "equals"});
    sets.push(vec![
        of("source.ip", "198.51.100.7"),
        of("destination.port", "8080"),
        of("http.host", "WWW.Example.ORG"),
        of("http.method", "POST"),
    ]);
    sets.push(vec![
        of("source.ip", "2001:db8::7"),
        of("http.uri", "/upload"),
        of("file.content", "MZ"),
    ]);
    let mut out = Vec::new();
    for (n, set) in sets.iter().enumerate() {
        let Some(spec) = draft(format, set) else {
            continue;
        };
        let id = format!("rdr_lint_{n}");
        let rc = RenderCtx {
            id: &id,
            created_at: Timestamp::UNIX_EPOCH,
            sid: 9_000_000 + u32::try_from(n).unwrap(),
            revision: 1,
        };
        // What the format cannot express is refused by the renderer, not by the tool.
        if let Ok(text) = render(&spec, &rc) {
            out.push(text);
        }
    }
    out
}

#[test]
fn suricata_loads_every_exported_rule() {
    if !available(SURICATA) {
        return;
    }
    let rules = rules(DraftFormat::Suricata);
    assert!(rules.len() > 100, "{}", rules.len());
    let script = "suricata -T -S /tmp/in.rules -l /tmp";
    // The tool does refuse what it should: without this the check below proves nothing.
    let refused = "alert http any any -> any any (msg:\"control\"; http.host; content:\"A\"; \
                   nocase; sid:1; rev:1;)\n";
    let (ok, said) = check(SURICATA, "suricata-control", script, refused);
    assert!(
        !ok,
        "a rule with a capital in http.host was accepted:\n{said}"
    );
    let (ok, said) = check(SURICATA, "suricata", script, &rules.concat());
    let errors: Vec<&str> = said.lines().filter(|l| l.contains("Error")).collect();
    assert!(
        ok && errors.is_empty(),
        "{} of {} rules: {errors:#?}\n{said}",
        errors.len(),
        rules.len()
    );
}

#[test]
fn yara_compiles_every_exported_rule() {
    if !available(YARA) {
        return;
    }
    let rules = rules(DraftFormat::Yara);
    assert!(rules.len() > 40, "{}", rules.len());
    let script = "yara /tmp/in.rules /tmp/in.rules";
    let (ok, said) = check(
        YARA,
        "yara-control",
        script,
        "rule control { strings: $a = \"a\" condition: $b }\n",
    );
    assert!(!ok, "a rule naming a missing string was accepted:\n{said}");
    let (ok, said) = check(YARA, "yara", script, &rules.concat());
    assert!(ok, "{said}");
}
