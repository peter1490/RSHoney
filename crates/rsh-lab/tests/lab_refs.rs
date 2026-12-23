//! What every reference definition of the lab holds its containers to.

use std::path::Path;

use serde_yaml_ng::Value;

fn services(compose: &Path) -> Vec<(String, Value)> {
    let text = std::fs::read_to_string(compose).unwrap();
    let mut doc: Value = serde_yaml_ng::from_str(&text).unwrap();
    doc.apply_merge().unwrap();
    doc["services"]
        .as_mapping()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.as_str().unwrap().to_owned(), v.clone()))
        .collect()
}

#[test]
fn no_container_of_the_lab_has_raw_sockets_or_may_dump_core() {
    let refs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../lab/refs");
    let mut looked = 0;
    for entry in std::fs::read_dir(&refs).unwrap() {
        let compose = entry.unwrap().path().join("compose.yaml");
        if !compose.is_file() {
            continue;
        }
        for (name, s) in services(&compose) {
            let who = format!("{} of {}", name, compose.display());
            let dropped: Vec<&str> = s
                .get("cap_drop")
                .and_then(Value::as_sequence)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            assert!(
                dropped.iter().any(|c| matches!(*c, "NET_RAW" | "ALL")),
                "{who} keeps NET_RAW (cap_drop: [NET_RAW])"
            );
            let core = s.get("ulimits").and_then(|u| u.get("core"));
            let limit = |k: &str| core.and_then(|c| c.get(k)).and_then(Value::as_u64);
            assert_eq!(
                (limit("soft"), limit("hard")),
                (Some(1), Some(1)),
                "{who} may write a core dump on the host (ulimits: core 1)"
            );
            for forbidden in ["cap_add", "privileged", "network_mode", "pid", "devices"] {
                assert!(s.get(forbidden).is_none(), "{who} sets {forbidden}");
            }
            looked += 1;
        }
    }
    assert!(looked >= 30, "only {looked} services found");
}

/// `docker` as the lab scripts see it: containers of this checkout and of another, every call
/// written down, nothing done.
const FAKE: &str = r#"#!/usr/bin/env bash
echo "$*" >>"$FAKE_LOG"
ours="$FAKE_REFS"
theirs=/elsewhere/checkout/lab/refs
case "$*" in
  info) ;;
  "ps -a --filter label=com.docker.compose.project=rshlab-nginx-1-30-9 "*) echo rshlab-nginx-1-30-9-web-a-1 ;;
  "ps -aq --filter label=com.docker.compose.project=rshlab-nginx-1-30-9") echo mine-web ;;
  "ps -a --filter label=com.docker.compose.project=rshlab-httpd-2-4-72 "*) echo rshlab-httpd-2-4-72-web-a-1 ;;
  "ps -aq --filter label=com.docker.compose.project=rshlab-httpd-2-4-72") echo their-web ;;
  "ps -a"*"--filter label=com.docker.compose.project="*) ;;
  "ps -aq --filter name=^rshlab-") printf '%s\n' mine-web their-web mine-relay their-relay unlabelled ;;
  *"working_dir"*mine-web) echo "$ours/nginx-1.30.9" ;;
  *"working_dir"*their-web) echo "$theirs/httpd-2.4.72" ;;
  *"working_dir"*) echo ;;
  *'"rshlab.checkout"'*mine-relay) echo "$RSHLAB_CHECKOUT" ;;
  *'"rshlab.checkout"'*their-relay) echo /elsewhere/checkout ;;
  *'"rshlab.checkout"'*) echo ;;
  "inspect --format {{.Name}} "*) echo "/${@: -1}" ;;
  "network ls --filter label=rshlab.checkout="*) echo rshlab-old_lab ;;
esac
"#;

#[cfg(unix)]
#[test]
fn the_lab_scripts_remove_only_what_their_checkout_started() {
    use std::os::unix::fs::PermissionsExt;
    let lab =
        std::fs::canonicalize(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../lab")).unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let docker = tmp.path().join("docker");
    std::fs::write(&docker, FAKE).unwrap();
    std::fs::set_permissions(&docker, std::fs::Permissions::from_mode(0o755)).unwrap();
    let log = tmp.path().join("log");
    let path = format!(
        "{}:{}",
        tmp.path().display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let run = |script: &str, arg: &str| {
        std::fs::write(&log, "").unwrap();
        let out = std::process::Command::new("bash")
            .arg(lab.join(script))
            .arg(arg)
            .env("PATH", &path)
            .env("FAKE_LOG", &log)
            .env("FAKE_REFS", lab.join("refs"))
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&out.stderr).into_owned();
        let calls: Vec<String> = std::fs::read_to_string(&log)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        (out.status.success(), said, calls)
    };
    let destructive = |calls: &[String]| -> Vec<String> {
        calls
            .iter()
            .filter(|c| {
                c.starts_with("rm ")
                    || c.starts_with("network rm")
                    || c.contains(" down ")
                    || c.starts_with("volume rm")
                    || c.contains(" up ")
            })
            .cloned()
            .collect()
    };

    let (ok, said, calls) = run("down.sh", "all");
    assert!(ok, "{said}");
    let done = destructive(&calls);
    assert_eq!(done.len(), 4, "{done:?}\n{said}");
    assert!(done[0].contains("-p rshlab-nginx-1-30-9 down"), "{done:?}");
    assert_eq!(
        done[1..],
        [
            "rm -f -v mine-web",
            "rm -f -v mine-relay",
            "network rm rshlab-old_lab"
        ]
    );
    // What goes and what stays is said.
    for named in [
        "rshlab-nginx-1-30-9-web-a-1",
        "removing container mine-relay",
        "removing network rshlab-old_lab",
        "httpd-2.4.72: left alone",
        "left alone: container their-relay",
        "left alone: container unlabelled",
    ] {
        assert!(said.contains(named), "{named}: {said}");
    }
    // One reference of another checkout: neither stopped nor taken over.
    for script in ["down.sh", "up.sh"] {
        let (ok, said, calls) = run(script, "httpd-2.4.72");
        assert!(!ok, "{script}: {said}");
        assert!(said.contains("another checkout"), "{script}: {said}");
        assert_eq!(destructive(&calls), Vec::<String>::new(), "{script}");
    }
}
