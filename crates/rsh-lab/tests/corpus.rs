//! The probe corpus of `lab/corpus`: a held-out probe asks nothing a compiled probe asks, or
//! `generalisation` would measure what the compiler remembers.

use std::path::{Path, PathBuf};

use rsh_lab::corpus::{ProbeSet, essence, load_set};
use rsh_lab::target::load_target;

fn lab() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../lab")
}

fn dirs(root: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = std::fs::read_dir(root)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_dir())
        .collect();
    out.sort();
    out
}

/// The host names the lab's references go by: a probe may write one out instead of
/// `{{target.host}}`.
fn hosts() -> Vec<String> {
    dirs(&lab().join("refs"))
        .iter()
        .map(|d| d.join("a/target.yaml"))
        .filter(|p| p.is_file())
        .filter_map(|p| load_target(&p).unwrap().host)
        .collect()
}

/// The sets a held-out set is held out from: those of its profiles.
fn held_from(held: &str) -> &'static str {
    match held {
        "http-holdout" => "http-",
        "wordpress-holdout" => "wordpress",
        "tomcat-holdout" => "tomcat",
        "phpmyadmin-holdout" => "phpmyadmin",
        other => panic!("held-out set {other}: name the sets it is held out from"),
    }
}

#[test]
fn no_held_out_probe_is_a_near_copy_of_a_compiled_one() {
    let sets: Vec<ProbeSet> = dirs(&lab().join("corpus"))
        .iter()
        .map(|d| load_set(d).unwrap())
        .collect();
    let hosts = hosts();
    assert!(!hosts.is_empty(), "no lab target names a host");
    let mut copies = Vec::new();
    let mut checked = 0;
    for held in sets.iter().filter(|s| s.held_out) {
        let prefix = held_from(&held.set);
        let compiled: Vec<&ProbeSet> = sets
            .iter()
            .filter(|s| !s.held_out && s.set.starts_with(prefix))
            .collect();
        assert!(!compiled.is_empty(), "{}: no set {prefix}*", held.set);
        for p in &held.probes {
            checked += 1;
            let mine = essence(p, &hosts);
            let twin = compiled.iter().find_map(|set| {
                set.probes
                    .iter()
                    .find(|q| q.transport == p.transport && essence(q, &hosts) == mine)
                    .map(|q| format!("{}/{}", set.set, q.id))
            });
            if let Some(twin) = twin {
                copies.push(format!("{}/{} asks what {twin} asks", held.set, p.id));
            }
        }
    }
    assert!(checked > 0, "no held-out probe");
    assert!(copies.is_empty(), "{copies:#?}");
}
