//! The public-suffix list as an operator keeps it: fetched to a file with the script, followed
//! by a running compiler, kept when a new copy is unusable.

mod common;

use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use common::*;
use rsh_publish::psl::{PublicSuffixFile, PublicSuffixPolicy};
use rsh_publish::{CompileReport, FeedCompiler, RejectionReason};

fn list(private: &[&str]) -> String {
    format!(
        "// ===BEGIN ICANN DOMAINS===\nzz\n// ===END ICANN DOMAINS===\n\
         // ===BEGIN PRIVATE DOMAINS===\n{}\n// ===END PRIVATE DOMAINS===\n",
        private.join("\n")
    )
}

fn policy_of(file: &Path) -> PublicSuffixPolicy {
    serde_json::from_value(serde_json::json!({ "file": file })).unwrap()
}

/// Replaces the file the way the script does: a new file moved over the old one.
fn replace(file: &Path, text: &str) {
    let next = file.with_extension("next");
    std::fs::write(&next, text).unwrap();
    std::fs::rename(&next, file).unwrap();
}

fn refused_as_suffix(report: &CompileReport) -> Vec<String> {
    report
        .rejected
        .iter()
        .filter_map(|r| match &r.reason {
            RejectionReason::PublicSuffix { suffix } => Some(suffix.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn a_running_compiler_takes_the_new_list_and_keeps_the_last_good_one() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("psl.dat");
    std::fs::write(&file, list(&["hosting.zz"])).unwrap();
    let mut policy = indicator_set();
    policy.public_suffix = Some(policy_of(&file));
    let compiler = FeedCompiler::new(policy).unwrap();
    let followed = Arc::clone(compiler.public_suffix_file().expect("followed"));
    let candidates = [
        cand(domain("hosting.zz")),
        cand(domain("later.zz")),
        cand(domain("evil.example.zz")),
    ];
    let compile = || compiler.compile_at(&candidates, now());

    let first = compile();
    assert_eq!(refused_as_suffix(&first), ["hosting.zz"]);
    assert_eq!(first.feed.entries.len(), 2);

    // A new suffix takes effect at the next compilation, and the feed says which list it used.
    replace(&file, &list(&["hosting.zz", "later.zz"]));
    let second = compile();
    assert_eq!(refused_as_suffix(&second), ["hosting.zz", "later.zz"]);
    assert_eq!(second.feed.entries.len(), 1);
    assert_ne!(second.feed.policy_sha256, first.feed.policy_sha256);
    assert!(followed.last_error().is_none());

    // What cannot be used leaves the last good list in place and says why.
    for broken in ["", "two words\n!\n*.*.x\n", "<html>not a list</html>\n"] {
        replace(&file, broken);
        let report = compile();
        assert_eq!(
            refused_as_suffix(&report),
            ["hosting.zz", "later.zz"],
            "{broken:?}"
        );
        assert_eq!(report.feed.policy_sha256, second.feed.policy_sha256);
        assert!(followed.last_error().is_some(), "{broken:?}");
    }
    std::fs::remove_file(&file).unwrap();
    assert_eq!(refused_as_suffix(&compile()), ["hosting.zz", "later.zz"]);
    assert!(followed.last_error().is_some());

    // And a good one again.
    replace(&file, &list(&["later.zz"]));
    assert_eq!(refused_as_suffix(&compile()), ["later.zz"]);
    assert!(followed.last_error().is_none());

    // Several compilers can follow one file.
    let shared = Arc::new(PublicSuffixFile::open(policy_of(&file)).unwrap());
    let other = FeedCompiler::new(indicator_set())
        .unwrap()
        .with_public_suffix_file(Arc::clone(&shared));
    assert_eq!(
        refused_as_suffix(&other.compile_at(&candidates, now())),
        ["later.zz"]
    );
}

fn script(source: &str, destination: &Path) -> std::process::Output {
    Command::new("sh")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/scripts/fetch-public-suffix-list.sh"
        ))
        .arg(destination)
        .env("RSH_PSL_URL", source)
        .output()
        .unwrap()
}

#[test]
fn the_fetch_script_replaces_the_file_only_with_a_whole_list() {
    if !Command::new("curl")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        println!("SKIPPED: curl is not present");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("published.dat");
    let destination = dir.path().join("psl.dat");
    let url = format!("file://{}", source.display());

    std::fs::write(&source, list(&["hosting.zz"])).unwrap();
    let out = script(&url, &destination);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        std::fs::read_to_string(&destination).unwrap(),
        list(&["hosting.zz"])
    );
    // The digest it prints is the one a policy pins.
    let digest = String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .next()
        .unwrap()
        .to_owned();
    let mut pinned = policy_of(&destination);
    pinned.sha256 = Some(digest);
    PublicSuffixFile::open(pinned).unwrap();

    // Half a list, an error page and no answer all leave the file as it was.
    let whole = list(&["later.zz"]);
    for bad in [&whole[..whole.len() / 2], "<html>moved</html>"] {
        std::fs::write(&source, bad).unwrap();
        let out = script(&url, &destination);
        assert!(!out.status.success(), "{bad:?}");
    }
    std::fs::remove_file(&source).unwrap();
    assert!(!script(&url, &destination).status.success());
    assert_eq!(
        std::fs::read_to_string(&destination).unwrap(),
        list(&["hosting.zz"])
    );
    let left: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(left, ["psl.dat"], "no temporary file stays");
}
