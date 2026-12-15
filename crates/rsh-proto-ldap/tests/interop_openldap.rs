//! Interoperability with the OpenLDAP command-line clients, when installed. Each test skips
//! (passes with a note) when the tool is missing. Arguments are fixed by the test; nothing
//! from the network reaches a command line.

mod common;

use std::path::Path;
use std::process::Output;

use common::*;

fn tool(name: &str) -> Option<String> {
    for dir in [
        "/usr/bin",
        "/usr/local/bin",
        "/opt/homebrew/bin",
        "/opt/homebrew/opt/openldap/bin",
    ] {
        let p = format!("{dir}/{name}");
        if Path::new(&p).exists() {
            return Some(p);
        }
    }
    None
}

async fn run(tool: &str, args: &[&str]) -> Output {
    tokio::process::Command::new(tool)
        .args(args)
        // Every option the test relies on is on the command line; certificate checks are off
        // for the throw-away certificate. (LDAPNOINIT would also disable LDAPTLS_REQCERT.)
        .env("LDAPTLS_REQCERT", "never")
        .env("LDAPRC", "/nonexistent-rsh-proto-ldap-ldaprc")
        .kill_on_drop(true)
        .output()
        .await
        .expect("run tool")
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

#[tokio::test]
async fn ldapsearch_and_ldapwhoami() {
    let (Some(search), Some(whoami)) = (tool("ldapsearch"), tool("ldapwhoami")) else {
        eprintln!("SKIP: OpenLDAP client tools not installed");
        return;
    };
    let s = Setup::new("alpha");
    let (addr, server) = serve_tcp(&s).await;
    let url = format!("ldap://{addr}");
    // Anonymous root query.
    let o = run(
        &search,
        &[
            "-x",
            "-H",
            &url,
            "-b",
            "",
            "-s",
            "base",
            "-LLL",
            "(objectClass=*)",
            "namingContexts",
            "supportedLDAPVersion",
        ],
    )
    .await;
    let out = text(&o);
    assert!(o.status.success(), "{out}");
    assert!(out.contains("namingContexts: dc=corp,dc=example"), "{out}");
    assert!(out.contains("supportedLDAPVersion: 3"), "{out}");
    // Accepted and rejected simple binds.
    let o = run(
        &whoami,
        &["-x", "-H", &url, "-D", ALICE, "-w", "Alice-Pass-1"],
    )
    .await;
    assert!(o.status.success(), "{}", text(&o));
    assert!(text(&o).contains(&format!("dn:{ALICE}")), "{}", text(&o));
    let o = run(&whoami, &["-x", "-H", &url, "-D", ALICE, "-w", "nope"]).await;
    assert_eq!(o.status.code(), Some(49), "{}", text(&o));
    assert!(text(&o).contains("alpha-err 0x32"), "{}", text(&o));
    // Paged subtree search.
    let o = run(
        &search,
        &[
            "-x",
            "-H",
            &url,
            "-D",
            ALICE,
            "-w",
            "Alice-Pass-1",
            "-b",
            BASE,
            "-E",
            "pr=3/noprompt",
            "-LLL",
            "(objectClass=person)",
            "uid",
        ],
    )
    .await;
    let out = text(&o);
    assert!(o.status.success(), "{out}");
    assert_eq!(
        out.matches("\ndn: ").count() + usize::from(out.starts_with("dn: ")),
        11,
        "{out}"
    );
    server.abort();
    assert!(
        s.recorder
            .searches()
            .iter()
            .any(|e| e.page_size == Some(3) && e.more_pages)
    );
}

#[tokio::test]
async fn ldapsearch_start_tls() {
    let Some(search) = tool("ldapsearch") else {
        eprintln!("SKIP: ldapsearch not installed");
        return;
    };
    let s = Setup::new("beta");
    let (addr, server) = serve_tcp(&s).await;
    let url = format!("ldap://{addr}");
    let o = run(
        &search,
        &[
            "-ZZ",
            "-x",
            "-H",
            &url,
            "-D",
            ALICE,
            "-w",
            "Alice-Pass-1",
            "-b",
            ALICE,
            "-s",
            "base",
            "-LLL",
            "(objectClass=*)",
            "uid",
        ],
    )
    .await;
    let out = text(&o);
    assert!(o.status.success(), "{out}");
    assert!(out.contains("uid: alice"), "{out}");
    server.abort();
    assert!(
        s.recorder
            .events()
            .iter()
            .any(|e| matches!(e, rsh_proto_ldap::LdapEvent::TlsStarted { .. }))
    );
}
