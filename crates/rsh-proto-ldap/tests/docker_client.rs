//! The OpenLDAP command-line clients (in a container) against the engine, for what no
//! reference server here can referee: persistent search, a control and an operation the
//! persona declares; also the root DSE, a refused bind, a bound search over StartTLS,
//! paging and synchronisation as the client decodes them (tests/interop_openldap.rs covers
//! the first three with locally installed tools, where there are any).
//!
//! Skipped (passing, with a note) without Docker or the image:
//!
//! ```text
//! docker build -t rsh-proto-ldap-client:1 tests/docker/client
//! ```

mod common;

use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use common::*;
use rsh_proto_ldap::persona::{
    BerTemplate, ControlKind, ControlSpec, DeclaredResponse, ExtendedKind, ExtendedSpec,
};
use rsh_proto_ldap::{LdapPersona, Outcome};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

const IMAGE: &str = "rsh-proto-ldap-client:1";
const JUDY: &str = "uid=judy,ou=people,dc=corp,dc=example";
const PEOPLE: &str = "ou=people,dc=corp,dc=example";

/// A running container, removed on drop.
struct Container(String);

impl Drop for Container {
    fn drop(&mut self) {
        let _ = std::process::Command::new("docker")
            .args(["rm", "-f", &self.0])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

async fn start() -> Option<Container> {
    let present = Command::new("docker")
        .args(["image", "inspect", IMAGE])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .is_ok_and(|s| s.success());
    if !present {
        return None;
    }
    let name = format!("rsh-proto-ldap-client-{}", std::process::id());
    let o = Command::new("docker")
        .args([
            "run",
            "-d",
            "--rm",
            "--name",
            &name,
            "--network",
            "host",
            "--memory",
            "256m",
            IMAGE,
            "sleep",
            "300",
        ])
        .output()
        .await
        .expect("docker run");
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    Some(Container(name))
}

fn personality(p: &mut LdapPersona) {
    // Persistent searches end when the connection has been idle this long.
    p.connection.idle_timeout_secs = 3;
    for (oid, kind) in [
        (
            "2.16.840.1.113730.3.4.3",
            ControlKind::PersistentSearch {
                ecn_oid: Some("2.16.840.1.113730.3.4.7".into()),
                max_per_connection: 2,
            },
        ),
        (
            "1.3.6.1.4.1.4203.1.9.1.1",
            ControlKind::ContentSync {
                state_oid: "1.3.6.1.4.1.4203.1.9.1.2".into(),
                done_oid: "1.3.6.1.4.1.4203.1.9.1.3".into(),
                info_name: Some("1.3.6.1.4.1.4203.1.9.1.4".into()),
                uuid_attribute: None,
                cookie_template: "rid=000,csn={seq}".into(),
                max_per_connection: 2,
                refresh_deletes: false,
            },
        ),
        (
            "1.3.6.1.4.1.99999.1",
            ControlKind::Declared {
                privileged_only: false,
                response: Some(DeclaredResponse {
                    oid: "1.3.6.1.4.1.99999.2".into(),
                    criticality: None,
                    value: Some(BerTemplate::Text("declared".into())),
                }),
            },
        ),
    ] {
        p.controls.push(ControlSpec {
            oid: oid.into(),
            kind,
        });
    }
    p.extended.push(ExtendedSpec {
        oid: "1.3.6.1.4.1.99999.3".into(),
        kind: ExtendedKind::Static {
            outcome: Outcome::ExtendedSuccess,
            value: Some(BerTemplate::Text("static".into())),
            intermediates: Vec::new(),
        },
        anonymous: true,
        response_name: true,
        reject_value: false,
        require_value: false,
    });
}

/// Runs a client tool as judy; returns its exit status and everything it printed.
async fn run(container: &str, url: &str, args: &[&str], stdin: &str) -> (Option<i32>, String) {
    run_as(container, url, Some((JUDY, "Judy-Pass-1")), args, stdin).await
}

/// Runs a client tool, bound as `who` (anonymously for `None`).
async fn run_as(
    container: &str,
    url: &str,
    who: Option<(&str, &str)>,
    args: &[&str],
    stdin: &str,
) -> (Option<i32>, String) {
    let mut all: Vec<&str> = vec![
        "exec",
        "-i",
        "-e",
        "LDAPRC=/nonexistent",
        // The certificate of the test's TLS upgrader is made on the spot.
        "-e",
        "LDAPTLS_REQCERT=never",
        container,
    ];
    let (tool, rest) = args.split_first().expect("a tool");
    all.extend([*tool, "-x", "-H", url]);
    if let Some((name, password)) = who {
        all.extend(["-D", name, "-w", password]);
    }
    all.extend(rest);
    let mut child = Command::new("docker")
        .args(&all)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("docker exec");
    let mut pipe = child.stdin.take().expect("stdin");
    pipe.write_all(stdin.as_bytes()).await.expect("stdin");
    drop(pipe);
    let o = tokio::time::timeout(Duration::from_secs(30), child.wait_with_output())
        .await
        .unwrap_or_else(|_| panic!("{args:?} did not finish"))
        .expect("output");
    let mut text = String::from_utf8_lossy(&o.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&o.stderr));
    (o.status.code(), text)
}

fn has(output: &(Option<i32>, String), want: &[&str]) {
    for w in want {
        assert!(
            output.1.contains(w),
            "no {w:?} in (exit {:?}):\n{}",
            output.0,
            output.1
        );
    }
}

#[tokio::test]
async fn openldap_clients_decode_what_the_engine_sends() {
    let Some(c) = start().await else {
        eprintln!("SKIP: Docker or the image {IMAGE} is not available");
        return;
    };
    let mut s = Setup::new("alpha");
    let mut p = (*s.persona).clone();
    personality(&mut p);
    p.validate().expect("persona");
    s.persona = Arc::new(p);
    let (addr, server) = serve_tcp(&s).await;
    let url = format!("ldap://{addr}");

    let o = run(&c.0, &url, &["ldapwhoami", "-ZZ"], "").await;
    assert_eq!(o.0, Some(0), "{}", o.1);
    has(&o, &["dn:uid=judy,ou=people,dc=corp,dc=example"]);

    // The root DSE, anonymously.
    let dse = [
        "ldapsearch",
        "-LLL",
        "-b",
        "",
        "-s",
        "base",
        "(objectClass=*)",
        "namingContexts",
        "supportedLDAPVersion",
    ];
    let o = run_as(&c.0, &url, None, &dse, "").await;
    assert_eq!(o.0, Some(0), "{}", o.1);
    has(
        &o,
        &[
            "namingContexts: dc=corp,dc=example",
            "supportedLDAPVersion: 3",
        ],
    );

    // A refused bind: the persona's code and text, as the client prints them.
    let o = run_as(&c.0, &url, Some((ALICE, "nope")), &["ldapwhoami"], "").await;
    assert_eq!(o.0, Some(49), "{}", o.1);
    has(&o, &["alpha-err 0x32"]);

    // A search with a bind over StartTLS.
    let alice = [
        "ldapsearch",
        "-ZZ",
        "-LLL",
        "-b",
        ALICE,
        "-s",
        "base",
        "(objectClass=*)",
        "uid",
    ];
    let o = run_as(&c.0, &url, Some((ALICE, "Alice-Pass-1")), &alice, "").await;
    assert_eq!(o.0, Some(0), "{}", o.1);
    has(&o, &["uid: alice"]);
    assert_eq!(
        s.recorder
            .events()
            .iter()
            .filter(|e| matches!(e, rsh_proto_ldap::LdapEvent::TlsStarted { .. }))
            .count(),
        2
    );

    let o = run(
        &c.0,
        &url,
        &[
            "ldapsearch",
            "-E",
            "pr=4/noprompt",
            "-b",
            PEOPLE,
            "(uid=*)",
            "1.1",
        ],
        "",
    )
    .await;
    assert_eq!(o.0, Some(0), "{}", o.1);
    has(&o, &["# numEntries: 10", "pagedresults: cookie=\n"]);

    let base = ["-b", JUDY, "-s", "base", "cn"];
    let o = run(
        &c.0,
        &url,
        &[&["ldapsearch", "-E", "!1.3.6.1.4.1.99999.1=:hi"][..], &base].concat(),
        "",
    )
    .await;
    assert_eq!(o.0, Some(0), "{}", o.1);
    // The OCTET STRING "declared", as base64.
    has(&o, &["control: 1.3.6.1.4.1.99999.2 false BAhkZWNsYXJlZA=="]);

    let o = run(&c.0, &url, &["ldapexop", "1.3.6.1.4.1.99999.3:x"], "").await;
    assert_eq!(o.0, Some(0), "{}", o.1);
    has(&o, &["oid: 1.3.6.1.4.1.99999.3", "data:: BAZzdGF0aWM="]);

    let o = run(
        &c.0,
        &url,
        &[&["ldapsearch", "-E", "!sync=ro"][..], &base].concat(),
        "",
    )
    .await;
    assert_eq!(o.0, Some(0), "{}", o.1);
    has(
        &o,
        &[
            "# SyncState control, UUID ",
            "added",
            "# SyncDone control refreshDeletes=0",
            "# cookie: rid=000,csn=0",
        ],
    );

    // Two searches stay open while a third connection renames bob's cn.
    let watched = ["-b", PEOPLE, "-s", "one", "(uid=bob)", "cn"];
    let psearch = [&["ldapsearch", "-E", "!ps=15/1/1"][..], &watched].concat();
    let persist = [&["ldapsearch", "-E", "!sync=rp"][..], &watched].concat();
    let change = async {
        tokio::time::sleep(Duration::from_millis(1000)).await;
        run(
            &c.0,
            &url,
            &["ldapmodify"],
            "dn: uid=bob,ou=people,dc=corp,dc=example\nchangetype: modify\n\
             replace: cn\ncn: Robert\n\n",
        )
        .await
    };
    let (psearch, persist, change) = tokio::join!(
        run(&c.0, &url, &psearch, ""),
        run(&c.0, &url, &persist, ""),
        change
    );
    assert_eq!(change.0, Some(0), "{}", change.1);
    has(&psearch, &["persistentSearch: modify", "cn: Robert"]);
    has(
        &persist,
        &[
            "cn: Bob Example",
            "# refresh done, switching to persist stage",
            "modified",
            "cn: Robert",
        ],
    );
    server.abort();
}
