//! Differential test against a real directory server: the same OpenLDAP client commands
//! are run against slapd (in a container, on a unix socket) and against the engine loaded
//! with the same entries, and result codes and returned entries are compared.
//!
//! The engine's persona is the captured OpenLDAP one with writes switched to the overlay,
//! schema checks, subtree renames and the extension controls turned on, the result codes
//! of those outcomes taken from the RFCs (4511 appendix A, 3909, 4528, 4533), and the
//! settings and texts observed on this slapd (`docker_ref/observed.rs`). Diagnostic texts
//! are compared.
//!
//! Skipped (passing, with a note) without Docker or the image:
//!
//! ```text
//! docker build -t rsh-proto-ldap-client:1 tests/docker/client
//! docker build -t rsh-proto-ldap-ref:1 tests/docker/ref
//! ```

mod common;
#[path = "docker_ref/faults.rs"]
mod faults;
#[path = "docker_ref/observed.rs"]
mod observed;
#[path = "docker_ref/raw.rs"]
mod raw;

use std::process::Stdio;
use std::sync::Arc;

use common::*;
use rsh_proto_ldap::persona::{
    AliasPolicy, ControlKind, ControlSpec, ExtendedKind, ExtendedSpec, GeneratedPassword,
    ResultSpec, WriteMode,
};
use rsh_proto_ldap::{LdapPersona, MemDirectory, Outcome};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

const IMAGE: &str = "rsh-proto-ldap-ref:1";
const ROOT: &str = "cn=admin,dc=example,dc=org";
const BASE_DN: &str = "dc=example,dc=org";
const REF_URL: &str = "ldapi://%2Ftmp%2Fldapi";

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

async fn docker(args: &[&str]) -> (i32, String, String) {
    let o = Command::new("docker")
        .args(args)
        .kill_on_drop(true)
        .output()
        .await
        .expect("docker");
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

async fn available() -> bool {
    let Ok(o) = Command::new("docker")
        .args(["image", "inspect", IMAGE])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
    else {
        return false;
    };
    o.success()
}

/// Starts the container and slapd inside it, loaded with the shared entries.
async fn reference(port: u16) -> Container {
    let name = format!("rsh-proto-ldap-ref-{}", std::process::id());
    // Where the host network is not shared, slapd's port is published for the raw requests.
    let publish = format!("127.0.0.1:{port}:{port}");
    let (listen, ports): (&str, &[&str]) = if cfg!(target_os = "macos") {
        ("0.0.0.0", &["-p", &publish])
    } else {
        ("127.0.0.1", &[])
    };
    let mut args = vec!["run", "-d", "--rm", "--name", &name];
    args.extend(DOCKER_NET);
    args.extend(ports);
    args.extend(["--memory", "256m", "--pids-limit", "128"]);
    args.extend([IMAGE, "sleep", "600"]);
    let (code, _, err) = docker(&args).await;
    assert_eq!(code, 0, "docker run: {err}");
    let c = Container(name);
    let dir = env!("CARGO_MANIFEST_DIR");
    for (from, to) in [
        ("tests/docker/ref/slapd.conf", "/tmp/slapd.conf"),
        (
            "tests/fixtures/illustrative-reference-data.ldif",
            "/tmp/data.ldif",
        ),
    ] {
        let (code, _, err) =
            docker(&["cp", &format!("{dir}/{from}"), &format!("{}:{to}", c.0)]).await;
        assert_eq!(code, 0, "docker cp: {err}");
    }
    // slapd sizes its connection table by the descriptor limit: Docker's default does not fit
    // the memory limit above.
    let start = format!(
        "mkdir -p /tmp/slapd-db && slapadd -f /tmp/slapd.conf -l /tmp/data.ldif && \
         ulimit -n 1024 && slapd -f /tmp/slapd.conf -h 'ldapi://%2Ftmp%2Fldapi ldap://{listen}:{port}'"
    );
    let (code, out, err) = docker(&["exec", &c.0, "sh", "-c", &start]).await;
    assert_eq!(code, 0, "slapd: {out}{err}");
    for _ in 0..100 {
        let (code, _, _) = docker(&["exec", &c.0, "ldapwhoami", "-x", "-H", REF_URL]).await;
        if code == 0 {
            return c;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("slapd did not answer");
}

/// The engine side: the captured OpenLDAP schema and persona over the same entries.
fn engine() -> Setup {
    let captured = fixture("captured-openldap-2.6.10/directory.yaml");
    let schema = captured
        .split_once("\nnaming_contexts:")
        .expect("schema section")
        .0;
    let ldif: String = fixture("illustrative-reference-data.ldif")
        .lines()
        .map(|l| format!("  {l}\n"))
        .collect();
    let text = format!(
        "{schema}\nnaming_contexts: [\"{BASE_DN}\"]\n\
         indexes: [objectClass, uid, cn]\n\
         constructed:\n  - {{ kind: dn, attribute: entryDN, operational: true }}\n  \
         - {{ kind: value, attribute: subschemaSubentry, value: \"cn=Subschema\", \
         operational: true }}\n  \
         - {{ kind: has_subordinates, attribute: hasSubordinates, \
         true_value: \"TRUE\", false_value: \"FALSE\", operational: true }}\n\
         ldif: |\n{ldif}"
    );
    let directory = MemDirectory::from_yaml(&text).expect("directory");

    let mut s = Setup::new("alpha");
    s.directory = Arc::new(directory);
    let mut p = LdapPersona::from_yaml(&fixture("captured-openldap-2.6.10/persona.yaml"))
        .expect("captured persona");
    extend(&mut p);
    observed::apply(&mut p);
    p.validate().expect("extended persona");
    s.persona = Arc::new(p);
    s
}

fn result(p: &mut LdapPersona, o: Outcome, code: i64) {
    p.results.insert(
        o,
        ResultSpec {
            code,
            message: String::new(),
            matched_dn: Default::default(),
            referral: None,
        },
    );
}

fn control(p: &mut LdapPersona, oid: &str, kind: ControlKind) {
    p.controls.retain(|c| c.oid != oid);
    p.controls.push(ControlSpec::new(oid, kind));
}

fn extend(p: &mut LdapPersona) {
    p.writes.mode = WriteMode::Overlay;
    p.writes.schema_checks = true;
    p.writes.rename_subtrees = true;
    p.writes.max_entries_per_principal = 1000;
    p.writes.max_bytes_per_principal = 1 << 20;
    p.access.privileged_principals = vec![ROOT.into()];
    p.aliases = Some(AliasPolicy {
        object_class: "alias".into(),
        target_attribute: "aliasedObjectName".into(),
        max_hops: 16,
        max_dereferenced: 100,
        problem_matched: Default::default(),
    });
    for (o, code) in [
        (Outcome::ObjectClassViolation, 65),
        (Outcome::UndefinedAttributeType, 17),
        (Outcome::ConstraintViolation, 19),
        (Outcome::AttributeOrValueExists, 20),
        (Outcome::InvalidAttributeSyntax, 21),
        (Outcome::ObjectClassModsProhibited, 69),
        (Outcome::NotAllowedOnRdn, 67),
        (Outcome::AliasProblem, 33),
        (Outcome::AliasDereferencingProblem, 36),
        (Outcome::VlvSortMissing, 76),
        (Outcome::VlvError, 76),
        (Outcome::SyncRefreshRequired, 4096),
        (Outcome::CancelNoSuchOperation, 119),
        (Outcome::Canceled, 118),
        (Outcome::CancelSuccess, 0),
    ] {
        result(p, o, code);
    }
    control(
        p,
        "1.2.840.113556.1.4.473",
        ControlKind::ServerSort {
            response_oid: "1.2.840.113556.1.4.474".into(),
            max_entries: 1000,
            too_many_result: 11,
            bad_key_result: 16,
            omit_response: false,
        },
    );
    control(
        p,
        "2.16.840.1.113730.3.4.9",
        ControlKind::Vlv {
            response_oid: "2.16.840.1.113730.3.4.10".into(),
            max_window: 1000,
            too_large_result: 11,
            // The codes of the draft version slapd implements.
            offset_range_result: 77,
            sort_missing_result: 76,
            sort_missing_bare: false,
            unchecked_window: false,
            assigns_context: false,
            paged_refusal: None,
        },
    );
    control(
        p,
        "1.3.6.1.4.1.4203.1.9.1.1",
        ControlKind::ContentSync {
            state_oid: "1.3.6.1.4.1.4203.1.9.1.2".into(),
            done_oid: "1.3.6.1.4.1.4203.1.9.1.3".into(),
            info_name: Some("1.3.6.1.4.1.4203.1.9.1.4".into()),
            uuid_attribute: Some("entryUUID".into()),
            cookie_template: "rid=000,csn={seq}".into(),
            max_per_connection: 4,
            refresh_deletes: true,
        },
    );
    p.extended
        .retain(|e| e.oid != "1.3.6.1.4.1.4203.1.11.1" && e.oid != "1.3.6.1.1.8");
    p.extended.push(ExtendedSpec {
        oid: "1.3.6.1.4.1.4203.1.11.1".into(),
        kind: ExtendedKind::PasswordModify {
            accept: true,
            generate: Some(GeneratedPassword {
                length: 8,
                alphabet: "abcdefghijklmnopqrstuvwxyz0123456789".into(),
            }),
            other_users: None,
            with_old_password: None,
            verify_old_password: false,
            stored: None,
        },
        anonymous: false,
        response_name: false,
        reject_value: false,
        require_value: false,
    });
    p.extended.push(ExtendedSpec {
        oid: "1.3.6.1.1.8".into(),
        kind: ExtendedKind::Cancel,
        anonymous: true,
        response_name: false,
        reject_value: false,
        require_value: false,
    });
}

/// Where the engine answers otherwise, on purpose or as a known gap. The test fails on any
/// other difference, and when one of these disappears.
const KNOWN: &[(&str, &str)] = &[
    (
        "modify-replace-rdn",
        "RFC 4511 §4.6 names notAllowedOnRDN; slapd reports namingViolation",
    ),
    ("view 0/0/3/100", "slapd reports position 0"),
    ("view -1/0/1/0", "slapd accepts a negative beforeCount"),
    ("view 0/0/-3/7", "slapd accepts a negative offset"),
    (
        "sync after change outside the filter",
        "slapd advances the cookie with a newCookie message",
    ),
    (
        "cancel of the synchronisation",
        "RFC 4533 allows the sync done control on a cancelled search; slapd omits it",
    ),
    (
        "sync with a foreign cookie",
        "RFC 4533 e-syncRefreshRequired; slapd sends the full content",
    ),
];

/// How a command's standard output is compared.
#[derive(Clone, Copy, PartialEq)]
enum Out {
    /// Only the exit status (the LDAP result code).
    Code,
    /// Entries, in any order, attributes in any order.
    Entries,
    /// Entries in the order received.
    Ordered,
}

struct Case {
    id: &'static str,
    tool: &'static str,
    args: Vec<String>,
    stdin: String,
    out: Out,
}

fn case(id: &'static str, tool: &'static str, args: &[&str]) -> Case {
    Case {
        id,
        tool,
        args: args.iter().map(|a| (*a).to_owned()).collect(),
        stdin: String::new(),
        out: Out::Code,
    }
}

impl Case {
    fn input(mut self, text: &str) -> Self {
        self.stdin = text.to_owned();
        self
    }

    fn out(mut self, o: Out) -> Self {
        self.out = o;
        self
    }
}

async fn run(container: &str, url: &str, c: &Case) -> (i32, String, String) {
    let mut args: Vec<&str> = vec![
        "exec",
        "-i",
        "-e",
        "LDAPRC=/nonexistent",
        container,
        c.tool,
        "-x",
        "-H",
        url,
        "-D",
        ROOT,
        "-w",
        "Admin-Pass-1",
    ];
    if c.tool == "ldapsearch" {
        args.extend(["-LLL", "-o", "ldif-wrap=no"]);
    }
    args.extend(c.args.iter().map(String::as_str));
    let mut child = Command::new("docker")
        .args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("docker exec");
    let mut stdin = child.stdin.take().expect("stdin");
    stdin.write_all(c.stdin.as_bytes()).await.expect("stdin");
    drop(stdin);
    let o = tokio::time::timeout(std::time::Duration::from_secs(30), child.wait_with_output())
        .await
        .unwrap_or_else(|_| panic!("{}: {url} did not finish", c.id))
        .expect("output");
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

/// Entry blocks of LDIF output, without comment lines; within a block the `dn:` line comes
/// first and attribute lines are sorted.
fn entries(text: &str, sort_blocks: bool) -> Vec<String> {
    let mut blocks: Vec<String> = text
        .split("\n\n")
        .filter_map(|b| {
            let mut lines: Vec<&str> = b
                .lines()
                .filter(|l| !l.starts_with('#') && !l.is_empty())
                .collect();
            let start = lines.iter().position(|l| l.starts_with("dn:"))?;
            lines.drain(..start);
            lines.get_mut(1..)?.sort_unstable();
            Some(lines.join("\n"))
        })
        .collect();
    if sort_blocks {
        blocks.sort();
    }
    blocks
}

fn person(uid: &str, extra: &str) -> String {
    format!(
        "dn: uid={uid},ou=people,{BASE_DN}\nobjectClass: inetOrgPerson\nuid: {uid}\n\
         cn: {uid}\nsn: {uid}\n{extra}\n"
    )
}

fn modification(uid: &str, body: &str) -> String {
    format!("dn: uid={uid},ou=people,{BASE_DN}\nchangetype: modify\n{body}\n")
}

fn compare_cases() -> Vec<Case> {
    let alice = "uid=alice,ou=people,dc=example,dc=org";
    let team = "cn=team,ou=groups,dc=example,dc=org";
    let c = |id, dn: &str, ava: &str| case(id, "ldapcompare", &[dn, ava]);
    vec![
        c("compare-true", alice, "sn:Anders"),
        c("compare-case", alice, "sn:anders"),
        c("compare-false", alice, "sn:Other"),
        c("compare-absent-attribute", alice, "description:x"),
        c("compare-undefined-attribute", alice, "noSuchType:x"),
        c(
            "compare-missing-entry",
            "uid=ghost,ou=people,dc=example,dc=org",
            "sn:x",
        ),
        c("compare-bad-dn", "not a dn", "sn:x"),
        c(
            "compare-dn-normalised",
            team,
            "member:UID=Alice, ou=People,dc=example,dc=org",
        ),
        c("compare-dn-syntax", team, "member:not a dn"),
        c("compare-superclass", alice, "objectClass:person"),
        c("compare-subtype", alice, "name:Anders"),
    ]
}

fn add_cases() -> Vec<Case> {
    let a = |id, text: String| case(id, "ldapadd", &[]).input(&text);
    let raw = |dn: &str, body: &str| format!("dn: {dn}\n{body}\n");
    let frank = format!("uid=frank,ou=people,{BASE_DN}");
    vec![
        a("add", person("frank", "employeeNumber: 1006")),
        a("add-exists", person("frank", "")),
        a(
            "add-missing-must",
            raw(
                &format!("uid=g1,ou=people,{BASE_DN}"),
                "objectClass: inetOrgPerson\nuid: g1\ncn: g1",
            ),
        ),
        a("add-undefined-type", person("g2", "noSuchType: x")),
        a(
            "add-single-valued-twice",
            person("g3", "employeeNumber: 1\nemployeeNumber: 2"),
        ),
        a(
            "add-duplicate-value",
            person("g4", "mail: a@example.org\nmail: a@example.org"),
        ),
        a("add-bad-dn-syntax", person("g5", "manager: not a dn")),
        a(
            "add-no-structural",
            raw(
                &format!("uid=g6,ou=people,{BASE_DN}"),
                "objectClass: top\nobjectClass: extensibleObject\nuid: g6",
            ),
        ),
        a(
            "add-unknown-class",
            raw(
                &format!("uid=g7,ou=people,{BASE_DN}"),
                "objectClass: noSuchClass\nuid: g7",
            ),
        ),
        a(
            "add-two-structural",
            person("g8", "objectClass: organizationalUnit\nou: g8"),
        ),
        a("add-not-allowed", person("g9", "dc: g9")),
        a(
            "add-no-user-modification",
            person("g10", "createTimestamp: 20200101000000Z"),
        ),
        a(
            "add-rdn-value-differs",
            raw(
                &format!("uid=g11,ou=people,{BASE_DN}"),
                "objectClass: inetOrgPerson\nuid: other\ncn: g11\nsn: g11",
            ),
        ),
        a(
            "add-rdn-attribute-absent",
            raw(
                &format!("uid=g12,ou=people,{BASE_DN}"),
                "objectClass: inetOrgPerson\ncn: g12\nsn: g12",
            ),
        ),
        a(
            "add-no-parent",
            raw(
                &format!("uid=g13,ou=nowhere,{BASE_DN}"),
                "objectClass: inetOrgPerson\nuid: g13\ncn: g13\nsn: g13",
            ),
        ),
        a(
            "add-outside-contexts",
            raw("o=elsewhere", "objectClass: organization\no: elsewhere"),
        ),
        case(
            "add-result",
            "ldapsearch",
            &["-b", &frank, "-s", "base", "*"],
        )
        .out(Out::Entries),
    ]
}

fn modify_cases() -> Vec<Case> {
    let m = |id, uid: &str, body: &str| case(id, "ldapmodify", &[]).input(&modification(uid, body));
    let alice = format!("uid=alice,ou=people,{BASE_DN}");
    vec![
        m("modify-add", "alice", "add: mail\nmail: a2@example.org\n-"),
        m(
            "modify-add-existing",
            "alice",
            "add: mail\nmail: A2@Example.org\n-",
        ),
        m(
            "modify-add-twice",
            "alice",
            "add: mail\nmail: n@example.org\nmail: n@example.org\n-",
        ),
        m(
            "modify-delete-missing-value",
            "alice",
            "delete: mail\nmail: none@example.org\n-",
        ),
        m(
            "modify-delete-missing-attribute",
            "alice",
            "delete: description\n-",
        ),
        m("modify-delete-must", "alice", "delete: sn\n-"),
        m("modify-replace-rdn", "alice", "replace: uid\nuid: other\n-"),
        m("modify-not-allowed", "alice", "add: dc\ndc: x\n-"),
        m(
            "modify-undefined-type",
            "alice",
            "add: noSuchType\nnoSuchType: x\n-",
        ),
        m(
            "modify-single-valued",
            "alice",
            "replace: employeeNumber\nemployeeNumber: 1\nemployeeNumber: 2\n-",
        ),
        m(
            "modify-bad-syntax",
            "alice",
            "replace: manager\nmanager: not a dn\n-",
        ),
        m(
            "modify-structural-change",
            "alice",
            "replace: objectClass\nobjectClass: organizationalUnit\n-\nadd: ou\nou: x\n-",
        ),
        m(
            "modify-remove-empty-replace",
            "alice",
            "replace: description\n-",
        ),
        m(
            "modify-no-user-modification",
            "alice",
            "replace: createTimestamp\ncreateTimestamp: 20200101000000Z\n-",
        ),
        m("modify-add-no-values", "alice", "add: description\n-"),
        m(
            "modify-atomic-failure",
            "alice",
            "add: description\ndescription: half\n-\ndelete: mail\nmail: none@example.org\n-",
        ),
        m("modify-missing-entry", "ghost", "replace: sn\nsn: x\n-"),
        m(
            "modify-replace",
            "alice",
            "replace: description\ndescription: one\ndescription: two\n-",
        ),
        case(
            "modify-result",
            "ldapsearch",
            &[
                "-b",
                &alice,
                "-s",
                "base",
                "uid",
                "sn",
                "mail",
                "description",
                "objectClass",
            ],
        )
        .out(Out::Entries),
    ]
}

fn rename_cases() -> Vec<Case> {
    let dn = |rest: &str| format!("{rest},{BASE_DN}");
    let r = |id, args: &[&str]| case(id, "ldapmodrdn", args);
    let subtree = |id, base: &str| {
        case(
            id,
            "ldapsearch",
            &[
                "-b",
                base,
                "-s",
                "sub",
                "(objectClass=*)",
                "uid",
                "cn",
                "ou",
                "hasSubordinates",
            ],
        )
        .out(Out::Entries)
    };
    vec![
        r(
            "moddn-leaf",
            &["-r", &dn("uid=bob,ou=people"), "uid=robert"],
        ),
        r(
            "moddn-keep-old",
            &[&dn("uid=carol,ou=people"), "uid=caroline"],
        ),
        r(
            "moddn-exists",
            &["-r", &dn("uid=dave,ou=people"), "uid=alice"],
        ),
        r(
            "moddn-missing",
            &["-r", &dn("uid=ghost,ou=people"), "uid=x"],
        ),
        r(
            "moddn-not-allowed",
            &["-r", &dn("uid=dave,ou=people"), "dc=x"],
        ),
        r("moddn-subtree", &["-r", &dn("ou=groups"), "ou=teams"]),
        r(
            "moddn-under-itself",
            &[
                "-r",
                "-s",
                &dn("cn=team,ou=teams"),
                &dn("ou=teams"),
                "ou=teams",
            ],
        ),
        r(
            "moddn-no-new-superior",
            &[
                "-r",
                "-s",
                &dn("ou=nowhere"),
                &dn("uid=erin,ou=people"),
                "uid=erin",
            ],
        ),
        r(
            "moddn-move-subtree",
            &["-r", "-s", &dn("ou=teams"), &dn("ou=people"), "ou=staff"],
        ),
        subtree("moddn-result", BASE_DN),
        r("moddn-case-only", &["-r", &dn("ou=teams"), "ou=Teams"]),
        subtree("moddn-case-result", BASE_DN),
    ]
}

fn delete_cases() -> Vec<Case> {
    let dn = |rest: &str| format!("{rest},{BASE_DN}");
    let d = |id, target: &str| case(id, "ldapdelete", &[target]);
    vec![
        d("delete-non-leaf", &dn("ou=teams")),
        d("delete-missing", &dn("uid=ghost,ou=teams")),
        d("delete-leaf", &dn("cn=team,ou=teams")),
        d("delete-gone", &dn("cn=team,ou=teams")),
        case(
            "delete-result",
            "ldapsearch",
            &["-b", BASE_DN, "-s", "sub", "(objectClass=*)", "1.1"],
        )
        .out(Out::Entries),
    ]
}

/// Cases on the entries as loaded (run before any write).
fn search_cases() -> Vec<Case> {
    let dn = |rest: &str| format!("{rest},{BASE_DN}");
    let s = |id, args: &[&str]| case(id, "ldapsearch", args).out(Out::Entries);
    let all = ["-b", BASE_DN, "(uid=*)", "uid"];
    let with = |id, extra: &[&str]| {
        let mut a: Vec<&str> = extra.to_vec();
        a.extend(all);
        case(id, "ldapsearch", &a).out(Out::Ordered)
    };
    vec![
        s("search-all", &["-b", BASE_DN, "(objectClass=*)", "*"]),
        s(
            "search-paged",
            &[
                "-E",
                "pr=3/noprompt",
                "-b",
                BASE_DN,
                "(objectClass=*)",
                "1.1",
            ],
        ),
        with("sort", &["-E", "!sss=sn:2.5.13.3"]),
        with("sort-reverse", &["-E", "!sss=-sn:2.5.13.3"]),
        case(
            "sort-without-ordering-rule",
            "ldapsearch",
            &["-E", "!sss=sn", "-b", BASE_DN, "(uid=*)", "uid"],
        ),
        with("sort-without-ordering-rule-optional", &["-E", "sss=sn"]),
        s(
            "subentries-true",
            &[
                "-E",
                "!subentries=true",
                "-b",
                BASE_DN,
                "(objectClass=*)",
                "1.1",
            ],
        ),
        s(
            "subentries-false",
            &[
                "-E",
                "!subentries=false",
                "-b",
                BASE_DN,
                "(objectClass=*)",
                "1.1",
            ],
        ),
        s(
            "subentry-without-control",
            &["-b", BASE_DN, "(objectClass=*)", "1.1"],
        ),
        s(
            "subentry-without-control-one",
            &["-b", BASE_DN, "-s", "one", "(objectClass=*)", "1.1"],
        ),
        s(
            "subentry-without-control-base",
            &[
                "-b",
                &dn("cn=policy"),
                "-s",
                "base",
                "(objectClass=*)",
                "cn",
            ],
        ),
        s(
            "subentry-by-class",
            &["-b", BASE_DN, "(objectClass=subentry)", "1.1"],
        ),
        s(
            "alias-never",
            &[
                "-a",
                "never",
                "-b",
                &dn("uid=al,ou=aliases"),
                "-s",
                "base",
                "uid",
            ],
        ),
        s(
            "alias-find-base",
            &[
                "-a",
                "find",
                "-b",
                &dn("uid=al,ou=aliases"),
                "-s",
                "base",
                "uid",
            ],
        ),
        s(
            "alias-search-base",
            &[
                "-a",
                "search",
                "-b",
                &dn("uid=al,ou=aliases"),
                "-s",
                "base",
                "uid",
            ],
        ),
        s(
            "alias-always-sub",
            &[
                "-a",
                "always",
                "-b",
                &dn("ou=aliases"),
                "-s",
                "sub",
                "(objectClass=*)",
                "uid",
            ],
        ),
        s(
            "alias-search-sub",
            &[
                "-a",
                "search",
                "-b",
                &dn("ou=aliases"),
                "-s",
                "sub",
                "(uid=*)",
                "uid",
            ],
        ),
        s(
            "alias-search-one",
            &[
                "-a",
                "search",
                "-b",
                &dn("ou=aliases"),
                "-s",
                "one",
                "(uid=*)",
                "uid",
            ],
        ),
        s(
            "alias-never-sub",
            &[
                "-a",
                "never",
                "-b",
                &dn("ou=aliases"),
                "-s",
                "sub",
                "(uid=*)",
                "uid",
            ],
        ),
        s(
            "alias-dangling-find",
            &[
                "-a",
                "find",
                "-b",
                &dn("uid=gone,ou=aliases"),
                "-s",
                "base",
                "uid",
            ],
        ),
        s(
            "alias-under-alias",
            &[
                "-a",
                "find",
                "-b",
                &dn("uid=x,uid=al,ou=aliases"),
                "-s",
                "base",
                "uid",
            ],
        ),
        s(
            "sync-refresh",
            &["-E", "!sync=ro", "-b", &dn("ou=people"), "(uid=*)", "uid"],
        ),
    ]
}

fn extended_cases() -> Vec<Case> {
    let dn = |rest: &str| format!("{rest},{BASE_DN}");
    vec![
        case("whoami", "ldapwhoami", &[]),
        case("cancel-unknown", "ldapexop", &["cancel", "99"]),
        case(
            "password-set",
            "ldappasswd",
            &["-s", "New-Pass-1", &dn("uid=erin,ou=people")],
        ),
        case(
            "password-generate",
            "ldappasswd",
            &[&dn("uid=erin,ou=people")],
        ),
    ]
}

#[tokio::test]
async fn the_engine_answers_as_slapd_does() {
    if !available().await {
        eprintln!("SKIP: Docker or the image {IMAGE} is not available");
        return;
    }
    // A port that was free a moment ago, for slapd inside its container.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .expect("free port")
        .port();
    let container = reference(port).await;
    let s = engine();
    let (addr, server) = serve_tcp(&s).await;
    let url = format!("ldap://{DOCKER_HOST}:{}", addr.port());

    let mut cases = search_cases();
    cases.extend(extended_cases());
    cases.extend(compare_cases());
    cases.extend(add_cases());
    cases.extend(modify_cases());
    cases.extend(rename_cases());
    cases.extend(delete_cases());

    let total = cases.len();
    let mut differences = Vec::new();
    for c in &cases {
        let (rc, ro, re) = run(&container.0, REF_URL, c).await;
        let (ec, eo, ee) = run(&container.0, &url, c).await;
        let explained = |stderr: &str| -> Vec<String> {
            stderr
                .lines()
                .filter(|l| l.trim_start().starts_with("additional info:"))
                .map(|l| l.trim().to_owned())
                .collect()
        };
        let same = explained(&re) == explained(&ee)
            && match c.out {
                Out::Code => rc == ec,
                Out::Entries => rc == ec && entries(&ro, true) == entries(&eo, true),
                Out::Ordered => rc == ec && entries(&ro, false) == entries(&eo, false),
            };
        if !same {
            differences.push((
                c.id.to_owned(),
                format!(
                    "slapd  {rc}: {} {}\n  engine {ec}: {} {}",
                    entries(&ro, c.out != Out::Ordered)
                        .join(" | ")
                        .replace('\n', "; "),
                    re.trim().replace('\n', " / "),
                    entries(&eo, c.out != Out::Ordered)
                        .join(" | ")
                        .replace('\n', "; "),
                    ee.trim().replace('\n', " / "),
                ),
            ));
        }
    }
    server.abort();
    // Raw requests, on a fresh engine and on the entries slapd has not been asked to
    // change (the sort and view cases) before changing them (synchronisation).
    drop(container);
    let container = reference(port).await;
    let s = engine();
    let (addr, server) = serve_tcp(&s).await;
    let slapd: std::net::SocketAddr = ([127, 0, 0, 1], port).into();
    let raw_total = raw::compare(slapd, addr, &mut differences).await;
    server.abort();
    drop(container);
    // Faulty and forbidden requests, on fresh servers.
    let container = reference(port).await;
    let s = engine();
    let (addr, server) = serve_tcp(&s).await;
    let fault_total = faults::compare(slapd, addr, &mut differences).await;
    server.abort();
    drop(container);
    let total = total + raw_total + fault_total;
    let unexpected: Vec<String> = differences
        .iter()
        .filter(|(id, _)| KNOWN.iter().all(|(k, _)| k != id))
        .map(|(id, text)| format!("== {id}\n  {text}"))
        .collect();
    assert!(
        unexpected.is_empty(),
        "{} of {total} requests answered differently:\n{}",
        unexpected.len(),
        unexpected.join("\n")
    );
    let gone: Vec<&str> = KNOWN
        .iter()
        .map(|(k, _)| *k)
        .filter(|k| differences.iter().all(|(id, _)| id != k))
        .collect();
    assert!(
        gone.is_empty(),
        "no longer different, update KNOWN: {gone:?}"
    );
    println!(
        "{total} requests compared, {} known differences",
        KNOWN.len()
    );
}
