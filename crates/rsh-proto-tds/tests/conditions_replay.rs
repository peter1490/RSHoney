//! The conditions under which the recorded answers hold. The group `conditions` of the lab's
//! probe asked every recorded request again in each database of the persona, and in its own
//! database by each older protocol version. Each of those is asked of the engine here, and
//! what it answers is held to what the reference answered.
//!
//! The group `sweep_relations` asked for every word of the server's lexer as a relation and as
//! a procedure by RPC. Where the server said something of its own, the engine must not say the
//! word is missing.

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use common::{login_as, rules, spawn};
use rsh_base::{AuthDecision, AuthPolicy, BoxFuture, CapturedCredential, ConnInfo};
use rsh_proto_tds::codec::packet::ptype;
use rsh_proto_tds::codec::prelogin::encrypt;
use rsh_proto_tds::codec::token::{Token, decode_stream};
use rsh_proto_tds::codec::ucs2;
use rsh_proto_tds::{ClassifierRules, RecordedResponder, TdsPersona, TdsServices};
use serde::Deserialize;

#[derive(Deserialize)]
struct Conditions {
    requests: Vec<Asked>,
    payloads: Vec<String>,
}

#[derive(Deserialize)]
struct Asked {
    label: String,
    database: String,
    kind: String,
    #[serde(default)]
    text: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    setup: Vec<String>,
    /// Database or protocol version to the number of the reference's answer.
    answers: BTreeMap<String, usize>,
}

fn read(name: &str) -> String {
    let path = format!(
        "{}/tests/fixtures/captured-babelfish-5.4.0/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(path).expect("fixture readable")
}

/// Any account: what is compared comes after the login.
struct Anyone;

impl AuthPolicy for Anyone {
    fn check<'a>(
        &'a self,
        _: &'a ConnInfo,
        _: &'a str,
        _: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        Box::pin(async {
            AuthDecision::Accept {
                principal: "babelfish_user".into(),
            }
        })
    }

    fn known_password(&self, _: &str, _: &str, _: Option<&str>) -> Option<String> {
        None
    }
}

const V72: u32 = 0x7209_0002;

fn version_of(tag: &str) -> u32 {
    match tag {
        "7.1" => 0x7100_0001,
        "7.2" => V72,
        "7.3A" => 0x730A_0003,
        "7.3B" => 0x730B_0003,
        _ => 0x7400_0004,
    }
}

/// The `ALL_HEADERS` of a request outside a transaction, as the lab's client sends it.
const ALL_HEADERS: [u8; 22] = [
    22, 0, 0, 0, 18, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0,
];

/// The engine's answer to a request, on a connection of its own.
async fn ask(
    persona: &Arc<TdsPersona>,
    classifier: &Arc<ClassifierRules>,
    responder: &Arc<RecordedResponder>,
    asked: &Asked,
    database: &str,
    version: u32,
) -> Vec<u8> {
    let services = TdsServices::new(classifier.clone())
        .with_auth_policy(Arc::new(Anyone))
        .with_responder(responder.clone());
    let (mut client, server) = spawn(persona.clone(), services);
    client.prelogin(encrypt::NOT_SUP).await;
    let mut login = login_as("babelfish_user", "LabTds-2026", database);
    login.tds_version = version;
    // The names the lab's client logs in with: `HOST_NAME()` and `APP_NAME()` say them.
    login.hostname = "probe".into();
    login.app_name = "labprobe".into();
    client.login(&login).await;
    let headers: &[u8] = if version >= V72 { &ALL_HEADERS } else { &[] };
    let request = |body: &[u8]| [headers, body].concat();
    for setup in &asked.setup {
        let body = hex::decode(setup).expect("hex");
        client.send(ptype::RPC, &request(&body)).await;
        client.expect().await;
    }
    let (kind, body) = if asked.kind == "batch" {
        (ptype::SQL_BATCH, ucs2::encode(&asked.text))
    } else {
        (ptype::RPC, hex::decode(&asked.body).expect("hex"))
    };
    client.send(kind, &request(&body)).await;
    let reply = tokio::time::timeout(Duration::from_secs(60), client.read())
        .await
        .ok()
        .flatten();
    drop(client);
    let _ = server.await;
    reply.map(|r| r.payload).unwrap_or_default()
}

/// The tokens of an answer with all they hold, but for what is the moment's or the
/// instance's own: dates, times written out, new GUIDs, object identifiers and the planner's
/// estimate of a table's size (`cardinality` and `pages`, which move when it is analysed). Rows come in a
/// fixed order, as the statements say none.
fn tokens(payload: &[u8], version: u32) -> Vec<String> {
    let decoded = decode_stream(payload, version, 100_000);
    if decoded.error.is_some() {
        return vec![format!("bytes {}", hex::encode(payload))];
    }
    let mut types: Vec<u8> = Vec::new();
    let mut estimates: Vec<usize> = Vec::new();
    let mut out = Vec::new();
    let mut rows = Vec::new();
    for mut token in decoded.tokens {
        match &mut token {
            Token::ColMetadata {
                columns: Some(columns),
            } => {
                types = columns.iter().map(|c| c.type_info.code()).collect();
                estimates = columns
                    .iter()
                    .enumerate()
                    .filter(|(_, c)| c.name == "cardinality" || c.name == "pages")
                    .map(|(i, _)| i)
                    .collect();
            }
            Token::Row { values, .. } => {
                for (value, ty) in values.iter_mut().zip(&types) {
                    mask(&mut value.data, *ty);
                }
                for &i in &estimates {
                    if let Some(value) = values.get_mut(i) {
                        value.data.clear();
                        value.null = false;
                    }
                }
                // A plain row and one with a bitmap of its NULLs say the same; which of the
                // two the version allows is checked apart.
                rows.push(format!("Row {values:?}"));
                continue;
            }
            Token::ReturnValue {
                type_info, value, ..
            } => mask(&mut value.data, type_info.code()),
            _ => {}
        }
        rows.sort();
        out.append(&mut rows);
        out.push(format!("{token:?}"));
    }
    rows.sort();
    out.append(&mut rows);
    out
}

fn mask(data: &mut Vec<u8>, ty: u8) {
    // `yyyy-` at the start, in one byte or two to a character.
    let dated = |step: usize| {
        (0..5).all(|i| {
            data.get(i * step).is_some_and(|b| match i {
                4 => *b == b'-',
                _ => b.is_ascii_digit(),
            })
        })
    };
    let written_out = data.len() > 8 && (dated(1) || dated(2));
    // `datetime` and its nullable form, `uniqueidentifier`.
    if written_out || matches!(ty, 0x3D | 0x6F | 0x24) {
        data.clear();
    }
    // PostgreSQL hands out identifiers from 16384 on: each instance its own.
    if let Ok(four) = <[u8; 4]>::try_from(data.as_slice())
        && matches!(ty, 0x26 | 0x38)
        && i32::from_le_bytes(four) >= 16_384
    {
        data.clear();
    }
}

/// What the engine says of a statement it has no answer to.
fn missed(payload: &[u8], version: u32) -> bool {
    decode_stream(payload, version, 100).tokens.iter().any(|t| {
        matches!(t, Token::Error(m)
            if m.message == "syntax error near '<EOF>' at line 1 and character position 0")
    })
}

/// What the server makes up as it goes: only the shape of those answers can be held to the
/// recording. The procedures are named as a call of them by RPC writes them.
const LIVE_BATCHES: [(&str, &str); 4] = [
    ("SELECT @@SPID", "each connection has its own number"),
    ("EXEC sp_who", "the sessions of the moment"),
    (
        "SELECT * FROM sys.dm_exec_sessions WHERE session_id = @@SPID",
        "the session of the moment",
    ),
    (
        "SELECT * FROM sys.database_principals",
        "the recording's server held a role that its own sweep of the procedures had made",
    ),
];
const LIVE_CALLS: [&str; 1] = ["sp_who"];

fn live(asked: &Asked) -> bool {
    if asked.kind == "batch" {
        return LIVE_BATCHES.iter().any(|(text, _)| *text == asked.text);
    }
    LIVE_CALLS
        .iter()
        .any(|name| asked.body.contains(&hex::encode(ucs2::encode(name))))
}

/// How the engine's answer to one request stands to the reference's.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Clone, Copy)]
enum Verdict {
    Same,
    Missed,
    Otherwise,
}

struct Found {
    tag: String,
    what: String,
    verdict: Verdict,
    /// A row with a bitmap of its NULLs went to a client that cannot read one.
    unread_row: bool,
}

/// The first token of TDS 7.3B that names the NULL columns of a row.
const NBCROW: u8 = 0xD2;
const V73B: u32 = 0x730B_0003;

async fn verdicts(wanted: impl Fn(&str) -> bool) -> Vec<Found> {
    let conditions: Conditions =
        serde_json::from_str(&read("captures/conditions.json")).expect("the sweep parses");
    let persona = Arc::new(TdsPersona::from_yaml(&read("persona.yaml")).expect("persona"));
    let responder =
        Arc::new(RecordedResponder::from_yaml(&read("exchanges.yaml")).expect("exchanges"));
    let classifier = rules();
    let mut out = Vec::new();
    for asked in &conditions.requests {
        for (tag, &answer) in asked.answers.iter().filter(|(tag, _)| wanted(tag)) {
            let version = version_of(tag);
            let database = if tag.starts_with('7') {
                &asked.database
            } else {
                tag
            };
            let want = hex::decode(&conditions.payloads[answer]).expect("hex");
            // The sweep gave up waiting: there is nothing to compare with.
            if want.is_empty() {
                continue;
            }
            let got = ask(&persona, &classifier, &responder, asked, database, version).await;
            let (mut a, mut b) = (tokens(&got, version), tokens(&want, version));
            if live(asked) {
                a.truncate(1);
                b.truncate(1);
            }
            let verdict = if a == b {
                Verdict::Same
            } else if missed(&got, version) {
                Verdict::Missed
            } else {
                Verdict::Otherwise
            };
            let what = if asked.kind == "batch" {
                asked.text.clone()
            } else {
                format!("RPC {} {}", asked.label, asked.body)
            };
            let unread_row = version < V73B
                && decode_stream(&got, version, 100_000)
                    .tokens
                    .iter()
                    .any(|t| matches!(t, Token::Row { token: NBCROW, .. }));
            out.push(Found {
                tag: tag.clone(),
                what,
                verdict,
                unread_row,
            });
        }
    }
    out
}

fn differing(found: &[Found], allowed: impl Fn(&Found) -> bool) -> Vec<String> {
    found
        .iter()
        .filter(|f| f.verdict != Verdict::Same && !allowed(f))
        .map(|f| format!("{} {:?}: {:.200}", f.tag, f.verdict, f.what))
        .collect()
}

#[tokio::test(start_paused = true)]
async fn each_database_is_answered_as_the_reference_answered_there() {
    let found = verdicts(|tag| !tag.starts_with('7')).await;
    assert!(found.len() > 5_000, "{} answers compared", found.len());
    assert_eq!(differing(&found, |_| false), Vec::<String>::new());
}

#[tokio::test(start_paused = true)]
async fn each_protocol_version_is_answered_as_the_reference_answered_it() {
    let found = verdicts(|tag| tag.starts_with('7')).await;
    assert!(found.len() > 5_000, "{} answers compared", found.len());
    let unread: Vec<&str> = found
        .iter()
        .filter(|f| f.unread_row)
        .map(|f| f.what.as_str())
        .collect();
    assert_eq!(unread, Vec::<&str>::new());
    // A client of TDS 7.1 misses what only the bytes of a later version record, and what
    // hangs on it: a handle of a statement that could not be prepared.
    let old = |f: &Found| {
        f.tag == "7.1" && (f.verdict == Verdict::Missed || f.what.starts_with("RPC rpc/"))
    };
    assert_eq!(differing(&found, old), Vec::<String>::new());
    let missed = found
        .iter()
        .filter(|f| f.verdict == Verdict::Missed)
        .count();
    assert!(missed < 100, "{missed} misses");
}

#[derive(Deserialize)]
struct Words {
    /// What the reference said to `SELECT * FROM word`, where not that there is no relation:
    /// `number: message`, or `@` and the first byte of a result in hexadecimal.
    answers: BTreeMap<String, String>,
    /// The same for a call of the word by name.
    calls: BTreeMap<String, String>,
}

#[tokio::test(start_paused = true)]
async fn a_word_the_server_reads_otherwise_is_not_said_to_be_missing() {
    let words: Words =
        serde_json::from_str(&read("captures/sweep_relations.json")).expect("the sweep parses");
    let persona = Arc::new(TdsPersona::from_yaml(&read("persona.yaml")).expect("persona"));
    let responder =
        Arc::new(RecordedResponder::from_yaml(&read("exchanges.yaml")).expect("exchanges"));
    let classifier = rules();
    let batches = words.answers.iter().map(|(word, said)| {
        let asked = Asked {
            label: String::new(),
            database: "northwind".into(),
            kind: "batch".into(),
            text: format!("SELECT * FROM {word}"),
            body: String::new(),
            setup: Vec::new(),
            answers: BTreeMap::new(),
        };
        (asked, said)
    });
    let calls = words.calls.iter().map(|(word, said)| {
        // The name, counted in characters, and no option flags.
        let count = u16::try_from(word.len()).expect("a short word");
        let body = [&count.to_le_bytes()[..], &ucs2::encode(word), &[0, 0]].concat();
        let asked = Asked {
            label: String::new(),
            database: "northwind".into(),
            kind: "rpc".into(),
            text: word.clone(),
            body: hex::encode(body),
            setup: Vec::new(),
            answers: BTreeMap::new(),
        };
        (asked, said)
    });
    let mut wrong = Vec::new();
    let mut compared = 0;
    for (asked, said) in batches.chain(calls) {
        let got = ask(
            &persona,
            &classifier,
            &responder,
            &asked,
            "northwind",
            0x7400_0004,
        )
        .await;
        compared += 1;
        if missed(&got, 0x7400_0004) {
            continue;
        }
        let same = match said.strip_prefix('@') {
            Some(first) => got.first().is_some_and(|b| format!("{b:02x}") == first),
            None => decode_stream(&got, 0x7400_0004, 100).tokens.iter().any(
                |t| matches!(t, Token::Error(m) if format!("{}: {}", m.number, m.message) == *said),
            ),
        };
        if !same {
            wrong.push(format!("{}: {said}", asked.text));
        }
    }
    assert!(compared > 400, "{compared} words asked");
    assert_eq!(wrong, Vec::<String>::new());
}
