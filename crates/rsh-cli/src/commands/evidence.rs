//! Evidence and investigation commands: a session's custody record and lab evidence, SIEM hunt
//! queries, sharing partners, novelty examples and actor-clustering requests.
//!
//! Captured bytes (reference responses, novelty examples) are never printed: tables and JSON
//! carry their metadata and digests, and the bytes go only to a file the operator names, with
//! mode 0600 and no overwrite without `--force`. Nothing written is ever executed or opened.

use std::fmt;
use std::path::Path;

use base64::Engine;
use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};
use serde_json::value::RawValue;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{Call, fetch_list, print_list, print_object, send};
use crate::Ctx;
use crate::cli::{ActorsCmd, HuntArgs, HuntText, ListArgs};
use crate::exit::{CliError, Exit};
use crate::files::OutFile;
use crate::output::sanitize::{is_unsafe_char, sanitize, sanitize_clip};
use crate::output::table::{self, Table};

/// Columns of `rsh artifacts destinations`.
const DESTINATION_COLS: &[(&str, &str)] = &[
    ("id", "/id"),
    ("name", "/name"),
    ("kind", "/kind"),
    ("max tlp", "/max_tlp"),
    ("samples", "/allows_samples"),
    ("approved by", "/approved_by"),
    ("approved", "/approved_at"),
    ("reference", "/reference"),
];
/// Columns of the artifacts of a custody record.
const CUSTODY_ARTIFACT_COLS: &[(&str, &str)] = &[
    ("name", "/name"),
    ("kind", "/kind"),
    ("media type", "/media_type"),
    ("sha256", "/sha256"),
    ("size", "/size"),
    ("truncated", "/truncated"),
    ("held", "/held"),
];
/// Columns of the audit trail of a custody record.
const CUSTODY_AUDIT_COLS: &[(&str, &str)] = &[
    ("seq", "/seq"),
    ("at", "/at"),
    ("actor", "/actor"),
    ("actor kind", "/actor_kind"),
    ("action", "/action"),
    ("object", "/object_kind"),
    ("outcome", "/outcome"),
    ("record hash", "/record_hash"),
];
/// Columns of the lab replays of a session.
const REPLAY_COLS: &[(&str, &str)] = &[
    ("id", "/id"),
    ("status", "/status"),
    ("requested", "/requested_at"),
    ("by", "/requested_by"),
    ("started", "/started_at"),
    ("completed", "/completed_at"),
    ("references", "/references"),
    ("misbehaved", "/reference_misbehaved"),
    ("detail", "/detail"),
];
/// Columns of `rsh actors ls`.
const ACTOR_COLS: &[(&str, &str)] = &[
    ("id", "/id"),
    ("name", "/name"),
    ("status", "/status"),
    ("sources", "/source_count"),
    ("sessions", "/sessions"),
    ("addresses", "/addresses"),
    ("review", "/review_required"),
    ("last seen", "/last_seen"),
];
/// Columns of the sources of `rsh actors get`.
const ACTOR_SOURCE_COLS: &[(&str, &str)] = &[
    ("source", "/source"),
    ("sessions", "/sessions"),
    ("class", "/class"),
    ("first seen", "/first_seen"),
    ("last seen", "/last_seen"),
];
/// Columns of the recent sessions of `rsh actors get`.
const ACTOR_SESSION_COLS: &[(&str, &str)] = &[
    ("session", "/id"),
    ("started", "/started_at"),
    ("address", "/source_ip"),
    ("decoy", "/decoy_id"),
    ("protocol", "/protocol"),
    ("severity", "/severity"),
];
/// Columns of the notes of `rsh actors get`.
const ACTOR_NOTE_COLS: &[(&str, &str)] = &[("at", "/at"), ("author", "/author"), ("note", "/text")];
/// Columns of `rsh actors operations`.
const ACTOR_OP_COLS: &[(&str, &str)] = &[
    ("id", "/id"),
    ("at", "/at"),
    ("author", "/author"),
    ("active", "/active"),
    ("actors", "/actors"),
    ("reason", "/reason"),
    ("undone", "/undone"),
];

/// Whether `s` is a SHA-256 in lower-case hex.
pub(crate) fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Length of the bytes a standard base64 text decodes to, without decoding it.
fn b64_decoded_len(s: &str) -> Option<usize> {
    let s = s.trim_end_matches('=');
    let full = (s.len() / 4).checked_mul(3)?;
    let tail = match s.len() % 4 {
        0 => 0,
        2 => 1,
        3 => 2,
        _ => return None,
    };
    full.checked_add(tail)
}

/// Decodes standard base64 (padded or not) from the API.
fn decode_b64(what: &str, s: &str) -> Result<Vec<u8>, CliError> {
    let t = s.trim();
    base64::engine::general_purpose::STANDARD
        .decode(t)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(t))
        .map_err(|_| CliError::Network(format!("{what} is not valid base64")))
}

/// Prints API text line by line: verbatim when a line holds nothing unsafe for a terminal,
/// escaped otherwise (with a note), so a query can be copied as the API wrote it.
pub(crate) fn print_text_block(ctx: &mut Ctx<'_>, text: &str) -> Result<(), CliError> {
    let mut escaped = false;
    for line in text.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.chars().any(is_unsafe_char) {
            escaped = true;
            ctx.out.line(&sanitize(line))?;
        } else {
            ctx.out.line(line)?;
        }
    }
    if escaped {
        ctx.out
            .note("some characters were escaped as \\u{…}: that text is not verbatim");
    }
    Ok(())
}

/// The members of a JSON object, in order, each as received.
struct Members(Vec<(String, Box<RawValue>)>);

impl<'de> Deserialize<'de> for Members {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Members;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Members, A::Error> {
                let mut v = Vec::new();
                while let Some(e) = m.next_entry::<String, Box<RawValue>>()? {
                    v.push(e);
                }
                Ok(Members(v))
            }
        }
        d.deserialize_map(V)
    }
}

fn push_members(out: &mut String, members: &[(String, Box<RawValue>)], drop: &str) {
    out.push('{');
    let mut first = true;
    for (k, v) in members.iter().filter(|(k, _)| k != drop) {
        if !first {
            out.push(',');
        }
        first = false;
        out.push_str(&serde_json::to_string(k).unwrap_or_else(|_| "\"\"".to_owned()));
        out.push(':');
        out.push_str(v.get());
    }
    out.push('}');
}

/// `body` without the member `drop` of each object of the array `list`; every other token is
/// kept as received (key order, numbers, escapes).
fn without_member(body: &[u8], list: &str, drop: &str) -> Result<String, CliError> {
    let malformed = |e: serde_json::Error| {
        CliError::Network(format!(
            "malformed answer: {}",
            sanitize_clip(&e.to_string(), 200)
        ))
    };
    let top: Members = serde_json::from_slice(body).map_err(malformed)?;
    let mut out = String::with_capacity(body.len().min(1 << 20));
    out.push('{');
    for (i, (k, v)) in top.0.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&serde_json::to_string(k).unwrap_or_else(|_| "\"\"".to_owned()));
        out.push(':');
        if k == list {
            let items: Vec<Members> = serde_json::from_str(v.get()).map_err(malformed)?;
            out.push('[');
            for (j, it) in items.iter().enumerate() {
                if j > 0 {
                    out.push(',');
                }
                push_members(&mut out, &it.0, drop);
            }
            out.push(']');
        } else {
            out.push_str(v.get());
        }
    }
    out.push('}');
    Ok(out)
}

fn rows_of<'v>(v: &'v Value, ptr: &str) -> &'v [Value] {
    v.pointer(ptr)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
}

fn flag(v: &Value, ptr: &str) -> Option<bool> {
    v.pointer(ptr).and_then(Value::as_bool)
}

/// `rsh sessions custody`.
pub async fn custody(ctx: &mut Ctx<'_>, id: &str) -> Result<Exit, CliError> {
    let op = ctx.op("getSessionCustody")?;
    let resp = send(ctx, &Call::new(op).path("id", id)).await?;
    if ctx.out.is_json() {
        ctx.out.json_body(&resp.body)?;
        return Ok(Exit::Success);
    }
    let v = resp.json()?;
    let mut t = Table::new(["field", "value"]);
    for (label, ptr) in [
        ("session", "/session"),
        ("decoy", "/decoy_id"),
        ("generated", "/generated_at"),
    ] {
        t.row(vec![label.to_owned(), table::at(&v, ptr)]);
    }
    let rec = v.get("recording").filter(|r| r.is_object());
    match rec {
        Some(r) => {
            for (label, ptr) in [
                ("manifest sha256", "/manifest_sha256"),
                ("manifest held", "/held"),
                ("digest verified", "/digest_verified"),
                ("manifest size", "/size"),
                ("manifest format", "/format"),
                ("manifest session", "/manifest_session_id"),
                ("recorded by", "/software"),
                ("started", "/started_at"),
                ("finished", "/finished_at"),
                ("end reason", "/end_reason"),
                ("recording truncated", "/recording_truncated"),
                ("limits hit", "/limits_hit"),
                ("storage failures", "/storage_failures"),
                ("problem", "/problem"),
                ("seal status", "/seal/status"),
                ("seal algorithm", "/seal/algorithm"),
                ("seal key id", "/seal/key_id"),
                ("seal public key", "/seal/public_key"),
                ("seal problem", "/seal/problem"),
                ("chain decoy", "/chain/decoy_id"),
                ("chain sequence", "/chain/sequence"),
                ("previous manifest", "/chain/prev_manifest_sha256"),
                ("previous held", "/chain/previous_held"),
                ("previous links", "/chain/previous_links"),
            ] {
                t.row(vec![label.to_owned(), table::at(r, ptr)]);
            }
        }
        None => t.row(vec![
            "recording".to_owned(),
            "none (the pipeline reported no manifest)".to_owned(),
        ]),
    }
    ctx.out.table(&t)?;
    if let Some(r) = rec {
        let arts = rows_of(r, "/artifacts");
        if !arts.is_empty() {
            ctx.out.line("")?;
            ctx.out
                .table(&table::columns(arts, CUSTODY_ARTIFACT_COLS))?;
        }
        if flag(r, "/artifacts_truncated") == Some(true) {
            ctx.out.note("the manifest lists more artifacts than shown");
        }
        if flag(r, "/held") == Some(false) {
            ctx.out
                .note("warning: the object store does not hold the manifest");
        }
        if flag(r, "/held") == Some(true) && flag(r, "/digest_verified") == Some(false) {
            ctx.out
                .note("warning: the stored manifest does not hash to its digest");
        }
        match r.pointer("/seal/status").and_then(Value::as_str) {
            Some("trusted") | Some("valid_unpinned") | None => {}
            Some(s) => ctx.out.note(&format!("warning: seal check: {s}")),
        }
        if flag(r, "/chain/previous_links") == Some(false) {
            ctx.out.note(
                "warning: the previous manifest of the chain does not link back (a gap or \
                 another decoy: a deletion or an alteration)",
            );
        }
        let ms = r.get("manifest_session_id").and_then(Value::as_str);
        if ms.is_some() && ms != v.get("session").and_then(Value::as_str) {
            ctx.out.note("warning: the manifest names another session");
        }
    }
    let audit = rows_of(&v, "/audit");
    if !audit.is_empty() {
        ctx.out.line("")?;
        ctx.out.table(&table::columns(audit, CUSTODY_AUDIT_COLS))?;
    }
    if flag(&v, "/audit_truncated") == Some(true) {
        ctx.out.note(
            "more audit records exist than shown (`rsh api listAuditRecords` with audit.read)",
        );
    }
    Ok(Exit::Success)
}

/// `rsh sessions lab`: metadata, or the bytes of one reference response to a named file.
pub async fn lab(
    ctx: &mut Ctx<'_>,
    id: &str,
    reference: Option<String>,
    out: Option<&Path>,
    force: bool,
) -> Result<Exit, CliError> {
    let op = ctx.op("getSessionLabEvidence")?;
    let call = Call::new(op).path("id", id);
    call.check(ctx.contract)?;
    if let (Some(want), Some(path)) = (reference, out) {
        let want = want.trim().to_ascii_lowercase();
        if !is_sha256(&want) {
            return Err(CliError::usage(
                "--reference expects the SHA-256 of a reference response (64 hex digits)",
            ));
        }
        // The file is created before the request: a path that cannot be written costs no read.
        let mut file = OutFile::create(path, force)?;
        let resp = send(ctx, &call).await?;
        let v = resp.json()?;
        let encoding = v.get("encoding").and_then(Value::as_str).unwrap_or("");
        if encoding != "base64" {
            return Err(CliError::Network(format!(
                "the lab evidence is encoded as `{}`, not base64",
                sanitize_clip(encoding, 32)
            )));
        }
        let Some(r) = rows_of(&v, "/references")
            .iter()
            .find(|r| r.get("sha256").and_then(Value::as_str) == Some(want.as_str()))
        else {
            return Err(CliError::local(
                "no reference response of this session has that SHA-256 (see `rsh sessions lab`)",
            ));
        };
        let b64 = r.get("data_b64").and_then(Value::as_str).unwrap_or("");
        let bytes = decode_b64("the reference response", b64)?;
        let digest = hex::encode(Sha256::digest(&bytes));
        let truncated = flag(r, "/truncated").unwrap_or(false);
        if !truncated && digest != want {
            return Err(CliError::Network(
                "the reference bytes do not match their SHA-256; discarded".to_owned(),
            ));
        }
        file.write_all(&bytes)?;
        let written = file.commit()?;
        let length = table::at(r, "/length");
        ctx.out.note(&format!(
            "wrote {} bytes to {}{} (captured hostile content: never run or open it)",
            bytes.len(),
            written.display(),
            if truncated {
                format!(", the first part of a {length}-byte response (sha256 {digest} of what was written)")
            } else {
                format!(" (sha256 {digest}, verified)")
            }
        ));
        return Ok(Exit::Success);
    }
    let resp = send(ctx, &call).await?;
    if ctx.out.is_json() {
        // Metadata only: the bytes stay out of stdout.
        let doc = without_member(&resp.body, "references", "data_b64")?;
        ctx.out.json_body(doc.as_bytes())?;
        return Ok(Exit::Success);
    }
    let v = resp.json()?;
    let refs = rows_of(&v, "/references");
    let mut t = Table::new([
        "transaction",
        "reference",
        "captured",
        "length",
        "served",
        "sha256",
        "truncated",
        "comparison",
        "decoy sha256",
        "patched",
        "differences",
    ]);
    for r in refs {
        let served = r
            .get("data_b64")
            .and_then(Value::as_str)
            .and_then(b64_decoded_len)
            .map_or_else(|| "-".to_owned(), |n| n.to_string());
        t.row(vec![
            table::at(r, "/transaction"),
            table::at(r, "/reference"),
            table::at(r, "/captured_at"),
            table::at(r, "/length"),
            served,
            table::at(r, "/sha256"),
            table::at(r, "/truncated"),
            table::at(r, "/comparison"),
            table::at(r, "/decoy_response_sha256"),
            table::at(r, "/patched"),
            table::at(r, "/differences"),
        ]);
    }
    if t.is_empty() {
        ctx.out
            .note("no reference response recorded for this session");
    } else {
        ctx.out.table(&t)?;
        ctx.out.note(
            "reference bytes are not printed; write one with `--reference SHA256 --out PATH`",
        );
    }
    if flag(&v, "/references_truncated") == Some(true) {
        ctx.out
            .note("more reference responses exist, or the byte budget cut the list");
    }
    let replays = rows_of(&v, "/replays");
    if !replays.is_empty() {
        ctx.out.line("")?;
        ctx.out.table(&table::columns(replays, REPLAY_COLS))?;
        let mut tx = Table::new([
            "replay",
            "transaction",
            "reference",
            "comparison",
            "reference sha256",
            "detail",
        ]);
        for rp in replays {
            for x in rows_of(rp, "/transactions") {
                tx.row(vec![
                    table::at(rp, "/id"),
                    table::at(x, "/transaction"),
                    table::at(x, "/reference"),
                    table::at(x, "/comparison"),
                    table::at(x, "/reference_response_sha256"),
                    table::at(x, "/detail"),
                ]);
            }
        }
        if !tx.is_empty() {
            ctx.out.line("")?;
            ctx.out.table(&tx)?;
        }
        if replays
            .iter()
            .any(|r| flag(r, "/reference_misbehaved") == Some(true))
        {
            ctx.out.note(
                "a reference misbehaved: a candidate unknown flaw (workflow W7, `rsh novelty`)",
            );
        }
    }
    Ok(Exit::Success)
}

/// `rsh hunt`.
pub async fn hunt(ctx: &mut Ctx<'_>, a: HuntArgs) -> Result<Exit, CliError> {
    let op = ctx.op("buildHuntQuery")?;
    let call = Call::new(op)
        .query_opt("session", a.session.as_deref())
        .query_opt("artifact", a.artifact.as_deref())
        .query_opt("directory_match", a.directory_match.as_deref())
        .query_opt("from", a.from.as_deref())
        .query_opt("to", a.to.as_deref());
    let resp = send(ctx, &call).await?;
    if let Some(which) = a.print {
        let key = match which {
            HuntText::Kql => "kql",
            HuntText::Lucene => "lucene",
            HuntText::Values => "values",
        };
        let v = resp.json()?;
        let text = v
            .get(key)
            .and_then(Value::as_str)
            .ok_or_else(|| CliError::Network(format!("buildHuntQuery returned no `{key}`")))?;
        print_text_block(ctx, text)?;
        return Ok(Exit::Success);
    }
    if ctx.out.is_json() {
        ctx.out.json_body(&resp.body)?;
        return Ok(Exit::Success);
    }
    let v = resp.json()?;
    let mut t = Table::new(["field", "value"]);
    t.row(vec!["title".into(), table::at(&v, "/title")]);
    t.row(vec![
        "subject".into(),
        format!(
            "{} {}",
            table::at(&v, "/subject/kind"),
            table::at(&v, "/subject/id")
        ),
    ]);
    t.row(vec![
        "window".into(),
        format!("{} to {}", table::at(&v, "/from"), table::at(&v, "/to")),
    ]);
    t.row(vec!["values".into(), table::at(&v, "/count")]);
    t.row(vec!["omitted".into(), table::at(&v, "/omitted")]);
    for k in [
        "sources",
        "accounts",
        "destination_addresses",
        "destination_domains",
        "urls",
        "hashes",
    ] {
        let n = rows_of(&v, &format!("/indicators/{k}")).len();
        t.row(vec![k.replace('_', " "), n.to_string()]);
    }
    ctx.out.table(&t)?;
    for (label, key) in [("KQL", "kql"), ("Lucene", "lucene")] {
        if let Some(text) = v.get(key).and_then(Value::as_str) {
            ctx.out.line("")?;
            ctx.out.line(label)?;
            print_text_block(ctx, text)?;
        }
    }
    if v.get("omitted").and_then(Value::as_u64).unwrap_or(0) > 0 {
        ctx.out
            .note("some values were left out (over the number or length bound)");
    }
    ctx.out
        .note("values are attacker text, quoted and escaped by the API for each syntax");
    Ok(Exit::Success)
}

/// `rsh artifacts destinations`.
pub async fn destinations(ctx: &mut Ctx<'_>) -> Result<Exit, CliError> {
    let op = ctx.op("listShareDestinations")?;
    let resp = send(ctx, &Call::new(op)).await?;
    if ctx.out.is_json() {
        ctx.out.json_body(&resp.body)?;
        return Ok(Exit::Success);
    }
    let v = resp.json()?;
    let rows = rows_of(&v, "/destinations");
    if rows.is_empty() {
        ctx.out
            .note("no sharing partner is configured (`[[sharing.destinations]]`)");
    } else {
        ctx.out.table(&table::columns(rows, DESTINATION_COLS))?;
    }
    if flag(&v, "/connector_configured") == Some(false) {
        ctx.out.note(
            "no CTI connector is configured: `rsh artifacts share` records the request but sends \
             nothing",
        );
    }
    Ok(Exit::Success)
}

/// `rsh novelty example`: the raw bytes of a candidate's best example, to a named file.
pub async fn novelty_example(
    ctx: &mut Ctx<'_>,
    id: &str,
    out: &Path,
    force: bool,
) -> Result<Exit, CliError> {
    let op = ctx.op("getNoveltyCandidate")?;
    let call = Call::new(op).path("id", id);
    call.check(ctx.contract)?;
    let mut file = OutFile::create(out, force)?;
    let resp = send(ctx, &call).await?;
    let v = resp.json()?;
    let b64 = v
        .pointer("/example/raw_base64")
        .and_then(Value::as_str)
        .ok_or_else(|| CliError::Network("the candidate carries no example".to_owned()))?;
    let bytes = decode_b64("the example", b64)?;
    let digest = hex::encode(Sha256::digest(&bytes));
    file.write_all(&bytes)?;
    let written = file.commit()?;
    ctx.out.note(&format!(
        "wrote {} bytes to {} (sha256 {digest}){} (captured hostile content: never run or open it)",
        bytes.len(),
        written.display(),
        if flag(&v, "/example/truncated") == Some(true) {
            ", cut by the engine"
        } else {
            ""
        }
    ));
    Ok(Exit::Success)
}

/// `rsh novelty get` in table form: the candidate, its example preview and its verdicts.
pub fn novelty_tables(ctx: &mut Ctx<'_>, v: &Value) -> Result<(), CliError> {
    let mut t = Table::new(["field", "value"]);
    if let Value::Object(m) = v {
        for (k, x) in m {
            if matches!(k.as_str(), "example" | "verdicts") {
                continue;
            }
            t.row(vec![k.clone(), table::cell(Some(x))]);
        }
    }
    if let Some(ex) = v.get("example").filter(|e| e.is_object()) {
        t.row(vec!["example preview".into(), table::at(ex, "/preview")]);
        let n = ex
            .get("raw_base64")
            .and_then(Value::as_str)
            .and_then(b64_decoded_len)
            .map_or_else(|| "-".to_owned(), |n| n.to_string());
        t.row(vec!["example bytes".into(), n]);
        t.row(vec![
            "example truncated".into(),
            table::at(ex, "/truncated"),
        ]);
    }
    ctx.out.table(&t)?;
    let verdicts = rows_of(v, "/verdicts");
    if !verdicts.is_empty() {
        ctx.out.line("")?;
        ctx.out.table(&table::columns(
            verdicts,
            &[
                ("verdict", "/id"),
                ("at", "/at"),
                ("label", "/label"),
                ("analyst", "/analyst"),
                ("of", "/of"),
                ("tool", "/tool"),
                ("previous state", "/previous_state"),
                ("note", "/note"),
            ],
        ))?;
    }
    if v.get("example").is_some() {
        ctx.out.note(
            "the example is attacker bytes; `rsh novelty example ID --out PATH` writes them raw",
        );
    }
    Ok(())
}

/// `rsh actors`.
pub async fn actors(ctx: &mut Ctx<'_>, c: ActorsCmd) -> Result<Exit, CliError> {
    match c {
        ActorsCmd::Ls {
            list,
            include_retired,
        } => {
            let op = ctx.op("listActors")?;
            let mut call = Call::new(op).list_args(&list);
            if include_retired {
                call = call.query("include_retired", "true");
            }
            let r = fetch_list(ctx, call, list.all, list.max_items).await?;
            print_list(ctx, &r, Some(ACTOR_COLS), list.all)?;
            Ok(Exit::Success)
        }
        ActorsCmd::Get { id } => {
            let op = ctx.op("getActor")?;
            let resp = send(ctx, &Call::new(op).path("id", &id)).await?;
            if ctx.out.is_json() {
                ctx.out.json_body(&resp.body)?;
                return Ok(Exit::Success);
            }
            actor_tables(ctx, &resp.json()?)?;
            Ok(Exit::Success)
        }
        ActorsCmd::Operations { actor, list } => operations(ctx, &actor, &list).await,
        ActorsCmd::Operation { id } => {
            let op = ctx.op("getClusterOperation")?;
            let resp = send(ctx, &Call::new(op).path("id", &id)).await?;
            if ctx.out.is_json() {
                ctx.out.json_body(&resp.body)?;
                return Ok(Exit::Success);
            }
            let v = resp.json()?;
            ctx.out.table(&cluster_table(&v))?;
            cluster_notes(ctx, &v);
            Ok(Exit::Success)
        }
        ActorsCmd::Undo { op, reason } => {
            if !op.starts_with("aop_") {
                return Err(CliError::usage(
                    "undo names an operation or queued request id (`aop_…`, from `rsh actors \
                     operations` or `rsh actors operation`), never the engine's \
                     `engine_operation`",
                ));
            }
            let o = ctx.op("undoActorOperation")?;
            let call = Call::new(o)
                .path("op", &op)
                .json(&json!({ "reason": reason }));
            call.check(ctx.contract)?;
            ctx.confirm(&format!("undo actor operation {op}"))?;
            let resp = send(ctx, &call).await?;
            print_object(ctx, &resp, None)?;
            if resp.status == 202
                && !ctx.out.is_json()
                && let Ok(v) = resp.json()
                && let Some(id) = v.get("id").and_then(Value::as_str)
            {
                ctx.out.note(&format!(
                    "queued for the clustering engine as {id}: follow it with `rsh actors \
                     operation {id}`"
                ));
            }
            Ok(Exit::Success)
        }
        other => super::content::actor_changes(ctx, other).await,
    }
}

/// `rsh actors get` in table form: the actor, its sources, its recent sessions and its notes.
fn actor_tables(ctx: &mut Ctx<'_>, v: &Value) -> Result<(), CliError> {
    let mut t = Table::new(["field", "value"]);
    for (label, ptr) in [
        ("id", "/id"),
        ("name", "/name"),
        ("status", "/status"),
        ("merged into", "/merged_into"),
        ("revision", "/revision"),
        ("review required", "/review_required"),
        ("cohesion", "/cohesion"),
        ("first seen", "/first_seen"),
        ("last seen", "/last_seen"),
        ("sources", "/source_count"),
        ("sessions", "/sessions"),
        ("addresses", "/addresses"),
        ("decoys", "/decoys"),
        ("vulns", "/vulns"),
        ("tools", "/tools"),
        ("techniques", "/techniques"),
    ] {
        t.row(vec![label.to_owned(), table::at(v, ptr)]);
    }
    ctx.out.table(&t)?;
    for (rows, columns) in [
        ("/sources", ACTOR_SOURCE_COLS),
        ("/recent_sessions", ACTOR_SESSION_COLS),
        ("/notes", ACTOR_NOTE_COLS),
    ] {
        let rows = rows_of(v, rows);
        if !rows.is_empty() {
            ctx.out.line("")?;
            ctx.out.table(&table::columns(rows, columns))?;
        }
    }
    if v.get("sources_truncated").and_then(Value::as_bool) == Some(true) {
        ctx.out.note("the list of sources is truncated by the API");
    }
    ctx.out.note(
        "`actors split` and `actors pin` take a session id above, or an address, as the \
         workers group sources: see `rsh actors split --help`; `-o json` shows everything",
    );
    Ok(())
}

async fn operations(ctx: &mut Ctx<'_>, actor: &str, l: &ListArgs) -> Result<Exit, CliError> {
    let op = ctx.op("listActorOperations")?;
    let call = Call::new(op).path("id", actor).list_args(l);
    let r = fetch_list(ctx, call, l.all, l.max_items).await?;
    print_list(ctx, &r, Some(ACTOR_OP_COLS), l.all)?;
    Ok(Exit::Success)
}

pub(crate) fn cluster_table(v: &Value) -> Table {
    let mut t = Table::new(["field", "value"]);
    for (label, ptr) in [
        ("id", "/id"),
        ("status", "/status"),
        ("kind", "/kind"),
        ("cluster actor", "/cluster_actor"),
        ("actor", "/actor"),
        ("engine operation", "/engine_operation"),
        ("detail", "/detail"),
        ("expected revision", "/expected_revision"),
        ("current revision", "/current_revision"),
        ("new actors", "/new_actors"),
        ("new actor ids", "/new_actor_ids"),
        ("requested by", "/requested_by"),
        ("requested", "/requested_at"),
        ("action", "/action"),
    ] {
        t.row(vec![label.to_owned(), table::at(v, ptr)]);
    }
    t
}

pub(crate) fn cluster_notes(ctx: &mut Ctx<'_>, v: &Value) {
    let id = v.get("id").and_then(Value::as_str).unwrap_or("");
    match v.get("status").and_then(Value::as_str) {
        Some("pending") => ctx
            .out
            .note("pending: the clustering engine has not taken the request yet"),
        Some("applied") => ctx.out.note(&format!(
            "applied; to undo it, name the request: `rsh actors undo {id} --reason …` (not the \
             engine_operation)"
        )),
        Some("refused") if v.get("current_revision").is_some_and(|r| !r.is_null()) => {
            ctx.out.note(
                "refused as stale: the actor changed since; read it again and repeat the request",
            );
        }
        Some("refused") => ctx
            .out
            .note("refused by the clustering engine (see detail)"),
        _ => {}
    }
}
