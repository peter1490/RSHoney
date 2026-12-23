//! Curated commands for the SOC workflows W1–W7 of docs/05 §3 that otherwise need `rsh api`:
//! cases, credential intelligence, honeytokens, profiles and campaigns, fidelity misses,
//! artifacts, the novelty queue and disclosures. Each is a thin layer over contract operations,
//! checked against the contract before anything is sent; changes that leave the platform
//! (sharing, disclosures, campaign instantiation) ask for confirmation (or `--yes`).

use serde_json::{Map, Value, json};

use super::api::download;
use super::curated::{get_cmd, list_cmd};
use super::{Call, fetch_etag, normalize_etag, print_object, send};
use crate::Ctx;
use crate::cli::{
    ArtifactsCmd, CampaignsCmd, CasesCmd, CredentialList, CredentialsCmd, DisclosuresCmd,
    ExportFormat, HoneytokensCmd, MissesCmd, NoveltyCmd, ProfilesCmd,
};
use crate::exit::{CliError, Exit};
use crate::output::table;

const CASE_COLS: &[(&str, &str)] = &[
    ("id", "/id"),
    ("title", "/title"),
    ("status", "/status"),
    ("severity", "/severity"),
    ("assignee", "/assignee"),
    ("items", "/item_count"),
    ("updated", "/updated_at"),
];
const ATTEMPT_COLS: &[(&str, &str)] = &[
    ("at", "/at"),
    ("source", "/source_ip"),
    ("service", "/service"),
    ("user", "/username"),
    ("domain", "/domain"),
    ("mechanism", "/mechanism"),
    ("result", "/result"),
    ("honey", "/honey_account"),
    ("session", "/session_id"),
];
const MATCH_COLS: &[(&str, &str)] = &[
    ("user", "/username"),
    ("domain", "/domain"),
    ("class", "/class"),
    ("flags", "/flags"),
    ("attempts", "/attempts"),
    ("sources", "/source_ips"),
    ("services", "/services"),
    ("first seen", "/first_seen"),
    ("last seen", "/last_seen"),
];
const TOKEN_COLS: &[(&str, &str)] = &[
    ("id", "/id"),
    ("name", "/name"),
    ("kind", "/kind"),
    ("state", "/state"),
    ("campaign", "/campaign"),
    ("decoys", "/decoys"),
    ("expires", "/expires_at"),
];
const TRIP_COLS: &[(&str, &str)] = &[
    ("at", "/at"),
    ("token", "/token_id"),
    ("source", "/source_ip"),
    ("observed on", "/observed_on"),
    ("system", "/observed_system"),
    ("method", "/method"),
    ("decoy", "/decoy_id"),
    ("session", "/session_id"),
    ("alert", "/alert_id"),
];
const PROFILE_COLS: &[(&str, &str)] = &[
    ("name", "/name"),
    ("fleet", "/fleet"),
    ("canary", "/canary"),
    ("versions", "/versions"),
    ("decoys", "/decoys"),
    ("open misses", "/open_misses"),
];
const TEMPLATE_COLS: &[(&str, &str)] = &[
    ("name", "/name"),
    ("profile", "/profile"),
    ("exposure", "/exposure"),
    ("surfaces", "/surfaces"),
    ("vuln packs", "/vuln_packs"),
    ("description", "/description"),
];
const MISS_COLS: &[(&str, &str)] = &[
    ("id", "/id"),
    ("status", "/status"),
    ("profile", "/profile"),
    ("reason", "/reason"),
    ("count", "/count"),
    ("replays", "/replays"),
    ("last seen", "/last_seen"),
];
const ARTIFACT_COLS: &[(&str, &str)] = &[
    ("sha256", "/sha256"),
    ("type", "/file_type"),
    ("media type", "/mime"),
    ("names", "/names"),
    ("channels", "/channels"),
    ("size", "/size"),
    ("verdict", "/verdict"),
    ("family", "/family"),
    ("sightings", "/sightings"),
    ("last seen", "/last_seen"),
];
const NOVELTY_COLS: &[(&str, &str)] = &[
    ("id", "/id"),
    ("state", "/state"),
    ("score", "/score"),
    ("protocol", "/protocol"),
    ("products", "/products"),
    ("pre-auth", "/pre_auth"),
    ("sources", "/sources"),
    ("count", "/count"),
    ("last seen", "/last_seen"),
    ("template", "/template_text"),
];
const DISCLOSURE_COLS: &[(&str, &str)] = &[
    ("id", "/id"),
    ("title", "/title"),
    ("state", "/effective_state"),
    ("recipient", "/recipient"),
    ("product", "/product"),
    ("tlp", "/tlp"),
    ("delivery", "/delivery"),
];

/// A JSON object of the given members, leaving out those not given.
pub(crate) fn object(members: Vec<(&str, Option<Value>)>) -> Value {
    let mut m = Map::new();
    for (k, v) in members {
        if let Some(v) = v {
            m.insert(k.to_owned(), v);
        }
    }
    Value::Object(m)
}

/// A change of one object that requires `If-Match`.
pub(crate) struct Change<'a> {
    /// Operation.
    pub op: &'static str,
    /// Operation that reads the object (for its entity tag).
    pub get: &'static str,
    /// Path parameter naming the object.
    pub key: &'static str,
    /// The object.
    pub id: &'a str,
    /// Entity tag given (else read).
    pub if_match: Option<String>,
    /// Body.
    pub body: Option<Value>,
    /// Confirmation text (outward-facing changes).
    pub confirm: Option<String>,
}

/// Checks a change against the contract (nothing sent), confirms it when asked, reads the
/// entity tag unless given, sends it and prints the answer.
pub(crate) async fn change(ctx: &mut Ctx<'_>, c: Change<'_>) -> Result<Exit, CliError> {
    let op = ctx.op(c.op)?;
    let build = |tag: &str| {
        let call = Call::new(op).path(c.key, c.id).if_match(Some(tag));
        match &c.body {
            Some(b) => call.json(b),
            None => call,
        }
    };
    build("*").check(ctx.contract)?;
    if let Some(what) = &c.confirm {
        ctx.confirm(what)?;
    }
    let tag = match &c.if_match {
        Some(t) => normalize_etag(t),
        None => fetch_etag(ctx, c.get, &[(c.key, c.id)]).await?,
    };
    let resp = send(ctx, &build(&tag)).await?;
    print_object(ctx, &resp, None)?;
    Ok(Exit::Success)
}

/// The entity tag of the row `id` of a list (`id:"…"` filter), for objects with no read
/// operation of their own.
async fn etag_from_list(ctx: &mut Ctx<'_>, op_id: &str, id: &str) -> Result<String, CliError> {
    let op = ctx.op(op_id)?;
    let call = Call::new(op)
        .query("q", &format!("id:{}", crate::filter::quote(id)))
        .query("limit", "10");
    let r = super::fetch_list(ctx, call, false, 10).await?;
    r.items
        .iter()
        .filter_map(|raw| serde_json::from_str::<Value>(raw.get()).ok())
        .find(|v| v.get("id").and_then(Value::as_str) == Some(id))
        .and_then(|v| {
            v.get("etag")
                .or_else(|| v.pointer("/meta/etag"))
                .and_then(Value::as_str)
                .filter(|t| t.len() <= 256 && t.bytes().all(|b| b.is_ascii_graphic()))
                .map(str::to_owned)
        })
        .ok_or_else(|| {
            CliError::Network(format!(
                "{op_id} has no row {} with an entity tag; pass --if-match",
                crate::output::sanitize::sanitize_clip(id, 64)
            ))
        })
}

/// Checks and sends a call without `If-Match`, after a confirmation when asked.
async fn post(ctx: &mut Ctx<'_>, call: Call, confirm: Option<String>) -> Result<Exit, CliError> {
    call.check(ctx.contract)?;
    if let Some(what) = confirm {
        ctx.confirm(&what)?;
    }
    let resp = send(ctx, &call).await?;
    print_object(ctx, &resp, None)?;
    Ok(Exit::Success)
}

/// `rsh cases`.
pub async fn cases(ctx: &mut Ctx<'_>, c: CasesCmd) -> Result<Exit, CliError> {
    match c {
        CasesCmd::Ls(l) => list_cmd(ctx, "listCases", &l, CASE_COLS).await,
        CasesCmd::Get { id } => get_cmd(ctx, "getCase", "id", &id).await,
        CasesCmd::Create {
            title,
            description,
            severity,
            assignee,
            tags,
        } => {
            let op = ctx.op("createCase")?;
            let body = object(vec![
                ("title", Some(json!(title))),
                ("description", description.map(Value::from)),
                ("severity", severity.map(Value::from)),
                ("assignee", assignee.map(Value::from)),
                ("tags", (!tags.is_empty()).then(|| json!(tags))),
            ]);
            post(ctx, Call::new(op).json(&body), None).await
        }
        CasesCmd::Update {
            id,
            title,
            description,
            status,
            resolution,
            severity,
            assignee,
            tags,
            if_match,
        } => {
            let body = object(vec![
                ("title", title.map(Value::from)),
                ("description", description.map(Value::from)),
                ("status", status.map(Value::from)),
                ("resolution", resolution.map(Value::from)),
                ("severity", severity.map(Value::from)),
                ("assignee", assignee.map(Value::from)),
                ("tags", (!tags.is_empty()).then(|| json!(tags))),
            ]);
            if body.as_object().is_some_and(Map::is_empty) {
                return Err(CliError::usage(
                    "nothing to change: give at least one option",
                ));
            }
            change(
                ctx,
                Change {
                    op: "updateCase",
                    get: "getCase",
                    key: "id",
                    id: &id,
                    if_match,
                    body: Some(body),
                    confirm: None,
                },
            )
            .await
        }
        CasesCmd::AddItem {
            id,
            kind,
            ref_id,
            text,
        } => {
            let op = ctx.op("addCaseItem")?;
            let body = object(vec![
                ("kind", Some(json!(kind))),
                ("ref_id", ref_id.map(Value::from)),
                ("text", text.map(Value::from)),
            ]);
            post(ctx, Call::new(op).path("id", &id).json(&body), None).await
        }
    }
}

/// `rsh credentials`.
pub async fn credentials(ctx: &mut Ctx<'_>, c: CredentialsCmd) -> Result<Exit, CliError> {
    match c {
        CredentialsCmd::Attempts(l) => {
            list_cmd(ctx, "listCredentialAttempts", &l, ATTEMPT_COLS).await
        }
        CredentialsCmd::Matches(l) => list_cmd(ctx, "listDirectoryMatches", &l, MATCH_COLS).await,
        CredentialsCmd::Export {
            list,
            filter,
            format,
            out,
            force,
        } => {
            let op = ctx.op(match list {
                CredentialList::Attempts => "listCredentialAttempts",
                CredentialList::Matches => "listDirectoryMatches",
            })?;
            let mut call = Call::new(op).list_args(&filter);
            call.query.retain(|(k, _)| k != "limit");
            call = call.query(
                "format",
                match format {
                    ExportFormat::Csv => "csv",
                    ExportFormat::Jsonl => "jsonl",
                },
            );
            download(ctx, &call, &out, force).await?;
            Ok(Exit::Success)
        }
    }
}

/// `rsh honeytokens`.
pub async fn honeytokens(ctx: &mut Ctx<'_>, c: HoneytokensCmd) -> Result<Exit, CliError> {
    match c {
        HoneytokensCmd::Ls(l) => list_cmd(ctx, "listHoneytokens", &l, TOKEN_COLS).await,
        HoneytokensCmd::Get { id } => get_cmd(ctx, "getHoneytoken", "id", &id).await,
        HoneytokensCmd::Trips(l) => list_cmd(ctx, "listTokenTrips", &l, TRIP_COLS).await,
    }
}

/// `rsh profiles`.
pub async fn profiles(ctx: &mut Ctx<'_>, c: ProfilesCmd) -> Result<Exit, CliError> {
    match c {
        ProfilesCmd::Ls(l) => list_cmd(ctx, "listProfiles", &l, PROFILE_COLS).await,
        ProfilesCmd::Scorecard { name, version } => {
            let op = ctx.op("getFidelityScorecard")?;
            let call = Call::new(op)
                .path("name", &name)
                .query_opt("version", version.as_deref());
            let resp = send(ctx, &call).await?;
            print_object(ctx, &resp, None)?;
            Ok(Exit::Success)
        }
    }
}

/// `rsh campaigns`.
pub async fn campaigns(ctx: &mut Ctx<'_>, c: CampaignsCmd) -> Result<Exit, CliError> {
    match c {
        CampaignsCmd::Templates(l) => {
            list_cmd(ctx, "listCampaignTemplates", &l, TEMPLATE_COLS).await
        }
        CampaignsCmd::Apply {
            template,
            personas,
            reason,
            name_prefix,
            vuln_packs,
            activate,
        } => {
            let op = ctx.op("applyCampaignTemplate")?;
            let n = personas.len();
            let body = object(vec![
                ("personas", Some(json!(personas))),
                ("reason", Some(json!(reason))),
                ("name_prefix", name_prefix.map(Value::from)),
                (
                    "vuln_packs",
                    (!vuln_packs.is_empty()).then(|| json!(vuln_packs)),
                ),
                ("activate", activate.then_some(Value::Bool(true))),
            ]);
            let call = Call::new(op).path("id", &template).json(&body);
            call.check(ctx.contract)?;
            ctx.confirm(&format!(
                "instantiate campaign template {template} as {n} decoy(s){}",
                if activate { " and deploy them" } else { "" }
            ))?;
            let resp = send(ctx, &call).await?;
            print_object(ctx, &resp, Some(&applied_table))?;
            if !ctx.out.is_json()
                && let Ok(v) = resp.json()
            {
                let hints = v
                    .get("approvals_needed")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                if !hints.is_empty() {
                    ctx.out.note(
                        "two-person requests to file before the decoys get the template's \
                         exposure (`rsh approvals request`):",
                    );
                    ctx.out.table(&table::columns(
                        &hints,
                        &[
                            ("decoy", "/decoy"),
                            ("kind", "/kind"),
                            ("change", "/change"),
                        ],
                    ))?;
                }
            }
            Ok(Exit::Success)
        }
    }
}

fn applied_table(v: &Value) -> table::Table {
    let mut t = table::Table::new(["field", "value"]);
    for k in [
        "campaign",
        "template",
        "profile_channel",
        "publication_error",
    ] {
        t.row(vec![k.to_owned(), table::at(v, &format!("/{k}"))]);
    }
    let decoys: Vec<String> = v
        .get("decoys")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|d| table::at(d, "/id"))
                .collect::<Vec<String>>()
        })
        .unwrap_or_default();
    t.row(vec!["decoys".to_owned(), decoys.join(", ")]);
    t
}

/// `rsh misses`.
pub async fn misses(ctx: &mut Ctx<'_>, c: MissesCmd) -> Result<Exit, CliError> {
    match c {
        MissesCmd::Ls(l) => list_cmd(ctx, "listMisses", &l, MISS_COLS).await,
        MissesCmd::Replay { id, reference } => {
            let op = ctx.op("replayMiss")?;
            let body = object(vec![("reference", reference.map(Value::from))]);
            post(ctx, Call::new(op).path("id", &id).json(&body), None).await
        }
        MissesCmd::Close {
            id,
            resolution,
            fixed_in,
            duplicate_of,
            note,
            if_match,
        } => {
            let body = object(vec![
                ("resolution", Some(json!(resolution))),
                ("fixed_in", fixed_in.map(Value::from)),
                ("duplicate_of", duplicate_of.map(Value::from)),
                ("note", note.map(Value::from)),
            ]);
            let op = ctx.op("closeMiss")?;
            Call::new(op)
                .path("id", &id)
                .if_match(Some("*"))
                .json(&body)
                .check(ctx.contract)?;
            // The contract has no `getMiss`: the entity tag comes from the list row.
            let tag = match if_match {
                Some(t) => normalize_etag(&t),
                None => etag_from_list(ctx, "listMisses", &id).await?,
            };
            let call = Call::new(op)
                .path("id", &id)
                .if_match(Some(&tag))
                .json(&body);
            post(ctx, call, None).await
        }
    }
}

/// `rsh artifacts`.
pub async fn artifacts(ctx: &mut Ctx<'_>, c: ArtifactsCmd) -> Result<Exit, CliError> {
    match c {
        ArtifactsCmd::Ls(l) => list_cmd(ctx, "listArtifacts", &l, ARTIFACT_COLS).await,
        ArtifactsCmd::Get { sha256 } => get_cmd(ctx, "getArtifact", "sha256", &sha256).await,
        ArtifactsCmd::Destinations => super::evidence::destinations(ctx).await,
        ArtifactsCmd::Archive(a) => super::content::archive(ctx, a).await,
        ArtifactsCmd::Download { sha256, out, force } => {
            let op = ctx.op("downloadObject")?;
            download(ctx, &Call::new(op).path("sha256", &sha256), &out, force).await?;
            Ok(Exit::Success)
        }
        ArtifactsCmd::Share {
            sha256,
            destination,
            tlp,
            reason,
            case_id,
            include_sample,
            if_match,
        } => {
            let body = object(vec![
                ("destination", Some(json!(destination))),
                ("tlp", Some(json!(tlp))),
                ("reason", Some(json!(reason))),
                ("case_id", case_id.map(Value::from)),
                (
                    "include_sample",
                    include_sample.then_some(Value::Bool(true)),
                ),
            ]);
            let what = format!(
                "share artifact {sha256} with {destination} (TLP {tlp}{})",
                if include_sample {
                    ", sample included"
                } else {
                    ""
                }
            );
            change(
                ctx,
                Change {
                    op: "shareArtifact",
                    get: "getArtifact",
                    key: "sha256",
                    id: &sha256,
                    if_match,
                    body: Some(body),
                    confirm: Some(what),
                },
            )
            .await
        }
    }
}

/// `rsh novelty`.
pub async fn novelty(ctx: &mut Ctx<'_>, c: NoveltyCmd) -> Result<Exit, CliError> {
    match c {
        NoveltyCmd::Ls {
            list,
            include_closed,
        } => {
            let op = ctx.op("listNoveltyCandidates")?;
            let mut call = Call::new(op).list_args(&list);
            if include_closed {
                call = call.query("include_closed", "true");
            }
            let r = super::fetch_list(ctx, call, list.all, list.max_items).await?;
            super::print_list(ctx, &r, Some(NOVELTY_COLS), list.all)?;
            Ok(Exit::Success)
        }
        NoveltyCmd::Get { id } => {
            let op = ctx.op("getNoveltyCandidate")?;
            let resp = send(ctx, &Call::new(op).path("id", &id)).await?;
            if ctx.out.is_json() {
                ctx.out.json_body(&resp.body)?;
            } else {
                super::evidence::novelty_tables(ctx, &resp.json()?)?;
                if let Some(tag) = resp.etag() {
                    ctx.out.note(&format!("etag: {tag}"));
                }
            }
            Ok(Exit::Success)
        }
        NoveltyCmd::Example { id, out, force } => {
            super::evidence::novelty_example(ctx, &id, &out, force).await
        }
        NoveltyCmd::Triage {
            id,
            label,
            of,
            tool,
            note,
            if_match,
        } => {
            let body = object(vec![
                ("label", Some(json!(label))),
                ("of", of.map(Value::from)),
                ("tool", tool.map(Value::from)),
                ("note", note.map(Value::from)),
            ]);
            change(
                ctx,
                Change {
                    op: "triageNoveltyCandidate",
                    get: "getNoveltyCandidate",
                    key: "id",
                    id: &id,
                    if_match,
                    body: Some(body),
                    confirm: None,
                },
            )
            .await
        }
    }
}

/// `rsh disclosures`.
pub async fn disclosures(ctx: &mut Ctx<'_>, c: DisclosuresCmd) -> Result<Exit, CliError> {
    match c {
        DisclosuresCmd::Ls(l) => list_cmd(ctx, "listDisclosures", &l, DISCLOSURE_COLS).await,
        DisclosuresCmd::Get { id } => get_cmd(ctx, "getDisclosure", "id", &id).await,
        DisclosuresCmd::Create { body } => {
            let op = ctx.op("createDisclosure")?;
            let bytes = ctx.read_input(&body)?;
            let v: Value = serde_json::from_slice(&bytes)
                .map_err(|e| CliError::usage(format!("--body is not JSON: {e}")))?;
            let recipient = v
                .get("recipient")
                .and_then(Value::as_str)
                .map(|r| crate::output::sanitize::sanitize_clip(r, 80))
                .unwrap_or_default();
            post(
                ctx,
                Call::new(op).json(&v),
                Some(format!("build a disclosure package for {recipient}")),
            )
            .await
        }
    }
}
