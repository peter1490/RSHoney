//! Tokens, persona derivation, freezing, diffing, refreshing and imported content.

mod common;

use std::sync::OnceLock;

use rsh_core::Timestamp;
use rsh_core::persona::{FindingSeverity, Persona};
use rsh_world::check::{CheckOptions, Severity, check, has_errors};
use rsh_world::freeze::{
    ChangeKind, DEFAULT_MAX_FROZEN_BYTES, FrozenWorld, content_hash, diff, freeze,
};
use rsh_world::imported::{ImportTarget, apply, attach, pending, review};
use rsh_world::model::{
    ContentOrigin, HostRole, ImportedKind, Review, ReviewState, TextOrigin, TokenKind, TreeKind,
    World,
};
use rsh_world::{
    DeterministicMinter, derive_persona, fill_tokens, refresh, token_marker, trace_token,
};

fn generated() -> &'static World {
    static W: OnceLock<World> = OnceLock::new();
    W.get_or_init(|| {
        let spec = common::spec("lifecycle", "logistics", "gb", 160);
        rsh_world::generate(77, &spec, &common::packs(), &common::catalog())
            .unwrap_or_else(|e| panic!("generate: {e}"))
    })
}

fn filled() -> World {
    let mut w = generated().clone();
    fill_tokens(&mut w, &mut DeterministicMinter::new(b"lifecycle"))
        .unwrap_or_else(|e| panic!("fill: {e}"));
    w
}

fn days_later(w: &World, days: i64) -> Timestamp {
    Timestamp::from_unix_seconds(w.meta.reference_time.unix_seconds() + days * 86_400)
        .unwrap_or(w.meta.reference_time)
}

// --- Tokens ------------------------------------------------------------------------------------

#[test]
fn every_slot_kind_used_by_generation_is_planted_and_filled() {
    let w = generated();
    let kinds: std::collections::BTreeSet<TokenKind> =
        w.tokens.slots.iter().map(|s| s.kind).collect();
    for k in [
        TokenKind::Password,
        TokenKind::PasswordHash,
        TokenKind::PreSharedKey,
        TokenKind::SnmpCommunity,
        TokenKind::ApiKey,
        TokenKind::Url,
        TokenKind::CanaryEmail,
    ] {
        assert!(kinds.contains(&k), "no {k:?} slot planted");
    }
    let f = filled();
    assert_eq!(f.tokens.placements.len(), f.tokens.slots.len());
    // No marker remains anywhere.
    let mut leftover = 0;
    rsh_world::model::for_each_text(&f, |_, _, _, t| {
        if t.contains("{{token:") {
            leftover += 1;
        }
    });
    assert_eq!(leftover, 0);
    // Filling again is a no-op.
    let mut again = f.clone();
    assert_eq!(
        fill_tokens(&mut again, &mut DeterministicMinter::new(b"other")).ok(),
        Some(0)
    );
    assert_eq!(again, f);
}

#[test]
fn markers_sit_where_their_slot_says() {
    let w = generated();
    for slot in &w.tokens.slots {
        let marker = token_marker(&slot.id);
        let mut found = Vec::new();
        rsh_world::model::for_each_text(w, |collection, entity, _, t| {
            if t.contains(&marker) {
                found.push((collection, entity.to_owned()));
            }
        });
        if slot.location.collection == "device_configs" {
            // Structured slots are referenced by identifier, never written as text.
            assert!(found.is_empty(), "{} written as text", slot.id);
            continue;
        }
        assert!(
            found
                .iter()
                .any(|(c, e)| *c == slot.location.collection && *e == slot.location.entity),
            "{} not found at {:?}: {found:?}",
            slot.id,
            slot.location
        );
    }
}

#[test]
fn tokens_trace_back_to_their_slot() {
    let w = filled();
    for p in &w.tokens.placements {
        let by_value = trace_token(&w, &p.value);
        assert!(
            by_value.iter().any(|t| t.slot == p.slot),
            "{} not traced by value",
            p.slot
        );
        let by_ref = trace_token(&w, &p.token_ref);
        assert_eq!(by_ref.len(), 1);
        assert_eq!(by_ref[0].slot, p.slot);
    }
    assert!(trace_token(&w, "not-a-token").is_empty());
}

#[test]
fn deterministic_minter_is_deterministic() {
    let a = filled();
    let b = filled();
    assert_eq!(a.tokens.placements, b.tokens.placements);
    let mut c = generated().clone();
    fill_tokens(&mut c, &mut DeterministicMinter::new(b"another key"))
        .unwrap_or_else(|e| panic!("{e}"));
    assert_ne!(a.tokens.placements[0].value, c.tokens.placements[0].value);
}

// --- Personas ------------------------------------------------------------------------------------

#[test]
fn personas_pass_the_core_checker() {
    let w = filled();
    let now = w.meta.reference_time;
    let mut honey = 0;
    for h in w.hosts.iter().filter(|h| h.role != HostRole::Workstation) {
        let p = derive_persona(&w, &h.id).unwrap_or_else(|e| panic!("{}: {e}", h.hostname));
        assert!(
            p.validate().is_empty(),
            "{}: {:?}",
            h.hostname,
            p.validate()
        );
        let findings = rsh_core::persona::check(&p, now);
        let errors: Vec<_> = findings
            .iter()
            .filter(|f| f.severity == FindingSeverity::Error)
            .collect();
        assert!(errors.is_empty(), "{}: {errors:#?}", h.hostname);
        let yaml = p.to_yaml_string().unwrap_or_else(|e| panic!("{e}"));
        let back = Persona::from_yaml_str(&yaml).unwrap_or_else(|e| panic!("{}: {e}", h.hostname));
        assert_eq!(back, p);
        honey += p.accounts.iter().filter(|a| a.honey).count();
    }
    assert!(
        honey > 0,
        "no honey account derived from planted credentials"
    );
}

#[test]
fn decoy_personas_have_few_warnings() {
    let w = filled();
    let now = w.meta.reference_time;
    for p in rsh_world::decoy_personas(&w).unwrap_or_else(|e| panic!("{e}")) {
        let f = rsh_core::persona::check(&p, now);
        // Expired self-signed appliance certificates are realistic; nothing else is expected.
        for x in &f {
            assert!(
                format!("{:?}", x.code).contains("CertificateExpired"),
                "{}: {x:?}",
                p.persona
            );
        }
        assert!(p.world.is_some());
        assert!(!p.content_roots.is_empty() || p.facts.contains_key("role"));
    }
}

#[test]
fn unknown_host_is_an_error() {
    let w = generated();
    assert!(derive_persona(w, &rsh_world::model::HostId("hst-99999".into())).is_err());
}

// --- Freeze, diff --------------------------------------------------------------------------------

#[test]
fn freeze_round_trip_and_tamper_detection() {
    let w = filled();
    let frozen = freeze(&w).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(frozen.hash, content_hash(&w).unwrap_or_default());
    let file = frozen.to_file_bytes();
    let back = FrozenWorld::load(&file, DEFAULT_MAX_FROZEN_BYTES).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(back, w);
    assert_eq!(frozen.thaw().ok().as_ref(), Some(&w));

    // A changed byte inside the world breaks the hash.
    let text = String::from_utf8(file.clone()).unwrap_or_default();
    let tampered = text.replacen(&w.organisation.name, "Other Name", 1);
    assert!(FrozenWorld::load(tampered.as_bytes(), DEFAULT_MAX_FROZEN_BYTES).is_err());
    // Size limit.
    assert!(FrozenWorld::load(&file, 100).is_err());
    // Garbage.
    assert!(FrozenWorld::load(b"{not json", DEFAULT_MAX_FROZEN_BYTES).is_err());
}

#[test]
fn diff_reports_entity_changes() {
    let a = filled();
    assert!(diff(&a, &a).unwrap_or_default().is_empty());
    let mut b = a.clone();
    b.people[2].title = "Changed".into();
    b.content.messages.pop();
    let d = diff(&a, &b).unwrap_or_default();
    assert_eq!(d.count(ChangeKind::Changed), 1);
    assert_eq!(d.count(ChangeKind::Removed), 1);
    let changed = d
        .changes
        .iter()
        .find(|c| c.kind == ChangeKind::Changed)
        .unwrap_or_else(|| panic!("changed"));
    assert_eq!(changed.collection, "people");
    assert_eq!(changed.fields, vec!["title".to_owned()]);
    let d2 = diff(&b, &a).unwrap_or_default();
    assert_eq!(d2.count(ChangeKind::Added), 1);
}

// --- Refresh -------------------------------------------------------------------------------------

#[test]
fn refresh_only_appends() {
    let (packs, catalog) = (common::packs(), common::catalog());
    let w0 = filled();
    let (w1, r1) =
        refresh(&w0, days_later(&w0, 10), &packs, &catalog).unwrap_or_else(|e| panic!("{e}"));
    assert!(
        r1.added.get("content.messages").copied().unwrap_or(0) > 0,
        "{:?}",
        r1.added
    );
    assert!(
        r1.added.get("content.log_segments").copied().unwrap_or(0) > 0,
        "{:?}",
        r1.added
    );
    // Nothing an attacker may have seen is contradicted: additions, the metadata, and the
    // fields time moves forward (departures, logons, patches, reboots, shares gaining files).
    let d = diff(&w0, &w1).unwrap_or_default();
    for c in &d.changes {
        assert!(c.kind != ChangeKind::Removed, "{c:?}");
        if c.kind == ChangeKind::Changed && c.collection != "meta" {
            let allowed = rsh_world::REFRESH_MUTABLE_FIELDS
                .iter()
                .find(|(col, _)| *col == c.collection)
                .map(|(_, f)| *f)
                .unwrap_or_default();
            assert!(
                c.fields.iter().all(|f| allowed.contains(&f.as_str())),
                "{c:?}"
            );
        }
    }
    assert!(rsh_world::verify_refresh(&w0, &w1).is_ok());
    assert_eq!(w1.meta.reference_time, days_later(&w0, 10));
    assert_eq!(w1.meta.refreshes.len(), 1);
    assert_eq!(
        w1.meta.refreshes[0].hash_before,
        content_hash(&w0).unwrap_or_default()
    );

    // The refreshed world still passes its checker once its new slots are filled.
    let mut w1f = w1.clone();
    fill_tokens(&mut w1f, &mut DeterministicMinter::new(b"lifecycle"))
        .unwrap_or_else(|e| panic!("{e}"));
    let findings = check(&w1f, &CheckOptions::from_packs(&packs));
    assert!(
        !has_errors(&findings),
        "{:#?}",
        findings
            .iter()
            .filter(|f| f.severity == Severity::Error)
            .collect::<Vec<_>>()
    );

    // New content lies after the old reference time; logs end before the new one.
    let old_now = w0.meta.reference_time;
    let old_ids: std::collections::BTreeSet<_> =
        w0.content.messages.iter().map(|m| m.id.clone()).collect();
    for m in w1
        .content
        .messages
        .iter()
        .filter(|m| !old_ids.contains(&m.id))
    {
        assert!(m.sent > old_now && m.sent <= w1.meta.reference_time);
    }
    for s in &w1.content.log_segments {
        assert!(s.end <= w1.meta.reference_time);
    }

    // Refreshing is deterministic, and successive refreshes keep appending.
    let (w1b, _) =
        refresh(&w0, days_later(&w0, 10), &packs, &catalog).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(w1, w1b);
    let (w2, _) =
        refresh(&w1f, days_later(&w0, 200), &packs, &catalog).unwrap_or_else(|e| panic!("{e}"));
    let d = rsh_world::verify_refresh(&w1f, &w2).unwrap_or_else(|e| panic!("{e}"));
    assert!(d.changes.iter().all(|c| c.kind != ChangeKind::Removed));
    assert!(
        d.changes
            .iter()
            .any(|c| c.collection == "certificates" && c.kind == ChangeKind::Added),
        "no certificate renewed over 190 days"
    );
    for c in w2.certificates.iter().filter(|c| c.predecessor.is_some()) {
        assert!(c.not_before <= w2.meta.reference_time);
    }
}

#[test]
fn refresh_rejects_going_back_or_too_far() {
    let (packs, catalog) = (common::packs(), common::catalog());
    let w = generated();
    assert!(refresh(w, days_later(w, -1), &packs, &catalog).is_err());
    assert!(refresh(w, w.meta.reference_time, &packs, &catalog).is_err());
    assert!(refresh(w, days_later(w, 5000), &packs, &catalog).is_err());
}

#[test]
fn verify_refresh_rejects_rewrites() {
    let w0 = generated().clone();
    let mut w1 = w0.clone();
    w1.content.messages[0].body.push_str(" (edited)");
    assert!(rsh_world::verify_refresh(&w0, &w1).is_err());
}

// --- Imported content --------------------------------------------------------------------------------

#[test]
fn imported_content_needs_approval_and_a_matching_hash() {
    let mut w = filled();
    let origin = ContentOrigin {
        producer: "build-time writer".into(),
        model: Some("any".into()),
        prompt_ref: Some("prompts/mail-07".into()),
        produced_at: w.meta.reference_time,
    };
    let text = "Dear colleagues,\n\nThe quarterly figures are attached.\n".to_owned();
    let item = pending(
        ImportedKind::MailBody,
        "en",
        None,
        text.clone(),
        origin.clone(),
    );
    let id = attach(&mut w, item).unwrap_or_else(|e| panic!("{e}"));
    let target = ImportTarget::MessageBody {
        message: w.content.messages[0].id.clone(),
    };
    assert!(
        apply(&mut w, &id, &target).is_err(),
        "pending content applied"
    );

    let reviewed_at = Some(w.meta.reference_time);
    review(
        &mut w,
        &id,
        Review {
            state: ReviewState::Approved,
            reviewer: Some("analyst".into()),
            reviewed_at,
            note: None,
        },
    )
    .unwrap_or_else(|e| panic!("{e}"));
    // Wrong kind of target.
    let doc = ImportTarget::CmsBody {
        site: rsh_world::model::CmsId::new(1),
        number: 1,
    };
    assert!(apply(&mut w, &id, &doc).is_err());
    apply(&mut w, &id, &target).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(w.content.messages[0].body, text);
    assert_eq!(
        w.content.messages[0].origin,
        TextOrigin::Imported { id: id.clone() }
    );
    assert!(w.imported[0].applied_to.is_some());
    assert!(apply(&mut w, &id, &target).is_err(), "applied twice");
    assert!(!has_errors(&check(
        &w,
        &CheckOptions::from_packs(&common::packs())
    )));

    // A text that does not match its hash is refused.
    let mut bad = pending(ImportedKind::Document, "en", None, "x".into(), origin);
    bad.text.push('y');
    assert!(attach(&mut w, bad).is_err());
}

#[test]
fn frozen_file_is_stable_text() {
    let w = generated();
    let a = freeze(w).unwrap_or_else(|e| panic!("{e}")).to_file_bytes();
    let b = freeze(&w.clone())
        .unwrap_or_else(|e| panic!("{e}"))
        .to_file_bytes();
    assert_eq!(a, b);
    assert!(a.starts_with(b"{\"rsh_world\":1,\"sha256\":\""));
}

#[test]
fn new_hires_get_a_mailbox_and_a_home_directory() {
    let (packs, catalog) = (common::packs(), common::catalog());
    // A world where everybody has both: then every hire gets both.
    let mut everyone = common::spec("lifecycle", "logistics", "gb", 160);
    everyone.content.mailboxes = 160;
    everyone.content.home_directories = 160;
    let mut w0 =
        rsh_world::generate(77, &everyone, &packs, &catalog).unwrap_or_else(|e| panic!("{e}"));
    fill_tokens(&mut w0, &mut DeterministicMinter::new(b"lifecycle"))
        .unwrap_or_else(|e| panic!("{e}"));
    let (w1, report) =
        refresh(&w0, days_later(&w0, 180), &packs, &catalog).unwrap_or_else(|e| panic!("{e}"));
    let before: std::collections::BTreeSet<_> = w0.people.iter().map(|p| p.id.clone()).collect();
    let hires: Vec<_> = w1
        .people
        .iter()
        .filter(|p| !before.contains(&p.id))
        .collect();
    assert!(report.hired > 0, "no hire over 180 days");
    assert_eq!(hires.len(), report.hired as usize);
    let mail_server = w0.content.mailboxes.first().map(|m| m.host.clone());
    let home_server = w0
        .content
        .file_trees
        .iter()
        .find(|t| t.kind == TreeKind::Home)
        .map(|t| t.host.clone());
    let mut delivered = 0usize;
    for p in &hires {
        let boxes: Vec<_> = w1
            .content
            .mailboxes
            .iter()
            .filter(|m| m.owner == p.id)
            .collect();
        assert_eq!(boxes.len(), 1, "{}", p.account);
        assert_eq!(boxes[0].address, p.email);
        assert_eq!(Some(&boxes[0].host), mail_server.as_ref());
        assert!(boxes[0].created >= p.account_created);
        assert!(boxes[0].created > w0.meta.reference_time);
        let homes: Vec<_> = w1
            .content
            .file_trees
            .iter()
            .filter(|t| t.kind == TreeKind::Home && t.owner.as_ref() == Some(&p.id))
            .collect();
        assert_eq!(homes.len(), 1, "{}", p.account);
        assert_eq!(homes[0].name, p.account);
        assert_eq!(Some(&homes[0].host), home_server.as_ref());
        assert!(!homes[0].entries.is_empty());
        for e in &homes[0].entries {
            assert!(e.created >= p.account_created && e.modified <= w1.meta.reference_time);
        }
        delivered += w1
            .content
            .messages
            .iter()
            .flat_map(|m| &m.deliveries)
            .filter(|d| d.mailbox == boxes[0].id)
            .count();
    }
    assert!(delivered > 0, "no hire received or sent mail");
    let mut w1f = w1.clone();
    fill_tokens(&mut w1f, &mut DeterministicMinter::new(b"lifecycle"))
        .unwrap_or_else(|e| panic!("{e}"));
    let findings = check(&w1f, &CheckOptions::from_packs(&packs));
    assert!(!has_errors(&findings), "{findings:#?}");

    // Without mailboxes or home directories in the specification, none appear.
    let mut spec = common::spec("lifecycle", "logistics", "gb", 160);
    spec.content.mailboxes = 0;
    spec.content.home_directories = 0;
    let bare = rsh_world::generate(77, &spec, &packs, &catalog).unwrap_or_else(|e| panic!("{e}"));
    let (bare1, r) =
        refresh(&bare, days_later(&bare, 180), &packs, &catalog).unwrap_or_else(|e| panic!("{e}"));
    assert!(r.hired > 0);
    assert!(bare1.content.mailboxes.is_empty());
    assert!(
        bare1
            .content
            .file_trees
            .iter()
            .all(|t| t.kind != TreeKind::Home)
    );
}

#[test]
fn hires_get_mailboxes_and_homes_in_the_share_the_others_have() {
    let (packs, catalog) = (common::packs(), common::catalog());
    let w0 = filled();
    let (w1, report) =
        refresh(&w0, days_later(&w0, 365), &packs, &catalog).unwrap_or_else(|e| panic!("{e}"));
    let before: std::collections::BTreeSet<_> = w0.people.iter().map(|p| p.id.clone()).collect();
    let new_boxes = w1
        .content
        .mailboxes
        .iter()
        .filter(|m| !before.contains(&m.owner))
        .count();
    let new_homes = w1
        .content
        .file_trees
        .iter()
        .filter(|t| t.kind == TreeKind::Home)
        .filter(|t| t.owner.as_ref().is_some_and(|o| !before.contains(o)))
        .count();
    // 24 mailboxes and 12 home directories for 160 people: few hires get one.
    let hired = report.hired as usize;
    assert!(hired >= 8, "{hired} hires");
    assert!(new_boxes * 2 < hired, "{new_boxes} of {hired}");
    assert!(new_homes * 2 < hired, "{new_homes} of {hired}");
}

fn log_entries(w: &World) -> usize {
    w.content.log_segments.iter().map(|s| s.entries.len()).sum()
}

#[test]
fn refresh_rotates_old_logs_instead_of_stopping() {
    let (packs, catalog) = (common::packs(), common::catalog());
    let mut spec = common::spec("rotation", "logistics", "gb", 60);
    let unbounded =
        rsh_world::generate(9, &spec, &packs, &catalog).unwrap_or_else(|e| panic!("{e}"));
    let max = log_entries(&unbounded) * 2;
    spec.limits.max_log_entries = u32::try_from(max).unwrap_or(u32::MAX);
    let mut w = rsh_world::generate(9, &spec, &packs, &catalog).unwrap_or_else(|e| panic!("{e}"));
    let mut rotated = 0usize;
    for _ in 0..8 {
        let (next, _) = refresh(&w, days_later(&w, 7), &packs, &catalog)
            .unwrap_or_else(|e| panic!("refresh: {e}"));
        assert!(log_entries(&next) <= max);
        rsh_world::verify_refresh(&w, &next).unwrap_or_else(|e| panic!("{e}"));
        let ids: std::collections::BTreeSet<_> = next
            .content
            .log_segments
            .iter()
            .map(|s| s.id.clone())
            .collect();
        assert_eq!(ids.len(), next.content.log_segments.len(), "ids are unique");
        for old in &w.content.log_segments {
            if !ids.contains(&old.id) {
                rotated += 1;
                // Only the old end of a stream goes, and the stream stays.
                let left = next
                    .content
                    .log_segments
                    .iter()
                    .filter(|s| s.stream == old.stream);
                assert!(left.clone().next().is_some());
                assert!(left.clone().all(|s| s.start >= old.end), "{}", old.id);
            }
        }
        // The logs still reach the present.
        let newest = next.content.log_segments.iter().map(|s| s.end).max();
        assert!(newest.is_some_and(|e| e > w.meta.reference_time));
        w = next;
    }
    assert!(rotated > 0, "the limit was never reached");
    fill_tokens(&mut w, &mut DeterministicMinter::new(b"rotation"))
        .unwrap_or_else(|e| panic!("{e}"));
    let findings = check(&w, &CheckOptions::from_packs(&packs));
    assert!(!has_errors(&findings), "{findings:#?}");
    // Taking a segment out of the middle of a stream is not rotation.
    let stream = w.content.log_segments[0].stream.clone();
    let of_stream: Vec<_> = w
        .content
        .log_segments
        .iter()
        .filter(|s| s.stream == stream)
        .map(|s| s.id.clone())
        .collect();
    assert!(of_stream.len() > 2);
    let mut cut = w.clone();
    cut.content.log_segments.retain(|s| s.id != of_stream[1]);
    assert!(rsh_world::verify_refresh(&w, &cut).is_err());
}

#[test]
fn homes_and_the_it_notes_grow_with_time() {
    let (packs, catalog) = (common::packs(), common::catalog());
    let old = generated();
    let (new, _) = refresh(old, days_later(old, 240), &packs, &catalog)
        .unwrap_or_else(|e| panic!("refresh: {e}"));
    rsh_world::verify_refresh(old, &new).unwrap_or_else(|e| panic!("verify: {e}"));
    let by_id: std::collections::BTreeMap<_, _> =
        new.content.file_trees.iter().map(|t| (&t.id, t)).collect();
    let then = old.meta.reference_time;
    let it = old.departments.iter().find(|d| d.it).map(|d| d.id.clone());
    let (mut homes, mut grown, mut notes) = (0, 0, 0);
    for t in &old.content.file_trees {
        // Entries are kept in path order, so new ones are found by path.
        let had: std::collections::BTreeSet<&str> =
            t.entries.iter().map(|e| e.path.as_str()).collect();
        let now = by_id[&t.id];
        let still = now
            .entries
            .iter()
            .filter(|e| had.contains(e.path.as_str()))
            .count();
        assert_eq!(still, had.len(), "{}: something was removed", t.id);
        let added: Vec<_> = now
            .entries
            .iter()
            .filter(|e| !had.contains(e.path.as_str()))
            .collect();
        for e in &added {
            assert!(e.created > then, "{}: {} is backdated", t.id, e.path);
        }
        if t.kind == TreeKind::Home {
            homes += 1;
            grown += usize::from(!added.is_empty());
        }
        if t.kind == TreeKind::Share && t.department == it {
            notes += added.iter().filter(|e| e.text.is_some()).count();
        }
    }
    assert!(
        homes > 0 && grown * 2 > homes,
        "{grown} of {homes} homes grew"
    );
    assert!(notes > 0, "no new note in eight months");
}
