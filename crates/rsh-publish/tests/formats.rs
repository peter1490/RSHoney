//! Output formats: golden files, structural validation, determinism, diff and TAXII.
//!
//! Golden files live in `tests/fixtures/illustrative-*` and start with the UNVERIFIED header:
//! they show what a consumer would receive, and were not captured from one. Regenerate them with
//! `RSH_PUBLISH_BLESS=1 cargo test --test formats` and review the diff.

mod common;

use common::*;
use rsh_publish::format::csv::{self as csvf, CsvColumn, CsvDescriptor};
use rsh_publish::format::misp::{self, MispDescriptor};
use rsh_publish::format::plain::{self, PlainListDescriptor, PlainListKind};
use rsh_publish::format::stix::{self, StixDescriptor};
use rsh_publish::format::{LineEnding, SkipReason, jsonl};
use rsh_publish::indicator::HashAlgorithm;
use rsh_publish::taxii::{
    self, ApiRootConfig, CollectionConfig, MemoryStore, TAXII_MEDIA_TYPE, TaxiiConfig, TaxiiRequest,
};
use rsh_publish::{CompiledFeed, FeedCompiler, FeedEntry, diff};
use serde_json::Value;
use uuid::Uuid;

const NS: Uuid = Uuid::from_u128(0x6b1f_2a3c_0d4e_4f50_8a6b_7c8d_9e0f_1a2b);
const ORG: Uuid = Uuid::from_u128(0x1111_2222_3333_4444_8555_6666_7777_8888);

fn feed() -> CompiledFeed {
    let r = FeedCompiler::new(indicator_set())
        .unwrap()
        .compile_at(&mixed_candidates(), now());
    assert!(r.rejected.is_empty(), "{:?}", r.rejected);
    r.feed
}

fn stix_descriptor() -> StixDescriptor {
    let mut d = StixDescriptor::new(NS, "RSHoney test producer", ts(-86_400 * 365));
    d.include_tags_as_labels = true;
    d
}

/// Minimal RFC 4180 reader for the tests.
fn parse_csv(text: &str) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut cell = String::new();
    let mut quoted = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if quoted {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    cell.push('"');
                    chars.next();
                } else {
                    quoted = false;
                }
            } else {
                cell.push(c);
            }
            continue;
        }
        match c {
            '"' => quoted = true,
            ',' => row.push(std::mem::take(&mut cell)),
            '\r' => {}
            '\n' => {
                row.push(std::mem::take(&mut cell));
                rows.push(std::mem::take(&mut row));
            }
            c => cell.push(c),
        }
    }
    assert!(!quoted, "unterminated quote");
    if !cell.is_empty() || !row.is_empty() {
        row.push(cell);
        rows.push(row);
    }
    rows
}

// ---------------------------------------------------------------------------------------------
// golden files

#[test]
fn golden_plain_lists() {
    let f = feed();
    for (kind, name) in [
        (PlainListKind::Addresses, "illustrative-plain-addresses.txt"),
        (PlainListKind::Urls, "illustrative-plain-urls.txt"),
        (PlainListKind::Domains, "illustrative-plain-domains.txt"),
    ] {
        let r = plain::render(&f, &PlainListDescriptor::generic(kind)).unwrap();
        assert!(r.skipped.is_empty(), "{:?}", r.skipped);
        golden(name, &r.bytes);
    }
}

#[test]
fn golden_csv() {
    let f = feed();
    let r = csvf::render(&f, &CsvDescriptor::default()).unwrap();
    golden("illustrative-feed.csv", &r.bytes);
    let d = CsvDescriptor {
        defang: true,
        columns: vec![CsvColumn::Kind, CsvColumn::Value, CsvColumn::Tags],
        line_ending: LineEnding::Lf,
        ..CsvDescriptor::default()
    };
    let r = csvf::render(&f, &d).unwrap();
    golden("illustrative-feed-defanged.csv", &r.bytes);
}

#[test]
fn golden_jsonl() {
    let r = jsonl::render(&feed());
    golden("illustrative-feed.jsonl", &r.bytes);
}

#[test]
fn golden_stix() {
    let bytes = stix::render(&feed(), &stix_descriptor()).unwrap();
    golden("illustrative-feed.stix.json", &bytes);
}

#[test]
fn golden_misp() {
    let (bytes, skipped) =
        misp::render(&feed(), &MispDescriptor::new(NS, "Test SOC", ORG)).unwrap();
    assert!(skipped.is_empty());
    golden("illustrative-feed.misp.json", &bytes);
}

// ---------------------------------------------------------------------------------------------
// plain lists

#[test]
fn plain_descriptor_options() {
    let f = feed();
    let d = PlainListDescriptor {
        comment_prefix: None,
        header: false,
        address_as_cidr: true,
        line_ending: LineEnding::CrLf,
        trailing_newline: false,
        ..PlainListDescriptor::generic(PlainListKind::Addresses)
    };
    let text = String::from_utf8(plain::render(&f, &d).unwrap().bytes).unwrap();
    assert_eq!(
        text,
        "198.18.0.10/32\r\n198.18.0.11/32\r\n2001:2::beef/128\r\n198.18.1.0/24"
    );

    // Entry limit keeps the highest-priority entries, never truncates one.
    let d = PlainListDescriptor {
        header: false,
        max_entries: Some(1),
        ..PlainListDescriptor::generic(PlainListKind::Addresses)
    };
    let r = plain::render(&f, &d).unwrap();
    assert_eq!(r.written, 1);
    assert_eq!(String::from_utf8(r.bytes).unwrap(), "2001:2::beef\n");
    assert_eq!(r.skipped.len(), 3);
    assert!(r.skipped.iter().all(|s| s.reason == SkipReason::EntryLimit));

    // Line length limit skips whole entries.
    let d = PlainListDescriptor {
        max_line_length: Some(20),
        ..PlainListDescriptor::generic(PlainListKind::Urls)
    };
    let r = plain::render(&f, &d).unwrap();
    assert_eq!(r.written, 0);
    assert_eq!(r.skipped[0].reason, SkipReason::LineTooLong);

    let d = PlainListDescriptor {
        url_strip_scheme: true,
        header: false,
        ..PlainListDescriptor::generic(PlainListKind::Urls)
    };
    let text = String::from_utf8(plain::render(&f, &d).unwrap().bytes).unwrap();
    assert!(text.starts_with("evil.zz/"), "{text}");

    // Bad descriptors are refused.
    let d = PlainListDescriptor {
        comment_prefix: Some("# ".into()),
        ..PlainListDescriptor::generic(PlainListKind::Urls)
    };
    assert!(plain::render(&f, &d).is_err());
}

#[test]
fn plain_lists_are_one_value_per_line() {
    let f = feed();
    for kind in [
        PlainListKind::Addresses,
        PlainListKind::Urls,
        PlainListKind::Domains,
    ] {
        let r = plain::render(&f, &PlainListDescriptor::generic(kind)).unwrap();
        let text = String::from_utf8(r.bytes).unwrap();
        for line in text.lines().filter(|l| !l.starts_with('#')) {
            assert!(line.bytes().all(|b| (0x21..=0x7e).contains(&b)), "{line:?}");
        }
    }
}

// ---------------------------------------------------------------------------------------------
// CSV

#[test]
fn csv_guards_formulas_and_quotes_everything() {
    let f = feed();
    let r = csvf::render(&f, &CsvDescriptor::default()).unwrap();
    let text = String::from_utf8(r.bytes).unwrap();
    let rows = parse_csv(&text);
    assert_eq!(rows.len(), f.entries.len() + 1);
    let width = rows[0].len();
    for row in &rows {
        assert_eq!(row.len(), width);
        for cell in row {
            let first = cell.chars().next();
            assert!(
                !matches!(first, Some('=' | '+' | '-' | '@' | '\t' | '\r')),
                "unguarded cell {cell:?}"
            );
        }
    }
    // The hostile strings are present, neutralised with a leading apostrophe.
    // (`=1+2` is not a valid tag and never reaches the feed.)
    assert!(text.contains("\"'-sum\""), "{text}");
    assert!(text.contains("\"'-2-3\""), "{text}");
    assert!(!text.contains("=1+2"), "{text}");
    // A value column that begins with a trigger is guarded too.
    let d = CsvDescriptor {
        columns: vec![CsvColumn::Sessions, CsvColumn::Tags],
        header: false,
        ..CsvDescriptor::default()
    };
    let only = String::from_utf8(csvf::render(&f, &d).unwrap().bytes).unwrap();
    assert!(only.contains("\"'-2-3\",\"'-sum\"\r\n"), "{only}");
    // Every data line starts and ends with a quoted text cell.
    for line in text.split("\r\n").skip(1).filter(|l| !l.is_empty()) {
        assert!(line.starts_with('"') && line.ends_with('"'), "{line}");
    }
}

#[test]
fn csv_cells_are_truncated_explicitly() {
    let f = feed();
    let d = CsvDescriptor {
        columns: vec![CsvColumn::Value],
        max_cell_bytes: 24,
        header: false,
        ..CsvDescriptor::default()
    };
    let text = String::from_utf8(csvf::render(&f, &d).unwrap().bytes).unwrap();
    assert!(text.contains("…[truncated]"), "{text}");
    for row in parse_csv(&text) {
        assert!(row[0].len() <= 24, "{row:?}");
    }
}

// ---------------------------------------------------------------------------------------------
// JSON lines

#[test]
fn jsonl_round_trips_and_has_no_raw_separators() {
    let f = feed();
    let r = jsonl::render(&f);
    let text = String::from_utf8(r.bytes).unwrap();
    assert!(!text.contains('\u{2028}') && !text.contains('\u{2029}'));
    let lines: Vec<_> = text.lines().collect();
    assert_eq!(lines.len(), f.entries.len());
    for (line, entry) in lines.iter().zip(&f.entries) {
        let back: FeedEntry = serde_json::from_str(line).unwrap();
        assert_eq!(&back, entry);
    }
}

// ---------------------------------------------------------------------------------------------
// STIX

#[test]
fn stix_bundle_is_structurally_valid() {
    let f = feed();
    let bytes = stix::render(&f, &stix_descriptor()).unwrap();
    let violations = stix::validate_bundle(&bytes);
    assert!(violations.is_empty(), "{violations:?}");
    let doc: Value = serde_json::from_slice(&bytes).unwrap();
    let objects = doc["objects"].as_array().unwrap();
    let indicators: Vec<_> = objects
        .iter()
        .filter(|o| o["type"] == "indicator")
        .collect();
    assert_eq!(indicators.len(), f.entries.len());
    for i in &indicators {
        assert_eq!(i["spec_version"], "2.1");
        assert_eq!(i["pattern_type"], "stix");
        assert!(stix::pattern_well_formed(i["pattern"].as_str().unwrap()));
        assert!(i["valid_until"].as_str().unwrap() > i["valid_from"].as_str().unwrap());
        assert!(stix::valid_stix_id(
            i["id"].as_str().unwrap(),
            Some("indicator")
        ));
        assert!(stix::valid_stix_id(
            i["created_by_ref"].as_str().unwrap(),
            Some("identity")
        ));
    }
    // Every reference resolves inside the bundle.
    let ids: std::collections::BTreeSet<&str> =
        objects.iter().map(|o| o["id"].as_str().unwrap()).collect();
    for o in objects {
        for field in ["source_ref", "target_ref", "created_by_ref"] {
            if let Some(r) = o.get(field).and_then(Value::as_str) {
                assert!(ids.contains(r), "dangling {field} {r}");
            }
        }
        if let Some(refs) = o.get("object_refs").and_then(Value::as_array) {
            for r in refs {
                assert!(ids.contains(r.as_str().unwrap()), "dangling object_ref {r}");
            }
        }
    }
}

#[test]
fn stix_ids_are_deterministic_and_scos_use_the_stix_namespace() {
    let f = feed();
    let a = stix::render(&f, &stix_descriptor()).unwrap();
    let b = stix::render(&f, &stix_descriptor()).unwrap();
    assert_eq!(a, b);
    // An ipv4-addr SCO id is UUIDv5 over the canonical JSON of its id-contributing properties,
    // in the STIX namespace.
    let expected = Uuid::new_v5(&stix::STIX_SCO_NAMESPACE, br#"{"value":"198.18.0.10"}"#);
    let doc: Value = serde_json::from_slice(&a).unwrap();
    let found = doc["objects"]
        .as_array()
        .unwrap()
        .iter()
        .any(|o| o["id"] == format!("ipv4-addr--{expected}"));
    assert!(found);
    // Another producer namespace changes SDO ids, not SCO ids.
    let mut other = stix_descriptor();
    other.namespace = Uuid::from_u128(42);
    let c = stix::render(&f, &other).unwrap();
    assert_ne!(a, c);
    assert!(
        String::from_utf8(c)
            .unwrap()
            .contains(&format!("ipv4-addr--{expected}"))
    );
}

#[test]
fn stix_patterns_quote_attacker_strings() {
    let p = stix::pattern_for(&fp("ja3", r"a'b\c]"));
    assert_eq!(
        p,
        r"[x-rshoney-client-fingerprint:method = 'ja3' AND x-rshoney-client-fingerprint:value = 'a\'b\\c]']"
    );
    assert!(stix::pattern_well_formed(&p));
    let p = stix::pattern_for(&url("http://evil.zz/'] OR [x:y = 'z"));
    assert!(stix::pattern_well_formed(&p), "{p}");
    assert_eq!(
        stix::pattern_for(&net("198.18.1.0/24")),
        "[ipv4-addr:value ISSUBSET '198.18.1.0/24']"
    );
    assert_eq!(
        stix::pattern_for(&hash(HashAlgorithm::Sha256, SHA256_A)),
        format!("[file:hashes.'SHA-256' = '{SHA256_A}']")
    );
    assert!(!stix::pattern_well_formed("[url:value = 'a' ] OR [x"));
    assert!(!stix::pattern_well_formed("[url:value = 'a]"));
}

#[test]
fn stix_validator_catches_broken_bundles() {
    let f = feed();
    let bytes = stix::render(&f, &stix_descriptor()).unwrap();
    let mut doc: Value = serde_json::from_slice(&bytes).unwrap();
    let objects = doc["objects"].as_array_mut().unwrap();
    let i = objects
        .iter()
        .position(|o| o["type"] == "indicator")
        .unwrap();
    objects[i]["pattern"] = Value::String("[url:value = 'unterminated]".into());
    objects[i]["created_by_ref"] = Value::String("identity--not-a-uuid".into());
    let broken = serde_json::to_vec(&doc).unwrap();
    let v = stix::validate_bundle(&broken);
    assert!(v.len() >= 2, "{v:?}");
    assert!(!stix::validate_bundle(b"not json").is_empty());
    assert!(!stix::validate_bundle(br#"{"type":"bundle"}"#).is_empty());
}

#[test]
fn stix_refuses_bad_markings() {
    let mut d = stix_descriptor();
    d.object_marking_refs = vec!["marking-definition--bad".into()];
    assert!(stix::render(&feed(), &d).is_err());
    d.object_marking_refs = vec![format!("marking-definition--{}", Uuid::from_u128(7))];
    let bytes = stix::render(&feed(), &d).unwrap();
    assert!(stix::validate_bundle(&bytes).is_empty());
}

// ---------------------------------------------------------------------------------------------
// MISP

#[test]
fn misp_event_structure() {
    let (bytes, _) = misp::render(&feed(), &MispDescriptor::new(NS, "Test SOC", ORG)).unwrap();
    let doc: Value = serde_json::from_slice(&bytes).unwrap();
    let event = &doc["Event"];
    assert!(Uuid::parse_str(event["uuid"].as_str().unwrap()).is_ok());
    assert_eq!(event["Orgc"]["name"], "Test SOC");
    let attrs = event["Attribute"].as_array().unwrap();
    assert_eq!(attrs.len(), feed().entries.len());
    let fp_attr = attrs.iter().find(|a| a["type"] == "text").unwrap();
    assert_eq!(fp_attr["to_ids"], false);
    for a in attrs {
        assert!(a["timestamp"].is_string(), "MISP numerics are strings");
        assert!(Uuid::parse_str(a["uuid"].as_str().unwrap()).is_ok());
    }
    // An unmapped kind is reported, not guessed.
    let mut d = MispDescriptor::new(NS, "Test SOC", ORG);
    d.attribute_map.remove("fingerprint");
    let (_, skipped) = misp::render(&feed(), &d).unwrap();
    assert_eq!(skipped.len(), 2);
    assert!(misp::render(&feed(), &MispDescriptor::new(NS, "", ORG)).is_err());
}

// ---------------------------------------------------------------------------------------------
// determinism and diff

#[test]
fn compilation_is_deterministic_whatever_the_input_order() {
    let compiler = FeedCompiler::new(indicator_set()).unwrap();
    let mut cands = mixed_candidates();
    let a = compiler.compile_at(&cands, now());
    cands.reverse();
    let b = compiler.compile_at(&cands, now());
    cands.rotate_left(3);
    let c = compiler.compile_at(&cands, now());
    assert_eq!(a.feed.to_json(), b.feed.to_json());
    assert_eq!(a.feed.to_json(), c.feed.to_json());
    let back = CompiledFeed::from_json(&a.feed.to_json()).unwrap();
    assert_eq!(back, a.feed);
    assert!(diff(&a.feed, &b.feed).is_empty());
    // Every format is byte-identical too.
    assert_eq!(
        stix::render(&a.feed, &stix_descriptor()).unwrap(),
        stix::render(&c.feed, &stix_descriptor()).unwrap()
    );
    assert_eq!(
        csvf::render(&a.feed, &CsvDescriptor::default())
            .unwrap()
            .bytes,
        csvf::render(&c.feed, &CsvDescriptor::default())
            .unwrap()
            .bytes
    );
}

#[test]
fn policy_digest_tracks_the_policy() {
    let a = FeedCompiler::new(indicator_set())
        .unwrap()
        .compile_at(&[], now());
    let mut p = indicator_set();
    p.min_confidence = 10;
    let b = FeedCompiler::new(p).unwrap().compile_at(&[], now());
    assert_eq!(a.feed.policy_sha256.len(), 64);
    assert_ne!(a.feed.policy_sha256, b.feed.policy_sha256);
}

#[test]
fn diff_reports_additions_removals_and_changes() {
    let compiler = FeedCompiler::new(indicator_set()).unwrap();
    let mut cands = mixed_candidates();
    let before = compiler.compile_at(&cands, now()).feed;
    cands.retain(|c| c.indicator != domain("C2.Evil.ZZ."));
    cands[0].confidence = 99;
    cands.push(cand(addr("198.18.0.12")));
    let after = compiler.compile_at(&cands, now()).feed;
    let d = diff(&before, &after);
    assert_eq!(d.added.len(), 1);
    assert_eq!(d.removed.len(), 1);
    assert_eq!(d.changed.len(), 1);
    assert_eq!(d.changed[0].fields, vec!["confidence"]);
    assert_eq!(
        d.to_text(),
        "+ address:198.18.0.12\n- domain:c2.evil.zz\n~ address:198.18.0.10 confidence\n"
    );
    // The same inputs compiled an hour later publish the same entries.
    let later = compiler.compile_at(&mixed_candidates(), ts(3600)).feed;
    assert!(diff(&before, &later).is_empty());
}

// ---------------------------------------------------------------------------------------------
// TAXII 2.1

const ROOT: &str = "intel";
const COLL: Uuid = Uuid::from_u128(0x9a1b_2c3d_4e5f_4a6b_8c7d_8e9f_0a1b_2c3d);
const LOCKED: Uuid = Uuid::from_u128(0x0bad_0bad_0bad_4bad_8bad_0bad_0bad_0bad);

fn taxii_setup() -> (TaxiiConfig, MemoryStore, usize) {
    let cfg = TaxiiConfig {
        discovery_path: "/taxii2/".into(),
        public_base_url: Some("https://intel.zz".into()),
        title: "Test TAXII".into(),
        description: None,
        contact: None,
        api_roots: vec![ApiRootConfig {
            name: ROOT.into(),
            title: "Intel".into(),
            description: None,
            collections: vec![
                CollectionConfig {
                    id: COLL,
                    title: "Feed".into(),
                    description: Some("compiled feed".into()),
                    can_read: true,
                },
                CollectionConfig {
                    id: LOCKED,
                    title: "Locked".into(),
                    description: None,
                    can_read: false,
                },
            ],
        }],
        default_root: Some(ROOT.into()),
        default_page_size: 100,
        max_page_size: 5,
        max_content_length: 1 << 20,
    };
    let mut store = MemoryStore::new();
    let bytes = stix::render(&feed(), &stix_descriptor()).unwrap();
    let n = store.add_bundle(ROOT, COLL, &bytes, ts(-100)).unwrap();
    // Re-adding the same bundle adds nothing.
    assert_eq!(store.add_bundle(ROOT, COLL, &bytes, ts(-50)).unwrap(), 0);
    (cfg, store, n)
}

fn get<'a>(path: &'a str, query: &'a str) -> TaxiiRequest<'a> {
    TaxiiRequest {
        method: "GET",
        path,
        query,
        accept: Some(TAXII_MEDIA_TYPE),
    }
}

#[test]
fn taxii_discovery_roots_and_collections() {
    let (cfg, store, _) = taxii_setup();
    let r = taxii::handle(&cfg, &store, &get("/taxii2/", ""));
    assert_eq!(r.status, 200);
    assert_eq!(r.header("content-type"), Some(TAXII_MEDIA_TYPE));
    let j = r.json().unwrap();
    assert_eq!(j["api_roots"][0], "https://intel.zz/intel/");
    assert_eq!(j["default"], "https://intel.zz/intel/");

    let j = taxii::handle(&cfg, &store, &get("/intel/", ""))
        .json()
        .unwrap();
    assert_eq!(j["versions"][0], TAXII_MEDIA_TYPE);
    let j = taxii::handle(&cfg, &store, &get("/intel/collections/", ""))
        .json()
        .unwrap();
    assert_eq!(j["collections"].as_array().unwrap().len(), 2);
    assert_eq!(j["collections"][0]["can_write"], false);
    let path = format!("/intel/collections/{COLL}/");
    let j = taxii::handle(&cfg, &store, &get(&path, "")).json().unwrap();
    assert_eq!(j["id"], COLL.to_string());
}

#[test]
fn taxii_objects_paginate_with_keyset_cursor() {
    let (cfg, store, n) = taxii_setup();
    let path = format!("/intel/collections/{COLL}/objects/");
    let mut seen = Vec::new();
    let mut next: Option<String> = None;
    let mut pages = 0;
    loop {
        let query = match &next {
            None => "limit=3".to_string(),
            Some(c) => format!("limit=3&next={c}"),
        };
        let r = taxii::handle(&cfg, &store, &get(&path, &query));
        assert_eq!(r.status, 200);
        let j = r.json().unwrap();
        for o in j["objects"].as_array().into_iter().flatten() {
            seen.push(o["id"].as_str().unwrap().to_owned());
        }
        pages += 1;
        if j["more"] == true {
            next = Some(j["next"].as_str().unwrap().to_owned());
        } else {
            break;
        }
        assert!(pages < 100);
    }
    assert_eq!(seen.len(), n);
    let unique: std::collections::BTreeSet<_> = seen.iter().collect();
    assert_eq!(unique.len(), n);
    assert_eq!(pages, n.div_ceil(3));

    // `limit` is capped by max_page_size.
    let j = taxii::handle(&cfg, &store, &get(&path, "limit=1000"))
        .json()
        .unwrap();
    assert_eq!(j["objects"].as_array().unwrap().len(), 5);
    assert_eq!(j["more"], true);
}

#[test]
fn taxii_filters_and_manifest() {
    let (cfg, store, _) = taxii_setup();
    let path = format!("/intel/collections/{COLL}/objects/");
    let r = taxii::handle(&cfg, &store, &get(&path, "match[type]=indicator&limit=5"));
    let j = r.json().unwrap();
    let objects = j["objects"].as_array().unwrap();
    assert!(objects.iter().all(|o| o["type"] == "indicator"));
    assert!(r.header("X-TAXII-Date-Added-First").is_some());
    assert!(r.header("X-TAXII-Date-Added-Last").is_some());

    let after = ts(-100).to_rfc3339();
    let j = taxii::handle(&cfg, &store, &get(&path, &format!("added_after={after}")))
        .json()
        .unwrap();
    assert_eq!(j["more"], false);
    assert!(j.get("objects").is_none());

    let id = objects[0]["id"].as_str().unwrap();
    let by_id = format!("/intel/collections/{COLL}/objects/{id}/");
    let j = taxii::handle(&cfg, &store, &get(&by_id, ""))
        .json()
        .unwrap();
    assert_eq!(j["objects"][0]["id"], id);

    let mpath = format!("/intel/collections/{COLL}/manifest/");
    let j = taxii::handle(&cfg, &store, &get(&mpath, &format!("match[id]={id}")))
        .json()
        .unwrap();
    assert_eq!(j["objects"][0]["id"], id);
    assert_eq!(
        j["objects"][0]["media_type"],
        "application/stix+json;version=2.1"
    );
}

#[test]
fn taxii_errors() {
    let (cfg, store, _) = taxii_setup();
    let objects = format!("/intel/collections/{COLL}/objects/");
    let r = taxii::handle(
        &cfg,
        &store,
        &TaxiiRequest {
            method: "POST",
            ..get(&objects, "")
        },
    );
    assert_eq!(r.status, 405);
    assert_eq!(r.header("allow"), Some("GET, HEAD"));
    let r = taxii::handle(
        &cfg,
        &store,
        &TaxiiRequest {
            accept: Some("text/html"),
            ..get(&objects, "")
        },
    );
    assert_eq!(r.status, 406);
    let head = taxii::handle(
        &cfg,
        &store,
        &TaxiiRequest {
            method: "HEAD",
            ..get(&objects, "")
        },
    );
    assert_eq!(head.status, 200);
    assert!(head.body.is_empty());

    for (path, query, status) in [
        ("/nope/", "", 404),
        ("/intel/collections/not-a-uuid/", "", 404),
        ("/intel/collections", "", 404),
        (objects.as_str(), "limit=0", 400),
        (objects.as_str(), "limit=x", 400),
        (objects.as_str(), "next=zz", 400),
        (objects.as_str(), "added_after=yesterday", 400),
        (objects.as_str(), "match[version]=all,first", 400),
        (objects.as_str(), "match[version]=last,last", 400),
        (objects.as_str(), "match[id]=a&match[id]=b", 400),
        (objects.as_str(), "limit=1&limit=2", 400),
        (objects.as_str(), "match[version]=newest", 400),
    ] {
        let r = taxii::handle(&cfg, &store, &get(path, query));
        assert_eq!(r.status, status, "{path}?{query}");
        let j = r.json().unwrap();
        assert_eq!(j["http_status"], status.to_string());
    }
    let missing = format!(
        "/intel/collections/{COLL}/objects/indicator--{}/",
        Uuid::from_u128(1)
    );
    assert_eq!(taxii::handle(&cfg, &store, &get(&missing, "")).status, 404);
    let locked = format!("/intel/collections/{LOCKED}/objects/");
    assert_eq!(taxii::handle(&cfg, &store, &get(&locked, "")).status, 403);
    // A specification version no object has is an empty result (TAXII 2.1 §3.4.1), which
    // is also what the reference server medallion 3.0.0 answers.
    let r = taxii::handle(&cfg, &store, &get(&objects, "match[spec_version]=2.0"));
    assert_eq!(r.status, 200);
    assert!(r.json().unwrap().get("objects").is_none());
    let both = taxii::handle(&cfg, &store, &get(&objects, "match[spec_version]=2.0,2.1"));
    assert!(both.json().unwrap()["objects"].is_array());
    // An empty manifest is an empty object (§5.3.1).
    let manifest = format!("/intel/collections/{COLL}/manifest/");
    let after = format!("added_after={}", ts(0).to_rfc3339());
    let r = taxii::handle(&cfg, &store, &get(&manifest, &after));
    assert_eq!(r.json().unwrap(), serde_json::json!({}));
}

#[test]
fn taxii_version_selection_pages_every_version() {
    // Two versions of one object added in the same millisecond are both served with
    // match[version]=all, one per page.
    let mut store = MemoryStore::new();
    let id = format!("indicator--{}", Uuid::from_u128(5));
    let bundle = |modified: &str| {
        serde_json::to_vec(&serde_json::json!({
            "type": "bundle",
            "id": format!("bundle--{}", Uuid::from_u128(6)),
            "objects": [{"type": "indicator", "id": id, "modified": modified}],
        }))
        .unwrap()
    };
    store
        .add_bundle(ROOT, COLL, &bundle("2025-01-01T00:00:00.000Z"), ts(0))
        .unwrap();
    store
        .add_bundle(ROOT, COLL, &bundle("2025-02-01T00:00:00.000Z"), ts(0))
        .unwrap();
    let (cfg, _, _) = taxii_setup();
    let path = format!("/intel/collections/{COLL}/objects/");
    let first = taxii::handle(&cfg, &store, &get(&path, "match[version]=all&limit=1"))
        .json()
        .unwrap();
    assert_eq!(first["more"], true);
    let next = first["next"].as_str().unwrap();
    let second = taxii::handle(
        &cfg,
        &store,
        &get(&path, &format!("match[version]=all&limit=1&next={next}")),
    )
    .json()
    .unwrap();
    assert_eq!(second["more"], false);
    assert_ne!(
        first["objects"][0]["modified"],
        second["objects"][0]["modified"]
    );
    let last = taxii::handle(&cfg, &store, &get(&path, "")).json().unwrap();
    assert_eq!(last["objects"].as_array().unwrap().len(), 1);
    assert_eq!(last["objects"][0]["modified"], "2025-02-01T00:00:00.000Z");
}

/// Versions of one object, written so that their text and their time order differ.
const VERSIONS: [&str; 3] = [
    "2025-01-01T00:00:00.000Z",
    "2025-02-01T00:00:00Z",
    "2025-02-01T00:00:00.5Z",
];

fn versioned_store() -> (MemoryStore, String) {
    let mut store = MemoryStore::new();
    let id = format!("indicator--{}", Uuid::from_u128(7));
    for (n, modified) in VERSIONS.iter().enumerate() {
        let bundle = serde_json::to_vec(&serde_json::json!({
            "type": "bundle",
            "id": format!("bundle--{}", Uuid::from_u128(8)),
            "objects": [{"type": "indicator", "id": id, "modified": modified}],
        }))
        .unwrap();
        store
            .add_bundle(ROOT, COLL, &bundle, ts(i64::try_from(n).unwrap()))
            .unwrap();
    }
    (store, id)
}

fn modified(r: &taxii::TaxiiResponse) -> Vec<String> {
    r.json().unwrap()["objects"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|o| o["modified"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn taxii_versions_are_ordered_by_time_not_text() {
    let (store, id) = versioned_store();
    let (cfg, _, _) = taxii_setup();
    let one = format!("/intel/collections/{COLL}/objects/{id}/");
    let ask = |query: &str| modified(&taxii::handle(&cfg, &store, &get(&one, query)));
    let [a, b, c] = VERSIONS;
    assert_eq!(ask(""), [c]);
    assert_eq!(ask("match[version]=first"), [a]);
    assert_eq!(ask("match[version]=last,first"), [a, c]);
    // A version named in another way of writing the same time.
    assert_eq!(ask("match[version]=2025-02-01T00:00:00.000Z"), [b]);
    assert_eq!(ask(&format!("match[version]=first,{c}")), [a, c]);
    // Only versions the object does not have.
    let r = taxii::handle(
        &cfg,
        &store,
        &get(&one, "match[version]=2024-01-01T00:00:00Z"),
    );
    assert_eq!(r.status, 404);

    let versions = format!("/intel/collections/{COLL}/objects/{id}/versions/");
    let r = taxii::handle(&cfg, &store, &get(&versions, ""));
    assert_eq!(r.json().unwrap()["versions"], serde_json::json!(VERSIONS));
    assert_eq!(
        r.header("X-TAXII-Date-Added-First"),
        Some(ts(0).to_rfc3339_micros().as_str())
    );
    let first = taxii::handle(&cfg, &store, &get(&versions, "limit=2"))
        .json()
        .unwrap();
    assert_eq!(first["more"], true);
    let next = format!("limit=2&next={}", first["next"].as_str().unwrap());
    let rest = taxii::handle(&cfg, &store, &get(&versions, &next))
        .json()
        .unwrap();
    assert_eq!(rest["versions"], serde_json::json!([c]));
    assert_eq!(rest["more"], false);
}

#[test]
fn taxii_delete_removes_what_is_named_and_needs_both_permissions() {
    use rsh_publish::taxii::{
        TaxiiHttpRequest, TaxiiStore as _, TaxiiWriteConfig, TokenAuth, TokenAuthConfig,
        TokenPrincipalConfig, handle_request,
    };
    let (mut store, id) = versioned_store();
    let (cfg, _, _) = taxii_setup();
    let principal = |name: &str, read: &[&str], write: &[&str]| TokenPrincipalConfig {
        name: name.into(),
        token_sha256: TokenAuth::token_digest(name),
        read: read.iter().map(|s| (*s).to_owned()).collect(),
        write: write.iter().map(|s| (*s).to_owned()).collect(),
    };
    let auth = TokenAuth::new(&TokenAuthConfig {
        realm: "t".into(),
        principals: vec![
            principal("both", &["*"], &["*"]),
            principal("reader", &["*"], &[]),
            principal("writer", &[], &["*"]),
            principal("nobody", &[], &[]),
        ],
    })
    .unwrap();
    let one = format!("/intel/collections/{COLL}/objects/{id}/");
    let delete = |store: &mut MemoryStore, who: &str, path: &str, query: &str| {
        handle_request(
            &cfg,
            &TaxiiWriteConfig::default(),
            store,
            &auth,
            &TaxiiHttpRequest {
                method: "DELETE",
                path,
                query,
                accept: Some(TAXII_MEDIA_TYPE),
                content_type: None,
                authorization: Some(&format!("Bearer {who}")),
                body: b"",
            },
            ts(100),
        )
        .status
    };
    let count = |store: &MemoryStore| store.objects(ROOT, &COLL).unwrap().len();

    assert_eq!(delete(&mut store, "reader", &one, ""), 403);
    assert_eq!(delete(&mut store, "writer", &one, ""), 403);
    assert_eq!(delete(&mut store, "nobody", &one, ""), 404);
    assert_eq!(delete(&mut store, "who", &one, ""), 401);
    // A filter that cannot be applied to a delete must not be ignored.
    for query in ["match[id]=x", "added_after=2025-01-01T00:00:00Z", "limit=1"] {
        assert_eq!(delete(&mut store, "both", &one, query), 400, "{query}");
    }
    let objects = format!("/intel/collections/{COLL}/objects/");
    assert_eq!(delete(&mut store, "both", &objects, ""), 405);
    assert_eq!(count(&store), 3);

    assert_eq!(
        delete(
            &mut store,
            "both",
            &one,
            "match[version]=2025-02-01T00:00:00Z"
        ),
        200
    );
    assert_eq!(count(&store), 2);
    assert_eq!(delete(&mut store, "both", &one, "match[version]=last"), 200);
    let left = modified(&taxii::handle(
        &cfg,
        &store,
        &get(&one, "match[version]=all"),
    ));
    assert_eq!(left, [VERSIONS[0]]);
    assert_eq!(delete(&mut store, "both", &one, ""), 200);
    assert_eq!(count(&store), 0);
    assert_eq!(delete(&mut store, "both", &one, ""), 404);
    assert_eq!(taxii::handle(&cfg, &store, &get(&one, "")).status, 404);

    // A deleted version can be added again.
    let (mut again, _) = versioned_store();
    assert_eq!(delete(&mut again, "both", &one, ""), 200);
    let bundle = serde_json::to_vec(&serde_json::json!({
        "type": "bundle",
        "id": format!("bundle--{}", Uuid::from_u128(9)),
        "objects": [{"type": "indicator", "id": id, "modified": VERSIONS[0]}],
    }))
    .unwrap();
    assert_eq!(again.add_bundle(ROOT, COLL, &bundle, ts(5)).unwrap(), 1);
}
