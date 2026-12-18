//! SIEM detection content: exact and salted modes, variants, expiry.

mod common;

use std::time::Duration;

use common::*;
use rsh_honeytoken::export::{Normalisation, Variant};
use rsh_honeytoken::{
    Discriminator, ExportMode, ExportOptions, PlacementId, Token, export, export_records,
};

fn tokens(env: &rsh_base::TestEnv) -> (rsh_honeytoken::Minter, Vec<Token>) {
    let m = minter(env);
    let mut out = Vec::new();
    for (i, k) in [
        "session-hex32",
        "pw-human",
        "user-name",
        "canary-dns",
        "pem-ed25519",
        "hash-ntlm",
    ]
    .iter()
    .enumerate()
    {
        let mut p = m.new_placement(PlacementId(i as u32 + 1), env).unwrap();
        if *k == "pw-human" {
            p.expires_at = Some(START + 10 * 86_400);
        }
        out.push(m.mint(k, &p, &Discriminator::None, env).unwrap());
    }
    (m, out)
}

#[test]
fn exact_and_salted_bundles_match_what_they_should() {
    let env = env(51);
    let (_m, toks) = tokens(&env);
    let user = &toks[2];
    let pw = &toks[1];
    let now = START + 60;
    for mode in [ExportMode::Exact, ExportMode::SaltedSha256] {
        let opts = ExportOptions {
            mode,
            ttl_secs: Some(30 * 86_400),
            url_encoded_variants: true,
        };
        let bundle = export(&toks, &[(user, pw)], &opts, env.as_ref());
        assert_eq!(bundle.salt.is_some(), mode == ExportMode::SaltedSha256);
        for t in &toks {
            if t.kind == "pem-ed25519" {
                let line = t.value.lines().nth(1).unwrap();
                let hits = bundle.matches(line, now);
                assert!(
                    hits.iter()
                        .any(|e| e.variant == Variant::Line && e.placement == t.placement)
                );
                continue;
            }
            let hits = bundle.matches(&t.value, now);
            assert!(
                hits.iter().any(|e| e.placement == t.placement),
                "{} not matched ({mode:?})",
                t.kind
            );
        }
        // Case-insensitive formats are normalised.
        let hex = &toks[0];
        assert!(!bundle.matches(&hex.value.to_uppercase(), now).is_empty());
        assert!(
            bundle
                .entries
                .iter()
                .any(|e| e.kind == "session-hex32"
                    && e.normalisation == Normalisation::AsciiLowercase)
        );
        // Passwords are case-sensitive.
        assert!(bundle.matches(&pw.value.to_uppercase(), now).is_empty());
        // URL-encoded variant of the password (it contains symbols).
        let enc: String = pw
            .value
            .bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() {
                    char::from(b).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect();
        assert!(
            bundle
                .matches(&enc, now)
                .iter()
                .any(|e| e.variant == Variant::UrlEncoded)
        );
        // Basic credential pair.
        let basic = b64(&format!("{}:{}", user.value, pw.value));
        assert!(
            bundle
                .matches(&basic, now)
                .iter()
                .any(|e| e.variant == Variant::BasicAuth)
        );
        // Non-tokens do not match.
        assert!(
            bundle
                .matches("deadbeefdeadbeefdeadbeefdeadbeef", now)
                .is_empty()
        );
        if mode == ExportMode::SaltedSha256 {
            // The bundle does not contain the tokens themselves.
            let json = serde_json::to_string(&bundle).unwrap();
            for t in &toks {
                assert!(!json.contains(&t.value), "{} leaked", t.kind);
            }
        }
    }
}

#[test]
fn expiry_and_withdrawal() {
    let env = env(52);
    let (_m, toks) = tokens(&env);
    let opts = ExportOptions {
        mode: ExportMode::Exact,
        ttl_secs: Some(30 * 86_400),
        url_encoded_variants: false,
    };
    let mut bundle = export(&toks, &[], &opts, env.as_ref());
    let pw = &toks[1];
    // The password placement expires after 10 days; everything else after the 30-day TTL.
    assert!(!bundle.matches(&pw.value, START + 9 * 86_400).is_empty());
    assert!(bundle.matches(&pw.value, START + 11 * 86_400).is_empty());
    let removed = bundle.prune_expired(START + 11 * 86_400);
    assert!(removed.iter().all(|e| e.kind == "pw-human"));
    assert!(!removed.is_empty());
    assert!(!bundle.is_expired(START + 29 * 86_400));
    assert!(bundle.is_expired(START + 31 * 86_400));

    // Next bundle without the canary: it must be withdrawn.
    env.advance(Duration::from_secs(86_400));
    let next: Vec<Token> = toks
        .iter()
        .filter(|t| t.kind != "canary-dns")
        .cloned()
        .collect();
    let previous = export(&toks, &[], &opts, env.as_ref());
    let current = export(&next, &[], &opts, env.as_ref());
    let withdrawn = current.withdrawn_since(&previous);
    assert!(!withdrawn.is_empty());
    assert!(withdrawn.iter().all(|e| e.kind == "canary-dns"));
}

#[test]
fn records_and_csv() {
    let env = env(53);
    let (_m, toks) = tokens(&env);
    let records: Vec<_> = toks.iter().map(Token::record).collect();
    let bundle = export_records(&records, &ExportOptions::default(), env.as_ref());
    assert!(!bundle.matches(&toks[0].value, START).is_empty());
    let csv = bundle.to_csv();
    assert!(csv.starts_with(
        "matcher,normalisation,variant,kind,class,role,placement,token_id,not_after\n"
    ));
    assert_eq!(csv.lines().count(), bundle.entries.len() + 1);
    // Withheld values export nothing.
    let bare: Vec<_> = records.into_iter().map(|r| r.without_values()).collect();
    assert!(
        export_records(&bare, &ExportOptions::default(), env.as_ref())
            .entries
            .is_empty()
    );
    // Unsalted hash value is exported (exact match is its only detection path).
    let ntlm = &toks[5];
    assert!(!bundle.matches(&ntlm.value, START).is_empty());
}
