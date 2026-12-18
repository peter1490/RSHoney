//! mint → transform → detect, for every kind and every supported transformation.

mod common;

use common::*;
use rsh_base::{CapturedCredential, CapturedSecret};
use rsh_honeytoken::{
    ActiveSet, DetectionMethod, Discriminator, KindClass, PlacementId, Token, TokenTrip,
    Transformation,
};

fn trips_for<'a>(trips: &'a [TokenTrip], token: &Token) -> Vec<&'a TokenTrip> {
    trips
        .iter()
        .filter(|t| t.kind == token.kind && t.placement == token.placement)
        .collect()
}

fn mint_all(
    seed: u64,
) -> (
    rsh_honeytoken::Minter,
    std::sync::Arc<rsh_base::TestEnv>,
    Vec<Token>,
) {
    let env = env(seed);
    let m = minter(env.as_ref());
    let mut tokens = Vec::new();
    for (i, id) in m.kind_ids().into_iter().enumerate() {
        let p = m
            .new_placement(PlacementId(100 + i as u32), env.as_ref())
            .unwrap();
        tokens.push(m.mint(id, &p, &Discriminator::None, env.as_ref()).unwrap());
    }
    (m, env, tokens)
}

/// A named wrapping applied to a token, and the layer the scanner should report.
type Wrap = (&'static str, fn(&str) -> String, Option<Transformation>);

#[test]
fn every_kind_round_trips_raw_and_wrapped() {
    let (m, env, tokens) = mint_all(11);
    let scanner = m.scanner(env.clone());
    let wraps: Vec<Wrap> = vec![
        ("raw", |s| s.to_owned(), None),
        ("url", url_encode_all, Some(Transformation::UrlEncoded)),
        ("base64", b64, Some(Transformation::Base64)),
        ("base64url", b64url, Some(Transformation::Base64Url)),
        ("hex", hexs, Some(Transformation::Hex)),
        ("json", json_escape, Some(Transformation::JsonEscaped)),
    ];
    for token in &tokens {
        if !mac_detectable(&token.kind) {
            continue;
        }
        for (name, wrap, expect) in &wraps {
            let wrapped = wrap(&token.value);
            let line = format!("2026-01-03T10:00:00Z app[42]: data=\"{wrapped}\" status=200\n");
            let report = scanner.scan(line.as_bytes());
            let found = trips_for(&report.trips, token);
            assert!(
                !found.is_empty(),
                "{} not found under {name}: {line:?} -> {:?}",
                token.kind,
                report.trips
            );
            if let Some(t) = expect {
                // URL-safe base64 without `-`/`_` is also valid standard base64.
                let ok = |f: &&TokenTrip| {
                    f.transformations.contains(t)
                        || (*t == Transformation::Base64Url
                            && f.transformations.contains(&Transformation::Base64))
                };
                assert!(
                    found.iter().any(ok),
                    "{} under {name}: transformations {:?}",
                    token.kind,
                    found.iter().map(|f| &f.transformations).collect::<Vec<_>>()
                );
            }
            for f in &found {
                assert_eq!(f.method, DetectionMethod::Mac);
                assert!(!f.context.contains(&token.value), "context leaks the token");
            }
        }
    }
}

#[test]
fn each_text_part_is_recognised_alone() {
    let (m, env, tokens) = mint_all(12);
    let scanner = m.scanner(env);
    for token in &tokens {
        for part in &token.parts {
            let Some(text) = &part.text else { continue };
            let direct = scanner
                .verify_candidate(&token.kind, &part.role, text.as_bytes())
                .unwrap();
            assert_eq!(direct.placement, token.placement);
            if part.role == "salt" {
                // Salts are found inside their hash string only (anchored extractor).
                continue;
            }
            let line = format!("value: {text}\n");
            let trips = scanner.scan(line.as_bytes()).trips;
            assert!(
                trips.iter().any(|t| t.kind == token.kind
                    && t.role == part.role
                    && t.placement == token.placement),
                "{}/{} not recognised alone in {line:?}: {trips:?}",
                token.kind,
                part.role
            );
        }
    }
}

#[test]
fn case_changes_where_the_format_allows() {
    let (m, env, tokens) = mint_all(13);
    let scanner = m.scanner(env);
    for kind in [
        "session-hex32",
        "session-alnum26",
        "canary-dns",
        "email",
        "user-name",
    ] {
        let token = tokens.iter().find(|t| t.kind == kind).unwrap();
        let upper = token.value.to_ascii_uppercase();
        let trips = scanner.scan(format!("x {upper} y").as_bytes()).trips;
        let found = trips_for(&trips, token);
        assert!(!found.is_empty(), "{kind} upper-cased not found");
        assert!(
            found
                .iter()
                .any(|t| t.transformations.contains(&Transformation::CaseChanged))
        );
    }
    // Case-sensitive formats must not accept a case change.
    for kind in ["session-b64", "api-key", "pw-human"] {
        let token = tokens.iter().find(|t| t.kind == kind).unwrap();
        let swapped: String = token
            .value
            .chars()
            .map(|c| {
                if c.is_ascii_lowercase() {
                    c.to_ascii_uppercase()
                } else {
                    c.to_ascii_lowercase()
                }
            })
            .collect();
        let trips = scanner.scan(format!("x {swapped} y").as_bytes()).trips;
        assert!(
            trips_for(&trips, token).is_empty(),
            "{kind} accepted a case change"
        );
    }
}

#[test]
fn basic_auth_composition() {
    let (m, env, tokens) = mint_all(14);
    let scanner = m.scanner(env);
    let user = tokens.iter().find(|t| t.kind == "user-name").unwrap();
    let pw = tokens.iter().find(|t| t.kind == "pw-human").unwrap();
    let header = format!(
        "GET / HTTP/1.1\r\nAuthorization: Basic {}\r\n\r\n",
        b64(&format!("{}:{}", user.value, pw.value))
    );
    let trips = scanner.scan(header.as_bytes()).trips;
    for t in [user, pw] {
        let found = trips_for(&trips, t);
        assert!(
            !found.is_empty(),
            "{} missing from Basic credential: {trips:?}",
            t.kind
        );
        assert!(
            found[0]
                .transformations
                .contains(&Transformation::BasicAuth)
        );
    }
}

#[test]
fn nested_transformations() {
    let (m, env, tokens) = mint_all(15);
    let scanner = m.scanner(env);
    let token = tokens.iter().find(|t| t.kind == "api-key").unwrap();
    // JSON body carrying a URL-encoded base64 blob.
    let inner = url_encode_all(&b64(&format!("{{\"key\":\"{}\"}}", token.value)));
    let line = format!("{{\"payload\":\"{inner}\"}}");
    let trips = scanner.scan(line.as_bytes()).trips;
    let found = trips_for(&trips, token);
    assert!(!found.is_empty());
    assert_eq!(
        found[0].transformations,
        vec![Transformation::UrlEncoded, Transformation::Base64]
    );
}

#[test]
fn credential_fields_are_checked() {
    let (m, env, tokens) = mint_all(16);
    let scanner = m.scanner(env);
    let user = tokens.iter().find(|t| t.kind == "email").unwrap();
    let pw = tokens.iter().find(|t| t.kind == "pw-human").unwrap();
    let hash = tokens.iter().find(|t| t.kind == "hash-md5crypt").unwrap();
    let cred = CapturedCredential {
        mechanism: "plain".into(),
        username: Some(user.value.to_uppercase()),
        domain: None,
        workstation: None,
        secret: CapturedSecret::Plaintext {
            password: pw.value.clone(),
        },
    };
    let trips = scanner.check_credential(&cred);
    assert!(
        trips
            .iter()
            .any(|t| t.field.as_deref() == Some("username") && t.kind == "email")
    );
    assert!(
        trips
            .iter()
            .any(|t| t.field.as_deref() == Some("password") && t.kind == "pw-human")
    );
    let cred = CapturedCredential {
        mechanism: "password".into(),
        username: None,
        domain: None,
        workstation: None,
        secret: CapturedSecret::Hash {
            scheme: "md5crypt".into(),
            value: hash.value.clone(),
        },
    };
    let trips = scanner.check_credential(&cred);
    assert!(
        trips
            .iter()
            .any(|t| t.kind == "hash-md5crypt" && t.role == "salt")
    );
}

#[test]
fn cracked_hash_password_is_tracked() {
    let (m, env, tokens) = mint_all(17);
    let scanner = m.scanner(env);
    for kind in [
        "hash-sha512crypt",
        "hash-bcrypt",
        "hash-pbkdf2",
        "hash-ntlm",
        "hash-mysql",
    ] {
        let token = tokens.iter().find(|t| t.kind == kind).unwrap();
        let pw = token.part("password").unwrap();
        let trips = scanner
            .scan(format!("login ok password={pw}").as_bytes())
            .trips;
        assert!(
            trips
                .iter()
                .any(|t| t.kind == kind && t.role == "password" && t.placement == token.placement),
            "{kind}: cracked password not tracked"
        );
    }
}

#[test]
fn unsalted_hashes_need_the_active_set() {
    let (m, env, tokens) = mint_all(18);
    let records: Vec<_> = tokens.iter().map(Token::record).collect();
    let scanner = m
        .scanner(env.clone())
        .with_active_set(ActiveSet::new(records.clone()).unwrap());
    for kind in ["hash-ntlm", "hash-mysql"] {
        let token = tokens.iter().find(|t| t.kind == kind).unwrap();
        let line = format!("dump: admin:{}", token.value.to_lowercase());
        let trips = scanner.scan(line.as_bytes()).trips;
        let found = trips_for(&trips, token);
        assert!(!found.is_empty(), "{kind} not matched by the active set");
        assert_eq!(found[0].method, DetectionMethod::ActiveSet);
    }
    // A key-less scanner (SIEM side) still finds everything in the active set, encoded too.
    let keyless = rsh_honeytoken::Scanner::from_active_set(ActiveSet::new(records).unwrap(), env);
    let token = tokens.iter().find(|t| t.kind == "session-hex32").unwrap();
    let trips = keyless
        .scan(format!("sid={}", b64(&token.value)).as_bytes())
        .trips;
    let found = trips_for(&trips, token);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].transformations, vec![Transformation::Base64]);
}

#[test]
fn canary_hits_decode() {
    let (m, env, tokens) = mint_all(19);
    let scanner = m.scanner(env);
    let dns = tokens.iter().find(|t| t.kind == "canary-dns").unwrap();
    let url = tokens.iter().find(|t| t.kind == "canary-url").unwrap();
    // DNS 0x20 case randomisation and a trailing dot.
    let mixed: String = dns
        .value
        .chars()
        .enumerate()
        .map(|(i, c)| {
            if i % 2 == 0 {
                c.to_ascii_uppercase()
            } else {
                c
            }
        })
        .collect();
    let hits = scanner.decode_canary_hit(&format!("{mixed}."));
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].placement, dns.placement);
    assert_eq!(hits[0].class, KindClass::CanaryDns);
    let request = format!(
        "GET {} HTTP/1.1",
        url.value.replace("https://assets.example.net", "")
    );
    let hits = scanner.decode_canary_hit(&request);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].placement, url.placement);
    // Restricted to canaries: other tokens in the hit are ignored.
    let other = tokens.iter().find(|t| t.kind == "session-hex32").unwrap();
    assert!(scanner.decode_canary_hit(&other.value).is_empty());
}

#[test]
fn jwt_is_well_formed_and_signed() {
    use base64::Engine as _;
    use hmac::{Hmac, KeyInit, Mac};
    let (m, _env, tokens) = mint_all(20);
    let token = tokens.iter().find(|t| t.kind == "jwt").unwrap();
    let segs: Vec<&str> = token.value.split('.').collect();
    assert_eq!(segs.len(), 3);
    let dec = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let header: serde_json::Value = serde_json::from_slice(&dec.decode(segs[0]).unwrap()).unwrap();
    let claims = String::from_utf8(dec.decode(segs[1]).unwrap()).unwrap();
    assert_eq!(header["alg"], "HS256");
    assert!(
        claims.starts_with("{\"sub\":\"svc-backup\",\"iat\":"),
        "{claims}"
    );
    let c: serde_json::Value = serde_json::from_str(&claims).unwrap();
    assert_eq!(c["jti"].as_str(), token.part("jti"));
    assert_eq!(
        c["exp"].as_u64().unwrap() - c["iat"].as_u64().unwrap(),
        3600
    );
    let key = m
        .kind_secret("jwt", token.key_id, "jwt-signing", 32)
        .unwrap();
    let mut mac = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(&key).unwrap();
    mac.update(format!("{}.{}", segs[0], segs[1]).as_bytes());
    assert_eq!(dec.encode(mac.finalize().into_bytes()), segs[2]);
}

#[test]
fn password_tokens_respect_the_policy() {
    let env = env(21);
    let m = minter(env.as_ref());
    for i in 0..200u32 {
        let p = m.new_placement(PlacementId(i), env.as_ref()).unwrap();
        let t = m
            .mint("pw-human", &p, &Discriminator::None, env.as_ref())
            .unwrap();
        let v = &t.value;
        assert!(v.len() >= 12, "{v}");
        assert!(v.bytes().any(|b| b.is_ascii_uppercase()));
        assert!(v.bytes().any(|b| b.is_ascii_lowercase()));
        assert!(v.bytes().any(|b| b.is_ascii_digit()));
        assert!(v.bytes().any(|b| "!#$%*?".as_bytes().contains(&b)));
    }
}
