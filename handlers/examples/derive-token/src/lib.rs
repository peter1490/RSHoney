//! Example handler `derive-token`: answers with a token derived from the request and from
//! persona facts, the way some products derive an API or CSRF token from a device secret.
//!
//! Algorithm (the mechanism; every observable string comes from the persona):
//!
//! ```text
//! window = unix_time_secs / window_secs
//! token  = hex(HMAC-SHA-256(key = persona /device/serial,
//!                           msg = method "\n" target "\n" <client header value> "\n" window))
//!          truncated to token_len hex digits
//! ```
//!
//! Configuration lives in the persona under `/handlers/derive-token`:
//!
//! | Key | Meaning |
//! |---|---|
//! | `window_secs` | validity window of a token (≥ 1) |
//! | `token_len` | hex digits kept (1–64) |
//! | `client_header` | request header mixed into the token (absent header: empty) |
//! | `response` | a `ResponseSpec`; placeholders `{token}`, `{host}`, `{request_id}` |
//! | `token_kind` | honeytoken kind recorded for the issued token |
//!
//! Without `/device/serial` or that configuration the handler has no opinion (`Miss`).
#![deny(unsafe_code)]

use rsh_handler_sdk::fact_at;
use rsh_handler_sdk::prelude::*;
use rsh_handler_sdk::serde_json as json;

/// Handler configuration read from the persona.
struct Config {
    window_secs: u64,
    token_len: usize,
    client_header: String,
    token_kind: String,
    response: ResponseSpec,
}

impl Config {
    fn from_persona(tree: &json::Value) -> Option<Self> {
        let base = "/handlers/derive-token";
        Some(Self {
            window_secs: fact_at::<u64>(tree, &format!("{base}/window_secs"))?.max(1),
            token_len: fact_at::<usize>(tree, &format!("{base}/token_len"))?.clamp(1, 64),
            client_header: fact_at(tree, &format!("{base}/client_header"))?,
            token_kind: fact_at(tree, &format!("{base}/token_kind"))?,
            response: fact_at(tree, &format!("{base}/response"))?,
        })
    }
}

/// Computes the token for a request (exposed for native tests).
pub fn derive(serial: &str, inv: &Invocation, client_header: &str, window_secs: u64) -> String {
    let window = inv.unix_time_secs() / window_secs.max(1);
    let mut msg = Vec::new();
    msg.extend_from_slice(&inv.request.method);
    msg.push(b'\n');
    msg.extend_from_slice(&inv.request.target);
    msg.push(b'\n');
    msg.extend_from_slice(inv.header(client_header).unwrap_or_default());
    msg.push(b'\n');
    msg.extend_from_slice(window.to_string().as_bytes());
    encoding::hex_lower(&encoding::hmac_sha256(serial.as_bytes(), &msg))
}

/// The `derive-token` handler.
pub fn derive_token(inv: &Invocation) -> HandlerResult {
    let Some(tree) = inv.persona() else {
        return HandlerResult::Miss;
    };
    let (Some(cfg), Some(serial)) = (
        Config::from_persona(&tree),
        fact_at::<String>(&tree, "/device/serial"),
    ) else {
        return HandlerResult::Miss;
    };
    let host = fact_at::<String>(&tree, "/host/name").unwrap_or_default();
    let mut token = derive(&serial, inv, &cfg.client_header, cfg.window_secs);
    token.truncate(cfg.token_len);
    let request_id = encoding::hex_lower(&inv.random_or_derived("request-id", 8));
    let plan = cfg.response.render(&[
        ("token", &token),
        ("host", &host),
        ("request_id", &request_id),
    ]);
    Reply::new()
        .respond(plan)
        .set_session("last_token", token.as_str())
        .register_token(cfg.token_kind, token.into_bytes())
        .route("derive-token")
        .into()
}

rsh_handler_sdk::export_handlers! {
    "derive-token" => derive_token,
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_handler_sdk::{DeterministicInputs, Header, RequestView, testing};

    const PERSONA: &str = include_str!("../../../fixtures/illustrative-persona.json");

    fn inv(nonce: &str, time_ms: u64) -> Invocation {
        Invocation {
            request: RequestView {
                method: b"POST".to_vec(),
                target: b"/api/v2/token".to_vec(),
                version: b"HTTP/1.1".to_vec(),
                headers: vec![Header::new("X-Client-Nonce", nonce)],
                ..Default::default()
            },
            persona_json: PERSONA.to_owned(),
            inputs: DeterministicInputs {
                unix_time_ms: time_ms,
                random: vec![9; 32],
            },
            ..Default::default()
        }
    }

    fn respond(r: HandlerResult) -> rsh_handler_sdk::Reply {
        match r {
            HandlerResult::Respond(r) => r,
            other => panic!("expected a response, got {other:?}"),
        }
    }

    #[test]
    fn token_depends_on_nonce_and_window() {
        let a = respond(testing::run(RSH_HANDLERS, "derive-token", &inv("n1", 1_000_000)).unwrap());
        let b = respond(testing::run(RSH_HANDLERS, "derive-token", &inv("n1", 1_000_001)).unwrap());
        let c = respond(testing::run(RSH_HANDLERS, "derive-token", &inv("n2", 1_000_000)).unwrap());
        let d =
            respond(testing::run(RSH_HANDLERS, "derive-token", &inv("n1", 9_000_000_000)).unwrap());
        let body = |r: &rsh_handler_sdk::Reply| r.response.clone().unwrap().body;
        assert_eq!(body(&a), body(&b), "same window, same token");
        assert_ne!(body(&a), body(&c), "nonce changes the token");
        assert_ne!(body(&a), body(&d), "window changes the token");
        assert_eq!(a.annotations.route_id.as_deref(), Some("derive-token"));
        assert_eq!(a.annotations.honeytokens.len(), 1);
    }

    #[test]
    fn misses_without_persona_facts() {
        let mut i = inv("n", 0);
        i.persona_json = "{}".into();
        assert_eq!(
            testing::run(RSH_HANDLERS, "derive-token", &i).unwrap(),
            HandlerResult::Miss
        );
        i.persona_json = "not json".into();
        assert_eq!(
            testing::run(RSH_HANDLERS, "derive-token", &i).unwrap(),
            HandlerResult::Miss
        );
    }
}
