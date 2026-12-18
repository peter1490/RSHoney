//! Example handler `session-counter`: counts requests in a session and changes its answer
//! once a threshold is passed, like a login form that locks after a few failures.
//!
//! The count lives in session state, so the handler itself keeps nothing between calls: it
//! reads the counter from the state snapshot and returns an `Add(1)` mutation that the
//! profile runtime applies.
//!
//! Configuration lives in the persona under `/handlers/session-counter`:
//!
//! | Key | Meaning |
//! |---|---|
//! | `threshold` | answers `normal` while the count is ≤ threshold, `locked` after |
//! | `counter_key` | session variable holding the count |
//! | `normal`, `locked` | `ResponseSpec`s; placeholders `{attempt}`, `{remaining}`, `{host}` |
//! | `lock_tag` | tag added to the exchange that crosses the threshold and those after it |
//!
//! Without that configuration the handler has no opinion (`Miss`).
#![deny(unsafe_code)]

use rsh_handler_sdk::fact_at;
use rsh_handler_sdk::prelude::*;

/// The `session-counter` handler.
pub fn session_counter(inv: &Invocation) -> HandlerResult {
    let Some(tree) = inv.persona() else {
        return HandlerResult::Miss;
    };
    let base = "/handlers/session-counter";
    let (Some(threshold), Some(key), Some(normal), Some(locked), Some(lock_tag)) = (
        fact_at::<i64>(&tree, &format!("{base}/threshold")),
        fact_at::<String>(&tree, &format!("{base}/counter_key")),
        fact_at::<ResponseSpec>(&tree, &format!("{base}/normal")),
        fact_at::<ResponseSpec>(&tree, &format!("{base}/locked")),
        fact_at::<String>(&tree, &format!("{base}/lock_tag")),
    ) else {
        return HandlerResult::Miss;
    };
    let host = fact_at::<String>(&tree, "/host/name").unwrap_or_default();
    let attempt = inv
        .session(&key)
        .and_then(StateValue::as_int)
        .unwrap_or(0)
        .saturating_add(1);
    let remaining = threshold.saturating_sub(attempt).max(0);
    let vars = [
        ("attempt", attempt.to_string()),
        ("remaining", remaining.to_string()),
        ("host", host),
    ];
    let vars: Vec<(&str, &str)> = vars.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let reply = Reply::new().add_session(key, 1).route("session-counter");
    if attempt > threshold {
        reply
            .respond(locked.render(&vars))
            .set_actor("locked_out", true)
            .tag(lock_tag)
            .into()
    } else {
        reply.respond(normal.render(&vars)).into()
    }
}

rsh_handler_sdk::export_handlers! {
    "session-counter" => session_counter,
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_handler_sdk::{RequestView, testing};

    const PERSONA: &str = include_str!("../../../fixtures/illustrative-persona.json");

    #[test]
    fn locks_after_threshold() {
        let mut inv = Invocation {
            request: RequestView {
                method: b"POST".to_vec(),
                target: b"/login".to_vec(),
                ..Default::default()
            },
            persona_json: PERSONA.to_owned(),
            ..Default::default()
        };
        let threshold: i64 = inv
            .persona_at("/handlers/session-counter/threshold")
            .unwrap();
        let mut statuses = Vec::new();
        for _ in 0..threshold + 2 {
            let HandlerResult::Respond(r) =
                testing::run(RSH_HANDLERS, "session-counter", &inv).unwrap()
            else {
                panic!("expected a response");
            };
            statuses.push(r.response.clone().unwrap().status_line);
            inv.state.apply(&r.mutations);
        }
        let first = statuses.first().unwrap().clone();
        let last = statuses.last().unwrap().clone();
        assert_ne!(first, last);
        let changes = statuses.windows(2).filter(|w| w[0] != w[1]).count();
        assert_eq!(changes, 1, "the answer changes exactly once");
        assert_eq!(
            statuses.iter().filter(|s| **s == first).count() as i64,
            threshold
        );
        assert_eq!(inv.actor("locked_out"), Some(&StateValue::Bool(true)));
    }
}
