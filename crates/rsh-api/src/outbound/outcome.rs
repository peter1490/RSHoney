//! What delivery says about itself: a delivery given up raises an alert, and a kill switch says
//! whether its notification arrived.
//!
//! One alert per destination and day, so that a receiver that is down does not bury the queue
//! in alerts; a kill-switch notification has its own, one per destination and change, so that
//! no alert raised earlier that day stands for it. The announcement of such an alert that is
//! itself given up raises none: the chain ends there.

use std::sync::Arc;

use rsh_base::Env;
use rsh_core::{AlertId, Severity, Timestamp};
use rsh_publish::delivery::outbox::OutboxEntry;
use serde_json::Value;
use uuid::Uuid;

use super::{KILL_SWITCH_EVENT, NOTIFICATIONS};
use crate::modules::detection::alerts::{Alert, AlertStatus};
use crate::modules::fleet::model::{
    KillNotification, KillSwitch, KillSwitchState, NotificationState,
};
use crate::store::{Repository, StoreError};

/// The rule the alert of a delivery given up names.
pub const DEAD_LETTER_RULE: &str = "delivery.dead_letter";

/// The records delivery reports to.
pub(super) struct Outcomes {
    pub(super) alerts: Option<Arc<dyn Repository<Alert>>>,
    pub(super) switches: Option<Arc<dyn Repository<KillSwitch>>>,
    pub(super) env: Arc<dyn Env>,
}

/// Whether `body` announces the alert of a delivery given up.
fn announces_a_give_up(body: &str) -> bool {
    serde_json::from_str::<Value>(body)
        .is_ok_and(|v| v.pointer("/alert/rule").and_then(Value::as_str) == Some(DEAD_LETTER_RULE))
}

/// The switch and the change a kill-switch notification tells of.
fn told_of(body: &str) -> Option<(String, KillSwitchState)> {
    let v: Value = serde_json::from_str(body).ok()?;
    let id = v.pointer("/data/id")?.as_str()?.to_owned();
    let state = serde_json::from_value(v.pointer("/data/state")?.clone()).ok()?;
    Some((id, state))
}

impl Outcomes {
    /// The receiver accepted `entry`.
    pub(super) async fn delivered(&self, entry: &OutboxEntry) {
        self.switch(entry, NotificationState::Delivered).await;
    }

    /// `entry` became a dead letter.
    pub(super) async fn given_up(&self, entry: &OutboxEntry) {
        self.switch(entry, NotificationState::GivenUp).await;
        if let Err(e) = self.alert(entry).await {
            tracing::error!(error = %e, id = %entry.id, "no alert for a delivery given up");
        }
    }

    async fn alert(&self, entry: &OutboxEntry) -> Result<(), StoreError> {
        let Some(alerts) = &self.alerts else {
            return Ok(());
        };
        if announces_a_give_up(&entry.body) {
            return Ok(());
        }
        let now = Timestamp::now(self.env.as_ref());
        let day = now.unix_seconds().div_euclid(86_400);
        // Nodes and people act on a kill switch: not being told of it cannot wait.
        let kill_switch = entry.event == KILL_SWITCH_EVENT;
        let told = kill_switch.then(|| told_of(&entry.body)).flatten();
        let about = match &told {
            Some((switch, of)) => format!("kill switch {switch} {of:?}"),
            None if kill_switch => format!("entry {}", entry.id),
            None => day.to_string(),
        };
        let uuid: Uuid = crate::backend::projected::derived_uuid(
            day.saturating_mul(86_400_000),
            &format!("{DEAD_LETTER_RULE} {} {about}", entry.destination),
        );
        let Ok(id) = AlertId::from_uuid(uuid) else {
            return Ok(());
        };
        if alerts.get(&id.to_string()).await?.is_some() {
            return Ok(());
        }
        let destination = if entry.destination == NOTIFICATIONS {
            "the notification receiver".to_owned()
        } else {
            format!("webhook {}", entry.destination)
        };
        let why = entry
            .dead
            .and_then(|d| serde_json::to_value(d).ok())
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_else(|| "given up".to_owned());
        let what = match &told {
            Some((switch, of)) => {
                let of = match of {
                    KillSwitchState::Engaged => "engaged",
                    KillSwitchState::Released => "released",
                };
                format!("{} ({switch} {of})", entry.event)
            }
            None => entry.event.clone(),
        };
        let alert = Alert {
            id,
            title: crate::error::clip(
                &format!(
                    "Delivery given up: {what} to {destination} ({why}); see /api/v1/deliveries"
                ),
                250,
            ),
            severity: if kill_switch {
                Severity::Critical
            } else {
                Severity::High
            },
            status: AlertStatus::Open,
            rule: Some(DEAD_LETTER_RULE.to_owned()),
            raised_at: now,
            sessions: Vec::new(),
            sessions_total: None,
            sessions_cut: None,
            decoy_id: None,
            source_ip: None,
            actor_id: None,
            assignee: None,
            acknowledged_by: None,
            acknowledged_at: None,
            closed_by: None,
            closed_at: None,
            close_reason: None,
            close_comment: None,
            case_id: None,
            suppressed_by: None,
            decoy_exposure: None,
            exposure_correlation: None,
        };
        match alerts.insert(&id.to_string(), alert).await {
            Ok(_) | Err(StoreError::AlreadyExists) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Records on the kill switch what became of its notification.
    async fn switch(&self, entry: &OutboxEntry, state: NotificationState) {
        if entry.event != KILL_SWITCH_EVENT {
            return;
        }
        let (Some(switches), Some((id, of))) = (&self.switches, told_of(&entry.body)) else {
            return;
        };
        let note = KillNotification {
            of,
            state,
            at: Timestamp::now(self.env.as_ref()),
            detail: match state {
                NotificationState::GivenUp => entry.last_error.clone(),
                _ => None,
            },
            attempts: Some(entry.attempts),
        };
        for _ in 0..5 {
            let cur = match switches.get(&id).await {
                Ok(Some(cur)) => cur,
                Ok(None) => return,
                Err(e) => {
                    tracing::warn!(error = %e, "kill switch not read");
                    return;
                }
            };
            // A late word about an earlier change says nothing of the present one.
            if cur.value.state != of {
                return;
            }
            let mut next = cur.value;
            next.notification = Some(note.clone());
            match switches.update(&id, cur.revision, next).await {
                Ok(_) => return,
                Err(StoreError::Conflict { .. }) => {}
                Err(e) => {
                    tracing::warn!(error = %e, "kill switch notification state not recorded");
                    return;
                }
            }
        }
        tracing::warn!(%id, "kill switch notification state not recorded: it kept changing");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_notification_names_its_switch_and_change() {
        let body = r#"{"event":"kill_switch.changed","data":{"id":"ksw_x","state":"released"}}"#;
        assert_eq!(
            told_of(body),
            Some(("ksw_x".to_owned(), KillSwitchState::Released))
        );
        for bad in [
            "",
            "[]",
            "{\"data\":{}}",
            "{\"data\":{\"id\":1,\"state\":\"x\"}}",
        ] {
            assert_eq!(told_of(bad), None, "{bad}");
        }
    }

    #[test]
    fn only_the_announcement_of_a_give_up_ends_the_chain() {
        assert!(announces_a_give_up(
            r#"{"alert":{"rule":"delivery.dead_letter"}}"#
        ));
        for other in ["", "{}", r#"{"alert":{"rule":"x"}}"#, r#"{"alert":null}"#] {
            assert!(!announces_a_give_up(other), "{other}");
        }
    }

    proptest::proptest! {
        #[test]
        fn any_body_is_read_without_a_panic(body in "\\PC{0,200}") {
            let _ = told_of(&body);
            let _ = announces_a_give_up(&body);
        }
    }
}
