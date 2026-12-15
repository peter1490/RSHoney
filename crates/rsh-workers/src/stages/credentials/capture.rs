//! Between the event's credential section and `rsh_base::CapturedCredential`.

use rsh_base::{CapturedCredential, CapturedSecret};
use rsh_core::Event;
use rsh_core::event::SecretField;

/// The attempt carried by a `rshoney.credential` event, with its secret when it is in clear
/// (`CapturedSecret::None` when sealed or redacted upstream).
pub fn captured_credential(ev: &Event) -> Option<CapturedCredential> {
    let c = ev.rshoney.credential.as_ref()?;
    let secret = match &c.secret {
        Some(SecretField::Clear { value }) => value.clone(),
        _ => CapturedSecret::None,
    };
    Some(CapturedCredential {
        mechanism: c.mechanism.clone().unwrap_or_else(|| "unknown".to_owned()),
        username: ev.user.as_ref().and_then(|u| u.name.clone()),
        domain: ev.user.as_ref().and_then(|u| u.domain.clone()),
        workstation: c.workstation.clone(),
        secret,
    })
}

/// Whether the event carries a secret in clear.
pub fn has_clear(ev: &Event) -> bool {
    matches!(
        ev.rshoney.credential.as_ref().and_then(|c| c.secret.as_ref()),
        Some(SecretField::Clear { .. })
    )
}
