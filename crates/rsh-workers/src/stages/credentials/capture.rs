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

/// Zeroises every secret-bearing field of a captured secret in place (the buffers are
/// overwritten before they are freed).
pub fn wipe_captured(secret: &mut CapturedSecret) {
    use zeroize::Zeroize;
    match secret {
        CapturedSecret::None | CapturedSecret::PublicKey { .. } => {}
        CapturedSecret::Plaintext { password } => password.zeroize(),
        CapturedSecret::PlaintextBytes { password } => password.zeroize(),
        CapturedSecret::ChallengeResponse {
            challenge,
            response,
            crackable,
            ..
        } => {
            challenge.zeroize();
            response.zeroize();
            if let Some(c) = crackable {
                c.zeroize();
            }
        }
        CapturedSecret::Hash { value, .. } => value.zeroize(),
    }
}

/// Wipes the clear secret of the event's credential section, if any (the section keeps a
/// `Clear` marker with emptied buffers until the caller replaces it).
pub fn wipe_clear(c: &mut rsh_core::event::CredentialDetail) {
    if let Some(SecretField::Clear { value }) = c.secret.as_mut() {
        wipe_captured(value);
    }
}

/// Whether the event carries a secret in clear.
pub fn has_clear(ev: &Event) -> bool {
    matches!(
        ev.rshoney
            .credential
            .as_ref()
            .and_then(|c| c.secret.as_ref()),
        Some(SecretField::Clear { .. })
    )
}
