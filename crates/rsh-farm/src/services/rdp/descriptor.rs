//! The RDP service descriptor: `descriptor("rdp", <profile name>)`.
//!
//! It names everything the service loads; nothing an attacker could fingerprint is chosen in
//! code (rule R1). See `README.md` in this directory for an annotated example.

use serde::Deserialize;

/// Descriptor kind of the RDP engine persona documents (`rsh_proto_rdp::RdpPersona`).
pub const PERSONA_KIND: &str = "rdp-persona";

/// The RDP service descriptor.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RdpDescriptor {
    /// Engine persona (descriptor kind `rdp-persona`): X.224 and negotiation answers, CredSSP
    /// versions and error codes, MCS/GCC parameters, licensing, endings, timeouts, limits.
    pub persona: String,
    /// TLS persona and certificate for `PROTOCOL_SSL` and CredSSP, when the surface has no
    /// `tls` block of its own. Required when the persona may select either.
    #[serde(default)]
    pub tls: Option<TlsRef>,
    /// NTLM persona (catalogue `ntlm_personas`) behind CredSSP. Required when the persona may
    /// select CredSSP.
    #[serde(default)]
    pub ntlm_persona: Option<String>,
    /// What happens once a client authenticated.
    pub after_auth: AfterAuth,
    /// Bounds of the service around the engine (the engine's own bounds are in its persona).
    pub limits: ServiceLimits,
}

/// A TLS persona and certificate.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsRef {
    /// Catalogue TLS persona.
    pub tls_persona: String,
    /// Certificate id in the decoy persona (or catalogue certificate name).
    pub certificate: String,
}

/// What follows a successful authentication. The service never draws a desktop.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum AfterAuth {
    /// The engine plays the persona's `endings` (what the reference server does for an
    /// account that may not log on there): accepted and rejected accounts are both
    /// disconnected as the persona says.
    Refuse,
    /// As `refuse`, and an actor that authenticated with a honey account is handed to the
    /// decoy's twin on its next connection, from the first byte, when the decoy has a twin
    /// policy and the pool qualifies the session. The whole connection is relayed to the
    /// twin's `service` endpoint; refused or unavailable hand-overs fall back to the engine.
    Twin {
        /// Twin endpoint name (the twin pool's service map).
        service: String,
        /// Bounds of the relay.
        relay: rsh_twin::RelayLimits,
        /// Actors remembered as having authenticated (oldest forgotten first).
        remember_actors: usize,
    },
}

/// Bounds of the service around the engine. None is visible to the client.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceLimits {
    /// Engine events queued between the engine and the bus; past it events are dropped and
    /// counted.
    pub event_queue: usize,
    /// Events one session may publish; past it they are dropped and counted.
    pub max_events: u64,
    /// Events of each kind of what the client did (credentials, commands, files, honeytokens,
    /// outbound attempts) that nothing else can crowd out, within `max_events`. Absent: a
    /// twentieth of it; never more than a fifth.
    #[serde(default)]
    pub kept_events: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared::windows::parse_descriptor;

    fn fixture() -> String {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/svc-windows/illustrative-rdp-service.yaml");
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    }

    #[test]
    fn fixture_parses() {
        let d: RdpDescriptor = parse_descriptor(&fixture()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(d.persona, "illustrative-windows-server-nla");
        assert!(d.tls.is_some() && d.ntlm_persona.is_some());
        assert!(matches!(d.after_auth, AfterAuth::Twin { .. }));
    }

    #[test]
    fn unknown_fields_and_actions_are_refused() {
        let mut text = fixture();
        text.push_str("\nbanner: hello\n");
        assert!(parse_descriptor::<RdpDescriptor>(&text).is_err());
        let text = fixture().replace("action: twin", "action: desktop");
        assert!(parse_descriptor::<RdpDescriptor>(&text).is_err());
    }
}
