//! The SMTP service descriptor: `descriptor("smtp", <profile name>)`.
//!
//! It names everything the service loads; nothing an attacker could fingerprint is chosen in
//! code. See `README.md` in this directory for an annotated example.

use std::collections::BTreeMap;

use rsh_proto_mailbox::StoreLimits;
use serde::Deserialize;

use crate::shared::mail::{BridgeLimits, SurfaceOverride, TlsRef};

/// Descriptor kind of the SMTP engine persona documents.
pub const PERSONA_KIND: &str = "smtp-persona";

/// The SMTP service descriptor.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SmtpDescriptor {
    /// Engine persona (an `rsh_proto_smtp::SmtpPersona` document, descriptor kind
    /// `smtp-persona`).
    pub persona: String,
    /// Overrides by surface protocol (`smtp`, `submission`, `smtps`).
    #[serde(default)]
    pub by_protocol: BTreeMap<String, SurfaceOverride>,
    /// TLS for STARTTLS, and for implicit TLS when the surface has no `tls` block.
    #[serde(default)]
    pub tls: Option<TlsRef>,
    /// NTLM persona (catalogue `ntlm_personas`), required when the engine persona offers a
    /// token-exchange mechanism (NTLM, GSSAPI).
    #[serde(default)]
    pub ntlm_persona: Option<String>,
    /// Local delivery: accepted messages for local recipients are also appended to their
    /// mailbox in the decoy's mail store (the one its IMAP and POP3 services serve).
    #[serde(default)]
    pub delivery: Option<DeliveryDescriptor>,
    /// The mailboxes of the persona's world as local recipients.
    #[serde(default)]
    pub world: Option<SmtpWorld>,
    /// Event bridge bounds.
    #[serde(default)]
    pub bridge: BridgeLimits,
}

/// Recipients taken from the persona's world: the mail domains of the selected mailboxes
/// become local domains, their local parts known users (when the engine persona lists
/// users), and the address of each persona account's mailbox is delivered to it (with
/// `delivery`, where an explicit `addresses` entry wins).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SmtpWorld {
    /// Roots: `mailboxes`.
    pub roots: Vec<String>,
}

/// Local delivery into the decoy's mail store.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryDescriptor {
    /// Mailbox seed (descriptor kind `mailbox-seed`) of the store, as the IMAP and POP3
    /// descriptors name it.
    pub store: String,
    /// Store bounds; must equal those of the IMAP and POP3 descriptors for the services to
    /// share one store.
    pub store_limits: StoreLimits,
    /// Folder delivered to.
    pub folder: String,
    /// Flags of a delivered message.
    #[serde(default)]
    pub flags: Vec<String>,
    /// Recipient address (case-insensitive) → store principal.
    #[serde(default)]
    pub addresses: BTreeMap<String, String>,
    /// Domains whose recipients' local part is the principal (when not in `addresses`).
    #[serde(default)]
    pub domains: Vec<String>,
    /// Largest message delivered; larger ones are only stored in the recording. Bounds the
    /// memory one message transfer holds.
    pub max_message_bytes: usize,
    /// UTC offset of delivered messages' internal date, in minutes.
    #[serde(default)]
    pub utc_offset_minutes: i16,
    /// Header lines prepended on delivery, in order, without line ending (for example
    /// `Return-Path: <{sender}>`). Placeholders: `{sender}`, `{recipient}`, `{client_name}`,
    /// `{client_ip}`, `{queue_id}`; values from the network are stripped of control characters.
    #[serde(default)]
    pub prepend: Vec<String>,
}

impl DeliveryDescriptor {
    /// The principal receiving mail for `address`, if it is local.
    pub fn principal_for(&self, address: &str) -> Option<String> {
        if let Some((_, p)) = self
            .addresses
            .iter()
            .find(|(a, _)| a.eq_ignore_ascii_case(address))
        {
            return Some(p.clone());
        }
        let (local, domain) = address.rsplit_once('@')?;
        let domain = domain.trim_end_matches('.');
        self.domains
            .iter()
            .any(|d| d.trim_end_matches('.').eq_ignore_ascii_case(domain))
            .then(|| local.to_owned())
            .filter(|l| !l.is_empty())
    }

    /// The prepended header block for one recipient (each line ends with CRLF).
    pub fn header_block(&self, values: &[(&str, &str)]) -> Vec<u8> {
        let mut out = Vec::new();
        for line in &self.prepend {
            let mut rendered = line.clone();
            for (name, value) in values {
                let clean: String = value
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(512)
                    .collect();
                rendered = rendered.replace(&format!("{{{name}}}"), &clean);
            }
            out.extend_from_slice(rendered.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn delivery() -> DeliveryDescriptor {
        crate::shared::mail::parse_descriptor(
            r#"
store: seed
store_limits: { max_principals: 4, append_bytes_per_principal: 1024, folders_per_principal: 8,
  messages_per_folder: 8, keywords_per_folder: 8, flags_per_message: 8, folder_name_max: 64 }
folder: INBOX
addresses: { "Boss@Corp.Example": alice }
domains: [example.test]
max_message_bytes: 4096
prepend: ["Return-Path: <{sender}>", "X-To: {recipient}"]
"#,
        )
        .unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn principals_by_address_then_domain() {
        let d = delivery();
        assert_eq!(
            d.principal_for("boss@corp.example").as_deref(),
            Some("alice")
        );
        assert_eq!(d.principal_for("bob@EXAMPLE.test.").as_deref(), Some("bob"));
        assert_eq!(d.principal_for("bob@elsewhere.example"), None);
        assert_eq!(d.principal_for("@example.test"), None);
        assert_eq!(d.principal_for("nodomain"), None);
    }

    #[test]
    fn header_block_strips_controls() {
        let d = delivery();
        let b = d.header_block(&[("sender", "a@b\r\nX-Evil: 1"), ("recipient", "c@d")]);
        assert_eq!(b, b"Return-Path: <a@bX-Evil: 1>\r\nX-To: c@d\r\n".to_vec());
    }

    #[test]
    fn unknown_fields_are_refused() {
        let r: Result<SmtpDescriptor, _> =
            crate::shared::mail::parse_descriptor("persona: p\nbanner: hello\n");
        assert!(r.is_err());
    }
}
