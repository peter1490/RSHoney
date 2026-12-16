//! The FTP service descriptor: `descriptor("ftp", <profile name>)`.
//!
//! It names everything the service loads; nothing an attacker could fingerprint is chosen in
//! code (rule R1). Every section is required: a descriptor that leaves one out is refused at
//! build time with a message, never completed with a default. See `README.md` in this
//! directory for an annotated example.

use std::collections::BTreeMap;

use serde::Deserialize;

/// Descriptor kind of the FTP engine persona documents (`rsh_proto_ftp::FtpPersona`).
pub const PERSONA_KIND: &str = "ftp-persona";
/// Descriptor kind of the file-system manifests (`rsh_vfs::Manifest`).
pub const MANIFEST_KIND: &str = "vfs-manifest";

/// The FTP service descriptor.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FtpDescriptor {
    /// Engine persona (descriptor kind `ftp-persona`): greeting, every reply, FEAT, SYST,
    /// listing formats, limits, timeouts, passive and active behaviour, TLS rules.
    pub persona: String,
    /// Overrides by surface protocol (`ftp`, `ftps`).
    #[serde(default)]
    pub by_protocol: BTreeMap<String, SurfaceOverride>,
    /// TLS for `AUTH TLS`/`AUTH SSL` and protected data connections, and for implicit TLS
    /// (`ftps`) when the surface has no `tls` block.
    #[serde(default)]
    pub tls: Option<TlsRef>,
    /// The file system sessions see.
    pub filesystem: FilesystemSpec,
    /// Passive data connections.
    pub data: DataSpec,
    /// Captured uploads and the event bridge.
    pub capture: CaptureSpec,
}

/// TLS settings: a catalogue TLS persona and a certificate id of the decoy's persona (or a
/// catalogue certificate name).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsRef {
    /// Catalogue TLS persona.
    pub tls_persona: String,
    /// Certificate id in the decoy persona (or catalogue certificate name).
    pub certificate: String,
}

/// Override of the engine persona and TLS for one surface protocol.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SurfaceOverride {
    /// Engine persona for surfaces of this protocol.
    #[serde(default)]
    pub persona: Option<String>,
    /// TLS for surfaces of this protocol (a surface `tls` block still wins).
    #[serde(default)]
    pub tls: Option<TlsRef>,
}

/// The file system: an rsh-vfs base tree and its per-actor overlays.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilesystemSpec {
    /// The base tree (descriptor kind `vfs-manifest`, YAML or JSON).
    pub manifest: String,
    /// rsh-vfs configuration: identifier, world mode (an overlay per actor, or one shared
    /// world), quotas (files, bytes, file size, nodes and the error each reports), expiry,
    /// modes and owners of new entries, host-protection limits.
    pub config: rsh_vfs::VfsConfig,
    /// Content providers the manifest names: provider name → template (`{{world}}`,
    /// `{{actor}}`, `{{path}}`).
    #[serde(default)]
    pub providers: BTreeMap<String, String>,
}

/// Passive data connections (PASV, EPSV), opened through the node's data-listener hook.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DataSpec {
    /// Hand a data connection from another address than the control peer to the engine,
    /// which then answers as the persona says (`passive.check_peer`, `passive.bad_peer`) or
    /// serves it when the persona does not check. `false`: the node closes such connections
    /// and keeps waiting for the control peer.
    pub any_peer: bool,
    /// How long a passive listener stays open waiting for its connection, in milliseconds
    /// (capped by the node's `frontend.data_listeners.max_wait_ms`).
    pub wait_ms: u64,
    /// Passive listeners one session may open; beyond, `PASV`/`EPSV` get the persona's
    /// `passive.unavailable` reply.
    pub max_listeners: u32,
}

/// Captured uploads and the event bridge. Not visible to the client.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureSpec {
    /// Bytes of one upload stored in the recording (the engine caps the transfer itself at
    /// the persona's `limits.max_upload_bytes`; the recorder at its object limit).
    pub max_upload_bytes: u64,
    /// Events queued between the engine and the bus; past it events are dropped and
    /// reported (`events_dropped`).
    pub event_queue: usize,
    /// Engine events folded into one command's event (listing, transfer and data-connection
    /// details); past it they are only counted.
    pub max_details_per_command: usize,
}

impl FtpDescriptor {
    /// Parses a descriptor document (YAML, or JSON).
    pub fn parse(text: &str) -> Result<Self, String> {
        let d: Self = serde_yaml_ng::from_str(text).map_err(|e| e.to_string())?;
        d.validate()?;
        Ok(d)
    }

    /// Refuses values that cannot work.
    pub fn validate(&self) -> Result<(), String> {
        if self.persona.trim().is_empty() {
            return Err("persona: must name an ftp-persona document".into());
        }
        if self.filesystem.manifest.trim().is_empty() {
            return Err("filesystem.manifest: must name a vfs-manifest document".into());
        }
        if self.data.wait_ms == 0 || self.data.max_listeners == 0 {
            return Err("data: wait_ms and max_listeners must be positive".into());
        }
        if self.capture.max_upload_bytes == 0
            || self.capture.event_queue == 0
            || self.capture.max_details_per_command == 0
        {
            return Err("capture: limits must be positive".into());
        }
        Ok(())
    }

    /// The persona and TLS reference for a surface of `protocol`.
    pub fn for_protocol(&self, protocol: &str) -> (&str, Option<&TlsRef>) {
        let over = self
            .by_protocol
            .iter()
            .find(|(p, _)| p.eq_ignore_ascii_case(protocol))
            .map(|(_, o)| o);
        let persona = over
            .and_then(|o| o.persona.as_deref())
            .unwrap_or(&self.persona);
        let tls = over.and_then(|o| o.tls.as_ref()).or(self.tls.as_ref());
        (persona, tls)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> String {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/svc-ftp")
            .join(name);
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    }

    #[test]
    fn fixtures_parse() {
        let a = FtpDescriptor::parse(&fixture("illustrative-ftp-service.yaml"))
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(a.persona, "illustrative-kestrel");
        assert!(!a.data.any_peer);
        let (p, tls) = a.for_protocol("FTPS");
        assert_eq!(p, "illustrative-kestrel");
        assert!(tls.is_some());
        let b = FtpDescriptor::parse(&fixture("illustrative-ftp-service-lumen.yaml"))
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(b.persona, "illustrative-lumen");
    }

    #[test]
    fn missing_sections_and_unknown_fields_are_refused() {
        let full = fixture("illustrative-ftp-service.yaml");
        // No `data` section: an error naming it, never a default.
        let without: String = {
            let mut out = String::new();
            let mut skip = false;
            for line in full.lines() {
                if line.starts_with("data:") {
                    skip = true;
                    continue;
                }
                if skip && line.starts_with(' ') {
                    continue;
                }
                skip = false;
                out.push_str(line);
                out.push('\n');
            }
            out
        };
        let e = FtpDescriptor::parse(&without).err().unwrap_or_default();
        assert!(e.contains("data"), "{e}");
        let e = FtpDescriptor::parse(&format!("{full}\nbanner: hello\n"))
            .err()
            .unwrap_or_default();
        assert!(e.contains("banner"), "{e}");
    }
}
