//! Personas: who a decoy host pretends to be (docs/02 §7, docs/03 L9).
//!
//! A [`Persona`] is a typed fact sheet: organisation, host identity, operating system,
//! addresses, time zone, install date, patch level, last boot, certificates, accounts (honey
//! accounts included), content roots, and free-form product facts. Every engine reads the same
//! sheet, so a host never contradicts itself across protocols.
//!
//! * [`Persona::from_yaml_str`] loads and validates a persona, with errors that name the field
//!   path and the line.
//! * [`Persona::facts`] is the JSON fact tree the profile runtime consumes, addressable by
//!   dotted path ([`lookup`]: `host.netbios_name`, `accounts.0.username`).
//! * [`check`] finds contradictions between facts (boot before install, patch in the future…).
//!
//! Persona documents reject unknown keys: a typo in a fact sheet is an error, not a silent
//! default. Free-form facts go under `facts`.

mod check;
mod rules;

pub use check::{Finding, FindingCode, FindingSeverity, check};
pub use rules::{Condition, ConsistencyRule, ConsistencyRules, RulesError, check_rules};

use std::net::IpAddr;
use std::time::Duration;

use rsh_base::Env;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::ids::PersonaId;
use crate::macros::closed_enum;
use crate::timestamp::Timestamp;

/// Default upper bound on a persona document, in bytes.
pub const DEFAULT_MAX_YAML_BYTES: usize = 1 << 20;

/// The organisation (world) a persona belongs to.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorldRef {
    /// World identifier (slug).
    pub id: String,
    /// Organisation name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organisation: Option<String>,
}

/// Names of the host.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HostIdentity {
    /// Short host name (one DNS label).
    pub hostname: String,
    /// Fully qualified name; derived as `hostname.dns_domain` in the fact tree when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fqdn: Option<String>,
    /// NetBIOS computer name (at most 15 characters).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub netbios_name: Option<String>,
    /// DNS domain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_domain: Option<String>,
    /// NetBIOS domain (at most 15 characters).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub netbios_domain: Option<String>,
    /// Active Directory forest root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forest: Option<String>,
}

/// Operating system.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OsInfo {
    /// Family slug: `windows`, `linux`, `freebsd`, `fortios`, `panos`…
    pub family: String,
    /// Product name as the system reports it.
    pub name: String,
    /// Version.
    pub version: String,
    /// Build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<String>,
    /// Edition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edition: Option<String>,
    /// When this version was released (enables release-date checks).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_date: Option<Timestamp>,
}

/// One address of the host.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AddressSpec {
    /// IP address.
    pub ip: IpAddr,
    /// Interface name as the system shows it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    /// Prefix length.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix_len: Option<u8>,
    /// MAC address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
}

/// Patch level.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PatchLevel {
    /// Level as the product names it (cumulative update, firmware build…).
    pub level: String,
    /// When it was installed.
    pub installed: Timestamp,
    /// When the patch was released (enables release-date checks).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub released: Option<Timestamp>,
}

/// A certificate the host presents: a reference to an existing one, or template parameters for
/// the certificate factory.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CertificateSpec {
    /// Identifier inside the persona (referenced by surfaces and events).
    pub id: String,
    /// Where it is used: `https`, `rdp`, `smtp`, `ldaps`…
    #[serde(default)]
    pub usage: Vec<String>,
    /// Existing certificate (object-store or vault reference).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    /// Certificate-factory template (`iis-self-signed`, `fortigate-factory`…).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<String>,
    /// Subject common name.
    pub subject_cn: String,
    /// Subject alternative names (DNS).
    #[serde(default)]
    pub subject_alt_names: Vec<String>,
    /// Issuer common name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_cn: Option<String>,
    /// Self-signed (generated on the host, so never older than the install).
    #[serde(default)]
    pub self_signed: bool,
    /// Validity start.
    pub not_before: Timestamp,
    /// Validity end.
    pub not_after: Timestamp,
    /// Key algorithm (`rsa`, `ecdsa-p256`…).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_algorithm: Option<String>,
    /// Key size in bits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_bits: Option<u32>,
    /// Serial number, hexadecimal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    /// Further template parameters.
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub parameters: Map<String, Value>,
}

closed_enum! {
    /// Role of an account on the host.
    pub enum AccountRole {
        /// Full administrator.
        Administrator => "administrator",
        /// Operator with partial administrative rights.
        Operator => "operator",
        /// Ordinary user.
        User => "user",
        /// Read-only user.
        ReadOnly => "read_only",
        /// Service account.
        Service => "service",
        /// Guest.
        Guest => "guest",
    }
}

/// An account on the host. Honey accounts are the ones the persona lets attackers into.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Account {
    /// User name.
    pub username: String,
    /// Domain, for domain accounts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// Password (honey accounts: the one attackers are meant to find).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// Role.
    pub role: AccountRole,
    /// True for a honey account: an attempt with its password is accepted.
    #[serde(default)]
    pub honey: bool,
    /// Services that accept this account (`ssh`, `smb`, `https-admin`…; `*` for all).
    #[serde(default)]
    pub services: Vec<String>,
    /// Display name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// E-mail address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// When the account was created.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<Timestamp>,
    /// Disabled accounts exist but refuse logins.
    #[serde(default)]
    pub disabled: bool,
}

impl Account {
    /// Whether `service` accepts this account.
    pub fn accepts(&self, service: &str) -> bool {
        !self.disabled && self.services.iter().any(|s| s == "*" || s == service)
    }
}

/// A content root: where the host's served or browsable content comes from.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ContentRoot {
    /// Name (`webroot`, `share:finance`…).
    pub name: String,
    /// Source of the content (repository path or object-store reference).
    pub source: String,
    /// Where it appears on the host (`C:\inetpub\wwwroot`, `/var/www`…).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mount: Option<String>,
}

/// A persona. See the [module documentation](self).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Persona {
    /// Persona name (slug), as used in events (`rshoney.decoy.persona`).
    pub persona: String,
    /// Identifier, once registered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<PersonaId>,
    /// Organisation the persona belongs to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub world: Option<WorldRef>,
    /// Host names.
    pub host: HostIdentity,
    /// Operating system.
    pub os: OsInfo,
    /// Addresses.
    #[serde(default)]
    pub addresses: Vec<AddressSpec>,
    /// IANA time zone (`Europe/Paris`) or `UTC`.
    pub timezone: String,
    /// When the system was installed.
    pub install_date: Timestamp,
    /// Patch level.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patch: Option<PatchLevel>,
    /// Last boot; uptime is `now - last_boot`, with `now` from [`Env`].
    pub last_boot: Timestamp,
    /// Certificates.
    #[serde(default)]
    pub certificates: Vec<CertificateSpec>,
    /// Accounts, honey accounts included.
    #[serde(default)]
    pub accounts: Vec<Account>,
    /// Content roots.
    #[serde(default)]
    pub content_roots: Vec<ContentRoot>,
    /// Free-form, product-specific facts (`facts.fortigate.serial`).
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub facts: Map<String, Value>,
}

/// A field-level problem that makes a persona unusable.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FieldError {
    /// Dotted path (`host.netbios_name`, `accounts.2.username`).
    pub path: String,
    /// What is wrong.
    pub message: String,
}

/// Why a persona could not be loaded.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PersonaError {
    /// The document exceeds the size limit.
    #[error("persona document of {size} bytes exceeds the {limit}-byte limit")]
    TooLarge {
        /// Input size.
        size: usize,
        /// Limit.
        limit: usize,
    },
    /// YAML syntax error or a value of the wrong type or an unknown key.
    #[error("{}", format_parse(path, *line, *column, message))]
    Parse {
        /// Dotted path of the offending field (`.` for the document).
        path: String,
        /// Line, from 1, when known.
        line: Option<usize>,
        /// Column, from 1, when known.
        column: Option<usize>,
        /// Parser message.
        message: String,
    },
    /// The document parsed but some values are invalid.
    #[error("invalid persona: {}", format_fields(.0))]
    Invalid(Vec<FieldError>),
}

fn format_parse(path: &str, line: Option<usize>, column: Option<usize>, message: &str) -> String {
    match (line, column) {
        (Some(l), Some(c)) => format!("at `{path}` (line {l}, column {c}): {message}"),
        _ => format!("at `{path}`: {message}"),
    }
}

fn format_fields(errors: &[FieldError]) -> String {
    errors
        .iter()
        .map(|e| format!("`{}`: {}", e.path, e.message))
        .collect::<Vec<_>>()
        .join("; ")
}

impl Persona {
    /// Loads a persona from YAML (at most [`DEFAULT_MAX_YAML_BYTES`]) and validates it.
    pub fn from_yaml_str(text: &str) -> Result<Self, PersonaError> {
        Self::from_yaml_str_with_limit(text, DEFAULT_MAX_YAML_BYTES)
    }

    /// Loads a persona from YAML of at most `max_bytes` and validates it.
    pub fn from_yaml_str_with_limit(text: &str, max_bytes: usize) -> Result<Self, PersonaError> {
        if text.len() > max_bytes {
            return Err(PersonaError::TooLarge {
                size: text.len(),
                limit: max_bytes,
            });
        }
        let de = serde_yaml_ng::Deserializer::from_str(text);
        let persona: Persona = serde_path_to_error::deserialize(de).map_err(|e| {
            let location = e.inner().location();
            PersonaError::Parse {
                path: e.path().to_string(),
                line: location.as_ref().map(|l| l.line()),
                column: location.as_ref().map(|l| l.column()),
                message: e.inner().to_string(),
            }
        })?;
        let errors = persona.validate();
        if errors.is_empty() {
            Ok(persona)
        } else {
            Err(PersonaError::Invalid(errors))
        }
    }

    /// The persona as YAML.
    pub fn to_yaml_string(&self) -> Result<String, PersonaError> {
        serde_yaml_ng::to_string(self).map_err(|e| PersonaError::Parse {
            path: ".".into(),
            line: None,
            column: None,
            message: e.to_string(),
        })
    }

    /// Field-level validation: names, lengths, formats. Contradictions between fields are the
    /// job of [`check`].
    pub fn validate(&self) -> Vec<FieldError> {
        let mut errors = Vec::new();
        let mut err = |path: String, message: &str| {
            errors.push(FieldError {
                path,
                message: message.to_owned(),
            });
        };
        if !is_slug(&self.persona, 64) {
            err(
                "persona".into(),
                "must be 1-64 characters of a-z, 0-9 and `-`",
            );
        }
        if let Some(w) = &self.world
            && !is_slug(&w.id, 64)
        {
            err(
                "world.id".into(),
                "must be 1-64 characters of a-z, 0-9 and `-`",
            );
        }
        let h = &self.host;
        if !is_dns_label(&h.hostname) {
            err(
                "host.hostname".into(),
                "must be one DNS label: 1-63 letters, digits or `-`, not starting or ending with `-`",
            );
        }
        for (path, value) in [
            ("host.fqdn", &h.fqdn),
            ("host.dns_domain", &h.dns_domain),
            ("host.forest", &h.forest),
        ] {
            if let Some(v) = value
                && !is_dns_name(v)
            {
                err(path.into(), "must be a DNS name of at most 253 characters");
            }
        }
        for (path, value) in [
            ("host.netbios_name", &h.netbios_name),
            ("host.netbios_domain", &h.netbios_domain),
        ] {
            if let Some(v) = value
                && !is_netbios_name(v)
            {
                err(
                    path.into(),
                    "must be 1-15 characters without \\ / : * ? \" < > | or spaces",
                );
            }
        }
        if !is_slug(&self.os.family, 32) {
            err(
                "os.family".into(),
                "must be 1-32 characters of a-z, 0-9 and `-`",
            );
        }
        if self.os.name.trim().is_empty() {
            err("os.name".into(), "must not be empty");
        }
        if self.os.version.trim().is_empty() {
            err("os.version".into(), "must not be empty");
        }
        if !is_timezone(&self.timezone) {
            err(
                "timezone".into(),
                "must be an IANA zone name such as `Europe/Paris`, or `UTC`",
            );
        }
        for (i, a) in self.addresses.iter().enumerate() {
            if let Some(p) = a.prefix_len {
                let max = if a.ip.is_ipv4() { 32 } else { 128 };
                if p > max {
                    err(
                        format!("addresses.{i}.prefix_len"),
                        "longer than the address",
                    );
                }
            }
        }
        for (i, c) in self.certificates.iter().enumerate() {
            if c.id.trim().is_empty() {
                err(format!("certificates.{i}.id"), "must not be empty");
            }
            if c.subject_cn.trim().is_empty() {
                err(format!("certificates.{i}.subject_cn"), "must not be empty");
            }
            if c.reference.is_none() && c.template.is_none() {
                err(
                    format!("certificates.{i}"),
                    "needs a `reference` or a `template`",
                );
            }
        }
        for (i, a) in self.accounts.iter().enumerate() {
            if a.username.is_empty() || a.username.len() > 256 {
                err(format!("accounts.{i}.username"), "must be 1-256 bytes");
            }
            for (j, s) in a.services.iter().enumerate() {
                if s.trim().is_empty() {
                    err(format!("accounts.{i}.services.{j}"), "must not be empty");
                }
            }
        }
        for (i, r) in self.content_roots.iter().enumerate() {
            if r.name.trim().is_empty() {
                err(format!("content_roots.{i}.name"), "must not be empty");
            }
            if r.source.trim().is_empty() {
                err(format!("content_roots.{i}.source"), "must not be empty");
            }
        }
        errors
    }

    /// Fully qualified name: `host.fqdn`, or `hostname.dns_domain`, or the bare host name.
    pub fn fqdn(&self) -> String {
        match (&self.host.fqdn, &self.host.dns_domain) {
            (Some(f), _) => f.clone(),
            (None, Some(d)) => format!("{}.{d}", self.host.hostname),
            (None, None) => self.host.hostname.clone(),
        }
    }

    /// Time since the last boot according to `env` (zero if the boot is in the future).
    pub fn uptime(&self, env: &dyn Env) -> Duration {
        Timestamp::now(env)
            .duration_since(self.last_boot)
            .unwrap_or(Duration::ZERO)
    }

    /// Accounts accepted by `service` (honey or not, enabled only).
    pub fn accounts_for<'a>(&'a self, service: &'a str) -> impl Iterator<Item = &'a Account> + 'a {
        self.accounts.iter().filter(move |a| a.accepts(service))
    }

    /// The fact tree: the persona as JSON, with derived values filled in (`host.fqdn`).
    pub fn facts(&self) -> Value {
        let mut tree = serde_json::to_value(self).unwrap_or(Value::Null);
        if let Some(host) = tree.get_mut("host").and_then(Value::as_object_mut)
            && !host.contains_key("fqdn")
        {
            host.insert("fqdn".into(), Value::String(self.fqdn()));
        }
        tree
    }

    /// The fact tree plus a `runtime` object computed from `env`: `now`, `uptime_seconds`.
    pub fn facts_at(&self, env: &dyn Env) -> Value {
        let mut tree = self.facts();
        if let Some(map) = tree.as_object_mut() {
            map.insert(
                "runtime".into(),
                serde_json::json!({
                    "now": Timestamp::now(env).to_string(),
                    "uptime_seconds": self.uptime(env).as_secs(),
                }),
            );
        }
        tree
    }
}

/// Looks up a dotted path (`host.netbios_name`, `accounts.0.username`) in a fact tree.
pub fn lookup<'a>(tree: &'a Value, path: &str) -> Option<&'a Value> {
    if path.is_empty() {
        return Some(tree);
    }
    path.split('.').try_fold(tree, |node, segment| match node {
        Value::Object(map) => map.get(segment),
        Value::Array(items) => segment.parse::<usize>().ok().and_then(|i| items.get(i)),
        _ => None,
    })
}

fn is_slug(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn is_dns_label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn is_dns_name(s: &str) -> bool {
    let s = s.strip_suffix('.').unwrap_or(s);
    !s.is_empty() && s.len() <= 253 && s.split('.').all(is_dns_label)
}

fn is_netbios_name(s: &str) -> bool {
    !s.is_empty()
        && s.chars().count() <= 15
        && s.chars().all(|c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|' | ' '
                )
        })
}

fn is_timezone(s: &str) -> bool {
    if s == "UTC" {
        return true;
    }
    s.len() <= 64
        && s.contains('/')
        && s.split('/').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'+'))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_rules() {
        assert!(is_dns_label("fw-edge-02"));
        assert!(!is_dns_label("-fw"));
        assert!(!is_dns_label(&"a".repeat(64)));
        assert!(is_dns_name("corp.example.org."));
        assert!(!is_dns_name("corp..example"));
        assert!(is_netbios_name("FILESRV-01"));
        assert!(!is_netbios_name("A-NAME-LONGER-THAN-15"));
        assert!(!is_netbios_name("BAD NAME"));
        assert!(is_timezone("Europe/Paris"));
        assert!(is_timezone("America/Argentina/Buenos_Aires"));
        assert!(is_timezone("UTC"));
        assert!(!is_timezone("Paris"));
    }

    #[test]
    fn lookup_paths() {
        let tree = serde_json::json!({"a": {"b": [{"c": 1}]}});
        assert_eq!(lookup(&tree, "a.b.0.c"), Some(&Value::from(1)));
        assert_eq!(lookup(&tree, "a.x"), None);
        assert_eq!(lookup(&tree, "a.b.9"), None);
        assert_eq!(lookup(&tree, ""), Some(&tree));
    }
}
