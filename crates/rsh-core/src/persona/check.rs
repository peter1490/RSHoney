//! Consistency checker (fidelity layer L9): facts that contradict each other or the clock.

use std::collections::BTreeMap;

use serde::Serialize;

use super::Persona;
use crate::macros::closed_enum;
use crate::timestamp::Timestamp;

closed_enum! {
    /// How serious a finding is.
    pub enum FindingSeverity {
        /// Plausible on a real host, but worth a look.
        Warning => "warning",
        /// A real host could not look like this; do not deploy.
        Error => "error",
    }
}

closed_enum! {
    /// What the checker found.
    pub enum FindingCode {
        /// Installed after `now`.
        InstallInFuture => "install_in_future",
        /// Booted after `now`.
        BootInFuture => "boot_in_future",
        /// Booted before it was installed.
        BootBeforeInstall => "boot_before_install",
        /// Installed before its OS version was released.
        InstallBeforeOsRelease => "install_before_os_release",
        /// Patch installed after `now`.
        PatchInFuture => "patch_in_future",
        /// Patch installed before it was released.
        PatchBeforeRelease => "patch_before_release",
        /// Patch installed before the system was installed (a slipstreamed patch reports the
        /// install date, never an earlier one).
        PatchBeforeInstall => "patch_before_install",
        /// Patch installed after the last boot: most OS patches need a reboot, so uptime and
        /// patch level disagree.
        PatchAfterBoot => "patch_after_boot",
        /// Certificate `not_after` is not after `not_before`.
        CertificateValidityInverted => "certificate_validity_inverted",
        /// Certificate not yet valid at `now`.
        CertificateNotYetValid => "certificate_not_yet_valid",
        /// Certificate expired at `now`.
        CertificateExpired => "certificate_expired",
        /// Certificate validity starts before the system was installed.
        CertificateBeforeInstall => "certificate_before_install",
        /// Neither the common name nor any alternative name matches the host's names.
        CertificateNameMismatch => "certificate_name_mismatch",
        /// Two certificates share an identifier.
        DuplicateCertificate => "duplicate_certificate",
        /// FQDN is not `hostname.dns_domain`.
        FqdnMismatch => "fqdn_mismatch",
        /// NetBIOS name is not the upper-cased host name (truncated to 15).
        NetbiosNameMismatch => "netbios_name_mismatch",
        /// NetBIOS domain is not the upper-cased first label of the DNS domain.
        NetbiosDomainMismatch => "netbios_domain_mismatch",
        /// DNS domain is not the forest root or a child of it.
        ForestMismatch => "forest_mismatch",
        /// Domain facts are given without a DNS domain.
        DomainFactsWithoutDomain => "domain_facts_without_domain",
        /// Two accounts with the same name in the same domain.
        DuplicateAccount => "duplicate_account",
        /// A honey account has no password, so no attempt can match it.
        HoneyAccountWithoutPassword => "honey_account_without_password",
        /// A honey account accepts no service.
        HoneyAccountWithoutService => "honey_account_without_service",
        /// An account was created after `now`.
        AccountCreatedInFuture => "account_created_in_future",
        /// A local account was created before the system was installed.
        AccountBeforeInstall => "account_before_install",
        /// An account's e-mail domain is not the persona's DNS domain or a parent of it.
        AccountEmailDomainMismatch => "account_email_domain_mismatch",
        /// Two address entries share an IP.
        DuplicateAddress => "duplicate_address",
        /// A rule of a consistency descriptor ([`super::check_rules`]) does not hold.
        RuleViolated => "rule_violated",
    }
}

/// One contradiction found by [`check`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Finding {
    /// What was found.
    pub code: FindingCode,
    /// How serious it is.
    pub severity: FindingSeverity,
    /// Dotted path of the main field involved.
    pub path: String,
    /// Explanation with the values involved.
    pub message: String,
}

struct Findings(Vec<Finding>);

impl Findings {
    fn push(
        &mut self,
        code: FindingCode,
        severity: FindingSeverity,
        path: impl Into<String>,
        message: String,
    ) {
        self.0.push(Finding {
            code,
            severity,
            path: path.into(),
            message,
        });
    }
}

fn eq_ci(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// True when `name` is `domain` or ends with `.domain` (case-insensitive).
fn within(name: &str, domain: &str) -> bool {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    name == domain || name.ends_with(&format!(".{domain}"))
}

/// True when certificate name `pattern` (possibly `*.domain`) covers `name`.
fn cert_name_matches(pattern: &str, name: &str) -> bool {
    match pattern.strip_prefix("*.") {
        Some(suffix) => name
            .split_once('.')
            .is_some_and(|(_, rest)| eq_ci(rest.trim_end_matches('.'), suffix)),
        None => eq_ci(pattern.trim_end_matches('.'), name.trim_end_matches('.')),
    }
}

/// Finds contradictions between a persona's facts, and between its facts and `now`.
///
/// An empty result means no contradiction was found, not that the persona is realistic.
pub fn check(persona: &Persona, now: Timestamp) -> Vec<Finding> {
    use FindingCode as C;
    use FindingSeverity::{Error, Warning};

    let mut f = Findings(Vec::new());
    let install = persona.install_date;

    // --- Time line ----------------------------------------------------------------------------
    if install > now {
        f.push(
            C::InstallInFuture,
            Error,
            "install_date",
            format!("installed {install}, now is {now}"),
        );
    }
    if persona.last_boot > now {
        f.push(
            C::BootInFuture,
            Error,
            "last_boot",
            format!("booted {}, now is {now}", persona.last_boot),
        );
    }
    if persona.last_boot < install {
        f.push(
            C::BootBeforeInstall,
            Error,
            "last_boot",
            format!("booted {} but installed {install}", persona.last_boot),
        );
    }
    if let Some(release) = persona.os.release_date
        && install < release
    {
        f.push(
            C::InstallBeforeOsRelease,
            Error,
            "install_date",
            format!(
                "installed {install} but {} {} was released {release}",
                persona.os.name, persona.os.version
            ),
        );
    }
    if let Some(patch) = &persona.patch {
        if patch.installed > now {
            f.push(
                C::PatchInFuture,
                Error,
                "patch.installed",
                format!(
                    "patch {} installed {}, now is {now}",
                    patch.level, patch.installed
                ),
            );
        }
        if let Some(released) = patch.released
            && patch.installed < released
        {
            f.push(
                C::PatchBeforeRelease,
                Error,
                "patch.installed",
                format!(
                    "patch {} installed {} but released {released}",
                    patch.level, patch.installed
                ),
            );
        }
        if patch.installed < install {
            f.push(
                C::PatchBeforeInstall,
                Error,
                "patch.installed",
                format!(
                    "patch {} installed {} but the system was installed {install}",
                    patch.level, patch.installed
                ),
            );
        }
        if patch.installed > persona.last_boot && patch.installed <= now {
            f.push(
                C::PatchAfterBoot,
                Warning,
                "patch.installed",
                format!(
                    "patch {} installed {} after the last boot {}: uptime contradicts the patch level",
                    patch.level, patch.installed, persona.last_boot
                ),
            );
        }
    }

    // --- Names -----------------------------------------------------------------------------------
    let h = &persona.host;
    match (&h.fqdn, &h.dns_domain) {
        (Some(fqdn), Some(domain)) => {
            let expected = format!("{}.{}", h.hostname, domain.trim_end_matches('.'));
            if !eq_ci(fqdn.trim_end_matches('.'), &expected) {
                f.push(
                    C::FqdnMismatch,
                    Error,
                    "host.fqdn",
                    format!("`{fqdn}` is not `{expected}`"),
                );
            }
        }
        (Some(fqdn), None) => {
            let first = fqdn.split('.').next().unwrap_or_default();
            if !eq_ci(first, &h.hostname) {
                f.push(
                    C::FqdnMismatch,
                    Error,
                    "host.fqdn",
                    format!("`{fqdn}` does not start with host name `{}`", h.hostname),
                );
            }
        }
        _ => {}
    }
    if let Some(nb) = &h.netbios_name {
        let expected: String = h.hostname.to_ascii_uppercase().chars().take(15).collect();
        if !eq_ci(nb, &expected) {
            f.push(
                C::NetbiosNameMismatch,
                Warning,
                "host.netbios_name",
                format!("`{nb}` is not the default `{expected}` derived from the host name"),
            );
        }
    }
    match &h.dns_domain {
        Some(domain) => {
            if let Some(nbd) = &h.netbios_domain {
                let expected: String = domain
                    .split('.')
                    .next()
                    .unwrap_or_default()
                    .to_ascii_uppercase()
                    .chars()
                    .take(15)
                    .collect();
                if !eq_ci(nbd, &expected) {
                    f.push(
                        C::NetbiosDomainMismatch,
                        Warning,
                        "host.netbios_domain",
                        format!("`{nbd}` is not the default `{expected}` derived from `{domain}`"),
                    );
                }
            }
            if let Some(forest) = &h.forest
                && !within(domain, forest)
            {
                f.push(
                    C::ForestMismatch,
                    Error,
                    "host.forest",
                    format!("domain `{domain}` is not in forest `{forest}`"),
                );
            }
        }
        None => {
            if h.netbios_domain.is_some() || h.forest.is_some() {
                f.push(
                    C::DomainFactsWithoutDomain,
                    Warning,
                    "host.dns_domain",
                    "NetBIOS domain or forest given without a DNS domain".to_owned(),
                );
            }
        }
    }

    // --- Certificates ------------------------------------------------------------------------------
    let fqdn = persona.fqdn();
    let mut cert_ids: BTreeMap<&str, usize> = BTreeMap::new();
    for (i, c) in persona.certificates.iter().enumerate() {
        let path = format!("certificates.{i}");
        if let Some(first) = cert_ids.insert(c.id.as_str(), i) {
            f.push(
                C::DuplicateCertificate,
                Error,
                format!("{path}.id"),
                format!(
                    "certificate id `{}` already used by certificates.{first}",
                    c.id
                ),
            );
        }
        if c.not_after <= c.not_before {
            f.push(
                C::CertificateValidityInverted,
                Error,
                format!("{path}.not_after"),
                format!("valid from {} to {}", c.not_before, c.not_after),
            );
        }
        if c.not_before > now {
            f.push(
                C::CertificateNotYetValid,
                Error,
                format!("{path}.not_before"),
                format!("valid from {}, now is {now}", c.not_before),
            );
        }
        if c.not_after < now {
            f.push(
                C::CertificateExpired,
                Warning,
                format!("{path}.not_after"),
                format!("expired {}", c.not_after),
            );
        }
        if c.not_before < install {
            // A self-signed certificate is generated on the host: it cannot predate the install.
            // A CA-issued one may have been imported, so that is only suspicious.
            let severity = if c.self_signed { Error } else { Warning };
            f.push(
                C::CertificateBeforeInstall,
                severity,
                format!("{path}.not_before"),
                format!(
                    "valid from {} but the system was installed {install}",
                    c.not_before
                ),
            );
        }
        let names = [h.hostname.as_str(), fqdn.as_str()];
        let patterns = std::iter::once(&c.subject_cn).chain(c.subject_alt_names.iter());
        let mut matched = false;
        for p in patterns {
            if names.iter().any(|n| cert_name_matches(p, n))
                || h.dns_domain
                    .as_deref()
                    .is_some_and(|d| cert_name_matches(p, d))
            {
                matched = true;
                break;
            }
        }
        if !matched {
            f.push(
                C::CertificateNameMismatch,
                Warning,
                format!("{path}.subject_cn"),
                format!(
                    "`{}` and its alternative names match neither `{}` nor `{fqdn}`",
                    c.subject_cn, h.hostname
                ),
            );
        }
    }

    // --- Accounts ------------------------------------------------------------------------------------
    let mut seen: BTreeMap<(String, String), usize> = BTreeMap::new();
    for (i, a) in persona.accounts.iter().enumerate() {
        let path = format!("accounts.{i}");
        let key = (
            a.domain.clone().unwrap_or_default().to_ascii_lowercase(),
            a.username.to_ascii_lowercase(),
        );
        if let Some(first) = seen.insert(key, i) {
            f.push(
                C::DuplicateAccount,
                Error,
                format!("{path}.username"),
                format!("`{}` duplicates accounts.{first}", a.username),
            );
        }
        if a.honey && a.password.as_deref().is_none_or(str::is_empty) {
            f.push(
                C::HoneyAccountWithoutPassword,
                Error,
                format!("{path}.password"),
                format!("honey account `{}` has no password", a.username),
            );
        }
        if a.honey && a.services.is_empty() {
            f.push(
                C::HoneyAccountWithoutService,
                Warning,
                format!("{path}.services"),
                format!("honey account `{}` accepts no service", a.username),
            );
        }
        if let Some(created) = a.created {
            if created > now {
                f.push(
                    C::AccountCreatedInFuture,
                    Error,
                    format!("{path}.created"),
                    format!("created {created}, now is {now}"),
                );
            }
            if a.domain.is_none() && created < install {
                f.push(
                    C::AccountBeforeInstall,
                    Warning,
                    format!("{path}.created"),
                    format!(
                        "local account created {created} but the system was installed {install}"
                    ),
                );
            }
        }
        if let (Some(email), Some(domain)) = (&a.email, &h.dns_domain)
            && let Some((_, mail_domain)) = email.rsplit_once('@')
            && !within(domain, mail_domain)
        {
            f.push(
                C::AccountEmailDomainMismatch,
                Warning,
                format!("{path}.email"),
                format!("`{mail_domain}` is neither `{domain}` nor a parent of it"),
            );
        }
    }

    // --- Addresses -----------------------------------------------------------------------------------
    let mut ips = BTreeMap::new();
    for (i, a) in persona.addresses.iter().enumerate() {
        if let Some(first) = ips.insert(a.ip, i) {
            f.push(
                C::DuplicateAddress,
                Error,
                format!("addresses.{i}.ip"),
                format!("{} duplicates addresses.{first}", a.ip),
            );
        }
    }

    f.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certificate_name_patterns() {
        assert!(cert_name_matches("*.corp.example", "web.corp.example"));
        assert!(!cert_name_matches("*.corp.example", "corp.example"));
        assert!(cert_name_matches("WEB.corp.example.", "web.corp.example"));
        assert!(within("eu.corp.example", "corp.example"));
        assert!(!within("notcorp.example", "corp.example"));
    }
}
