//! Persona loading, fact tree, and consistency checker.

use std::time::Duration;

use rsh_base::TestEnv;
use rsh_core::Timestamp;
use rsh_core::persona::{
    AddressSpec, Finding, FindingCode, FindingSeverity, Persona, PersonaError, check, lookup,
};
use serde_json::Value;

const FW: &str = include_str!("fixtures/illustrative-persona-fw-edge-02.yaml");
const FILESRV: &str = include_str!("fixtures/illustrative-persona-filesrv-01.yaml");

fn now() -> Timestamp {
    Timestamp::parse("2026-12-14T09:00:00Z").unwrap()
}

fn codes(findings: &[Finding]) -> Vec<FindingCode> {
    findings.iter().map(|f| f.code).collect()
}

#[test]
fn fixtures_load_and_are_consistent() {
    for text in [FW, FILESRV] {
        let p = Persona::from_yaml_str(text).expect("fixture loads");
        let findings = check(&p, now());
        assert!(findings.is_empty(), "{}: {findings:#?}", p.persona);
    }
}

#[test]
fn yaml_round_trip() {
    let p = Persona::from_yaml_str(FILESRV).unwrap();
    let again = Persona::from_yaml_str(&p.to_yaml_string().unwrap()).unwrap();
    assert_eq!(p, again);
}

#[test]
fn fact_tree_is_addressable_by_dotted_path() {
    let p = Persona::from_yaml_str(FILESRV).unwrap();
    let facts = p.facts();
    assert_eq!(
        lookup(&facts, "host.netbios_name"),
        Some(&Value::from("FILESRV-01"))
    );
    // Derived when absent from the document.
    assert_eq!(
        lookup(&facts, "host.fqdn"),
        Some(&Value::from("filesrv-01.paris.corp.northwind.example"))
    );
    assert_eq!(
        lookup(&facts, "accounts.1.username"),
        Some(&Value::from("svc_backup"))
    );
    assert_eq!(lookup(&facts, "os.build"), Some(&Value::from("17763")));
    assert_eq!(
        lookup(&facts, "install_date"),
        Some(&Value::from("2021-11-03T14:22:10Z"))
    );

    let fw = Persona::from_yaml_str(FW).unwrap();
    let facts = fw.facts();
    assert_eq!(
        lookup(&facts, "facts.appliance.model"),
        Some(&Value::from("FortiGate-60F"))
    );
    assert_eq!(
        lookup(&facts, "certificates.0.id"),
        Some(&Value::from("gui"))
    );
}

#[test]
fn uptime_derives_from_env() {
    let p = Persona::from_yaml_str(FILESRV).unwrap();
    // 2026-10-16T02:11:47Z + 10 s.
    let boot = p.last_boot.unix_seconds();
    let env = TestEnv::new(u64::try_from(boot).unwrap() + 10, 1);
    assert_eq!(p.uptime(&env), Duration::from_secs(10));
    env.advance(Duration::from_secs(86_400));
    assert_eq!(p.uptime(&env), Duration::from_secs(86_410));
    let facts = p.facts_at(&env);
    assert_eq!(
        lookup(&facts, "runtime.uptime_seconds"),
        Some(&Value::from(86_410u64))
    );
    // Boot in the future of the clock: uptime saturates at zero.
    let early = TestEnv::new(0, 1);
    assert_eq!(p.uptime(&early), Duration::ZERO);
}

#[test]
fn accounts_by_service() {
    let p = Persona::from_yaml_str(FILESRV).unwrap();
    let smb: Vec<&str> = p.accounts_for("smb").map(|a| a.username.as_str()).collect();
    assert_eq!(smb, ["Administrator", "svc_backup"]);
    assert_eq!(p.accounts_for("ssh").count(), 0);
}

#[test]
fn type_errors_name_the_path_and_line() {
    let text = FILESRV.replace("hostname: filesrv-01", "hostname: [1, 2]");
    match Persona::from_yaml_str(&text) {
        Err(PersonaError::Parse {
            path,
            line,
            message,
            ..
        }) => {
            assert_eq!(path, "host.hostname", "{message}");
            assert!(line.is_some());
        }
        other => panic!("expected a parse error, got {other:?}"),
    }
}

#[test]
fn unknown_keys_are_rejected() {
    let text = FILESRV.replace("  netbios_name: FILESRV-01", "  netbios: FILESRV-01");
    match Persona::from_yaml_str(&text) {
        Err(PersonaError::Parse { path, message, .. }) => {
            assert!(path.starts_with("host"), "{path}");
            assert!(message.contains("netbios"), "{message}");
        }
        other => panic!("expected a parse error, got {other:?}"),
    }
}

#[test]
fn bad_dates_are_parse_errors() {
    let text = FILESRV.replace(
        "install_date: 2021-11-03T14:22:10Z",
        "install_date: last tuesday",
    );
    let err = Persona::from_yaml_str(&text).unwrap_err();
    assert!(
        matches!(err, PersonaError::Parse { ref path, .. } if path == "install_date"),
        "{err}"
    );
}

#[test]
fn field_validation_reports_every_bad_field() {
    let text = FILESRV
        .replace(
            "netbios_name: FILESRV-01",
            "netbios_name: FILESRV-01-TOO-LONG",
        )
        .replace("timezone: Europe/Paris", "timezone: Paris time")
        .replace("persona: filesrv-01", "persona: FileSrv 01");
    match Persona::from_yaml_str(&text) {
        Err(PersonaError::Invalid(errors)) => {
            let paths: Vec<&str> = errors.iter().map(|e| e.path.as_str()).collect();
            assert_eq!(paths, ["persona", "host.netbios_name", "timezone"]);
        }
        other => panic!("expected validation errors, got {other:?}"),
    }
}

#[test]
fn size_limit_and_syntax_errors() {
    assert!(matches!(
        Persona::from_yaml_str_with_limit(FILESRV, 100),
        Err(PersonaError::TooLarge { .. })
    ));
    let err = Persona::from_yaml_str("persona: [unclosed\n").unwrap_err();
    assert!(
        matches!(err, PersonaError::Parse { line: Some(_), .. }),
        "{err}"
    );
}

fn finding(findings: &[Finding], code: FindingCode) -> &Finding {
    findings
        .iter()
        .find(|f| f.code == code)
        .unwrap_or_else(|| panic!("{code} not found in {findings:#?}"))
}

#[test]
fn checker_finds_time_line_contradictions() {
    let mut p = Persona::from_yaml_str(FW).unwrap();
    p.last_boot = Timestamp::parse("2022-01-01T00:00:00Z").unwrap();
    let f = check(&p, now());
    assert_eq!(
        finding(&f, FindingCode::BootBeforeInstall).severity,
        FindingSeverity::Error
    );

    let mut p = Persona::from_yaml_str(FW).unwrap();
    p.install_date = Timestamp::parse("2022-12-01T00:00:00Z").unwrap();
    p.last_boot = Timestamp::parse("2027-01-01T00:00:00Z").unwrap();
    let f = check(&p, now());
    finding(&f, FindingCode::InstallBeforeOsRelease);
    finding(&f, FindingCode::BootInFuture);
    // The self-signed certificate is now younger than... no: install moved earlier, still fine.
    assert!(!codes(&f).contains(&FindingCode::CertificateBeforeInstall));

    let mut p = Persona::from_yaml_str(FILESRV).unwrap();
    let patch = p.patch.as_mut().unwrap();
    patch.installed = Timestamp::parse("2026-12-20T00:00:00Z").unwrap();
    let f = check(&p, now());
    finding(&f, FindingCode::PatchInFuture);

    let mut p = Persona::from_yaml_str(FILESRV).unwrap();
    // Patched after the last boot: uptime contradicts the patch level (L9).
    p.patch.as_mut().unwrap().installed = Timestamp::parse("2026-11-10T02:00:00Z").unwrap();
    let f = check(&p, now());
    assert_eq!(
        finding(&f, FindingCode::PatchAfterBoot).severity,
        FindingSeverity::Warning
    );

    let mut p = Persona::from_yaml_str(FW).unwrap();
    p.patch.as_mut().unwrap().installed = Timestamp::parse("2023-01-01T00:00:00Z").unwrap();
    let f = check(&p, now());
    finding(&f, FindingCode::PatchBeforeRelease);
    finding(&f, FindingCode::PatchBeforeInstall);
}

#[test]
fn checker_finds_certificate_contradictions() {
    let mut p = Persona::from_yaml_str(FW).unwrap();
    let c = &mut p.certificates[0];
    c.not_before = Timestamp::parse("2023-01-01T00:00:00Z").unwrap();
    let f = check(&p, now());
    // Self-signed, so it cannot predate the install.
    assert_eq!(
        finding(&f, FindingCode::CertificateBeforeInstall).severity,
        FindingSeverity::Error
    );

    let mut p = Persona::from_yaml_str(FW).unwrap();
    let c = &mut p.certificates[0];
    c.self_signed = false;
    c.not_before = Timestamp::parse("2023-01-01T00:00:00Z").unwrap();
    c.not_after = Timestamp::parse("2024-01-01T00:00:00Z").unwrap();
    c.subject_cn = "vpn.other.example".into();
    let f = check(&p, now());
    assert_eq!(
        finding(&f, FindingCode::CertificateBeforeInstall).severity,
        FindingSeverity::Warning
    );
    finding(&f, FindingCode::CertificateExpired);
    finding(&f, FindingCode::CertificateNameMismatch);

    let mut p = Persona::from_yaml_str(FW).unwrap();
    let mut second = p.certificates[0].clone();
    second.not_before = Timestamp::parse("2027-01-01T00:00:00Z").unwrap();
    second.not_after = Timestamp::parse("2026-01-01T00:00:00Z").unwrap();
    p.certificates.push(second);
    let f = check(&p, now());
    finding(&f, FindingCode::DuplicateCertificate);
    finding(&f, FindingCode::CertificateValidityInverted);
    finding(&f, FindingCode::CertificateNotYetValid);
}

#[test]
fn checker_finds_name_contradictions() {
    let mut p = Persona::from_yaml_str(FILESRV).unwrap();
    p.host.fqdn = Some("filesrv-02.paris.corp.northwind.example".into());
    p.host.netbios_name = Some("FS01".into());
    p.host.netbios_domain = Some("LYON".into());
    p.host.forest = Some("other.example".into());
    let f = check(&p, now());
    assert_eq!(
        finding(&f, FindingCode::FqdnMismatch).severity,
        FindingSeverity::Error
    );
    finding(&f, FindingCode::NetbiosNameMismatch);
    finding(&f, FindingCode::NetbiosDomainMismatch);
    finding(&f, FindingCode::ForestMismatch);

    let mut p = Persona::from_yaml_str(FW).unwrap();
    p.host.dns_domain = None;
    p.host.fqdn = Some("gw-01.example".into());
    p.host.forest = Some("example".into());
    let f = check(&p, now());
    finding(&f, FindingCode::FqdnMismatch);
    finding(&f, FindingCode::DomainFactsWithoutDomain);
}

#[test]
fn checker_finds_account_and_address_contradictions() {
    let mut p = Persona::from_yaml_str(FILESRV).unwrap();
    let mut dup = p.accounts[0].clone();
    dup.username = "ADMINISTRATOR".into(); // same account, Windows names are case-insensitive
    dup.password = None;
    dup.services.clear();
    p.accounts.push(dup);
    p.accounts[1].created = Some(Timestamp::parse("2027-03-01T00:00:00Z").unwrap());
    p.accounts[1].email = Some("svc_backup@elsewhere.example".into());
    p.accounts[0].created = Some(Timestamp::parse("2020-01-01T00:00:00Z").unwrap());
    p.addresses.push(AddressSpec {
        ip: "192.0.2.41".parse().unwrap(),
        interface: None,
        prefix_len: None,
        mac: None,
    });
    let f = check(&p, now());
    finding(&f, FindingCode::DuplicateAccount);
    finding(&f, FindingCode::HoneyAccountWithoutPassword);
    finding(&f, FindingCode::HoneyAccountWithoutService);
    finding(&f, FindingCode::AccountCreatedInFuture);
    finding(&f, FindingCode::AccountEmailDomainMismatch);
    finding(&f, FindingCode::AccountBeforeInstall);
    finding(&f, FindingCode::DuplicateAddress);
}

#[test]
fn findings_carry_paths() {
    let mut p = Persona::from_yaml_str(FILESRV).unwrap();
    p.accounts[2].honey = true;
    let f = check(&p, now());
    let w = finding(&f, FindingCode::HoneyAccountWithoutPassword);
    assert_eq!(w.path, "accounts.2.password");
    assert!(w.message.contains("j.martin"));
}
