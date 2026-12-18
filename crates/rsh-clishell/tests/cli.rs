//! Network-OS CLI engine through a full session (illustrative dialect).

mod common;

use common::*;
use rsh_clishell::event::{EndReason, MissReason};
use rsh_clishell::{ResponseSource, ShellEvent};

/// Output with CR removed, for readable assertions.
fn text(b: &[u8]) -> String {
    show(b).replace('\r', "")
}

#[tokio::test]
async fn banner_prompt_and_logout() {
    let (h, obs) = hooks();
    let mut s = cli_session(h, pty());
    let (out, sum) = drive(&mut s, b"exit\r").await;
    assert_eq!(
        show(&out),
        "\r\nAuthorized access only. (illustrative fixture)\r\n\r\nedge-rtr-01>exit\r\n"
    );
    assert_eq!(sum.end_reason, Some(EndReason::Logout));
    assert_eq!(sum.commands, 1);
    let ev = obs.events();
    assert!(matches!(
        ev.first(),
        Some(ShellEvent::SessionStarted { pty: true, .. })
    ));
    assert!(matches!(
        ev.last(),
        Some(ShellEvent::SessionEnded {
            reason: EndReason::Logout,
            ..
        })
    ));
}

#[tokio::test]
async fn abbreviation_ambiguity_and_incomplete() {
    let (h, _) = hooks();
    let mut s = cli_session(h, pty());
    let (out, sum) = drive(&mut s, b"sh ver\re\rshow\r").await;
    let t = text(&out);
    assert!(
        t.contains("edge-rtr-01>sh ver\nAcme NetOS Software, Version 15.2(4)M-illustrative\n"),
        "{t}"
    );
    assert!(
        t.contains("edge-rtr-01>e\n% Ambiguous command:  \"e\"\n"),
        "{t}"
    );
    assert!(
        t.contains("edge-rtr-01>show\n% Incomplete command.\n\n"),
        "{t}"
    );
    assert!(!sum.degraded, "all three answers are dialect data");
}

#[tokio::test]
async fn invalid_input_marks_the_column_and_is_a_miss_when_the_tree_is_partial() {
    let (h, obs) = hooks();
    let mut s = cli_session(h, pty());
    let (out, sum) = drive(&mut s, b"show foo\r").await;
    let t = text(&out);
    // Prompt is 12 columns wide, `foo` starts at column 5.
    let want = format!(
        "edge-rtr-01>show foo\n{}^\n% Invalid input detected at '^' marker.\n\n",
        " ".repeat(17)
    );
    assert!(t.contains(&want), "{t:?}");
    assert!(sum.degraded);
    assert!(obs.events().iter().any(|e| matches!(
        e,
        ShellEvent::Miss {
            answered: ResponseSource::Degraded,
            ..
        }
    )));
}

#[tokio::test]
async fn help_and_completion_in_a_session() {
    let (h, _) = hooks();
    let mut s = cli_session(h, pty());
    let (out, _) = drive(&mut s, b"sh\t?\x15sh\tin\t\r").await;
    let t = show(&out);
    // Tab completes `sh` to `show `, `?` lists what may follow and redraws the line.
    assert!(t.contains("edge-rtr-01>show ?\r\n"), "{t:?}");
    assert!(
        t.contains("  version     System hardware and software status\r\n"),
        "{t:?}"
    );
    assert!(
        t.contains("  interfaces  Interface status and configuration\r\n"),
        "{t:?}"
    );
    assert!(t.contains("edge-rtr-01>show "), "{t:?}");
    // After ^U, `sh<TAB>in<TAB>` builds `show interfaces `.
    assert!(
        t.contains("show interfaces \r\nGi0/0 is up, line protocol is up\r\n"),
        "{t:?}"
    );
    assert!(
        t.contains("Gi0/2 is administratively down, line protocol is down\r\n"),
        "{t:?}"
    );
}

#[tokio::test]
async fn enable_with_password_then_running_config_with_honeytokens() {
    let (h, obs) = hooks();
    let mut s = cli_session(h, pty());
    let (out, sum) = drive(
        &mut s,
        b"enable\rwrong\renable\rs3cret\rterminal length 0\rshow running-config\r",
    )
    .await;
    let t = text(&out);
    assert!(
        t.contains("edge-rtr-01>enable\nPassword: \n% Access denied\n"),
        "{t}"
    );
    assert!(!t.contains("wrong"), "the password is not echoed");
    assert!(t.contains("edge-rtr-01#terminal length 0\n"), "{t}");
    assert!(t.contains("hostname edge-rtr-01\n"), "{t}");
    assert!(
        t.contains("enable secret 5 $1$HNY1$enableTOKENvalue000001\n"),
        "{t}"
    );
    assert!(
        t.contains("username admin privilege 15 secret 5 $1$HNY2$adminTOKENvalue0000002\n"),
        "{t}"
    );
    assert!(
        t.contains(
            "interface Gi0/0\n description uplink\n ip address 192.0.2.1 255.255.255.0\n!\n"
        ),
        "{t}"
    );
    assert!(
        t.contains("interface Gi0/2\n no ip address\n shutdown\n!\n"),
        "{t}"
    );
    assert!(t.contains("snmp-server community public RO\n"), "{t}");
    assert!(
        t.contains("ip route 0.0.0.0 0.0.0.0 192.0.2.254\n!\nend\n"),
        "{t}"
    );
    assert!(
        !t.contains("--More--"),
        "paging is off after `terminal length 0`"
    );
    assert!(!sum.degraded);
    let ev = obs.events();
    let creds: Vec<bool> = ev
        .iter()
        .filter_map(|e| match e {
            ShellEvent::Credential { accepted, .. } => Some(*accepted),
            _ => None,
        })
        .collect();
    assert_eq!(creds, vec![false, true]);
    let served: Vec<&str> = ev
        .iter()
        .filter_map(|e| match e {
            ShellEvent::HoneytokenServed { placement, .. } => Some(placement.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(served, vec!["netos.enable_secret", "netos.user.admin"]);
    assert!(
        ev.iter()
            .any(|e| matches!(e, ShellEvent::ModeChanged { to, .. } if to == "priv"))
    );
}

#[tokio::test]
async fn configuration_changes_are_per_session_and_rendered() {
    let (h, obs) = hooks();
    let mut s = cli_session(h, pty());
    let input = b"enable\rs3cret\rconf t\rhostname core-1\rint Gi0/1\rdesc office lan\rno shut\rexit\rsnmp-server community h0ney\rend\rterm len 0\rshow run | include desc|community\r";
    let (out, sum) = drive(&mut s, input).await;
    let t = text(&out);
    assert!(t.contains("Enter configuration commands, one per line.  End with CNTL/Z.\nedge-rtr-01(config)#hostname core-1\ncore-1(config)#"), "{t}");
    assert!(
        t.contains("core-1(config)#int Gi0/1\ncore-1(config-if)#desc office lan\n"),
        "{t}"
    );
    assert!(t.contains("core-1#show run | include desc|community\n description uplink\n description office lan\nsnmp-server community public RO\nsnmp-server community h0ney RO\n"), "{t}");
    let cfg = sum.final_config.expect("config");
    assert_eq!(cfg["hostname"], "core-1");
    assert_eq!(cfg["interfaces"]["Gi0/1"]["description"], "office lan");
    assert_eq!(cfg["interfaces"]["Gi0/1"]["shutdown"], false);
    assert_eq!(cfg["snmp"]["communities"][1], "h0ney");
    let changes = obs
        .events()
        .into_iter()
        .filter(|e| matches!(e, ShellEvent::ConfigChanged { .. }))
        .count();
    assert_eq!(changes, 4);
    // The fixture persona itself is untouched: a new session starts from it again.
    assert_eq!(netos_persona().config["hostname"], "edge-rtr-01");
}

#[tokio::test]
async fn pager_waits_for_a_key() {
    let (h, _) = hooks();
    let mut s = cli_session(h, pty());
    let (out, sum) = drive(&mut s, b"enable\rs3cret\rshow running-config\rq").await;
    let t = show(&out);
    assert!(t.contains(" --More-- "), "{t:?}");
    assert!(
        !t.contains("\r\nend\r\n"),
        "output stopped at the first page"
    );
    assert_eq!(sum.end_reason, Some(EndReason::EndOfInput));
}

#[tokio::test]
async fn not_captured_commands_go_to_the_miss_hook() {
    let (h, obs) = hooks();
    let mut s = cli_session(h, pty());
    let (_, sum) = drive(&mut s, b"ping 192.0.2.9\r").await;
    assert!(sum.degraded);
    assert_eq!(sum.misses, 1);
    assert!(obs.events().iter().any(|e| matches!(
        e,
        ShellEvent::Miss {
            reason: MissReason::NotCaptured,
            ..
        }
    )));
}

#[tokio::test]
async fn suspend_leaves_configuration_mode() {
    let (h, _) = hooks();
    let mut s = cli_session(h, pty());
    let (out, _) = drive(&mut s, b"enable\rs3cret\rconf t\r\x1ashow clock\r").await;
    let t = text(&out);
    assert!(
        t.contains("edge-rtr-01(config)#^Z\nedge-rtr-01#show clock\n"),
        "{t}"
    );
}

#[tokio::test]
async fn exec_without_terminal() {
    let (h, _) = hooks();
    let mut s = cli_session(h, line_mode());
    let r = s.exec(b"show version").await;
    assert!(show(&r.stdout).starts_with("Acme NetOS Software"));
    assert_eq!(r.exit_status, 0);
}

#[tokio::test]
async fn line_mode_reads_lines_without_echo() {
    let (h, _) = hooks();
    let mut s = cli_session(h, line_mode());
    let (out, sum) = drive(&mut s, b"show clock\nexit\n").await;
    let t = show(&out);
    assert!(!t.contains('\r'), "no terminal translation without a PTY");
    assert!(
        !t.contains("edge-rtr-01>"),
        "no prompt without a PTY in this dialect"
    );
    assert!(t.contains(" UTC "), "{t}");
    assert_eq!(sum.commands, 2);
}
