//! Which connections the Golden Lab reference `openssh-10.0p1` took from misbehaving and from
//! many sources, replayed against [`Admission`] with the captured persona's policy.
//!
//! The capture and the script that made it are in
//! `tests/fixtures/captured-openssh-10.0p1/` (see PROVENANCE.md there). The reference counts
//! penalties in whole seconds of a clock whose phase the capture does not know, so each
//! experiment is replayed at ten phases and one of them has to give every verdict.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use rsh_proto_ssh::SshPersona;
use rsh_proto_ssh::admission::{Admission, AdmissionPolicy, Outcome, Refused, Ticket};
use serde_json::Value;

const PERSONA: &str = include_str!("fixtures/captured-openssh-10.0p1/persona.yaml");
const CAPTURE: &str = include_str!("fixtures/captured-openssh-10.0p1/penalty-captures.jsonl");

fn policy() -> AdmissionPolicy {
    let persona: SshPersona = serde_yaml_ng::from_str(PERSONA).expect("captured persona");
    persona.validate().expect("valid persona");
    persona.admission.expect("an admission policy")
}

/// The lines of each experiment of the capture, by its name.
fn experiments() -> Vec<(String, Vec<Value>)> {
    let mut out: Vec<(String, Vec<Value>)> = Vec::new();
    for line in CAPTURE.lines() {
        let line: Value = serde_json::from_str(line).expect("JSON line");
        match line.get("experiment").and_then(Value::as_str) {
            Some(name) => out.push((name.to_owned(), Vec::new())),
            None => out.last_mut().expect("a name first").1.push(line),
        }
    }
    out
}

fn experiment(name: &str) -> Vec<Value> {
    experiments()
        .into_iter()
        .find(|(n, _)| n == name)
        .unwrap_or_else(|| panic!("no experiment {name}"))
        .1
}

fn source(line: &Value) -> IpAddr {
    let host = line["src"].as_u64().expect("source");
    IpAddr::V4(Ipv4Addr::new(192, 0, 2, u8::try_from(host).expect("host")))
}

struct Replay {
    admission: Admission,
    phase: f64,
}

impl Replay {
    fn new(phase: f64) -> Self {
        let mut policy = policy();
        // The experiments are one source at a time: `MaxStartups` is replayed by itself.
        policy.max_startups = None;
        Self {
            admission: Admission::new(policy).expect("policy"),
            phase,
        }
    }

    fn at(&self, t: f64) -> Duration {
        Duration::from_secs_f64(t + self.phase)
    }

    fn connect(&mut self, t: f64, source: IpAddr) -> Result<Ticket, Refused> {
        let at = self.at(t);
        self.admission.connect(at, source, 0)
    }

    fn end(&mut self, t: f64, ticket: Ticket, outcome: Outcome) {
        let at = self.at(t);
        self.admission.ended(at, ticket, outcome);
    }
}

/// How a connection of an experiment's `kind` ends.
fn outcome(kind: Option<&str>) -> Outcome {
    match kind {
        Some("password-wrong" | "publickey-unknown" | "password-nouser") => Outcome::AuthFailed,
        Some("password-right") => Outcome::Authenticated,
        // `none`, a key for no account and a password change reach no check; the others only
        // connect.
        Some("none" | "kex-only" | "publickey-nouser" | "password-change") | None => {
            Outcome::NoAuth
        }
        Some(other) => panic!("unknown kind {other}"),
    }
}

/// Replays one experiment at `phase`; `Err` says which line came out otherwise.
fn replay(lines: &[Value], phase: f64) -> Result<(), String> {
    let mut r = Replay::new(phase);
    // When the previous connection ended: the next one starts then.
    let mut previous = 0.0f64;
    // Connections held open (the grace experiment).
    let mut held: Vec<(u64, Ticket)> = Vec::new();
    for line in lines {
        let t = line["t"].as_f64().expect("time");
        let wrong = |what: &str| Err(format!("{what}: {line}"));
        if !line["closed_after"].is_null() {
            let n = line["n"].as_u64().expect("n");
            let at = held.iter().position(|(m, _)| *m == n).expect("held");
            let (_, ticket) = held.remove(at);
            r.end(t, ticket, Outcome::GraceExceeded);
        } else if let Some(after) = line["expired_after"].as_f64() {
            // Probes every half second, or second, until one is admitted.
            let start = t - after;
            let mut now = start;
            let admitted = loop {
                if let Ok(ticket) = r.connect(now, source(line)) {
                    r.end(now, ticket, Outcome::NoAuth);
                    break now - start;
                }
                now += 0.5;
                if now - start > 700.0 {
                    return wrong("never admitted again");
                }
            };
            if (admitted - after).abs() > 1.5 {
                return wrong(&format!("admitted after {admitted:.1} s"));
            }
        } else if let Some(other) = line["other_address"].as_str().or(line["other"].as_str()) {
            let peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 250));
            match (r.connect(t, peer), other) {
                (Ok(ticket), "admitted") => r.end(t, ticket, Outcome::NoAuth),
                _ => return wrong("another address"),
            }
        } else if let Some(verdict) = line["after"].as_str() {
            match (r.connect(t, source(line)), verdict) {
                (Err(Refused::Penalty), "refused") => {}
                (Ok(ticket), "admitted") => r.end(t, ticket, Outcome::NoAuth),
                _ => return wrong("after the held connections"),
            }
        } else if let Some(success) = line["success"].as_str() {
            match (r.connect(previous, source(line)), success) {
                (Ok(mut ticket), "admitted") => {
                    r.admission.authenticated(&mut ticket);
                    r.end(t, ticket, Outcome::Authenticated);
                }
                _ => return wrong("the successful login"),
            }
        } else {
            let verdict = line["result"].as_str().expect("result");
            let kind = line["kind"].as_str();
            // The connections of the grace experiments stay open until a later line says
            // how long the server let them.
            let stays = kind.is_none()
                && lines
                    .iter()
                    .any(|l| !l["closed_after"].is_null() && l["n"] == line["n"]);
            let at = if verdict == "refused" { t } else { previous };
            match (r.connect(at, source(line)), verdict) {
                (Ok(ticket), "admitted") if stays => {
                    held.push((line["n"].as_u64().expect("n"), ticket));
                }
                (Ok(ticket), "admitted") => r.end(t, ticket, outcome(kind)),
                (Err(Refused::Penalty), "refused") => {}
                (got, _) => return wrong(&format!("got {:?}", got.map(|_| "admitted"))),
            }
        }
        previous = t;
    }
    Ok(())
}

#[test]
fn penalties_match_the_reference() {
    let mut replayed = 0;
    for name in [
        "authfail",
        "noauth",
        "none-only",
        "publickey",
        "banner-only",
        "success",
        "grace-parallel",
        "grace",
        "publickey-nouser",
        "password-nouser",
        "password-change",
    ] {
        let lines = experiment(name);
        let mut failures = Vec::new();
        let explained = (0..10).any(|tenth| {
            replay(&lines, f64::from(tenth) / 10.0)
                .map_err(|e| failures.push(e))
                .is_ok()
        });
        assert!(explained, "{name} at no phase: {failures:#?}");
        replayed += lines.len();
    }
    assert!(replayed >= 178, "{replayed} lines");
}

/// The refused connection is sent the reference's line.
#[test]
fn the_refusal_is_the_reference_line() {
    let refused: Vec<String> = experiments()
        .iter()
        .flat_map(|(_, lines)| lines)
        .filter(|l| l["result"] == "refused" && l["data"].as_str().is_some_and(|d| !d.is_empty()))
        .map(|l| l["data"].as_str().unwrap_or_default().to_owned())
        .collect();
    assert!(refused.len() >= 6);
    let admission = Admission::new(policy()).expect("policy");
    for line in refused {
        assert_eq!(line.as_bytes(), admission.refusal());
    }
}

/// A small deterministic generator for the draws.
fn draws(mut state: u64) -> impl FnMut() -> u32 {
    move || {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        u32::try_from(state >> 33).unwrap_or(0)
    }
}

/// `MaxStartups`: eight times 110 connections that all stay open, from 110 sources.
#[test]
fn max_startups_match_the_reference() {
    let held: Vec<(usize, Vec<bool>)> = experiment("maxstartups")
        .iter()
        .filter(|l| !l["trial"].is_null())
        .map(|l| {
            let outcomes = l["outcomes"].as_str().expect("outcomes");
            let admitted = outcomes.chars().map(|c| c == '1').collect();
            (l["held"].as_u64().expect("held") as usize, admitted)
        })
        .collect();
    assert_eq!(held.len(), 8);
    let begin = policy().max_startups.expect("max_startups").begin as usize;
    for (count, admitted) in &held {
        assert_eq!(admitted.len(), 110);
        assert_eq!(admitted.iter().filter(|a| **a).count(), *count);
        // None is refused before `begin` are starting up.
        assert!(admitted.iter().take(begin).all(|a| *a));
    }
    // How many of 110 the model holds, over many trials.
    let mut draw = draws(1);
    let model: Vec<f64> = (0..4000)
        .map(|_| {
            let mut a = Admission::new(policy()).expect("policy");
            let tickets: Vec<Ticket> = (0..110u8)
                .filter_map(|host| {
                    let peer = IpAddr::V4(Ipv4Addr::new(198, 51, 100, host));
                    a.connect(Duration::ZERO, peer, draw()).ok()
                })
                .collect();
            tickets.len() as f64
        })
        .collect();
    let mean = model.iter().sum::<f64>() / model.len() as f64;
    let variance = model.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / model.len() as f64;
    let captured = held.iter().map(|(n, _)| *n as f64).sum::<f64>() / held.len() as f64;
    // Three standard errors of the mean of eight.
    let allowed = 3.0 * (variance / held.len() as f64).sqrt();
    assert!(
        (captured - mean).abs() < allowed,
        "the reference held {captured}, the model {mean:.1} +- {allowed:.1}"
    );
}

/// Authenticated connections are not starting up: after twelve of them, ten more are all
/// taken.
#[test]
fn authenticated_connections_free_their_place() {
    let lines = experiment("authed-frees");
    assert_eq!(lines[0]["authenticated"], 12);
    assert_eq!(lines[1]["pending_after_authenticated"], "1111111111");
    let mut a = Admission::new(policy()).expect("policy");
    let peer = |n: u8| IpAddr::V4(Ipv4Addr::new(203, 0, 113, n));
    // Each logs in before the next connects, so none finds anybody starting up, whatever is
    // drawn.
    let mut authenticated: Vec<Ticket> = (0..12)
        .map(|n| {
            let mut t = a.connect(Duration::ZERO, peer(n), 0).expect("admitted");
            a.authenticated(&mut t);
            t
        })
        .collect();
    assert_eq!(a.starting(), 0);
    let more: Vec<Ticket> = (20..30)
        .map(|n| a.connect(Duration::ZERO, peer(n), 0).expect("admitted"))
        .collect();
    for t in authenticated.drain(..).chain(more) {
        a.ended(Duration::ZERO, t, Outcome::Authenticated);
    }
}
