//! Synthetic events derived from rsh-core's per-dataset samples, with varied values so that
//! filters and aggregations have something to discriminate.
#![allow(dead_code)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use rsh_core::Timestamp;
use rsh_core::event::{Endpoint, Event, Url, User};

use crate::core_samples;

/// Strings an attacker could send, used in events and in every filter position.
pub const HOSTILE: &[&str] = &[
    "'",
    "''",
    "\\",
    "\\'",
    "' OR 1=1 --",
    "'; DROP TABLE events; --",
    "`events`",
    "{p0:String}",
    "{p999:UInt8}",
    "%",
    "_",
    "%_%\\%",
    "\t\n\r",
    "a\0b",
    "\u{202e}gnp.exe",
    "日本語のパス",
    "$(id)",
    "<script>alert(1)</script>",
    "../../etc/passwd",
    "\\N",
    "NULL",
    "\u{feff}",
    "",
];

/// The rsh-core samples (one per dataset), each given a distinct id.
pub fn samples() -> Vec<Event> {
    core_samples::sample_events()
        .into_iter()
        .enumerate()
        .map(|(i, mut e)| {
            e.event.id = Some(format!("sample-{i:03}"));
            e
        })
        .collect()
}

fn source_ip(i: usize) -> IpAddr {
    let n = (i % 61) as u8;
    if n.is_multiple_of(7) {
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, u16::from(n), 0, 0, 0, 1))
    } else {
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, n))
    }
}

const USERS: &[&str] = &[
    "root",
    "admin",
    "Administrator",
    "oracle",
    "ubnt",
    "pi",
    "test",
];
const PATHS: &[&str] = &[
    "/remote/login",
    "/cgi-bin/luci",
    "/.env",
    "/wp-login.php",
    "/api/v1/../../etc/passwd",
    "/owa/auth/logon.aspx",
];

/// `n` events starting at `start`, `step_ms` apart, cycling through the samples. Events whose
/// index is a multiple of 11 have no id (the store derives a content key).
pub fn events(n: usize, start: Timestamp, step_ms: i64, salt: &str) -> Vec<Event> {
    let templates = samples();
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let Some(t) = templates.get(i % templates.len()) else {
            break;
        };
        let mut e = t.clone();
        let offset = i64::try_from(i).unwrap_or(0).saturating_mul(step_ms);
        e.timestamp = Timestamp::from_unix_millis(start.unix_millis().saturating_add(offset))
            .unwrap_or(start);
        e.event.id = if i % 11 == 0 {
            None
        } else {
            Some(format!("{salt}-{i:07}"))
        };
        let src = e.source.get_or_insert_with(Endpoint::default);
        src.ip = Some(source_ip(i));
        src.port = Some(u16::try_from(1024 + (i % 50_000)).unwrap_or(1024));
        if i % 5 == 0 {
            e.user = Some(User {
                name: Some(USERS[i % USERS.len()].to_owned()),
                ..Default::default()
            });
        }
        if i % 3 == 0 {
            let path = PATHS[i % PATHS.len()];
            e.url = Some(Url {
                original: Some(format!("https://fw-edge-02.example{path}?n={i}")),
                path: Some(path.to_owned()),
                ..Default::default()
            });
        }
        if i % 13 == 0 {
            e.rshoney.novelty = Some((i % 100) as f64 / 100.0);
        }
        if i % 17 == 0 {
            e.rshoney.novelty = None;
        }
        out.push(e);
    }
    out
}

/// Events whose free-text fields carry the hostile strings.
pub fn hostile_events(start: Timestamp) -> Vec<Event> {
    let templates = samples();
    HOSTILE
        .iter()
        .enumerate()
        .filter_map(|(i, s)| {
            let mut e = templates.get(i % templates.len())?.clone();
            e.timestamp =
                Timestamp::from_unix_millis(start.unix_millis().saturating_add(i as i64))?;
            e.event.id = Some(format!("hostile-{i:03}"));
            e.user = Some(User {
                name: Some((*s).to_owned()),
                ..Default::default()
            });
            e.url = Some(Url {
                original: Some(format!("http://x/{s}")),
                path: Some((*s).to_owned()),
                ..Default::default()
            });
            Some(e)
        })
        .collect()
}
