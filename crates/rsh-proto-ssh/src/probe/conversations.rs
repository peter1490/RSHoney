//! Conversations about the corners of the protocol: user names with a style, a CLOSE while
//! the command runs, messages during a re-key, data beyond the window, socket forwards and
//! how a session ends when its output is held back by the window.

use std::time::Duration;

use super::{
    LONG, Probe, ProbeConfig, SHORT, Scenario, ScenarioParams, ask_global, authed, build,
    finish_channel, msg, open_numbered, open_session, probe_user_key,
};
use crate::wire::{Reader, Writer};

/// Longer than the longest `sleep` the scenarios run.
const AFTER_SLEEP: Duration = Duration::from_millis(3500);

/// Sends `exec` and waits for the answer to it.
async fn exec(p: &mut Probe, c: u32, command: &str) {
    let _ = p.send(&build::exec(c, command)).await;
    let _ = p
        .recv_until(&[msg::CHANNEL_SUCCESS, msg::CHANNEL_FAILURE], LONG)
        .await;
}

/// Opens a session channel (number `peer` here) with this window and packet size.
async fn open_windowed(p: &mut Probe, peer: u32, window: u32) -> Option<u32> {
    let open = build::open_session(peer, window, 32_768);
    p.send(&open).await.ok()?;
    let conf = p
        .recv_until(
            &[msg::CHANNEL_OPEN_CONFIRMATION, msg::CHANNEL_OPEN_FAILURE],
            LONG,
        )
        .await?;
    if conf.first() != Some(&msg::CHANNEL_OPEN_CONFIRMATION) {
        return None;
    }
    let mut r = Reader::new(conf.get(1..).unwrap_or(&[]));
    let _ = r.u32();
    r.u32().ok()
}

fn window_adjust(c: u32, bytes: u32) -> Vec<u8> {
    let mut w = Writer::message(msg::CHANNEL_WINDOW_ADJUST);
    w.u32(c).u32(bytes);
    w.into_vec()
}

/// A right password under `user`, then one command on a session: what the name gets.
async fn login_as(p: &mut Probe, a: &ScenarioParams, user: &str) {
    if p.handshake().await.is_err() || !p.userauth_service().await {
        return;
    }
    let reply = p
        .userauth(&build::auth_password(user, "ssh-connection", &a.password))
        .await;
    if reply.as_ref().and_then(|r| r.first()) != Some(&msg::USERAUTH_SUCCESS) {
        p.recv_idle(SHORT, LONG).await;
        return;
    }
    p.recv_idle(SHORT, LONG).await;
    if let Some(c) = open_session(p).await {
        let _ = p.send(&build::exec(c, "echo hi")).await;
        finish_channel(p, c).await;
    }
}

/// Two password attempts on one connection.
async fn two_attempts(p: &mut Probe, first: (&str, &str), second: (&str, &str)) {
    if p.handshake().await.is_err() || !p.userauth_service().await {
        return;
    }
    for (user, password) in [first, second] {
        if p.userauth(&build::auth_password(user, "ssh-connection", password))
            .await
            .is_none()
        {
            break;
        }
    }
    p.recv_idle(SHORT, LONG).await;
}

/// A session running `command`, then the client's CLOSE, then whatever comes.
async fn close_on(p: &mut Probe, a: &ScenarioParams, command: &str, eof_first: bool) {
    if !authed(p, a).await {
        return;
    }
    let Some(c) = open_session(p).await else {
        return;
    };
    exec(p, c, command).await;
    if eof_first {
        let _ = p.send(&build::eof(c)).await;
    }
    let _ = p.send(&build::close(c)).await;
    p.recv_idle(AFTER_SLEEP, LONG).await;
}

/// `subsystem sftp`, its version exchange, then the client's CLOSE.
async fn close_sftp(p: &mut Probe, a: &ScenarioParams, eof_first: bool) {
    if !authed(p, a).await {
        return;
    }
    let Some(c) = open_session(p).await else {
        return;
    };
    let _ = p.send(&build::subsystem(c, "sftp")).await;
    let _ = p
        .recv_until(&[msg::CHANNEL_SUCCESS, msg::CHANNEL_FAILURE], LONG)
        .await;
    // SSH_FXP_INIT, version 3.
    let _ = p.send(&build::data(c, &[0, 0, 0, 5, 1, 0, 0, 0, 3])).await;
    let _ = p.recv_until(&[msg::CHANNEL_DATA], LONG).await;
    if eof_first {
        let _ = p.send(&build::eof(c)).await;
    }
    let _ = p.send(&build::close(c)).await;
    p.recv_idle(AFTER_SLEEP, LONG).await;
}

/// A command whose output does not fit in `window`; after a pause, `then`.
async fn held_back(p: &mut Probe, a: &ScenarioParams, window: u32, then: fn(u32) -> Vec<u8>) {
    if !authed(p, a).await {
        return;
    }
    let Some(c) = open_windowed(p, 7, window).await else {
        return;
    };
    exec(p, c, "echo 0123456789abcdef").await;
    p.recv_idle(Duration::from_millis(1500), LONG).await;
    let _ = p.send(&then(c)).await;
    p.recv_idle(Duration::from_millis(1500), LONG).await;
}

/// The client's KEXINIT with something changed, sent in the open, then the end.
async fn rekey_with(p: &mut Probe, change: fn(&mut ProbeConfig)) {
    let saved = p.config.clone();
    change(&mut p.config);
    let kexinit = p.client_kexinit(false);
    p.config = saved;
    let _ = p.send(&kexinit).await;
    p.expect_close(Duration::from_secs(5)).await;
}

/// A re-key whose key-exchange message is preceded by `messages`.
async fn rekey_around(p: &mut Probe, messages: Vec<Vec<u8>>) {
    p.during_kex = messages;
    if p.rekey().await.is_ok() {
        p.recv_idle(Duration::from_millis(1500), LONG).await;
    }
}

fn path_request(name: &str, path: &str) -> Vec<u8> {
    let mut w = Writer::new();
    w.str(path);
    build::global_request(name, true, w.as_slice())
}

fn forward_path(path: &str) -> Vec<u8> {
    path_request("streamlocal-forward@openssh.com", path)
}

fn cancel_path(path: &str) -> Vec<u8> {
    path_request("cancel-streamlocal-forward@openssh.com", path)
}

/// A path of its own for this run: a socket file stays behind on the server.
fn unique_path(p: &Probe, stem: &str) -> String {
    let mut unique = [0u8; 6];
    p.env.fill_random(&mut unique);
    let mut hex = String::new();
    for b in unique {
        hex.push_str(&format!("{b:02x}"));
    }
    format!("/tmp/rsh-{stem}-{hex}.sock")
}

/// Socket forwards of these paths in turn.
async fn forward_each(p: &mut Probe, a: &ScenarioParams, paths: &[&str]) {
    if !authed(p, a).await {
        return;
    }
    for path in paths {
        ask_global(p, &forward_path(path)).await;
    }
    open_numbered(p, 7).await;
}

fn direct_streamlocal(id: u32, path: &str) -> Vec<u8> {
    let mut w = Writer::message(msg::CHANNEL_OPEN);
    w.str("direct-streamlocal@openssh.com")
        .u32(id)
        .u32(2_097_152)
        .u32(32_768)
        .str(path)
        .str("")
        .u32(0);
    w.into_vec()
}

async fn direct_open(p: &mut Probe, a: &ScenarioParams, path: &str) {
    if !authed(p, a).await {
        return;
    }
    let _ = p.send(&direct_streamlocal(5, path)).await;
    p.recv_idle(SHORT, LONG).await;
    open_numbered(p, 7).await;
}

/// `total` bytes of channel data in packets of 32 KiB, ignoring the window.
async fn flood(p: &mut Probe, c: u32, total: usize) {
    let block = vec![b'x'; 32_768];
    let mut left = total;
    while left > 0 {
        let n = left.min(block.len());
        let data = build::data(c, block.get(..n).unwrap_or(&[]));
        if p.send(&data).await.is_err() {
            break;
        }
        left -= n;
    }
}

/// A session whose command does not read, flooded with `total` bytes, then a keepalive.
async fn over_window(p: &mut Probe, a: &ScenarioParams, total: usize) {
    if !authed(p, a).await {
        return;
    }
    let Some(c) = open_session(p).await else {
        return;
    };
    exec(p, c, "sleep 3").await;
    flood(p, c, total).await;
    p.recv_idle(Duration::from_millis(1000), LONG).await;
    ask_global(
        p,
        &build::global_request("keepalive@openssh.com", true, &[]),
    )
    .await;
}

fn name_of(a: &ScenarioParams, tail: &str) -> String {
    format!("{}{tail}", a.user)
}

/// A publickey request naming `user`, whose signature is over a message naming `signed_as`.
fn signed_as(p: &Probe, user: &str, signed_as: &str) -> Vec<u8> {
    let key = probe_user_key();
    let sid = p.session_id().unwrap_or_default().to_vec();
    let mut data = Writer::new();
    data.string(&sid)
        .u8(msg::USERAUTH_REQUEST)
        .str(signed_as)
        .str("ssh-connection")
        .str("publickey")
        .bool(true)
        .str("ssh-ed25519")
        .string(key.public_blob());
    let sig = key
        .sign("ssh-ed25519", data.as_slice(), p.env.as_ref())
        .unwrap_or_default();
    let mut w = Writer::message(msg::USERAUTH_REQUEST);
    w.str(user)
        .str("ssh-connection")
        .str("publickey")
        .bool(true)
        .str("ssh-ed25519")
        .string(key.public_blob())
        .string(&sig);
    w.into_vec()
}

/// One signed publickey request, named and signed as given.
async fn publickey_as(p: &mut Probe, user: &str, message_user: &str) {
    if p.handshake().await.is_err() || !p.userauth_service().await {
        return;
    }
    let request = signed_as(p, user, message_user);
    p.userauth(&request).await;
    p.recv_idle(SHORT, LONG).await;
}

/// A session running `command`, the client's CLOSE, a wait past the program's next write,
/// then another session: which number it gets says whether the first one's is free.
async fn close_then_open(p: &mut Probe, a: &ScenarioParams, command: &str) {
    if !authed(p, a).await {
        return;
    }
    let Some(c) = open_session(p).await else {
        return;
    };
    exec(p, c, command).await;
    let _ = p.send(&build::close(c)).await;
    p.recv_idle(Duration::from_millis(2000), LONG).await;
    open_numbered(p, 9).await;
}

/// A session command whose output fills `window` exactly, then a byte of window at a time.
async fn used_up(p: &mut Probe, a: &ScenarioParams, window: u32, command: &str, adjusts: &[u32]) {
    if !authed(p, a).await {
        return;
    }
    let Some(c) = open_windowed(p, 7, window).await else {
        return;
    };
    exec(p, c, command).await;
    p.recv_idle(Duration::from_millis(1500), LONG).await;
    for n in adjusts {
        let _ = p.send(&window_adjust(c, *n)).await;
        p.recv_idle(Duration::from_millis(1500), LONG).await;
    }
}

/// The window of a session whose command does not read, filled exactly: 2 MiB, then the
/// 64 KiB the server grants once it has moved them into the program's input pipe.
async fn fill_window(p: &mut Probe, a: &ScenarioParams) -> Option<u32> {
    if !authed(p, a).await {
        return None;
    }
    let c = open_session(p).await?;
    exec(p, c, "sleep 3").await;
    flood(p, c, 2_097_152).await;
    p.recv_idle(Duration::from_millis(500), LONG).await;
    flood(p, c, 65_536).await;
    p.recv_idle(Duration::from_millis(500), LONG).await;
    Some(c)
}

/// Whether the connection is still there.
async fn still_there(p: &mut Probe) {
    p.recv_idle(Duration::from_millis(500), LONG).await;
    ask_global(
        p,
        &build::global_request("keepalive@openssh.com", true, &[]),
    )
    .await;
}

/// The server's channel number in an open confirmation or in a channel it opened.
fn number_at(m: Option<&Vec<u8>>, after_type: bool) -> Option<u32> {
    let m = m?;
    let mut r = Reader::new(m.get(1..).unwrap_or(&[]));
    if after_type {
        r.string().ok()?;
    } else {
        r.u32().ok()?;
    }
    r.u32().ok()
}

/// A socket forward, then a `direct-streamlocal` open of `open_as` of its path; the
/// forwarded open the server makes back is returned.
async fn loop_back(p: &mut Probe, path: &str, open_as: &str) -> Option<u32> {
    ask_global(p, &forward_path(path)).await;
    let _ = p.send(&direct_streamlocal(5, open_as)).await;
    let opened = p.recv_until(&[msg::CHANNEL_OPEN], LONG).await;
    number_at(opened.as_ref(), true)
}

/// Kerberos 5 (1.2.840.113554.1.2.2), SPNEGO (1.3.6.1.5.5.2) and an identifier of nothing,
/// DER with their tag and length.
const KRB5: &[u8] = &[6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 1, 2, 2];
const SPNEGO: &[u8] = &[6, 6, 0x2b, 6, 1, 5, 5, 2];
const NO_MECHANISM: &[u8] = &[6, 3, 0x2a, 3, 4];

/// A `gssapi-with-mic` request listing `mechanisms`.
fn gssapi(user: &str, mechanisms: &[&[u8]]) -> Vec<u8> {
    let mut w = Writer::message(msg::USERAUTH_REQUEST);
    w.str(user)
        .str("ssh-connection")
        .str("gssapi-with-mic")
        .u32(u32::try_from(mechanisms.len()).unwrap_or(0));
    for m in mechanisms {
        w.string(m);
    }
    w.into_vec()
}

/// The none request, these `gssapi-with-mic` requests, then the right password.
async fn gssapi_then_password(p: &mut Probe, a: &ScenarioParams, lists: Vec<Vec<&'static [u8]>>) {
    if p.handshake().await.is_err() || !p.userauth_service().await {
        return;
    }
    p.userauth(&build::auth_none(&a.user, "ssh-connection"))
        .await;
    for list in lists {
        if p.userauth(&gssapi(&a.user, &list)).await.is_none() {
            return;
        }
    }
    p.userauth(&build::auth_password(
        &a.user,
        "ssh-connection",
        &a.password,
    ))
    .await;
    p.recv_idle(SHORT, LONG).await;
}

/// A message of the authentication method range that no exchange asked for, `after` the
/// `none` request or before any request, then an IGNORE to see whether the server is there.
async fn stray(p: &mut Probe, a: &ScenarioParams, kind: u8, after: bool) {
    if p.handshake().await.is_err() || !p.userauth_service().await {
        return;
    }
    if after {
        p.userauth(&build::auth_none(&a.user, "ssh-connection"))
            .await;
    }
    let mut w = Writer::message(kind);
    w.u32(0);
    let _ = p.send(&w.into_vec()).await;
    p.recv_idle(SHORT, LONG).await;
    if after {
        return;
    }
    p.userauth(&build::auth_none(&a.user, "ssh-connection"))
        .await;
}

/// The conversations of this module.
pub(super) fn scenarios() -> Vec<Scenario> {
    vec![
        scenario!(
            "stray-method-60",
            "Message 60 after a request that left no exchange open",
            |p, a| {
                stray(p, a, 60, true).await;
            }
        ),
        scenario!(
            "stray-method-61",
            "Message 61 after a request that left no exchange open",
            |p, a| {
                stray(p, a, 61, true).await;
            }
        ),
        scenario!(
            "stray-method-63",
            "Message 63 after a request that left no exchange open",
            |p, a| {
                stray(p, a, 63, true).await;
            }
        ),
        scenario!(
            "stray-method-66",
            "Message 66 after a request that left no exchange open",
            |p, a| {
                stray(p, a, 66, true).await;
            }
        ),
        scenario!(
            "stray-method-79",
            "Message 79 after a request that left no exchange open",
            |p, a| {
                stray(p, a, 79, true).await;
            }
        ),
        scenario!(
            "stray-method-80",
            "Message 80 before authentication",
            |p, a| {
                stray(p, a, 80, true).await;
            }
        ),
        scenario!(
            "stray-method-61-first",
            "Message 61 before any authentication request",
            |p, a| {
                stray(p, a, 61, false).await;
            }
        ),
        scenario!(
            "user-style-password",
            "The right password under user:style",
            |p, a| {
                let user = name_of(a, ":x");
                login_as(p, a, &user).await;
            }
        ),
        scenario!(
            "user-role-password",
            "The right password under user/role",
            |p, a| {
                let user = name_of(a, "/x");
                login_as(p, a, &user).await;
            }
        ),
        scenario!(
            "user-style-empty",
            "The right password under user: with nothing after the colon",
            |p, a| {
                let user = name_of(a, ":");
                login_as(p, a, &user).await;
            }
        ),
        scenario!(
            "user-style-then-plain",
            "A wrong password under user:x, then the right one under user",
            |p, a| {
                let styled = name_of(a, ":x");
                two_attempts(p, (&styled, "wrong-Pass-1"), (&a.user, &a.password)).await;
            }
        ),
        scenario!(
            "user-plain-then-style",
            "A wrong password under user, then the right one under user:x",
            |p, a| {
                let styled = name_of(a, ":x");
                two_attempts(p, (&a.user, "wrong-Pass-1"), (&styled, &a.password)).await;
            }
        ),
        scenario!(
            "user-style-other-user",
            "A wrong password under user:x, then another user under other:x",
            |p, a| {
                let styled = name_of(a, ":x");
                let other = format!("{}:y", a.other_user);
                two_attempts(p, (&styled, "wrong-Pass-1"), (&other, "wrong-Pass-2")).await;
            }
        ),
        scenario!(
            "user-style-no-name",
            "A style with no name before it",
            |p, a| {
                if p.handshake().await.is_ok() && p.userauth_service().await {
                    p.userauth(&build::auth_password(":x", "ssh-connection", &a.password))
                        .await;
                    p.recv_idle(SHORT, LONG).await;
                }
            }
        ),
        scenario!(
            "user-style-unknown",
            "A style on a user that does not exist",
            |p, a| {
                if p.handshake().await.is_ok() && p.userauth_service().await {
                    let user = format!("{}:x", a.unknown_user);
                    p.userauth(&build::auth_password(
                        &user,
                        "ssh-connection",
                        "wrong-Pass-1",
                    ))
                    .await;
                    p.recv_idle(SHORT, LONG).await;
                }
            }
        ),
        scenario!(
            "user-style-publickey",
            "A signature by an authorized key under user:x, the same name signed",
            |p, a| {
                let user = name_of(a, ":x");
                publickey_as(p, &user, &user).await;
            }
        ),
        scenario!(
            "user-style-publickey-bare",
            "A signature by an authorized key under user:x, the bare name signed",
            |p, a| {
                let user = name_of(a, ":x");
                publickey_as(p, &user, &a.user).await;
            }
        ),
        scenario!(
            "user-role-publickey",
            "A signature by an authorized key under user/x, the same name signed",
            |p, a| {
                let user = name_of(a, "/x");
                publickey_as(p, &user, &user).await;
            }
        ),
        scenario!(
            "user-role-publickey-bare",
            "A signature by an authorized key under user/x, the bare name signed",
            |p, a| {
                let user = name_of(a, "/x");
                publickey_as(p, &user, &a.user).await;
            }
        ),
        scenario!(
            "user-style-publickey-empty",
            "A signature by an authorized key under user: with nothing after",
            |p, a| {
                let user = name_of(a, ":");
                publickey_as(p, &user, &user).await;
            }
        ),
        scenario!(
            "user-style-publickey-second",
            "A wrong password under user:x, then a key signed for user:y",
            |p, a| {
                if p.handshake().await.is_err() || !p.userauth_service().await {
                    return;
                }
                let first = name_of(a, ":x");
                p.userauth(&build::auth_password(
                    &first,
                    "ssh-connection",
                    "wrong-Pass-1",
                ))
                .await;
                let second = name_of(a, ":y");
                for signed in [second.clone(), name_of(a, ":x")] {
                    let request = signed_as(p, &second, &signed);
                    p.userauth(&request).await;
                }
                p.recv_idle(SHORT, LONG).await;
            }
        ),
        scenario!(
            "gssapi-methods",
            "What a none request is answered where GSSAPI may be on",
            |p, a| {
                gssapi_then_password(p, a, Vec::new()).await;
            }
        ),
        scenario!(
            "gssapi-unsupported",
            "Mechanisms the server lacks, eight times, then the password",
            |p, a| {
                gssapi_then_password(p, a, vec![vec![NO_MECHANISM]; 8]).await;
            }
        ),
        scenario!(
            "gssapi-spnego",
            "SPNEGO alone, eight times, then the password",
            |p, a| {
                gssapi_then_password(p, a, vec![vec![SPNEGO]; 8]).await;
            }
        ),
        scenario!(
            "gssapi-no-mechanisms",
            "No mechanism at all, eight times",
            |p, a| {
                gssapi_then_password(p, a, vec![Vec::new(); 8]).await;
            }
        ),
        scenario!(
            "gssapi-malformed-oid",
            "A mechanism that is no identifier, eight times",
            |p, a| {
                gssapi_then_password(p, a, vec![vec![&[1, 2, 3][..]]; 8]).await;
            }
        ),
        scenario!(
            "gssapi-many-mechanisms",
            "Sixty-five mechanisms, eight times",
            |p, a| {
                gssapi_then_password(p, a, vec![vec![NO_MECHANISM; 65]; 8]).await;
            }
        ),
        scenario!(
            "gssapi-krb5",
            "Kerberos behind another mechanism, then a request in its place",
            |p, a| {
                gssapi_then_password(p, a, vec![vec![NO_MECHANISM, KRB5]; 3]).await;
            }
        ),
        scenario!(
            "gssapi-unknown-user",
            "Kerberos for a user who does not exist",
            |p, a| {
                if p.handshake().await.is_ok() && p.userauth_service().await {
                    p.userauth(&gssapi(&a.unknown_user, &[KRB5])).await;
                    p.recv_idle(SHORT, LONG).await;
                }
            }
        ),
        scenario!(
            "gssapi-bad-token",
            "Kerberos, then a token that is none",
            |p, a| {
                if p.handshake().await.is_ok() && p.userauth_service().await {
                    p.userauth(&gssapi(&a.user, &[KRB5])).await;
                    let mut w = Writer::message(msg::USERAUTH_INFO_RESPONSE);
                    w.str("no token");
                    p.userauth(&w.into_vec()).await;
                    p.recv_idle(SHORT, LONG).await;
                }
            }
        ),
        scenario!(
            "close-while-sleeping",
            "CLOSE while a command sleeps",
            |p, a| {
                close_on(p, a, "sleep 2", false).await;
            }
        ),
        scenario!(
            "close-while-reading",
            "CLOSE while a command reads its input",
            |p, a| {
                close_on(p, a, "cat", false).await;
            }
        ),
        scenario!(
            "eof-close-while-reading",
            "EOF and CLOSE together while a command reads its input",
            |p, a| {
                close_on(p, a, "cat", true).await;
            }
        ),
        scenario!(
            "eof-close-while-sleeping",
            "EOF and CLOSE together while a command sleeps",
            |p, a| {
                close_on(p, a, "sleep 2", true).await;
            }
        ),
        scenario!(
            "close-while-shell",
            "CLOSE while a shell without a terminal runs",
            |p, a| {
                if !authed(p, a).await {
                    return;
                }
                let Some(c) = open_session(p).await else {
                    return;
                };
                let _ = p.send(&build::channel_request(c, "shell", true, &[])).await;
                let _ = p
                    .recv_until(&[msg::CHANNEL_SUCCESS, msg::CHANNEL_FAILURE], LONG)
                    .await;
                p.recv_idle(SHORT, LONG).await;
                let _ = p.send(&build::close(c)).await;
                p.recv_idle(AFTER_SLEEP, LONG).await;
            }
        ),
        scenario!(
            "close-while-shell-pty",
            "CLOSE while a shell on a terminal runs",
            |p, a| {
                if !authed(p, a).await {
                    return;
                }
                let Some(c) = open_session(p).await else {
                    return;
                };
                let _ = p.send(&build::pty_req(c)).await;
                let _ = p
                    .recv_until(&[msg::CHANNEL_SUCCESS, msg::CHANNEL_FAILURE], LONG)
                    .await;
                let _ = p.send(&build::channel_request(c, "shell", true, &[])).await;
                let _ = p
                    .recv_until(&[msg::CHANNEL_SUCCESS, msg::CHANNEL_FAILURE], LONG)
                    .await;
                p.recv_idle(Duration::from_millis(1500), LONG).await;
                let _ = p.send(&build::close(c)).await;
                p.recv_idle(AFTER_SLEEP, LONG).await;
            }
        ),
        scenario!(
            "close-while-sftp",
            "CLOSE while the sftp subsystem serves",
            |p, a| {
                close_sftp(p, a, false).await;
            }
        ),
        scenario!(
            "eof-close-while-sftp",
            "EOF and CLOSE together while the sftp subsystem serves",
            |p, a| {
                close_sftp(p, a, true).await;
            }
        ),
        scenario!(
            "close-while-writing",
            "CLOSE while a command writes into a full window",
            |p, a| {
                if !authed(p, a).await {
                    return;
                }
                let Some(c) = open_windowed(p, 7, 8).await else {
                    return;
                };
                exec(p, c, "yes").await;
                p.recv_idle(SHORT, LONG).await;
                let _ = p.send(&build::close(c)).await;
                p.recv_idle(AFTER_SLEEP, LONG).await;
            }
        ),
        scenario!(
            "close-while-running-then-open",
            "CLOSE while a command sleeps, then another session at once",
            |p, a| {
                if !authed(p, a).await {
                    return;
                }
                let Some(c) = open_session(p).await else {
                    return;
                };
                exec(p, c, "sleep 2").await;
                let _ = p.send(&build::close(c)).await;
                open_numbered(p, 9).await;
                p.recv_idle(AFTER_SLEEP, LONG).await;
                open_numbered(p, 11).await;
            }
        ),
        scenario!(
            "close-then-data-while-sleeping",
            "CLOSE while a command sleeps, then data for the same channel",
            |p, a| {
                if !authed(p, a).await {
                    return;
                }
                let Some(c) = open_session(p).await else {
                    return;
                };
                exec(p, c, "sleep 2").await;
                let _ = p.send(&build::close(c)).await;
                let _ = p.send(&build::data(c, b"late")).await;
                p.recv_idle(AFTER_SLEEP, LONG).await;
            }
        ),
        scenario!(
            "close-while-held-back",
            "CLOSE while output waits for the window",
            |p, a| {
                held_back(p, a, 4, build::close).await;
            }
        ),
        scenario!(
            "exit-while-held-back",
            "A command ends while its output waits for the window, which then opens",
            |p, a| {
                held_back(p, a, 4, |c| window_adjust(c, 1000)).await;
            }
        ),
        scenario!(
            "exit-with-window-zero",
            "A command ends with output and a window of nothing, which then opens",
            |p, a| {
                held_back(p, a, 0, |c| window_adjust(c, 1000)).await;
            }
        ),
        scenario!(
            "rekey-no-common-kex",
            "A re-key with no key-exchange method in common",
            |p, a| {
                if authed(p, a).await {
                    rekey_with(p, |c| c.kex_algorithms = vec!["rsh-none".into()]).await;
                }
            }
        ),
        scenario!(
            "rekey-no-common-cipher",
            "A re-key with no cipher in common",
            |p, a| {
                if authed(p, a).await {
                    rekey_with(p, |c| c.ciphers = vec!["rsh-none".into()]).await;
                }
            }
        ),
        scenario!(
            "rekey-no-common-host-key",
            "A re-key with no host-key algorithm in common",
            |p, a| {
                if authed(p, a).await {
                    rekey_with(p, |c| c.host_key_algorithms = vec!["rsh-none".into()]).await;
                }
            }
        ),
        scenario!(
            "rekey-no-common-compression",
            "A re-key with no compression in common",
            |p, a| {
                if authed(p, a).await {
                    rekey_with(p, |c| c.compression = vec!["rsh-none".into()]).await;
                }
            }
        ),
        scenario!(
            "rekey-no-common-with-session",
            "A re-key with nothing in common while a command reads",
            |p, a| {
                if !authed(p, a).await {
                    return;
                }
                let Some(c) = open_session(p).await else {
                    return;
                };
                exec(p, c, "cat").await;
                rekey_with(p, |c| c.kex_algorithms = vec!["rsh-none".into()]).await;
            }
        ),
        scenario!(
            "rekey-with-open",
            "A session opened while the client re-keys",
            |p, a| {
                if authed(p, a).await {
                    rekey_around(p, vec![build::open_session(7, 2_097_152, 32_768)]).await;
                }
            }
        ),
        scenario!(
            "rekey-with-requests",
            "A command asked for while the client re-keys",
            |p, a| {
                if !authed(p, a).await {
                    return;
                }
                let Some(c) = open_session(p).await else {
                    return;
                };
                rekey_around(p, vec![build::exec(c, "echo hi")]).await;
                let _ = p.send(&build::close(c)).await;
                p.recv_idle(SHORT, LONG).await;
            }
        ),
        scenario!(
            "rekey-with-data",
            "Data, a window adjust and EOF while the client re-keys",
            |p, a| {
                if !authed(p, a).await {
                    return;
                }
                let Some(c) = open_session(p).await else {
                    return;
                };
                exec(p, c, "cat").await;
                rekey_around(
                    p,
                    vec![
                        build::data(c, b"during"),
                        window_adjust(c, 16),
                        build::eof(c),
                    ],
                )
                .await;
            }
        ),
        scenario!(
            "rekey-with-close",
            "CLOSE of a running command while the client re-keys",
            |p, a| {
                if !authed(p, a).await {
                    return;
                }
                let Some(c) = open_session(p).await else {
                    return;
                };
                exec(p, c, "cat").await;
                rekey_around(p, vec![build::close(c)]).await;
            }
        ),
        scenario!(
            "rekey-with-global-requests",
            "Global requests while the client re-keys",
            |p, a| {
                if !authed(p, a).await {
                    return;
                }
                let keepalive = build::global_request("keepalive@openssh.com", true, &[]);
                let forward = build::tcpip_forward("tcpip-forward", "localhost", 0);
                rekey_around(p, vec![keepalive, forward]).await;
            }
        ),
        scenario!(
            "rekey-with-other-messages",
            "An unknown message, a service request, a userauth request and a ping while the \
             client re-keys",
            |p, a| {
                if !authed(p, a).await {
                    return;
                }
                let mut ping = Writer::message(msg::PING);
                ping.str("rsh");
                rekey_around(
                    p,
                    vec![
                        vec![200],
                        build::service_request("ssh-userauth"),
                        build::auth_none(&a.user, "ssh-connection"),
                        ping.into_vec(),
                        build::debug("during"),
                    ],
                )
                .await;
            }
        ),
        scenario!(
            "window-oversize-packet",
            "A data packet larger than the maximum, then an ordinary one",
            |p, a| {
                if !authed(p, a).await {
                    return;
                }
                let Some(c) = open_session(p).await else {
                    return;
                };
                exec(p, c, "cat").await;
                let _ = p.send(&build::data(c, &vec![b'y'; 40_000])).await;
                let _ = p.send(&build::data(c, b"ok")).await;
                let _ = p.send(&build::eof(c)).await;
                finish_channel(p, c).await;
            }
        ),
        scenario!(
            "window-slightly-over",
            "2 MiB and 160 KiB of data for a command that does not read",
            |p, a| {
                over_window(p, a, 2_097_152 + 163_840).await;
            }
        ),
        scenario!(
            "window-far-over",
            "3 MiB of data for a command that does not read",
            |p, a| {
                over_window(p, a, 3 * 1_048_576).await;
            }
        ),
        scenario!(
            "data-before-program",
            "3 MiB of data for a session with no program yet",
            |p, a| {
                if !authed(p, a).await {
                    return;
                }
                let Some(c) = open_session(p).await else {
                    return;
                };
                flood(p, c, 3 * 1_048_576).await;
                exec(p, c, "echo hi").await;
                finish_channel(p, c).await;
            }
        ),
        scenario!(
            "socket-forward-missing-dir",
            "A socket forward in a directory that does not exist",
            |p, a| {
                forward_each(p, a, &["/nonexistent-rsh/probe.sock"]).await;
            }
        ),
        scenario!(
            "socket-forward-unwritable",
            "Socket forwards in directories the user cannot write",
            |p, a| {
                forward_each(p, a, &["/etc/rsh-probe.sock", "/root/rsh-probe.sock"]).await;
            }
        ),
        scenario!(
            "socket-forward-taken",
            "Socket forwards on a directory, a file and a symbolic link",
            |p, a| {
                forward_each(p, a, &["/tmp", "/home/jsmith/.bashrc", "/bin"]).await;
            }
        ),
        scenario!(
            "socket-forward-relative",
            "A socket forward on a relative path",
            |p, a| {
                forward_each(p, a, &["rsh-probe-relative.sock"]).await;
            }
        ),
        scenario!(
            "socket-forward-empty",
            "A socket forward on an empty path, twice",
            |p, a| {
                forward_each(p, a, &["", ""]).await;
            }
        ),
        scenario!(
            "socket-forward-again",
            "A socket forward, again, cancelled and once more; then the path of one gone",
            |p, a| {
                if !authed(p, a).await {
                    return;
                }
                let path = unique_path(p, "again");
                ask_global(p, &forward_path(&path)).await;
                ask_global(p, &forward_path(&path)).await;
                ask_global(p, &cancel_path(&path)).await;
                ask_global(p, &forward_path(&path)).await;
                ask_global(p, &cancel_path(&path)).await;
                open_numbered(p, 7).await;
            }
        ),
        scenario!(
            "socket-forward-leftover-first",
            "A socket forward on a fixed path",
            |p, a| {
                forward_each(p, a, &["/tmp/rsh-leftover.sock"]).await;
            }
        ),
        scenario!(
            "socket-forward-leftover-second",
            "A socket forward on the path an earlier connection used",
            |p, a| {
                forward_each(p, a, &["/tmp/rsh-leftover.sock"]).await;
            }
        ),
        scenario!(
            "direct-streamlocal-missing",
            "direct-streamlocal to a path that does not exist",
            |p, a| {
                direct_open(p, a, "/nonexistent-rsh/probe.sock").await;
            }
        ),
        scenario!(
            "direct-streamlocal-file",
            "direct-streamlocal to a file that is no socket",
            |p, a| {
                direct_open(p, a, "/etc/hostname").await;
            }
        ),
        scenario!(
            "direct-streamlocal-empty",
            "direct-streamlocal to an empty path",
            |p, a| {
                direct_open(p, a, "").await;
            }
        ),
        scenario!(
            "direct-streamlocal-long",
            "direct-streamlocal to a path longer than a socket address holds",
            |p, a| {
                let path = format!("/tmp/{}", "p".repeat(200));
                direct_open(p, a, &path).await;
            }
        ),
        scenario!(
            "direct-streamlocal-own",
            "direct-streamlocal to a socket this connection forwards",
            |p, a| {
                if !authed(p, a).await {
                    return;
                }
                let path = unique_path(p, "own");
                ask_global(p, &forward_path(&path)).await;
                let _ = p.send(&direct_streamlocal(5, &path)).await;
                p.recv_idle(SHORT, LONG).await;
            }
        ),
        scenario!(
            "close-while-writing-later",
            "CLOSE while a command that writes a second later runs, then another session",
            |p, a| {
                close_then_open(p, a, "sleep 1; echo hi; sleep 5").await;
            }
        ),
        scenario!(
            "close-while-writing-stderr",
            "CLOSE while a command that writes to stderr a second later runs",
            |p, a| {
                close_then_open(p, a, "sleep 1; echo oh >&2; sleep 5").await;
            }
        ),
        scenario!(
            "close-while-writing-then-exit",
            "CLOSE while a command that writes and exits at once a second later runs",
            |p, a| {
                close_then_open(p, a, "sleep 1; echo hi; exit 5").await;
            }
        ),
        scenario!(
            "close-while-exiting",
            "CLOSE while a command that exits with a status and no output runs",
            |p, a| {
                close_then_open(p, a, "sleep 1; exit 5").await;
            }
        ),
        scenario!(
            "close-then-requests-while-sleeping",
            "CLOSE while a command sleeps, then channel requests for the same channel",
            |p, a| {
                if !authed(p, a).await {
                    return;
                }
                let Some(c) = open_session(p).await else {
                    return;
                };
                exec(p, c, "sleep 2").await;
                let _ = p.send(&build::close(c)).await;
                let mut size = Writer::new();
                size.u32(100).u32(40).u32(0).u32(0);
                let mut length = Writer::new();
                length.u32(500);
                let mut subsystem = Writer::new();
                subsystem.str("sftp");
                let requests = [
                    build::env(c, "LANG", "C", true),
                    build::exec(c, "echo x"),
                    build::channel_request(c, "shell", true, &[]),
                    build::channel_request(c, "subsystem", true, subsystem.as_slice()),
                    build::pty_req(c),
                    build::channel_request(c, "window-change", true, size.as_slice()),
                    build::channel_request(c, "break", true, length.as_slice()),
                    build::channel_request(c, "bogus@rsh.invalid", true, &[]),
                    build::channel_request(c, "keepalive@openssh.com", true, &[]),
                    build::channel_request(c, "eow@openssh.com", false, &[]),
                    build::channel_request(c, "auth-agent-req@openssh.com", true, &[]),
                ];
                for request in requests {
                    let _ = p.send(&request).await;
                    p.recv_idle(Duration::from_millis(60), LONG).await;
                }
                p.recv_idle(AFTER_SLEEP, LONG).await;
            }
        ),
        scenario!(
            "close-then-signal-while-sleeping",
            "CLOSE while a command sleeps, then a signal for the same channel",
            |p, a| {
                if !authed(p, a).await {
                    return;
                }
                let Some(c) = open_session(p).await else {
                    return;
                };
                exec(p, c, "sleep 5").await;
                p.recv_idle(Duration::from_millis(500), LONG).await;
                let _ = p.send(&build::close(c)).await;
                let mut name = Writer::new();
                name.str("TERM");
                let _ = p
                    .send(&build::channel_request(c, "signal", true, name.as_slice()))
                    .await;
                p.recv_idle(AFTER_SLEEP, LONG).await;
                open_numbered(p, 9).await;
            }
        ),
        scenario!(
            "signal-while-sleeping",
            "A signal for a command that sleeps",
            |p, a| {
                if !authed(p, a).await {
                    return;
                }
                let Some(c) = open_session(p).await else {
                    return;
                };
                exec(p, c, "sleep 5").await;
                p.recv_idle(Duration::from_millis(500), LONG).await;
                let mut name = Writer::new();
                name.str("TERM");
                let _ = p
                    .send(&build::channel_request(c, "signal", true, name.as_slice()))
                    .await;
                p.recv_idle(AFTER_SLEEP, LONG).await;
            }
        ),
        scenario!(
            "window-used-up-exit",
            "A command whose output is exactly the window, which then opens",
            |p, a| {
                used_up(p, a, 11, "echo abcdefghij", &[1]).await;
            }
        ),
        scenario!(
            "window-used-up-after-adjust",
            "A command whose output is the window and one byte, then exactly the adjustment",
            |p, a| {
                used_up(p, a, 10, "echo abcdefghij", &[1, 1]).await;
            }
        ),
        scenario!(
            "window-used-up-stderr",
            "A command whose error output is exactly the window, which then opens",
            |p, a| {
                used_up(p, a, 11, "echo abcdefghij >&2", &[1]).await;
            }
        ),
        scenario!(
            "window-zero-used-up",
            "No window, then exactly the output, then more",
            |p, a| {
                used_up(p, a, 0, "echo abcdefghij", &[11, 1]).await;
            }
        ),
        scenario!(
            "window-one-to-spare",
            "A command whose output leaves one byte of window",
            |p, a| {
                used_up(p, a, 12, "echo abcdefghij", &[1]).await;
            }
        ),
        scenario!(
            "window-excess-at-limit",
            "A tenth of the window past it, to the byte",
            |p, a| {
                if let Some(c) = fill_window(p, a).await {
                    flood(p, c, 209_715).await;
                    still_there(p).await;
                }
            }
        ),
        scenario!(
            "window-excess-over-limit",
            "One byte more than a tenth of the window past it",
            |p, a| {
                if let Some(c) = fill_window(p, a).await {
                    flood(p, c, 209_716).await;
                    still_there(p).await;
                }
            }
        ),
        scenario!(
            "window-excess-reset-by-empty",
            "Excess, an empty data packet, and excess again",
            |p, a| {
                if let Some(c) = fill_window(p, a).await {
                    flood(p, c, 200_000).await;
                    let _ = p.send(&build::data(c, b"")).await;
                    flood(p, c, 200_000).await;
                    still_there(p).await;
                }
            }
        ),
        scenario!(
            "window-excess-accumulates",
            "Excess twice with nothing between",
            |p, a| {
                if let Some(c) = fill_window(p, a).await {
                    flood(p, c, 200_000).await;
                    flood(p, c, 20_000).await;
                    still_there(p).await;
                }
            }
        ),
        scenario!(
            "user-role-style-password",
            "The right password under user/role:style",
            |p, a| {
                let user = name_of(a, "/r:s");
                login_as(p, a, &user).await;
            }
        ),
        scenario!(
            "user-role-style-publickey",
            "A signature by an authorized key under user/r:s, user:s signed",
            |p, a| {
                let user = name_of(a, "/r:s");
                publickey_as(p, &user, &name_of(a, ":s")).await;
            }
        ),
        scenario!(
            "user-role-style-publickey-bare",
            "A signature by an authorized key under user/r:s, the bare name signed",
            |p, a| {
                let user = name_of(a, "/r:s");
                publickey_as(p, &user, &a.user).await;
            }
        ),
        scenario!(
            "user-role-style-publickey-empty",
            "A signature by an authorized key under user/r: with nothing after",
            |p, a| {
                let user = name_of(a, "/r:");
                publickey_as(p, &user, &a.user).await;
            }
        ),
        scenario!(
            "direct-streamlocal-nul",
            "direct-streamlocal to a path with a NUL",
            |p, a| {
                direct_open(p, a, "/tmp/rsh\0nul").await;
            }
        ),
        scenario!(
            "direct-streamlocal-cut",
            "A direct-streamlocal open that stops in its path",
            |p, a| {
                if !authed(p, a).await {
                    return;
                }
                let mut w = Writer::message(msg::CHANNEL_OPEN);
                w.str("direct-streamlocal@openssh.com")
                    .u32(5)
                    .u32(2_097_152)
                    .u32(32_768)
                    .u32(40);
                let _ = p.send(&w.into_vec()).await;
                p.recv_idle(SHORT, LONG).await;
                open_numbered(p, 7).await;
            }
        ),
        scenario!(
            "direct-streamlocal-no-originator",
            "A direct-streamlocal open that stops after its path",
            |p, a| {
                if !authed(p, a).await {
                    return;
                }
                let mut w = Writer::message(msg::CHANNEL_OPEN);
                w.str("direct-streamlocal@openssh.com")
                    .u32(5)
                    .u32(2_097_152)
                    .u32(32_768)
                    .str("/nonexistent-rsh/probe.sock");
                let _ = p.send(&w.into_vec()).await;
                p.recv_idle(SHORT, LONG).await;
                open_numbered(p, 7).await;
            }
        ),
        scenario!(
            "direct-streamlocal-own-relative",
            "direct-streamlocal to a socket this connection forwards, by a relative path",
            |p, a| {
                if !authed(p, a).await {
                    return;
                }
                let path = unique_path(p, "rel");
                loop_back(p, &path, path.trim_start_matches('/')).await;
                p.recv_idle(SHORT, LONG).await;
            }
        ),
        scenario!(
            "direct-streamlocal-own-refused",
            "direct-streamlocal to a forwarded socket, whose forwarded open is refused",
            |p, a| {
                if !authed(p, a).await {
                    return;
                }
                let path = unique_path(p, "ref");
                let Some(b) = loop_back(p, &path, &path).await else {
                    return;
                };
                let confirmed = p.recv_until(&[msg::CHANNEL_OPEN_CONFIRMATION], LONG).await;
                let Some(own) = number_at(confirmed.as_ref(), false) else {
                    return;
                };
                let mut w = Writer::message(msg::CHANNEL_OPEN_FAILURE);
                w.u32(b).u32(1).str("no").str("");
                let _ = p.send(&w.into_vec()).await;
                p.recv_idle(SHORT, LONG).await;
                let _ = p.send(&build::eof(own)).await;
                p.recv_idle(SHORT, LONG).await;
                let _ = p.send(&build::close(own)).await;
                p.recv_idle(SHORT, LONG).await;
                open_numbered(p, 7).await;
            }
        ),
        scenario!(
            "direct-streamlocal-own-refused-data",
            "data on a socket channel whose far end is gone",
            |p, a| {
                if !authed(p, a).await {
                    return;
                }
                let path = unique_path(p, "gone");
                let Some(b) = loop_back(p, &path, &path).await else {
                    return;
                };
                let confirmed = p.recv_until(&[msg::CHANNEL_OPEN_CONFIRMATION], LONG).await;
                let Some(own) = number_at(confirmed.as_ref(), false) else {
                    return;
                };
                let mut w = Writer::message(msg::CHANNEL_OPEN_FAILURE);
                w.u32(b).u32(1).str("no").str("");
                let _ = p.send(&w.into_vec()).await;
                p.recv_idle(SHORT, LONG).await;
                let _ = p.send(&build::data(own, b"x\n")).await;
                p.recv_idle(SHORT, LONG).await;
                open_numbered(p, 7).await;
            }
        ),
        scenario!(
            "direct-streamlocal-own-closed-early",
            "direct-streamlocal to a forwarded socket, closed before the far end confirms",
            |p, a| {
                if !authed(p, a).await {
                    return;
                }
                let path = unique_path(p, "early");
                let Some(b) = loop_back(p, &path, &path).await else {
                    return;
                };
                let confirmed = p.recv_until(&[msg::CHANNEL_OPEN_CONFIRMATION], LONG).await;
                let Some(own) = number_at(confirmed.as_ref(), false) else {
                    return;
                };
                let _ = p.send(&build::close(own)).await;
                p.recv_idle(SHORT, LONG).await;
                let mut w = Writer::message(msg::CHANNEL_OPEN_CONFIRMATION);
                w.u32(b).u32(9).u32(2_097_152).u32(32_768);
                let _ = p.send(&w.into_vec()).await;
                p.recv_idle(SHORT, LONG).await;
                let _ = p.send(&build::eof(b)).await;
                p.recv_idle(SHORT, LONG).await;
                let _ = p.send(&build::close(b)).await;
                p.recv_idle(SHORT, LONG).await;
                open_numbered(p, 7).await;
            }
        ),
        scenario!(
            "window-zero-silent-exit",
            "No window for a command that writes nothing, then some",
            |p, a| {
                used_up(p, a, 0, "exit 3", &[1]).await;
            }
        ),
        scenario!(
            "window-used-up-then-close",
            "A command whose output is exactly the window, then the client's CLOSE",
            |p, a| {
                if !authed(p, a).await {
                    return;
                }
                let Some(c) = open_windowed(p, 7, 11).await else {
                    return;
                };
                exec(p, c, "echo abcdefghij").await;
                p.recv_idle(Duration::from_millis(1500), LONG).await;
                let _ = p.send(&build::close(c)).await;
                p.recv_idle(SHORT, LONG).await;
                open_numbered(p, 9).await;
            }
        ),
        scenario!(
            "close-while-scp-download",
            "CLOSE while scp sends a file into a full window",
            |p, a| {
                if !authed(p, a).await {
                    return;
                }
                let Some(c) = open_windowed(p, 7, 20).await else {
                    return;
                };
                exec(p, c, "scp -f /tmp/rsh-download").await;
                // Ready, then ready for the data: the header and the file fill the window.
                let _ = p.send(&build::data(c, b"\0")).await;
                p.recv_idle(SHORT, LONG).await;
                let _ = p.send(&build::data(c, b"\0")).await;
                p.recv_idle(SHORT, LONG).await;
                let _ = p.send(&build::close(c)).await;
                p.recv_idle(AFTER_SLEEP, LONG).await;
                open_numbered(p, 9).await;
            }
        ),
        scenario!(
            "close-while-scp-download-large",
            "CLOSE while scp sends a file larger than a pipe into a full window",
            |p, a| {
                if !authed(p, a).await {
                    return;
                }
                let Some(c) = open_windowed(p, 7, 20).await else {
                    return;
                };
                exec(p, c, "scp -f /tmp/rsh-large").await;
                let _ = p.send(&build::data(c, b"\0")).await;
                p.recv_idle(SHORT, LONG).await;
                let _ = p.send(&build::data(c, b"\0")).await;
                p.recv_idle(SHORT, LONG).await;
                let _ = p.send(&build::close(c)).await;
                p.recv_idle(AFTER_SLEEP, LONG).await;
                open_numbered(p, 9).await;
            }
        ),
        scenario!(
            "close-while-scp-upload",
            "CLOSE in the middle of an scp upload",
            |p, a| {
                if !authed(p, a).await {
                    return;
                }
                let Some(c) = open_session(p).await else {
                    return;
                };
                exec(p, c, "scp -t /tmp/rsh-upload").await;
                p.recv_idle(SHORT, LONG).await;
                let _ = p.send(&build::data(c, b"C0644 10 rsh-upload\n")).await;
                p.recv_idle(SHORT, LONG).await;
                let together = [build::data(c, b"01234"), build::close(c)];
                let _ = p.send_together(&together).await;
                p.recv_idle(AFTER_SLEEP, LONG).await;
                open_numbered(p, 9).await;
            }
        ),
        scenario!(
            "scp-upload-eof-midway",
            "EOF in the middle of an scp upload",
            |p, a| {
                if !authed(p, a).await {
                    return;
                }
                let Some(c) = open_session(p).await else {
                    return;
                };
                exec(p, c, "scp -t /tmp/rsh-upload").await;
                p.recv_idle(SHORT, LONG).await;
                let _ = p.send(&build::data(c, b"C0644 10 rsh-upload\n")).await;
                p.recv_idle(SHORT, LONG).await;
                let _ = p.send(&build::data(c, b"01234")).await;
                let _ = p.send(&build::eof(c)).await;
                p.recv_idle(AFTER_SLEEP, LONG).await;
            }
        ),
        scenario!(
            "scp-download-eof-unanswered",
            "EOF while scp waits for the client's acknowledgement",
            |p, a| {
                if !authed(p, a).await {
                    return;
                }
                let Some(c) = open_session(p).await else {
                    return;
                };
                exec(p, c, "scp -f /tmp/rsh-download").await;
                let _ = p.send(&build::data(c, b"\0")).await;
                p.recv_idle(SHORT, LONG).await;
                let _ = p.send(&build::eof(c)).await;
                p.recv_idle(AFTER_SLEEP, LONG).await;
            }
        ),
        scenario!(
            "close-after-input-for-cat",
            "Input for cat and CLOSE together",
            |p, a| {
                if !authed(p, a).await {
                    return;
                }
                let Some(c) = open_session(p).await else {
                    return;
                };
                exec(p, c, "cat").await;
                p.recv_idle(SHORT, LONG).await;
                let together = [build::data(c, b"rsh\n"), build::close(c)];
                let _ = p.send_together(&together).await;
                p.recv_idle(AFTER_SLEEP, LONG).await;
                open_numbered(p, 9).await;
            }
        ),
        scenario!(
            "close-after-sftp-request",
            "An sftp request and CLOSE together",
            |p, a| {
                if !authed(p, a).await {
                    return;
                }
                let Some(c) = open_session(p).await else {
                    return;
                };
                let _ = p.send(&build::subsystem(c, "sftp")).await;
                let _ = p
                    .recv_until(&[msg::CHANNEL_SUCCESS, msg::CHANNEL_FAILURE], LONG)
                    .await;
                // SSH_FXP_INIT, version 3.
                let _ = p.send(&build::data(c, &[0, 0, 0, 5, 1, 0, 0, 0, 3])).await;
                let _ = p.recv_until(&[msg::CHANNEL_DATA], LONG).await;
                // SSH_FXP_REALPATH 1 ".".
                let realpath = [0, 0, 0, 10, 16, 0, 0, 0, 1, 0, 0, 0, 1, b'.'];
                let together = [build::data(c, &realpath), build::close(c)];
                let _ = p.send_together(&together).await;
                p.recv_idle(AFTER_SLEEP, LONG).await;
                open_numbered(p, 9).await;
            }
        ),
    ]
}
