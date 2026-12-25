//! Python's `imaplib`, `poplib` and `zlib` as independent clients of the extensions, over a
//! loopback socket. Skips when `python3` is not there.

mod common;

use std::process::Command;
use std::sync::Arc;

use common::*;
use rsh_base::ConnInfo;
use rsh_proto_mailbox::{ImapPersona, MemoryStore, Pop3Persona, StoreLimits};
use tokio::net::TcpListener;

fn python_available() -> bool {
    Command::new("python3")
        .args(["-I", "-c", "import imaplib, poplib, zlib"])
        .status()
        .is_ok_and(|s| s.success())
}

/// Runs `script` with the port as its argument.
async fn python(script: &str, port: u16) {
    let script = script.to_owned();
    let out = tokio::task::spawn_blocking(move || {
        Command::new("python3")
            .args(["-I", "-c", &script, &port.to_string()])
            .output()
            .expect("python3 runs")
    })
    .await
    .expect("join");
    assert!(
        out.status.success(),
        "python failed:\n{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn rig() -> Rig {
    let mut s = seed();
    s.accounts.get_mut("alice").expect("alice").quota_bytes = Some(1_048_576);
    Rig::with_store(Arc::new(
        MemoryStore::new(&s, StoreLimits::default()).expect("store"),
    ))
}

/// What `imaplib` needs: the extensions, without the ones it cannot speak.
const EXTENSIONS: &str = r#"
capabilities:
  plain: [IMAP4rev1, SASL-IR, ID, ENABLE, IDLE, LITERAL+, AUTH=PLAIN]
  authenticated: [IMAP4rev1, ENABLE, IDLE, LITERAL+, UIDPLUS, MOVE, ESEARCH, SEARCHRES, SORT, THREAD=REFERENCES, CONDSTORE, QRESYNC, BINARY, QUOTA, QUOTA=RES-STORAGE, COMPRESS=DEFLATE, UTF8=ACCEPT, ACL, RIGHTS=texk]
commands:
  authenticated: [CAPABILITY, NOOP, LOGOUT, ENABLE, LIST, STATUS, SELECT, EXAMINE, APPEND, IDLE, GETQUOTA, GETQUOTAROOT, SETQUOTA, COMPRESS, GETACL, SETACL, DELETEACL, MYRIGHTS]
  selected: [CAPABILITY, NOOP, LOGOUT, ENABLE, LIST, STATUS, SELECT, EXAMINE, APPEND, IDLE, CHECK, CLOSE, EXPUNGE, SEARCH, SORT, THREAD, FETCH, STORE, COPY, MOVE, UID, GETQUOTA, GETQUOTAROOT, SETQUOTA, COMPRESS, GETACL, SETACL, DELETEACL, MYRIGHTS]
enable:
  enableable: [CONDSTORE, QRESYNC, UTF8=ACCEPT]
condstore:
  highest_modseq: "OK [HIGHESTMODSEQ {modseq}] Highest."
  closed: "OK [CLOSED] Closed."
  modified: "OK [MODIFIED {set}] Conditional store failed."
quota:
  root: ""
  ok: "OK Quota completed."
  no_such_root: "NO No such quota root."
  set_refused: "NO [NOPERM] Quota is fixed."
acl:
  rights: lrswipkxtecda
  virtual_rights: { c: kx, d: et }
  owner_rights: lrswipkxtea
  owner_always: la
  listrights_optional: [l, r, s, w, i, p, k, x, t, e, c, d, a]
  getacl_ok: "OK Getacl complete"
  setacl_ok: "OK Setacl complete"
  deleteacl_ok: "OK Deleteacl complete"
  listrights_ok: "OK Listrights completed"
  myrights_ok: "OK Myrights complete"
  bad_rights: "BAD Unknown right."
  bad_identifier: "BAD Bad identifier."
  denied: "NO [NOPERM] Permission denied."
  refused: "NO Cannot store the list."
sort:
  sort_ok: "OK Sort completed."
  thread_ok: "OK Thread completed."
compress:
  ok: "OK DEFLATE active"
  already_active: "NO [COMPRESSIONACTIVE] Compression is active."
  unknown_algorithm: "BAD Unknown algorithm."
fetch:
  unknown_cte: "NO [UNKNOWN-CTE] Cannot decode."
"#;

fn imap() -> ImapPersona {
    overlaid(EXTENSIONS)
}

fn pop3() -> Pop3Persona {
    let mut p = pop3_a();
    p.maildrop.locked = Some(
        serde_yaml_ng::from_str("\"-ERR [IN-USE] Mailbox of {user} is locked.\"").expect("reply"),
    );
    p.validate().expect("persona");
    p
}

const IMAP_SCRIPT: &str = r#"
import imaplib, sys, zlib

class Client(imaplib.IMAP4):
    """imaplib with the DEFLATE layer of RFC 4978 put under it by zlib."""
    deflate = None
    pending = b''

    def start_compression(self):
        imaplib.Commands['COMPRESS'] = ('AUTH', 'SELECTED')
        typ, data = self._simple_command('COMPRESS', 'DEFLATE')
        assert typ == 'OK', data
        self.inflate = zlib.decompressobj(-15)
        self.deflate = zlib.compressobj(6, zlib.DEFLATED, -15)

    def send(self, data):
        if self.deflate:
            data = self.deflate.compress(data) + self.deflate.flush(zlib.Z_SYNC_FLUSH)
        super().send(data)

    def _fill(self):
        chunk = self.file.read1(65536)
        assert chunk, 'connection closed'
        self.pending += self.inflate.decompress(chunk)

    def read(self, size):
        if not self.deflate:
            return super().read(size)
        while len(self.pending) < size:
            self._fill()
        out, self.pending = self.pending[:size], self.pending[size:]
        return out

    def readline(self):
        if not self.deflate:
            return super().readline()
        while b'\n' not in self.pending:
            self._fill()
        cut = self.pending.index(b'\n') + 1
        out, self.pending = self.pending[:cut], self.pending[cut:]
        return out

M = Client('127.0.0.1', int(sys.argv[1]), timeout=20)
assert M.login('alice', 's3cret')[0] == 'OK'
M._get_capabilities()

# COMPRESS first: everything after runs through zlib.
M.start_compression()
typ, data = M._simple_command('COMPRESS', 'DEFLATE')
assert typ == 'NO' and b'COMPRESSIONACTIVE' in data[0], (typ, data)

# QUOTA (RFC 9208), with imaplib's own methods.
typ, data = M.getquota('""')
assert typ == 'OK' and data[0].startswith(b'"" (STORAGE '), data
typ, data = M.getquotaroot('INBOX')
assert typ == 'OK' and data[0][0] == b'INBOX ""' and data[1][0].startswith(b'"" (STORAGE '), data
typ, data = M.setquota('""', '(STORAGE 5)')
assert typ == 'NO', (typ, data)

# QRESYNC and CONDSTORE (RFC 7162).
assert M.enable('QRESYNC')[0] == 'OK'
assert M.select('INBOX')[0] == 'OK'
assert M.response('HIGHESTMODSEQ')[1] == [b'1']
# Sent as commands: newer imaplib releases refuse modifier arguments in uid().
def uid(name, *args):
    typ, dat = M._simple_command('UID', name, *args)
    return M._untagged_response(typ, dat, 'FETCH')
typ, data = uid('FETCH', '1:*', '(FLAGS)', '(CHANGEDSINCE 1)')
assert data == [None], data
typ, data = uid('STORE', '2', '(UNCHANGEDSINCE 1)', '+FLAGS', '(\\Deleted)')
assert typ == 'OK' and b'MODSEQ (2)' in data[0] and b'UID 2' in data[0], data
typ, data = uid('STORE', '2', '(UNCHANGEDSINCE 1)', '+FLAGS', '(\\Flagged)')
assert M.response('MODIFIED')[1] is not None or typ == 'OK'
typ, data = M.expunge()
assert typ == 'OK'
assert M.untagged_responses.pop('VANISHED', None) == [b'2'], M.untagged_responses
M.close()
typ, data = M._simple_command('SELECT', 'INBOX', '(QRESYNC (1714000001 1))')
M.state = 'SELECTED'
assert typ == 'OK', data
assert M.untagged_responses.pop('VANISHED', None) == [b'(EARLIER) 2'], M.untagged_responses

# SORT and THREAD (RFC 5256) with imaplib's own methods; UIDs 1, 4 and 5 are left.
typ, data = M.sort('(SUBJECT)', 'UTF-8', 'ALL')
assert typ == 'OK' and data == [b'3 2 1'], (typ, data)
typ, data = M.sort('(REVERSE DATE)', 'UTF-8', 'FROM', '"paul"')
assert data == [b'2'], data
typ, data = M.thread('REFERENCES', 'UTF-8', 'ALL')
assert typ == 'OK' and data == [b'(1)(2)(3)'], (typ, data)
typ, data = M.uid('SORT', '(ARRIVAL)', 'UTF-8', 'ALL')
assert data == [b'1 4 5'], data
# SEARCHRES (RFC 5182).
typ, data = M._simple_command('SEARCH', 'RETURN (SAVE)', 'FROM', '"paul"')
assert typ == 'OK', (typ, data)
typ, data = M.fetch('$', '(UID)')
assert data == [b'2 (UID 4)'], data

# ACL (RFC 4314) with imaplib's own methods.
assert M.setacl('Drafts', 'carol', 'lrs')[0] == 'OK'
typ, data = M.getacl('Drafts')
assert typ == 'OK' and data == [b'Drafts alice lrswipkxtecda carol lrs'], (typ, data)
assert M.deleteacl('Drafts', 'carol')[0] == 'OK'
assert M.setacl('Drafts', 'alice', 'lr')[0] == 'OK'
typ, data = M.myrights('Drafts')
assert typ == 'OK' and data == [b'Drafts lra'], (typ, data)
assert M.uid('COPY', '4', 'Drafts')[0] == 'NO'
assert M.setacl('Drafts', 'alice', 'lrswipkxtea')[0] == 'OK'

# BINARY (RFC 3516).
typ, data = M.uid('FETCH', '4', '(BINARY.SIZE[2])')
size = int(data[0].split(b'BINARY.SIZE[2] ')[1].split(b')')[0].split(b' ')[0])
typ, data = M.uid('FETCH', '4', '(BINARY.PEEK[2])')
pdf = data[0][1]
assert pdf.startswith(b'%PDF-1.4') and len(pdf) == size, (size, pdf)

M.close()

# APPEND with imaplib, before UTF8=ACCEPT: once enabled, Python 3.12 puts `UTF8 (...)` inside
# an ordinary literal, which is not the form of RFC 6855 (that one is in extensions.rs).
message = 'Subject: été\r\n\r\ncorps\r\n'.encode()
typ, data = M.append('Drafts', '(\\Draft)', None, message)
assert typ == 'OK' and b'APPENDUID 1714000003 1' in data[0], data

# UTF8=ACCEPT (RFC 6855).
assert M.enable('UTF8=ACCEPT')[0] == 'OK'
typ, data = M.list('""', '"*quipe"')
assert 'Équipe'.encode() in data[0], data
assert M.select('"Équipe"')[0] == 'OK'
assert M.select('Drafts')[0] == 'OK'
typ, data = M.fetch('1', '(RFC822)')
assert data[0][1] == message, data
typ, data = M.search(None, 'SUBJECT', '"été"')
assert data == [b'1'], data
assert M.logout()[0] == 'BYE'
"#;

const POP3_SCRIPT: &str = r#"
import poplib, sys

def connect():
    p = poplib.POP3('127.0.0.1', int(sys.argv[1]), timeout=20)
    p.user('alice')
    return p

first = connect()
first.pass_('s3cret')
count, size = first.stat()
assert count == 4 and size > 0

second = connect()
try:
    second.pass_('s3cret')
    raise AssertionError('two sessions hold the maildrop')
except poplib.error_proto as e:
    assert e.args[0].startswith(b'-ERR [IN-USE]'), e
second.quit()

assert len(first.list()[1]) == 4
uids = [line.split()[1] for line in first.uidl()[1]]
assert len(set(uids)) == 4
body = b'\r\n'.join(first.retr(1)[1])
assert b'VPN gateway' in body and b'\r\n.Lines starting with a dot' in body
assert len(first.top(1, 1)[1]) < len(first.retr(1)[1])
first.dele(1)
first.quit()

# The lock is free and the deletion applied.
third = connect()
third.pass_('s3cret')
assert third.stat()[0] == 3
assert [line.split()[1] for line in third.uidl()[1]] == uids[1:]
third.quit()
"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn imaplib_uses_the_extensions() {
    if !python_available() {
        eprintln!("SKIP: python3 with imaplib and zlib is not available");
        return;
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("address").port();
    let rig = rig();
    let services = rig.services(None);
    let server = tokio::spawn(async move {
        let (io, _) = listener.accept().await.expect("accept");
        rsh_proto_mailbox::imap::serve_connection(
            io,
            ConnInfo::for_test(),
            Arc::new(imap()),
            Arc::new(services),
            env(),
        )
        .await
        .expect("persona")
    });
    python(IMAP_SCRIPT, port).await;
    let summary = server.await.expect("session");
    assert_eq!(summary.authenticated_as.as_deref(), Some("alice"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn poplib_sees_the_maildrop_lock() {
    if !python_available() {
        eprintln!("SKIP: python3 with poplib is not available");
        return;
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("address").port();
    let rig = rig();
    let services = Arc::new(rig.services(None));
    let server = tokio::spawn(async move {
        let persona = Arc::new(pop3());
        loop {
            let (io, _) = listener.accept().await.expect("accept");
            let (persona, services) = (Arc::clone(&persona), Arc::clone(&services));
            tokio::spawn(async move {
                let _ = rsh_proto_mailbox::pop3::serve_connection(
                    io,
                    ConnInfo::for_test(),
                    persona,
                    services,
                    env(),
                )
                .await;
            });
        }
    });
    python(POP3_SCRIPT, port).await;
    server.abort();
}
